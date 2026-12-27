//! The runs of the `STA.02` qualification (plan §20.2) on the engine that `atlasd` ships.
//!
//! Each run reads its input as JSON and reports what FrankenSQLite did. `scripts/check_sta02.py`
//! holds the oracle: it gives stock SQLite the same statements and compares every row. So nothing
//! here decides whether a check passed.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;

use fsqlite::SqliteValue;
use fsqlite_types::cx::CancelReason;
use hosted_plane::json::{JsonValue, parse_json};

use crate::project::{FIXTURE, project};
use crate::replicas::{ReadError, Replicas};
use crate::simdisk::{Crash, SimDisk};
use crate::store::{Change, Cut, RECORD, Step, Store, StoreError, hex};

type Failure = Box<dyn std::error::Error + Send + Sync>;

/// Runs `command` on `input` and returns its report.
pub fn run(command: &str, input: &str) -> Result<JsonValue, Failure> {
    let input = Input::read(input)?;
    match command {
        "settings" => settings(),
        "project" => replay(&input),
        "interrupt" => interrupt(&input),
        "readers" => readers(&input),
        "writers" => writers(&input),
        "crash" => crash(&input),
        _ => Err(format!("unknown run `{command}`").into()),
    }
}

struct Input {
    steps: Vec<Step>,
    /// Batches that all follow the last of `steps`, from writers that do not know of each other.
    rivals: Vec<Vec<Step>>,
    batch: usize,
    queries: Vec<String>,
    copies: usize,
    readers: usize,
    /// How many disk operations to let fail, one in each run.
    faults: usize,
}

impl Input {
    fn read(text: &str) -> Result<Self, Failure> {
        let input = parse_json(text)?;
        let count = |name: &str, default: u64| -> Result<usize, Failure> {
            let count = match input.get(name) {
                None => default,
                Some(value) => value.as_u64().ok_or(format!("`{name}` is no count"))?,
            };
            Ok(usize::try_from(count)?)
        };
        let list = |name: &str| match input.get(name) {
            None => Ok(&[][..]),
            Some(value) => value.as_array().ok_or(format!("`{name}` is no list")),
        };
        let queries = list("queries")?
            .iter()
            .map(|query| {
                query
                    .as_str()
                    .map(str::to_owned)
                    .ok_or("a query is no text")
            })
            .collect::<Result<_, _>>()?;
        let steps = project(&FIXTURE.start(), list("records")?)?;
        let head = steps
            .last()
            .map_or_else(|| FIXTURE.start(), |step| step.cut.clone());
        let rivals = list("rivals")?
            .iter()
            .map(|rival| {
                let records = rival.as_array().ok_or("a rival is no list")?;
                Ok(project(&head, records)?)
            })
            .collect::<Result<_, Failure>>()?;
        Ok(Self {
            steps,
            rivals,
            batch: count("batch", 1)?.max(1),
            queries,
            copies: count("copies", 2)?.clamp(1, 16),
            readers: count("readers", 2)?.clamp(1, 16),
            faults: count("faults", 32)?.max(1),
        })
    }

    fn batches(&self) -> Vec<Arc<[Step]>> {
        self.steps.chunks(self.batch).map(Arc::from).collect()
    }

    fn head(&self) -> Cut {
        self.steps
            .last()
            .map_or_else(|| FIXTURE.start(), |step| step.cut.clone())
    }
}

/// Which settings hold, and what the engine says to one that does not exist.
fn settings() -> Result<JsonValue, Failure> {
    let store = Store::new(&FIXTURE)?;
    let mut held = BTreeMap::new();
    for (name, want, got) in store.settings()? {
        let want = JsonValue::str_val(want);
        held.insert(name.to_owned(), pair(want, JsonValue::Str(got)));
    }
    let unknown = match store.query("PRAGMA nonexistent_magic_pragma = 1") {
        Ok(_) => JsonValue::Null,
        Err(error) => JsonValue::Str(error.to_string()),
    };
    Ok(JsonValue::obj(vec![
        ("settings", JsonValue::Object(held)),
        ("unknown", unknown),
    ]))
}

/// Applies every batch, then answers the queries.
fn replay(input: &Input) -> Result<JsonValue, Failure> {
    let mut store = Store::new(&FIXTURE)?;
    let mut statements = Vec::new();
    let mut from = FIXTURE.start();
    for batch in input.batches() {
        store.apply(&from, &batch, |_, _| {})?;
        statements.extend(batch.iter().flat_map(|step| &step.changes).map(statement));
        from = batch.last().map_or(from, |step| step.cut.clone());
        let params = vec![
            from.seq.into(),
            from.chain.as_str().into(),
            FIXTURE.version.into(),
        ];
        statements.push(statement(&Change {
            sql: RECORD,
            params,
            one: true,
        }));
    }
    store.verify(&input.head())?;
    let answers = input.queries.iter().map(|sql| match store.query(sql) {
        Ok(rows) => table(&rows),
        Err(error) => JsonValue::obj(vec![("error", JsonValue::Str(error.to_string()))]),
    });
    Ok(JsonValue::obj(vec![
        ("answers", JsonValue::Array(answers.collect())),
        ("cut", cut(&store.cut()?)),
        ("digest", JsonValue::Str(store.digest()?)),
        ("integrity", JsonValue::Str(store.integrity()?)),
        ("statements", JsonValue::Array(statements)),
    ]))
}

/// Cancels the last batch at each of its statements in turn, then lets it finish.
fn interrupt(input: &Input) -> Result<JsonValue, Failure> {
    let batches = input.batches();
    let (last, earlier) = batches.split_last().ok_or("no records")?;
    let mut store = Store::new(&FIXTURE)?;
    let mut from = FIXTURE.start();
    for batch in earlier {
        store.apply(&from, batch, |_, _| {})?;
        from = batch.last().map_or(from, |step| step.cut.clone());
    }
    let before = store.digest()?;
    let mut stops = Vec::new();
    // BEGIN, the record of the prefix and COMMIT come on top of the projector's statements.
    let statements = last.iter().map(|step| step.changes.len()).sum::<usize>() + 3;
    for stop in 0..statements {
        let mut sent = false;
        let result = store.apply(&from, last, |at, relay| {
            if at == stop {
                sent = relay.cancel_local(CancelReason::UserInterrupt);
            }
        });
        let outcome = result.map_or_else(|error| error.kind(), |()| "applied");
        let head = store.verify(&input.head());
        stops.push(JsonValue::obj(vec![
            ("sent", JsonValue::Bool(sent)),
            ("outcome", JsonValue::str_val(outcome)),
            ("cut", cut(&store.cut()?)),
            ("digest", JsonValue::Str(store.digest()?)),
            (
                "head",
                JsonValue::str_val(head.map_or_else(|error| error.kind(), |()| "held")),
            ),
        ]));
    }
    store.apply(&from, last, |_, _| {})?;
    store.verify(&input.head())?;
    Ok(JsonValue::obj(vec![
        ("before", JsonValue::Str(before)),
        ("cut", cut(&store.cut()?)),
        ("digest", JsonValue::Str(store.digest()?)),
        ("from", cut(&from)),
        ("stops", JsonValue::Array(stops)),
    ]))
}

/// Several writers that all read the same prefix, and then each write what they think follows.
fn writers(input: &Input) -> Result<JsonValue, Failure> {
    let mut store = Store::new(&FIXTURE)?;
    store.apply(&FIXTURE.start(), &input.steps, |_, _| {})?;
    let from = store.cut()?;
    let mut outcomes = Vec::new();
    for rival in &input.rivals {
        let result = store.apply(&from, rival, |_, _| {});
        let outcome = result.map_or_else(|error| error.kind(), |()| "applied");
        outcomes.push(JsonValue::obj(vec![
            ("cut", cut(&store.cut()?)),
            ("digest", JsonValue::Str(store.digest()?)),
            ("outcome", JsonValue::str_val(outcome)),
        ]));
    }
    Ok(JsonValue::obj(vec![
        ("from", cut(&from)),
        ("outcomes", JsonValue::Array(outcomes)),
    ]))
}

/// Coordinates the projector with continuously spinning readers after each batch.
///
/// Readers never block on the projector: they spin without pausing so reads overlap the applying
/// and cancelling of every batch. After each batch completes on all copies, only the projector
/// waits until every live reader has finished one full round that began *after* that batch was
/// applied (or exited via error or panic).
struct Pace {
    /// Lock order: leaf lock. Never held while calling `copies.read`, `copies.apply`,
    /// `copies.latest`, `seen.lock`, or any callback.
    state: Mutex<PaceState>,
    changed: Condvar,
}

struct PaceState {
    /// Count of batches fully applied to all copies so far.
    batch: u64,
    /// Per-reader highest `batch` observed at the start of a completed round, or `None` once that
    /// reader has exited (return, error, or panic).
    completed: Vec<Option<u64>>,
    /// Set when the projector finishes (or exits early on error or panic).
    done: bool,
}

impl PaceState {
    fn all_reached(&self, target: u64) -> bool {
        self.completed
            .iter()
            .all(|slot| slot.is_none_or(|done_batch| done_batch >= target))
    }
}

struct ReaderGuard<'a> {
    pace: &'a Pace,
    id: usize,
}

impl Drop for ReaderGuard<'_> {
    fn drop(&mut self) {
        self.pace.leave(self.id);
    }
}

struct ProjectorGuard<'a, F: Fn()> {
    pace: &'a Pace,
    on_done: F,
}

impl<F: Fn()> Drop for ProjectorGuard<'_, F> {
    fn drop(&mut self) {
        self.pace.finish();
        (self.on_done)();
    }
}

impl Pace {
    fn new(readers: usize) -> Self {
        Self {
            state: Mutex::new(PaceState {
                batch: 0,
                completed: vec![Some(0); readers],
                done: false,
            }),
            changed: Condvar::new(),
        }
    }

    fn reader_guard(&self, id: usize) -> ReaderGuard<'_> {
        ReaderGuard { pace: self, id }
    }

    fn projector_guard<F: Fn()>(&self, on_done: F) -> ProjectorGuard<'_, F> {
        ProjectorGuard {
            pace: self,
            on_done,
        }
    }

    fn begin_round(&self) -> (bool, u64) {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (state.done, state.batch)
    }

    fn end_round(&self, id: usize, started: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(done_batch) = state.completed[id].as_mut()
            && *done_batch < started
        {
            *done_batch = started;
        }
        self.changed.notify_all();
    }

    fn leave(&self, id: usize) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.completed[id] = None;
        self.changed.notify_all();
    }

    fn finish(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.done = true;
        self.changed.notify_all();
    }

    /// Publishes that a batch has finished on all copies and waits until every live reader has
    /// finished a full round that began after that publication.
    fn advance_and_wait(&self, on_wait: &(impl Fn(u64) + Sync)) {
        let target = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.batch += 1;
            state.batch
        };
        on_wait(target);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !state.all_reached(target) {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// One projector and many readers at the same time, on several copies.
///
/// Every reader asks for the newest prefix, and for the one it saw before, which the projector may
/// have moved past. The report holds each different answer once, with the prefix it was given for.
fn readers(input: &Input) -> Result<JsonValue, Failure> {
    readers_with(input, |_| {}, |_, _| Ok(()), |_| {}, |_| {}, || {})
}

fn readers_with(
    input: &Input,
    on_before_round: impl Fn(usize) + Sync,
    on_read: impl Fn(usize, &Cut) -> Result<(), Failure> + Sync,
    on_before_batch: impl Fn(usize) + Sync,
    on_wait: impl Fn(u64) + Sync,
    on_done: impl Fn() + Sync,
) -> Result<JsonValue, Failure> {
    let query = input.queries.first().ok_or("no query")?;
    let copies = Replicas::start(&FIXTURE, input.copies)?;
    let pace = Pace::new(input.readers);
    let seen: Mutex<BTreeMap<(Cut, String), i64>> = Mutex::default();
    let ask = |id: usize, at: &Cut| -> Result<(), Failure> {
        on_read(id, at)?;
        let answer = match copies.read(at, query) {
            Ok(rows) => table(&rows).to_canonical_string(),
            Err(ReadError::NotHeld(_)) => JsonValue::Null.to_canonical_string(),
            Err(error) => return Err(error.into()),
        };
        let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
        *seen.entry((at.clone(), answer)).or_default() += 1;
        Ok(())
    };
    let read = |id: usize| -> Result<(), Failure> {
        let _leave = pace.reader_guard(id);
        let mut older = FIXTURE.start();
        let mut current = FIXTURE.start();
        loop {
            on_before_round(id);
            // Capture `(finished, started)` before reading `copies.latest()` so this round can
            // only satisfy a batch wait that was published before the round began.
            let (finished, started) = pace.begin_round();
            let at = copies.latest();
            if at != current {
                older = current;
                current = at.clone();
            }
            ask(id, &at)?;
            ask(id, &older)?;
            pace.end_round(id, started);
            if finished {
                return Ok(());
            }
        }
    };
    thread::scope(|scope| {
        let (readers, written) = {
            let _finish = pace.projector_guard(&on_done);
            let readers: Vec<_> = (0..input.readers)
                .map(|id| scope.spawn(move || read(id)))
                .collect();
            let written = write(&copies, &input.batches(), &on_before_batch, || {
                pace.advance_and_wait(&on_wait)
            });
            (readers, written)
        };
        for reader in readers {
            reader.join().map_err(|_| "a reader panicked")??;
        }
        written
    })?;
    let seen = seen.into_inner().unwrap_or_else(PoisonError::into_inner);
    let seen = seen.into_iter().map(|((at, answer), times)| {
        Ok(JsonValue::obj(vec![
            ("answer", parse_json(&answer)?),
            ("cut", cut(&at)),
            ("times", int(times)),
        ]))
    });
    Ok(JsonValue::obj(vec![
        ("head", cut(&copies.latest())),
        (
            "seen",
            JsonValue::Array(seen.collect::<Result<_, Failure>>()?),
        ),
    ]))
}

/// Applies every batch to every copy, a third of them only after cancelling them halfway.
fn write(
    copies: &Replicas,
    batches: &[Arc<[Step]>],
    on_before_batch: &(impl Fn(usize) + Sync),
    mut after_batch: impl FnMut(),
) -> Result<(), Failure> {
    let mut from = FIXTURE.start();
    for (n, batch) in batches.iter().enumerate() {
        on_before_batch(n);
        for copy in 0..copies.len() {
            if n % 3 == copy % 3 {
                let half = batch.len();
                let cancel = copies.apply(
                    copy,
                    &from,
                    batch,
                    Box::new(move |at, relay| {
                        if at == half {
                            // Too late only if the batch is over, and then the next line says so.
                            let _sent = relay.cancel_local(CancelReason::UserInterrupt);
                        }
                    }),
                );
                match cancel {
                    Err(error) if error.kind() == "cancelled" => {}
                    other => return Err(format!("a cancelled batch ended as {other:?}").into()),
                }
            }
            copies.apply(copy, &from, batch, Box::new(|_, _| {}))?;
        }
        from = batch.last().map_or(from, |step| step.cut.clone());
        after_batch();
    }
    Ok(())
}

/// Where the crash campaign keeps its copy.
const FILE: &str = "/atlas.db";

/// Cuts the power after every operation of a simulated disk, and opens what is left.
///
/// Further runs let one operation fail, and then open the copy as after a restart.
fn crash(input: &Input) -> Result<JsonValue, Failure> {
    let batches = input.batches();
    let disk = SimDisk::default();
    // The prefix that the projector had been told was applied after so many operations.
    let mut told = Vec::new();
    fill(&disk, &batches, |cut| told.push((disk.operations(), cut)))?;
    let operations = disk.operations();
    let mut runs = BTreeMap::new();
    for at in 0..=operations {
        let known = told.iter().rev().find(|(then, _)| *then <= at);
        let known = known.map_or(0, |(_, cut)| cut.seq);
        let seed = at as u64 + 1;
        for (name, crash) in [
            ("lost", Crash::Lost),
            ("kept", Crash::Kept),
            ("torn", Crash::Torn(seed)),
            ("torn", Crash::Torn(seed << 32)),
            ("lying", Crash::Lying(seed)),
        ] {
            let found: &mut Found = runs.entry(name).or_default();
            found.note(at, known, disk.crashed(at, crash), &batches);
        }
    }
    for at in (0..operations).step_by(operations.div_ceil(input.faults).max(1)) {
        let disk = SimDisk::default();
        disk.fail_in(at);
        let mut known = 0;
        let filled = fill(&disk, &batches, |cut| known = cut.seq);
        let found = runs.entry("failing").or_default();
        found.refused += i64::from(filled.is_err());
        let left = disk.crashed(disk.operations(), Crash::Kept);
        found.note(at, known, left, &batches);
    }
    let runs = runs.into_iter();
    let runs = runs.map(|(name, found)| (name.to_owned(), found.report()));
    Ok(JsonValue::obj(vec![
        ("operations", int(i64::try_from(operations)?)),
        ("runs", JsonValue::Object(runs.collect())),
    ]))
}

/// Projects every batch into a copy on `disk`, and says after each one that it was applied.
fn fill(
    disk: &SimDisk,
    batches: &[Arc<[Step]>],
    mut told: impl FnMut(Cut),
) -> Result<(), StoreError> {
    let mut store = Store::open_on(&FIXTURE, disk.clone(), FILE)?;
    resume(&mut store, batches, &mut told)
}

/// After so many batches the campaign makes a checkpoint, so that crashes also hit those.
const CHECKPOINT: usize = 4;

/// Applies what the copy lacks. It holds a prefix that ends with a batch and matches its exact
/// chain hash, or else it is refused.
fn resume(
    store: &mut Store,
    batches: &[Arc<[Step]>],
    mut told: impl FnMut(Cut),
) -> Result<(), StoreError> {
    let held = store.cut()?;
    let mut expected = FIXTURE.start();
    let mut matched = held == expected;
    for (n, batch) in batches.iter().enumerate() {
        let Some(last) = batch.last() else {
            continue;
        };
        if last.cut.seq <= held.seq {
            expected = last.cut.clone();
            if last.cut == held {
                matched = true;
            }
            continue;
        }
        if !matched {
            store.verify(&expected)?;
        }
        store.apply(&expected, batch, |_, _| {})?;
        expected = last.cut.clone();
        matched = true;
        told(expected.clone());
        if n % CHECKPOINT == CHECKPOINT - 1 {
            store.checkpoint()?;
        }
    }
    if !matched {
        store.verify(&expected)?;
    }
    Ok(())
}

/// What opening the copy found, over many crashes of one sort.
#[derive(Default)]
struct Found {
    /// How often each content was found, by the prefix that the copy said it held.
    copies: BTreeMap<(Cut, String), i64>,
    /// How often a batch was missing that the projector had been told was applied.
    short: i64,
    /// How often the projector was told that an operation had failed.
    refused: i64,
    /// Why a copy did not open, was damaged or could not go on, by number of operations.
    failures: Vec<(usize, String)>,
    /// The contents at the end, after copies had gone on from where they were.
    ends: BTreeMap<(Cut, String), i64>,
}

impl Found {
    fn note(&mut self, at: usize, known: i64, disk: SimDisk, batches: &[Arc<[Step]>]) {
        // A damaged file must not take the other results with it.
        let opened = catch_unwind(AssertUnwindSafe(|| -> Result<_, StoreError> {
            let mut store = Store::open_on(&FIXTURE, disk, FILE)?;
            let integrity = store.integrity()?;
            if integrity != "ok" {
                return Err(StoreError::Unusable(integrity));
            }
            let found = (store.cut()?, store.digest()?);
            // Going on to the end takes much longer than looking, so only some copies do.
            let end = match at % 8 {
                0 => {
                    resume(&mut store, batches, |_| {})?;
                    Some((store.cut()?, store.digest()?))
                }
                _ => None,
            };
            Ok((found, end))
        }));
        match opened {
            Ok(Ok((found, end))) => {
                self.short += i64::from(found.0.seq < known);
                *self.copies.entry(found).or_default() += 1;
                if let Some(end) = end {
                    *self.ends.entry(end).or_default() += 1;
                }
            }
            Ok(Err(error)) => self.failures.push((at, error.to_string())),
            Err(_) => self.failures.push((at, "the engine panicked".to_owned())),
        }
    }

    fn report(self) -> JsonValue {
        let contents = |contents: BTreeMap<(Cut, String), i64>| {
            let contents = contents.into_iter().map(|((at, digest), times)| {
                JsonValue::Array(vec![cut(&at), JsonValue::Str(digest), int(times)])
            });
            JsonValue::Array(contents.collect())
        };
        let failures = self.failures.into_iter();
        let failures = failures.map(|(at, why)| pair(int(at as i64), JsonValue::Str(why)));
        JsonValue::obj(vec![
            ("copies", contents(self.copies)),
            ("ends", contents(self.ends)),
            ("failures", JsonValue::Array(failures.collect())),
            ("refused", int(self.refused)),
            ("short", int(self.short)),
        ])
    }
}

fn int(n: i64) -> JsonValue {
    JsonValue::Int(n)
}

fn pair(a: JsonValue, b: JsonValue) -> JsonValue {
    JsonValue::Array(vec![a, b])
}

fn cut(cut: &Cut) -> JsonValue {
    pair(int(cut.seq), JsonValue::str_val(cut.chain.as_str()))
}

fn statement(change: &Change) -> JsonValue {
    let params = change.params.iter().map(value).collect();
    pair(JsonValue::str_val(change.sql), JsonValue::Array(params))
}

fn table(rows: &[Vec<SqliteValue>]) -> JsonValue {
    let row = |row: &Vec<SqliteValue>| JsonValue::Array(row.iter().map(value).collect());
    JsonValue::Array(rows.iter().map(row).collect())
}

/// Fractions and bytes are written as hexadecimal, because JSON has neither exactly.
fn value(value: &SqliteValue) -> JsonValue {
    match value {
        SqliteValue::Null => JsonValue::Null,
        SqliteValue::Integer(n) => int(*n),
        SqliteValue::Text(text) => JsonValue::str_val(text.to_string()),
        SqliteValue::Float(x) => {
            let bits = JsonValue::Str(format!("{:016x}", x.to_bits()));
            JsonValue::obj(vec![("real", bits)])
        }
        SqliteValue::Blob(bytes) => JsonValue::obj(vec![("blob", JsonValue::Str(hex(bytes)))]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::tests::records;

    fn test_batches() -> Vec<Arc<[Step]>> {
        let steps = project(&FIXTURE.start(), &records()).unwrap();
        steps.chunks(2).map(Arc::from).collect()
    }

    #[test]
    fn resume_refuses_divergent_or_ahead_checkpoints() {
        let batches = test_batches();
        let head = batches.last().unwrap().last().unwrap().cut.clone();

        // 1. Clean checkpoint at end of batch 0 resumes cleanly to head.
        let mut clean = Store::new(&FIXTURE).unwrap();
        clean
            .apply(&FIXTURE.start(), &batches[0], |_, _| {})
            .unwrap();
        resume(&mut clean, &batches, |_| {}).unwrap();
        clean.verify(&head).unwrap();

        // 2. Divergent checkpoint at batch 0 seq (wrong chain hash) MUST be refused
        // instead of applying batch 1 on top and overwriting witness_meta.
        let mut diverged = Store::new(&FIXTURE).unwrap();
        diverged
            .apply(&FIXTURE.start(), &batches[0], |_, _| {})
            .unwrap();
        assert!(
            diverged
                .query("UPDATE witness_meta SET chain_hash = 'sha256:stale_fork'")
                .unwrap()
                .is_empty()
        );
        let err = resume(&mut diverged, &batches, |_| {}).unwrap_err();
        assert_eq!(err.kind(), "diverged", "{err}");
        assert_eq!(diverged.cut().unwrap().seq, 2);

        // 3. Ahead checkpoint (seq beyond head) MUST be refused rather than returning Ok.
        let mut ahead = Store::new(&FIXTURE).unwrap();
        ahead
            .apply(&FIXTURE.start(), &batches[0], |_, _| {})
            .unwrap();
        assert!(
            ahead
                .query("UPDATE witness_meta SET applied_seq = 999")
                .unwrap()
                .is_empty()
        );
        let err = resume(&mut ahead, &batches, |_| {}).unwrap_err();
        assert_eq!(err.kind(), "ahead", "{err}");

        // 4. Divergent checkpoint at head seq (wrong chain hash) MUST be refused.
        let mut bad_head = Store::new(&FIXTURE).unwrap();
        resume(&mut bad_head, &batches, |_| {}).unwrap();
        assert!(
            bad_head
                .query("UPDATE witness_meta SET chain_hash = 'sha256:wrong_head'")
                .unwrap()
                .is_empty()
        );
        let err = resume(&mut bad_head, &batches, |_| {}).unwrap_err();
        assert_eq!(err.kind(), "diverged", "{err}");
    }

    const SUMMARY_SQL: &str = "SELECT applied_seq, chain_hash, \
        (SELECT COUNT(*) FROM principals), (SELECT COUNT(*) FROM leases), \
        (SELECT COUNT(*) FROM leases WHERE valid_to_seq IS NULL), \
        (SELECT COALESCE(MAX(valid_from_seq), 0) FROM principals), \
        (SELECT COALESCE(MAX(valid_from_seq), 0) FROM leases), \
        (SELECT COALESCE(SUM(fence_token), 0) FROM leases) FROM witness_meta";

    fn synth_steps(count: usize) -> Vec<Step> {
        let mut recs = Vec::with_capacity(count);
        for seq in 1..=count {
            let s = seq as i64;
            let rec = match seq % 4 {
                1 => JsonValue::obj(vec![
                    ("seq", JsonValue::Int(s)),
                    ("kind", JsonValue::str_val("principal.upsert")),
                    ("id", JsonValue::Str(format!("p-{}", seq % 12))),
                    ("pkind", JsonValue::str_val("agent")),
                    ("name", JsonValue::Str(format!("n-{}", seq % 7))),
                    ("state", JsonValue::str_val("active")),
                ]),
                0 => JsonValue::obj(vec![
                    ("seq", JsonValue::Int(s)),
                    ("kind", JsonValue::str_val("lease.revoke")),
                    ("id", JsonValue::Str(format!("l-{}", seq % 20))),
                ]),
                _ => JsonValue::obj(vec![
                    ("seq", JsonValue::Int(s)),
                    ("kind", JsonValue::str_val("lease.grant")),
                    ("id", JsonValue::Str(format!("l-{}", seq % 20))),
                    ("path", JsonValue::str_val("crates/sched/src/lib.rs")),
                    ("holder", JsonValue::Str(format!("p-{}", seq % 12))),
                    ("fence_token", JsonValue::Int(s)),
                ]),
            };
            recs.push(rec);
        }
        project(&FIXTURE.start(), &recs).unwrap()
    }

    fn summarize_seen(report: &JsonValue) -> (usize, i64, i64) {
        let mut prefixes = std::collections::BTreeSet::new();
        let mut answers = 0i64;
        let mut refusals = 0i64;
        for row in report.get("seen").unwrap().as_array().unwrap() {
            let times = row.get("times").unwrap().as_i64().unwrap();
            if matches!(row.get("answer"), Some(JsonValue::Null)) {
                refusals += times;
            } else {
                answers += times;
                let seq = row.get("cut").unwrap().as_array().unwrap()[0]
                    .as_i64()
                    .unwrap();
                prefixes.insert(seq);
            }
        }
        (prefixes.len(), answers, refusals)
    }

    /// Catches an unpaced projector that races through every batch before a slow/held-back reader
    /// gets scheduled (leaving only 1 answered prefix at head, `< 3`).
    #[test]
    fn held_back_reader_still_answers_every_batch_prefix() {
        let gate = (Mutex::new(false), Condvar::new());
        let open_gate = || {
            let (lock, cv) = &gate;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        };
        let steps = synth_steps(8);
        let input = Input {
            steps,
            rivals: Vec::new(),
            batch: 2,
            queries: vec![SUMMARY_SQL.to_owned()],
            copies: 1,
            readers: 1,
            faults: 1,
        };
        let report = readers_with(
            &input,
            |_id| {
                let (lock, cv) = &gate;
                let mut open = lock.lock().unwrap();
                while !*open {
                    open = cv.wait(open).unwrap();
                }
            },
            |_, _| Ok(()),
            |_| {},
            |_target| open_gate(),
            open_gate,
        )
        .unwrap();
        let (prefixes, answers, refusals) = summarize_seen(&report);
        assert!(
            prefixes >= 4,
            "expected all 4 batch-end prefixes answered, got {prefixes}"
        );
        assert!(
            answers >= 4,
            "expected answers at every batch, got {answers}"
        );
        assert!(
            refusals > 0,
            "expected older-prefix refusals, got {refusals}"
        );
    }

    /// Catches an off-by-one barrier that accepts a reader round which started *before* the batch
    /// was applied and happened to finish after it.
    #[test]
    fn projector_waits_for_round_started_after_batch_not_in_flight() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let in_round_0 = (Mutex::new(false), Condvar::new());
        let release_round_0 = (Mutex::new(false), Condvar::new());
        let reads = AtomicUsize::new(0);
        let saw_seq_2 = AtomicBool::new(false);
        let started_batch_1_after_seq_2 = AtomicBool::new(false);

        let steps = synth_steps(8);
        let input = Input {
            steps,
            rivals: Vec::new(),
            batch: 2,
            queries: vec![SUMMARY_SQL.to_owned()],
            copies: 1,
            readers: 1,
            faults: 1,
        };
        let report = readers_with(
            &input,
            |_| {},
            |_id, at| {
                let call = reads.fetch_add(1, Ordering::AcqRel);
                if call == 0 {
                    // Round 0 began BEFORE batch 0 applied (`at.seq == 0`): tell projector to
                    // apply batch 0, then stay parked inside Round 0 until projector starts
                    // waiting on batch 1.
                    assert_eq!(at.seq, 0);
                    let (lock, cv) = &in_round_0;
                    *lock.lock().unwrap() = true;
                    cv.notify_all();
                    let (rlock, rcv) = &release_round_0;
                    let mut open = rlock.lock().unwrap();
                    while !*open {
                        open = rcv.wait(open).unwrap();
                    }
                } else if at.seq == 2 {
                    saw_seq_2.store(true, Ordering::Release);
                }
                Ok(())
            },
            |batch_idx| {
                if batch_idx == 0 {
                    // Hold batch 0 until reader 0 has entered Round 0 (`started == 0`).
                    let (lock, cv) = &in_round_0;
                    let mut entered = lock.lock().unwrap();
                    while !*entered {
                        entered = cv.wait(entered).unwrap();
                    }
                } else if batch_idx == 1 {
                    // Batch 1 MUST NOT begin until reader 0 has run a full round that began AFTER
                    // batch 0 (which reads seq 2), not just finished in-flight Round 0!
                    started_batch_1_after_seq_2
                        .store(saw_seq_2.load(Ordering::Acquire), Ordering::Release);
                }
            },
            |target| {
                if target == 1 {
                    let (rlock, rcv) = &release_round_0;
                    *rlock.lock().unwrap() = true;
                    rcv.notify_all();
                }
            },
            || {
                let (rlock, rcv) = &release_round_0;
                *rlock.lock().unwrap() = true;
                rcv.notify_all();
            },
        )
        .unwrap();

        assert!(
            started_batch_1_after_seq_2.load(Ordering::Acquire),
            "projector started batch 1 after in-flight round 0 finished without waiting for a round started after batch 0"
        );
        let (prefixes, _, refusals) = summarize_seen(&report);
        assert!(prefixes >= 4, "expected >= 4 prefixes, got {prefixes}");
        assert!(refusals > 0, "expected refusals > 0, got {refusals}");
    }

    /// Catches a post-batch wait that hangs forever when a reader returns an error or panics in
    /// the middle of a run.
    #[test]
    fn reader_error_or_panic_in_middle_ends_with_that_error_without_hanging() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let make_input = |n_readers: usize| Input {
            steps: synth_steps(12),
            rivals: Vec::new(),
            batch: 3,
            queries: vec![SUMMARY_SQL.to_owned()],
            copies: 2,
            readers: n_readers,
            faults: 1,
        };

        // 1. One reader errors on its 2nd read while other readers keep running.
        let r1_calls = AtomicUsize::new(0);
        let err = readers_with(
            &make_input(3),
            |_| {},
            |id, _| {
                if id == 1 && r1_calls.fetch_add(1, Ordering::AcqRel) == 1 {
                    return Err("injected reader error in middle".into());
                }
                Ok(())
            },
            |_| {},
            |_| {},
            || {},
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("injected reader error in middle"),
            "unexpected error: {err}"
        );

        // 2. One reader panics on its 2nd read -> wait still ends and reports panic.
        let p1_calls = AtomicUsize::new(0);
        let err = readers_with(
            &make_input(3),
            |_| {},
            |id, _| {
                if id == 1 && p1_calls.fetch_add(1, Ordering::AcqRel) == 1 {
                    panic!("injected reader panic in middle");
                }
                Ok(())
            },
            |_| {},
            |_| {},
            || {},
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("a reader panicked"),
            "unexpected panic error: {err}"
        );

        // 3. Every reader errors on its very first read -> wait ends and reports error.
        let err = readers_with(
            &make_input(2),
            |_| {},
            |_, _| Err("all readers failed immediately".into()),
            |_| {},
            |_| {},
            || {},
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("all readers failed immediately"),
            "unexpected all-fail error: {err}"
        );
    }

    #[test]
    fn readers_sampled_all_four_configs_have_prefixes_and_refusals() {
        let big = synth_steps(400);
        for (copies, count, size) in [(1, 4, 2), (2, 8, 5), (3, 6, 9), (4, 4, 23)] {
            let inp = Input {
                steps: big.clone(),
                rivals: Vec::new(),
                batch: size,
                queries: vec![SUMMARY_SQL.to_owned()],
                copies,
                readers: count,
                faults: 1,
            };
            let rep = readers(&inp).unwrap();
            let (p, a, r) = summarize_seen(&rep);
            let expected_batches = 400usize.div_ceil(size);
            assert!(
                p >= expected_batches,
                "copies={copies} readers={count} size={size}: expected >= {expected_batches} prefixes, got {p}"
            );
            assert!(
                a >= expected_batches as i64,
                "copies={copies} readers={count} size={size}: expected >= {expected_batches} answers, got {a}"
            );
            assert!(
                r > 0,
                "copies={copies} readers={count} size={size}: expected refusals > 0, got {r}"
            );
        }
    }
}
