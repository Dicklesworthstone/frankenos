//! The runs of the `STA.02` qualification (plan §20.2) on the engine that `atlasd` ships.
//!
//! Each run reads its input as JSON and reports what FrankenSQLite did. `scripts/check_sta02.py`
//! holds the oracle: it gives stock SQLite the same statements and compares every row. So nothing
//! here decides whether a check passed.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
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

/// One projector and many readers at the same time, on several copies.
///
/// Every reader asks for the newest prefix, and for the one it saw before, which the projector may
/// have moved past. The report holds each different answer once, with the prefix it was given for.
fn readers(input: &Input) -> Result<JsonValue, Failure> {
    let query = input.queries.first().ok_or("no query")?;
    let copies = Replicas::start(&FIXTURE, input.copies)?;
    let done = AtomicBool::new(false);
    let seen: Mutex<BTreeMap<(Cut, String), i64>> = Mutex::default();
    let ask = |at: &Cut| -> Result<(), Failure> {
        let answer = match copies.read(at, query) {
            Ok(rows) => table(&rows).to_canonical_string(),
            Err(ReadError::NotHeld(_)) => JsonValue::Null.to_canonical_string(),
            Err(error) => return Err(error.into()),
        };
        let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
        *seen.entry((at.clone(), answer)).or_default() += 1;
        Ok(())
    };
    let read = || -> Result<(), Failure> {
        let mut last = FIXTURE.start();
        loop {
            // Once more after the end, so that every reader sees the finished prefix.
            let finished = done.load(Ordering::Acquire);
            let at = copies.latest();
            ask(&at)?;
            ask(&last)?;
            last = at;
            if finished {
                return Ok(());
            }
        }
    };
    thread::scope(|scope| {
        let readers: Vec<_> = (0..input.readers).map(|_| scope.spawn(read)).collect();
        let written = write(&copies, &input.batches());
        done.store(true, Ordering::Release);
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
fn write(copies: &Replicas, batches: &[Arc<[Step]>]) -> Result<(), Failure> {
    let mut from = FIXTURE.start();
    for (n, batch) in batches.iter().enumerate() {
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

/// Applies what the copy lacks. It holds a prefix that ends with a batch, or else it is no use.
fn resume(
    store: &mut Store,
    batches: &[Arc<[Step]>],
    mut told: impl FnMut(Cut),
) -> Result<(), StoreError> {
    let mut held = store.cut()?;
    for (n, batch) in batches.iter().enumerate() {
        if let Some(last) = batch.last()
            && last.cut.seq > held.seq
        {
            store.apply(&held, batch, |_, _| {})?;
            held = last.cut.clone();
            told(held.clone());
            if n % CHECKPOINT == CHECKPOINT - 1 {
                store.checkpoint()?;
            }
        }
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
