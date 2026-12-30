//! The read copies.
//!
//! Each has a thread and a database of its own, because a connection serves one thread. A copy
//! takes one job at a time, so that no query runs inside a half-applied batch, and a query names
//! the prefix that it wants to see. Another prefix is an error, never an older or newer answer.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fsqlite_types::cx::LocalCancelRelay;

use crate::query::{self, Limits};
use crate::store::{Cut, Row, Schema, Step, Store, StoreError};

/// Runs ahead of each statement of a batch and may cancel it.
pub type Watch = Box<dyn FnMut(usize, &LocalCancelRelay) + Send>;

enum ReadJobError {
    Limit(ReadError),
    Store(StoreError),
}

enum Job {
    Apply {
        from: Cut,
        steps: Arc<[Step]>,
        watch: Watch,
        done: Sender<Result<(), StoreError>>,
    },
    Read {
        at: Cut,
        sql: String,
        limits: Limits,
        deadline: Instant,
        started: Arc<AtomicBool>,
        done: Sender<Result<Vec<Row>, ReadJobError>>,
    },
    /// Throw the copy away and start an empty one.
    Empty {
        done: Sender<Result<(), StoreError>>,
    },
}

impl Job {
    fn is_mutation(&self) -> bool {
        matches!(self, Self::Apply { .. } | Self::Empty { .. })
    }
}

struct CopyState {
    queue: VecDeque<Job>,
    running: bool,
    running_mutation: bool,
    alive: bool,
    closed: bool,
    cut: Option<Cut>,
}

impl CopyState {
    fn new(start: Cut) -> Self {
        Self {
            queue: VecDeque::new(),
            running: false,
            running_mutation: false,
            alive: true,
            closed: false,
            cut: Some(start),
        }
    }

    fn is_free(&self) -> bool {
        self.alive && !self.running && self.queue.is_empty()
    }

    fn holds(&self, at: &Cut) -> bool {
        self.cut.as_ref() == Some(at)
    }

    fn has_mutation(&self) -> bool {
        self.running_mutation || self.queue.iter().any(Job::is_mutation)
    }

    fn could_satisfy(&self, at: &Cut) -> bool {
        self.alive && !self.is_free() && (self.holds(at) || self.has_mutation())
    }

    fn mismatch_reason(&self, wanted: &Cut) -> StoreError {
        if !self.alive {
            return gone();
        }
        let Some(held) = self.cut.as_ref() else {
            return StoreError::Unusable("copy prefix is unavailable".to_owned());
        };
        match held.seq.cmp(&wanted.seq) {
            std::cmp::Ordering::Less => StoreError::Behind {
                held: held.clone(),
                wanted: wanted.clone(),
            },
            std::cmp::Ordering::Equal => StoreError::Diverged {
                held: held.clone(),
                wanted: wanted.clone(),
            },
            std::cmp::Ordering::Greater => StoreError::Ahead {
                held: held.clone(),
                wanted: wanted.clone(),
            },
        }
    }
}

/// Shared dispatch state across replica threads.
///
/// Lock order: leaf lock (`state` is never held while calling `Store` methods,
/// sending on channels, or acquiring `Replicas::latest`).
struct Pool {
    state: Mutex<Vec<CopyState>>,
    work_ready: Condvar,
    slot_changed: Condvar,
}

impl Pool {
    fn new(count: usize, start: &Cut) -> Self {
        let copies = (0..count).map(|_| CopyState::new(start.clone())).collect();
        Self {
            state: Mutex::new(copies),
            work_ready: Condvar::new(),
            slot_changed: Condvar::new(),
        }
    }
}

struct AliveGuard<'a> {
    pool: &'a Pool,
    id: usize,
}

impl Drop for AliveGuard<'_> {
    fn drop(&mut self) {
        let dropped_jobs = {
            let mut copies = self
                .pool
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let copy = &mut copies[self.id];
            copy.alive = false;
            copy.running = false;
            copy.running_mutation = false;
            // Move queued jobs out before dropping so their `Watch` destructors never run
            // while `pool.state` is held.
            let jobs = std::mem::take(&mut copy.queue);
            self.pool.slot_changed.notify_all();
            jobs
        };
        drop(dropped_jobs);
    }
}

struct Replica {
    id: usize,
    pool: Arc<Pool>,
    thread: Option<JoinHandle<()>>,
}

/// Why no copy answered.
#[derive(Debug)]
pub enum ReadError {
    /// No copy holds the prefix now; these are the reasons, one for each copy.
    NotHeld(Vec<StoreError>),
    /// The query failed on a copy that does hold it.
    Query(StoreError),
    /// The query produced more rows than `limits.rows`.
    RowsExceeded { limit: usize },
    /// The query produced more bytes than `limits.bytes`.
    BytesExceeded { limit: usize },
    /// The shared deadline expired while waiting for a free copy or while running the query.
    TimedOut {
        limit: Duration,
        waiting_for_copy: bool,
    },
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotHeld(reasons) => {
                f.write_str("no copy holds this prefix")?;
                reasons.iter().try_for_each(|why| write!(f, "; {why}"))
            }
            Self::Query(error) => error.fmt(f),
            Self::RowsExceeded { limit } => {
                write!(f, "row limit of {limit} exceeded")
            }
            Self::BytesExceeded { limit } => {
                write!(f, "byte limit of {limit} exceeded")
            }
            Self::TimedOut {
                limit,
                waiting_for_copy: true,
            } => write!(
                f,
                "timed out after {} s while waiting for a free copy",
                limit.as_secs_f64()
            ),
            Self::TimedOut {
                limit,
                waiting_for_copy: false,
            } => write!(
                f,
                "timed out after {} s while running query on copy",
                limit.as_secs_f64()
            ),
        }
    }
}

impl std::error::Error for ReadError {}

pub struct Replicas {
    copies: Vec<Replica>,
    pool: Arc<Pool>,
    turn: AtomicUsize,
    /// The newest prefix that a copy holds.
    latest: Mutex<Cut>,
}

impl Replicas {
    /// Starts `count` empty copies.
    pub fn start(schema: &'static Schema, count: usize) -> Result<Self, StoreError> {
        let count = count.max(1);
        let start = schema.start();
        let pool = Arc::new(Pool::new(count, &start));
        let copies = (0..count)
            .map(|n| Replica::start(schema, n, Arc::clone(&pool)))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            copies,
            pool,
            turn: AtomicUsize::new(0),
            latest: Mutex::new(start),
        })
    }

    pub fn len(&self) -> usize {
        self.copies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.copies.is_empty()
    }

    /// The newest prefix that some copy held when it finished its last batch.
    pub fn latest(&self) -> Cut {
        self.latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Applies one batch to one copy. While it does, the others answer.
    pub fn apply(
        &self,
        copy: usize,
        from: &Cut,
        steps: &Arc<[Step]>,
        watch: Watch,
    ) -> Result<(), StoreError> {
        let (done, result) = channel();
        let (from, batch) = (from.clone(), Arc::clone(steps));
        let job = Job::Apply {
            from,
            steps: batch,
            watch,
            done,
        };
        self.copies[copy].ask(job, &result)?;
        if let Some(step) = steps.last() {
            let mut latest = self.latest.lock().unwrap_or_else(PoisonError::into_inner);
            if step.cut.seq > latest.seq {
                *latest = step.cut.clone();
            }
        }
        Ok(())
    }

    /// Replaces one copy with an empty one, which then has to take every record again.
    pub fn empty(&self, copy: usize) -> Result<(), StoreError> {
        let (done, result) = channel();
        self.copies[copy].ask(Job::Empty { done }, &result)
    }

    /// The rows of `sql` on the prefix `at`, from any copy that holds exactly that,
    /// enforced read-only and bounded by [`Limits::default`].
    pub fn read(&self, at: &Cut, sql: &str) -> Result<Vec<Row>, ReadError> {
        self.read_limited(at, sql, Limits::default())
    }

    /// The rows of `sql` on the prefix `at`, enforced read-only and bounded by `limits`.
    /// Picks the first copy that holds `at` and is free; if none is free yet, waits on
    /// `slot_changed` until a copy frees up holding `at` or the caller's deadline expires.
    pub fn read_limited(&self, at: &Cut, sql: &str, limits: Limits) -> Result<Vec<Row>, ReadError> {
        limits
            .validate()
            .and_then(|()| query::check(sql))
            .map_err(|error| ReadError::Query(StoreError::Unusable(error.to_string())))?;
        if limits.time.is_zero() {
            return Err(ReadError::TimedOut {
                limit: limits.time,
                waiting_for_copy: false,
            });
        }
        let deadline = Instant::now() + limits.time;
        let first = self.turn.fetch_add(1, Ordering::Relaxed);
        let len = self.copies.len();
        let mut failed_reasons: Vec<Option<StoreError>> = (0..len).map(|_| None).collect();
        loop {
            let claimed = {
                let mut copies = self
                    .pool
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                loop {
                    let chosen = (0..len).map(|n| (first + n) % len).find(|&idx| {
                        failed_reasons[idx].is_none()
                            && copies[idx].is_free()
                            && copies[idx].holds(at)
                    });
                    if let Some(idx) = chosen {
                        let (done, result) = channel();
                        let started = Arc::new(AtomicBool::new(false));
                        copies[idx].queue.push_back(Job::Read {
                            at: at.clone(),
                            sql: sql.to_owned(),
                            limits,
                            deadline,
                            started: Arc::clone(&started),
                            done,
                        });
                        self.pool.work_ready.notify_all();
                        break Ok((idx, result, started));
                    }
                    let any_possible = (0..len)
                        .any(|idx| failed_reasons[idx].is_none() && copies[idx].could_satisfy(at));
                    if !any_possible {
                        let reasons = (0..len)
                            .map(|n| {
                                let idx = (first + n) % len;
                                failed_reasons[idx]
                                    .take()
                                    .unwrap_or_else(|| copies[idx].mismatch_reason(at))
                            })
                            .collect();
                        break Err(ReadError::NotHeld(reasons));
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break Err(ReadError::TimedOut {
                            limit: limits.time,
                            waiting_for_copy: true,
                        });
                    }
                    let (guard, _) = self
                        .pool
                        .slot_changed
                        .wait_timeout(copies, remaining)
                        .unwrap_or_else(PoisonError::into_inner);
                    copies = guard;
                }
            };
            let (idx, result, started) = claimed?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ReadError::TimedOut {
                    limit: limits.time,
                    waiting_for_copy: !started.load(Ordering::Acquire),
                });
            }
            match result.recv_timeout(remaining) {
                Ok(Ok(rows)) => return Ok(rows),
                Ok(Err(ReadJobError::Limit(err))) => return Err(err),
                Ok(Err(ReadJobError::Store(
                    error @ (StoreError::Engine(_) | StoreError::Cancelled),
                ))) => {
                    return Err(ReadError::Query(error));
                }
                Ok(Err(ReadJobError::Store(error))) => {
                    failed_reasons[idx] = Some(error);
                }
                Err(RecvTimeoutError::Disconnected) => {
                    failed_reasons[idx] = Some(gone());
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err(ReadError::TimedOut {
                        limit: limits.time,
                        waiting_for_copy: !started.load(Ordering::Acquire),
                    });
                }
            }
        }
    }
}

impl Replica {
    fn start(schema: &'static Schema, id: usize, pool: Arc<Pool>) -> Result<Self, StoreError> {
        let (ready, started) = channel();
        let worker_pool = Arc::clone(&pool);
        let thread = thread::Builder::new()
            .name(format!("atlas-copy-{id}"))
            .stack_size(query::STACK)
            .spawn(move || serve(schema, id, &worker_pool, &ready))
            .map_err(|error| StoreError::Unusable(format!("no thread: {error}")))?;
        let copy = Self {
            id,
            pool,
            thread: Some(thread),
        };
        started.recv().unwrap_or_else(|_| Err(gone()))?;
        Ok(copy)
    }

    fn ask<T>(&self, job: Job, answer: &Receiver<Result<T, StoreError>>) -> Result<T, StoreError> {
        let enqueued = {
            let mut copies = self
                .pool
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let copy = &mut copies[self.id];
            if copy.alive && !copy.closed {
                copy.queue.push_back(job);
                self.pool.work_ready.notify_all();
                true
            } else {
                false
            }
        };
        match enqueued {
            true => answer.recv().unwrap_or_else(|_| Err(gone())),
            false => Err(gone()),
        }
    }
}

impl Drop for Replica {
    fn drop(&mut self) {
        // Wake this worker thread so it ends once its queue drains.
        {
            let mut copies = self
                .pool
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            copies[self.id].closed = true;
            self.pool.work_ready.notify_all();
        }
        if let Some(thread) = self.thread.take() {
            // A copy that panicked has already answered its callers with an error.
            drop(thread.join());
        }
    }
}

fn gone() -> StoreError {
    StoreError::Unusable("its thread has ended".to_owned())
}

fn finish_job(pool: &Pool, id: usize, updated_cut: Option<Option<Cut>>) {
    let mut copies = pool.state.lock().unwrap_or_else(PoisonError::into_inner);
    let copy = &mut copies[id];
    if let Some(cut) = updated_cut {
        copy.cut = cut;
    }
    copy.running = false;
    copy.running_mutation = false;
    pool.slot_changed.notify_all();
}

fn serve(schema: &'static Schema, id: usize, pool: &Pool, ready: &Sender<Result<(), StoreError>>) {
    let _alive = AliveGuard { pool, id };
    // Whoever asked may have stopped waiting, so an answer that no one takes is no error.
    let mut store = match Store::new(schema) {
        Ok(store) => store,
        Err(error) => return drop(ready.send(Err(error))),
    };
    drop(ready.send(Ok(())));
    loop {
        let job = {
            let mut copies = pool.state.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if let Some(job) = copies[id].queue.pop_front() {
                    copies[id].running = true;
                    copies[id].running_mutation = job.is_mutation();
                    break Some(job);
                }
                if copies[id].closed {
                    break None;
                }
                copies = pool
                    .work_ready
                    .wait(copies)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        };
        let Some(job) = job else {
            break;
        };
        match job {
            Job::Apply {
                from,
                steps,
                watch,
                done,
            } => {
                let res = store.apply(&from, &steps, watch);
                let new_cut = store.cut().ok();
                finish_job(pool, id, Some(new_cut));
                drop(done.send(res));
            }
            Job::Read {
                at,
                sql,
                limits,
                deadline,
                started,
                done,
            } => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let result = if remaining.is_zero() {
                    Err(ReadJobError::Limit(ReadError::TimedOut {
                        limit: limits.time,
                        waiting_for_copy: true,
                    }))
                } else {
                    started.store(true, Ordering::Release);
                    match store.verify(&at) {
                        Err(err) => Err(ReadJobError::Store(err)),
                        Ok(()) => {
                            let mut rows = Vec::new();
                            let mut bytes = 0_usize;
                            let mut limit_hit: Option<ReadError> = None;
                            match store.select(&sql, remaining, |row| {
                                bytes = row
                                    .iter()
                                    .map(query::size)
                                    .fold(bytes, usize::saturating_add);
                                if rows.len() == limits.rows {
                                    limit_hit =
                                        Some(ReadError::RowsExceeded { limit: limits.rows });
                                    false
                                } else if bytes > limits.bytes {
                                    limit_hit = Some(ReadError::BytesExceeded {
                                        limit: limits.bytes,
                                    });
                                    false
                                } else {
                                    rows.push(row);
                                    true
                                }
                            }) {
                                Ok(_) => match limit_hit {
                                    Some(err) => Err(ReadJobError::Limit(err)),
                                    None => Ok(rows),
                                },
                                Err(StoreError::Cancelled) => match limit_hit {
                                    Some(err) => Err(ReadJobError::Limit(err)),
                                    None => Err(ReadJobError::Limit(ReadError::TimedOut {
                                        limit: limits.time,
                                        waiting_for_copy: false,
                                    })),
                                },
                                Err(error) => Err(ReadJobError::Store(error)),
                            }
                        }
                    }
                };
                let new_cut = store.cut().ok();
                finish_job(pool, id, Some(new_cut));
                drop(done.send(result));
            }
            Job::Empty { done } => {
                let result = Store::new(schema).map(|empty| store = empty);
                let new_cut = store.cut().ok();
                finish_job(pool, id, Some(new_cut));
                drop(done.send(result));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::{FIXTURE, project, tests::records};
    use fsqlite::SqliteValue::Integer;
    use fsqlite_types::cx::CancelReason;

    const COUNT: &str = "SELECT (SELECT COUNT(*) FROM principals) + (SELECT COUNT(*) FROM leases)";

    fn quiet() -> Watch {
        Box::new(|_, _| {})
    }

    fn batches(size: usize) -> Vec<Arc<[Step]>> {
        let steps = project(&FIXTURE.start(), &records()).unwrap();
        steps.chunks(size).map(Arc::from).collect()
    }

    fn head(batches: &[Arc<[Step]>]) -> Cut {
        batches.last().unwrap().last().unwrap().cut.clone()
    }

    #[test]
    fn a_read_gets_the_prefix_it_names_or_an_error() {
        let copies = Replicas::start(&FIXTURE, 2).unwrap();
        let batches = batches(5);
        let (start, head) = (FIXTURE.start(), head(&batches));
        copies.apply(0, &start, &batches[0], quiet()).unwrap();
        assert_eq!(copies.latest(), head);
        for _ in 0..4 {
            assert_eq!(copies.read(&head, COUNT).unwrap(), [[Integer(4)]]);
            assert_eq!(copies.read(&start, COUNT).unwrap(), [[Integer(0)]]);
        }
        copies.apply(1, &start, &batches[0], quiet()).unwrap();
        let Err(ReadError::NotHeld(reasons)) = copies.read(&start, COUNT) else {
            panic!("no copy holds the empty prefix any more")
        };
        let reasons: Vec<_> = reasons.iter().map(StoreError::kind).collect();
        assert_eq!(reasons, ["ahead", "ahead"]);
    }

    #[test]
    fn a_copy_that_is_interrupted_while_it_is_rebuilt_does_not_answer_for_the_head() {
        let copies = Replicas::start(&FIXTURE, 1).unwrap();
        let batches = batches(2);
        let head = head(&batches);
        let restore = |cancel_in: Option<usize>| -> Result<(), StoreError> {
            let mut from = FIXTURE.start();
            for (n, batch) in batches.iter().enumerate() {
                let watch: Watch = Box::new(move |at, relay| {
                    if Some(n) == cancel_in && at == 1 {
                        assert!(relay.cancel_local(CancelReason::RegionClose));
                    }
                });
                copies.apply(0, &from, batch, watch)?;
                from = batch.last().unwrap().cut.clone();
            }
            Ok(())
        };
        restore(None).unwrap();
        let whole = copies.read(&head, COUNT).unwrap();
        for stop in 0..batches.len() {
            copies.empty(0).unwrap();
            assert_eq!(restore(Some(stop)).unwrap_err().kind(), "cancelled");
            let refused = copies.read(&head, COUNT).unwrap_err();
            assert!(matches!(refused, ReadError::NotHeld(_)), "{refused}");
        }
        copies.empty(0).unwrap();
        restore(None).unwrap();
        assert_eq!(copies.read(&head, COUNT).unwrap(), whole);
    }

    #[test]
    fn a_failing_query_is_told_from_a_missing_prefix() {
        let copies = Replicas::start(&FIXTURE, 1).unwrap();
        let error = copies.read(&FIXTURE.start(), "SELECT nothing FROM nowhere");
        assert!(matches!(error, Err(ReadError::Query(_))), "{error:?}");
    }

    #[test]
    fn replica_reads_are_read_only_and_bounded_in_time_and_size() {
        use std::time::{Duration, Instant};

        let copies = Replicas::start(&FIXTURE, 1).unwrap();
        let batches = batches(5);
        let head = head(&batches);
        copies
            .apply(0, &FIXTURE.start(), &batches[0], quiet())
            .unwrap();

        // Writes through `read` MUST be refused and leave the replica unchanged.
        for write in [
            "DELETE FROM leases",
            "UPDATE witness_meta SET applied_seq = 999",
            "DROP TABLE principals",
            "SELECT 1; DELETE FROM leases",
        ] {
            let err = copies.read(&head, write).expect_err(write);
            assert!(matches!(err, ReadError::Query(_)), "{write}: {err}");
        }
        assert_eq!(copies.read(&head, COUNT).unwrap(), [[Integer(4)]]);

        // An endless query MUST stop within the time limit rather than hanging the worker.
        let endless = "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) \
                       SELECT COUNT(*) FROM n";
        let short = Limits {
            time: Duration::from_millis(200),
            ..Limits::default()
        };
        let started = Instant::now();
        let err = copies
            .read_limited(&head, endless, short)
            .expect_err("endless query must time out");
        assert!(
            matches!(
                err,
                ReadError::TimedOut {
                    waiting_for_copy: false,
                    ..
                }
            ),
            "{err}"
        );
        assert!(started.elapsed() < Duration::from_secs(10));

        // Exceeding row or byte limits fails closed instead of silently truncating.
        let tiny_rows = Limits {
            rows: 1,
            ..Limits::default()
        };
        let row_err = copies
            .read_limited(&head, "SELECT id FROM principals", tiny_rows)
            .expect_err("row limit must stop read");
        assert!(
            matches!(row_err, ReadError::RowsExceeded { limit: 1 }),
            "{row_err}"
        );
        let tiny_bytes = Limits {
            bytes: 4,
            ..Limits::default()
        };
        let byte_err = copies
            .read_limited(&head, "SELECT id FROM principals", tiny_bytes)
            .expect_err("byte limit must stop read");
        assert!(
            matches!(byte_err, ReadError::BytesExceeded { limit: 4 }),
            "{byte_err}"
        );

        // Over-ceiling limits are refused before touching a replica.
        let unbounded = Limits {
            time: Limits::MAX_TIME + Duration::from_secs(1),
            ..Limits::default()
        };
        assert!(matches!(
            copies.read_limited(&head, COUNT, unbounded),
            Err(ReadError::Query(_))
        ));

        // The replica still serves valid reads afterwards.
        assert_eq!(copies.read(&head, COUNT).unwrap(), [[Integer(4)]]);
    }
}
