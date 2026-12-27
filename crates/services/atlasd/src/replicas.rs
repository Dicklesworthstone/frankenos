//! The read copies.
//!
//! Each has a thread and a database of its own, because a connection serves one thread. A copy
//! takes one job at a time, so that no query runs inside a half-applied batch, and a query names
//! the prefix that it wants to see. Another prefix is an error, never an older or newer answer.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fsqlite_types::cx::LocalCancelRelay;

use crate::query::{self, Limits};
use crate::store::{Cut, Row, Schema, Step, Store, StoreError};

/// The stack of a copy's thread, as large as that of a main thread. The engine overflows the
/// 2 MiB that Rust gives to other threads.
const STACK: usize = 8 << 20;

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

struct Replica {
    jobs: Option<Sender<Job>>,
    busy: Arc<AtomicBool>,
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
    turn: AtomicUsize,
    /// The newest prefix that a copy holds.
    latest: Mutex<Cut>,
}

impl Replicas {
    /// Starts `count` empty copies.
    pub fn start(schema: &'static Schema, count: usize) -> Result<Self, StoreError> {
        let copies = (0..count.max(1))
            .map(|n| Replica::start(schema, n))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            copies,
            turn: AtomicUsize::new(0),
            latest: Mutex::new(schema.start()),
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
    /// One deadline governs waiting for a free copy and running the query together.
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
        // Try copies that appear idle first, then busy copies, in round-robin order.
        let mut order: Vec<usize> = (0..len).map(|n| (first + n) % len).collect();
        order.sort_by_key(|&idx| self.copies[idx].busy.load(Ordering::Acquire));
        let mut reasons = Vec::new();
        for idx in order {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ReadError::TimedOut {
                    limit: limits.time,
                    waiting_for_copy: true,
                });
            }
            let (done, result) = channel();
            let started = Arc::new(AtomicBool::new(false));
            let copy = &self.copies[idx];
            let job = Job::Read {
                at: at.clone(),
                sql: sql.to_owned(),
                limits,
                deadline,
                started: Arc::clone(&started),
                done,
            };
            let sent = copy
                .jobs
                .as_ref()
                .is_some_and(|jobs| jobs.send(job).is_ok());
            if !sent {
                reasons.push(gone());
                continue;
            }
            match result.recv_timeout(remaining) {
                Ok(Ok(rows)) => return Ok(rows),
                Ok(Err(ReadJobError::Limit(err))) => return Err(err),
                Ok(Err(ReadJobError::Store(
                    error @ (StoreError::Engine(_) | StoreError::Cancelled),
                ))) => {
                    return Err(ReadError::Query(error));
                }
                Ok(Err(ReadJobError::Store(error))) => reasons.push(error),
                Err(RecvTimeoutError::Timeout) => {
                    return Err(ReadError::TimedOut {
                        limit: limits.time,
                        waiting_for_copy: !started.load(Ordering::Acquire),
                    });
                }
                Err(RecvTimeoutError::Disconnected) => reasons.push(gone()),
            }
        }
        Err(ReadError::NotHeld(reasons))
    }
}

impl Replica {
    fn start(schema: &'static Schema, n: usize) -> Result<Self, StoreError> {
        let (jobs, inbox) = channel();
        let (ready, started) = channel();
        let busy = Arc::new(AtomicBool::new(false));
        let busy_worker = Arc::clone(&busy);
        let thread = thread::Builder::new()
            .name(format!("atlas-copy-{n}"))
            .stack_size(STACK)
            .spawn(move || serve(schema, &inbox, &ready, &busy_worker))
            .map_err(|error| StoreError::Unusable(format!("no thread: {error}")))?;
        let copy = Self {
            jobs: Some(jobs),
            busy,
            thread: Some(thread),
        };
        started.recv().unwrap_or_else(|_| Err(gone()))?;
        Ok(copy)
    }

    fn ask<T>(&self, job: Job, answer: &Receiver<Result<T, StoreError>>) -> Result<T, StoreError> {
        let sent = self
            .jobs
            .as_ref()
            .is_some_and(|jobs| jobs.send(job).is_ok());
        match sent {
            true => answer.recv().unwrap_or_else(|_| Err(gone())),
            false => Err(gone()),
        }
    }
}

impl Drop for Replica {
    fn drop(&mut self) {
        // The thread ends when no one can send it a job any more.
        self.jobs = None;
        if let Some(thread) = self.thread.take() {
            // A copy that panicked has already answered its callers with an error.
            drop(thread.join());
        }
    }
}

fn gone() -> StoreError {
    StoreError::Unusable("its thread has ended".to_owned())
}

fn serve(
    schema: &'static Schema,
    inbox: &Receiver<Job>,
    ready: &Sender<Result<(), StoreError>>,
    busy: &AtomicBool,
) {
    // Whoever asked may have stopped waiting, so an answer that no one takes is no error.
    let mut store = match Store::new(schema) {
        Ok(store) => store,
        Err(error) => return drop(ready.send(Err(error))),
    };
    drop(ready.send(Ok(())));
    for job in inbox {
        busy.store(true, Ordering::Release);
        match job {
            Job::Apply {
                from,
                steps,
                watch,
                done,
            } => {
                drop(done.send(store.apply(&from, &steps, watch)));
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
                drop(done.send(result));
            }
            Job::Empty { done } => {
                let result = Store::new(schema).map(|empty| store = empty);
                drop(done.send(result));
            }
        }
        busy.store(false, Ordering::Release);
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
