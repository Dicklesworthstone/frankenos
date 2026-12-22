//! The read copies.
//!
//! Each has a thread and a database of its own, because a connection serves one thread. A copy
//! takes one job at a time, so that no query runs inside a half-applied batch, and a query names
//! the prefix that it wants to see. Another prefix is an error, never an older or newer answer.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use fsqlite_types::cx::LocalCancelRelay;

use crate::store::{Cut, Row, Schema, Step, Store, StoreError};

/// The stack of a copy's thread, as large as that of a main thread. The engine overflows the
/// 2 MiB that Rust gives to other threads.
const STACK: usize = 8 << 20;

/// Runs ahead of each statement of a batch and may cancel it.
pub type Watch = Box<dyn FnMut(usize, &LocalCancelRelay) + Send>;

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
        done: Sender<Result<Vec<Row>, StoreError>>,
    },
    /// Throw the copy away and start an empty one.
    Empty {
        done: Sender<Result<(), StoreError>>,
    },
}

struct Replica {
    jobs: Option<Sender<Job>>,
    thread: Option<JoinHandle<()>>,
}

/// Why no copy answered.
#[derive(Debug)]
pub enum ReadError {
    /// No copy holds the prefix now; these are the reasons, one for each copy.
    NotHeld(Vec<StoreError>),
    /// The query failed on a copy that does hold it.
    Query(StoreError),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotHeld(reasons) => {
                f.write_str("no copy holds this prefix")?;
                reasons.iter().try_for_each(|why| write!(f, "; {why}"))
            }
            Self::Query(error) => error.fmt(f),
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

    /// The rows of `sql` on the prefix `at`, from any copy that holds exactly that.
    pub fn read(&self, at: &Cut, sql: &str) -> Result<Vec<Row>, ReadError> {
        let first = self.turn.fetch_add(1, Ordering::Relaxed);
        let mut reasons = Vec::new();
        for n in 0..self.copies.len() {
            let (done, result) = channel();
            let (at, sql) = (at.clone(), sql.to_owned());
            let copy = &self.copies[(first + n) % self.copies.len()];
            match copy.ask(Job::Read { at, sql, done }, &result) {
                Ok(rows) => return Ok(rows),
                Err(error @ (StoreError::Engine(_) | StoreError::Cancelled)) => {
                    return Err(ReadError::Query(error));
                }
                Err(error) => reasons.push(error),
            }
        }
        Err(ReadError::NotHeld(reasons))
    }
}

impl Replica {
    fn start(schema: &'static Schema, n: usize) -> Result<Self, StoreError> {
        let (jobs, inbox) = channel();
        let (ready, started) = channel();
        let thread = thread::Builder::new()
            .name(format!("atlas-copy-{n}"))
            .stack_size(STACK)
            .spawn(move || serve(schema, &inbox, &ready))
            .map_err(|error| StoreError::Unusable(format!("no thread: {error}")))?;
        let copy = Self {
            jobs: Some(jobs),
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

fn serve(schema: &'static Schema, inbox: &Receiver<Job>, ready: &Sender<Result<(), StoreError>>) {
    // Whoever asked may have stopped waiting, so an answer that no one takes is no error.
    let mut store = match Store::new(schema) {
        Ok(store) => store,
        Err(error) => return drop(ready.send(Err(error))),
    };
    drop(ready.send(Ok(())));
    for job in inbox {
        match job {
            Job::Apply {
                from,
                steps,
                watch,
                done,
            } => {
                drop(done.send(store.apply(&from, &steps, watch)));
            }
            Job::Read { at, sql, done } => {
                drop(done.send(store.verify(&at).and_then(|()| store.query(&sql))));
            }
            Job::Empty { done } => {
                let result = Store::new(schema).map(|empty| store = empty);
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
}
