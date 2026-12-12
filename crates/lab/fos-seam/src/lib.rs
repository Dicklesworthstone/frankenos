//! Evidence types at the boundary between service code and the execution environment.
#![no_std]
#![forbid(unsafe_code)]

use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, Ordering};

pub enum Native {}

/// The origin is invariant. Each backend keeps the only constructor of its
/// concrete producer private. No observation contains a producer reference.
///
/// ```compile_fail,E0308
/// use fos_seam::{Evidence, Native};
/// fn hardware(_: Evidence<Native, u64>) {}
/// struct Local;
/// hardware(Evidence::issue(&Local, 123_u64));
/// ```
///
/// ```compile_fail,E0308
/// use fos_seam::{Evidence, Native};
/// struct Local;
/// let _: Evidence<Native, u64> = Evidence::issue(&Local, 123_u64);
/// ```
pub struct Evidence<O, T> {
    origin: PhantomData<fn(O) -> O>,
    value: T,
}

impl<O, T> Evidence<O, T> {
    pub fn value(&self) -> &T {
        &self.value
    }

    pub fn issue(_producer: &O, value: T) -> Self {
        Self {
            origin: PhantomData,
            value,
        }
    }
}

/// A service takes one backend, hence one caller context and evidence origin.
/// Each resource type is a capability supplied by that backend.
pub trait Backend {
    type Origin;
    type Cx;
}

pub trait Clock: Backend {
    /// Monotone ticks within this clock domain. Equal samples are allowed.
    fn now(&self) -> Evidence<Self::Origin, u64>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Cancelled,
    Denied,
    Exhausted,
    Unavailable,
    /// Submission may have succeeded. Reconcile before retrying.
    Unknown,
}

/// A dispatch bound supplied by the embedding. Resource handles carry authority.
pub struct Request {
    cancelled: AtomicBool,
    max_bytes: usize,
}

impl Request {
    pub const fn new(max_bytes: usize) -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            max_bytes,
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Cancellation wins until the dispatch check. Never discard an actual result
    /// by checking the flag again after the operation has started.
    pub fn dispatch<T>(
        &self,
        bytes: usize,
        operation: impl FnOnce() -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        if self.cancelled.load(Ordering::Acquire) {
            Err(Failure::Cancelled)
        } else if bytes > self.max_bytes {
            Err(Failure::Exhausted)
        } else {
            operation()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Code(i32),
    Signal(i32),
}

pub type Message = [u8; 16];

pub type Completion<B, T> = Evidence<<B as Backend>::Origin, Result<T, Failure>>;

/// A poll consumes the ticket on success, or returns it intact if still pending.
#[must_use = "submission is not completion"]
pub trait Pending<O, T>: Sized {
    fn try_complete(self) -> Result<Evidence<O, Result<T, Failure>>, Self>;
}

/// Submit any service operation, retaining the context and resources for the
/// lifetime of the job. The executor must not issue or relabel its result.
pub trait Submit<'job, B: Backend, T, F>
where
    F: FnOnce(&mut B, &B::Cx) -> Completion<B, T>,
{
    type Ticket: Pending<B::Origin, T>;
    fn submit(&self, backend: &'job mut B, cx: &'job B::Cx, op: F) -> Self::Ticket;
}

pub trait Entropy: Backend {
    /// All requested bytes or an error. Ignore the buffer on error.
    fn fill(&mut self, cx: &Self::Cx, output: &mut [u8]) -> Completion<Self, ()>;
}

pub trait Storage: Backend {
    type File;
    fn read_at(
        &mut self,
        cx: &Self::Cx,
        file: &Self::File,
        offset: u64,
        dst: &mut [u8],
    ) -> Completion<Self, usize>;
    fn write_at(
        &mut self,
        cx: &Self::Cx,
        file: &Self::File,
        offset: u64,
        src: &[u8],
    ) -> Completion<Self, usize>;
    fn sync(&mut self, cx: &Self::Cx, file: &Self::File) -> Completion<Self, ()>;
}

pub trait Network: Backend {
    type Connection;
    fn send(
        &mut self,
        cx: &Self::Cx,
        peer: &Self::Connection,
        src: &[u8],
    ) -> Completion<Self, usize>;
    fn receive(
        &mut self,
        cx: &Self::Cx,
        peer: &Self::Connection,
        dst: &mut [u8],
    ) -> Completion<Self, usize>;
}

pub trait Process: Backend {
    type Child;
    type Outcome;
    /// None means the caller's child is still running.
    fn poll_exit(
        &mut self,
        cx: &Self::Cx,
        child: &Self::Child,
    ) -> Completion<Self, Option<Self::Outcome>>;
}

pub trait Ipc: Backend {
    type Endpoint;
    type Frame;
    fn call(
        &mut self,
        cx: &Self::Cx,
        endpoint: &Self::Endpoint,
        request: Self::Frame,
    ) -> Completion<Self, Self::Frame>;
}

/// Shared clock contract. Samples may be equal, but a regression fails at its first step.
pub fn check_clock<B: Clock>(clock: &mut B, mut step: impl FnMut(&mut B)) -> Result<(), usize> {
    let mut previous = clock.now();
    for i in 1..=8 {
        step(clock);
        let current = clock.now();
        if current.value() < previous.value() {
            return Err(i);
        }
        previous = current;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_after_dispatch_preserves_the_actual_outcome() {
        let cx = Request::new(1);
        let answer = cx.dispatch(1, || {
            cx.cancel();
            Err::<(), _>(Failure::Unknown)
        });
        assert_eq!(answer, Err(Failure::Unknown));
        assert_eq!(
            cx.dispatch(2, || unreachable!()),
            Err::<(), _>(Failure::Cancelled)
        );
    }

    struct Ticks(u64);
    struct Simulated;

    impl Backend for Ticks {
        type Origin = Simulated;
        type Cx = ();
    }

    impl Clock for Ticks {
        fn now(&self) -> Evidence<Simulated, u64> {
            Evidence::issue(&Simulated, self.0)
        }
    }

    #[test]
    fn equal_samples_are_valid_but_a_backwards_step_is_not() {
        let mut clock = Ticks(0);
        assert_eq!(check_clock(&mut clock, |_| {}), Ok(()));
        assert_eq!(check_clock(&mut clock, |c| c.0 = (c.0 + 1) % 4), Err(4));
    }
}
