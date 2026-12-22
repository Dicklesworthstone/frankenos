//! Evidence types at the boundary between service code and the execution environment.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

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
///
/// A client cannot mint a Native producer or fill in the private fields.
///
/// ```compile_fail,E0574
/// use fos_seam::{Evidence, Native};
/// let producer = Native {};
/// let _ = Evidence::issue(&producer, 0_u64);
/// ```
///
/// ```compile_fail,E0451
/// use fos_seam::{Evidence, Native};
/// let _: Evidence<Native, u64> = Evidence {
///     origin: core::marker::PhantomData,
///     value: 1,
/// };
/// ```
///
/// Even a change of origin lifetime is forbidden.
///
/// ```compile_fail
/// use fos_seam::Evidence;
/// fn coerce<'a>(e: Evidence<&'static (), u64>) -> Evidence<&'a (), u64> {
///     e
/// }
/// ```
///
/// An error still carries the origin of the operation.
///
/// ```compile_fail,E0308
/// use fos_seam::{Backend, Completion, Evidence, Failure, Native};
/// struct Local;
/// struct Machine;
/// impl Backend for Machine { type Origin = Native; type Cx = (); }
/// fn relabel() -> Completion<Machine, ()> {
///     Evidence::issue(&Local, Err(Failure::Denied))
/// }
/// ```
///
/// The ticket is returned only while its evidence is pending.
///
/// ```compile_fail,E0382
/// use fos_seam::Pending;
/// fn twice<O>(ticket: impl Pending<O, u64>) {
///     if ticket.try_complete().is_ok() {
///         let _ = ticket.try_complete();
///     }
/// }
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
    extern crate std;

    use super::*;
    use core::cell::Cell;

    // A contract fixture. Only the test driver can release the borrowed
    // operation. It has no dependency on either implementation of the seam.
    struct Fixture;
    struct Driver;
    struct Source;

    impl Backend for Fixture {
        type Origin = Source;
        type Cx = Request;
    }

    enum Ticket<'a, F> {
        Waiting(&'a mut Fixture, &'a Request, F),
        Ready(Completion<Fixture, u8>),
    }

    impl<'a, F> Submit<'a, Fixture, u8, F> for Driver
    where
        F: FnOnce(&mut Fixture, &Request) -> Completion<Fixture, u8>,
    {
        type Ticket = Ticket<'a, F>;

        fn submit(&self, backend: &'a mut Fixture, cx: &'a Request, op: F) -> Self::Ticket {
            Ticket::Waiting(backend, cx, op)
        }
    }

    impl<F> Pending<Source, u8> for Ticket<'_, F> {
        fn try_complete(self) -> Result<Completion<Fixture, u8>, Self> {
            match self {
                Self::Waiting(..) => Err(self),
                Self::Ready(result) => Ok(result),
            }
        }
    }

    #[test]
    fn independent_pending_and_completion_vectors() {
        // Hand-computed terminal result and effect count for each ordering.
        use Failure::{Cancelled, Exhausted, Unknown};
        let vectors = [
            ("ready", 1, Ok(7), 1),
            ("oversize", 2, Err(Exhausted), 0),
            ("cancel_pending", 1, Err(Cancelled), 0),
            ("cancel_oversize", 2, Err(Cancelled), 0),
            ("cancel_after_effect", 1, Ok(7), 1),
            ("lost_reply", 1, Err(Unknown), 1),
        ];
        for (case, bytes, expected, count) in vectors {
            let mut backend = Fixture;
            let cx = Request::new(1);
            let effects = Cell::new(0);
            let mut ticket = Driver.submit(&mut backend, &cx, |_, request| {
                let result = request.dispatch(bytes, || {
                    effects.set(effects.get() + 1);
                    if matches!(case, "cancel_after_effect" | "lost_reply") {
                        request.cancel();
                    }
                    if case == "lost_reply" {
                        return Err(Unknown);
                    }
                    Ok(7)
                });
                Evidence::issue(&Source, result)
            });
            for step in 0..2 {
                let poll = ticket.try_complete();
                let state = if poll.is_err() { "pending" } else { "ready" };
                std::println!(
                    "row=seam case={case} step={step} expected=pending/0 observed={state}/{}",
                    effects.get()
                );
                ticket = poll.err().expect("completion before dispatch");
                assert_eq!(effects.get(), 0, "{case} step {step}");
                if step == 0 && matches!(case, "cancel_pending" | "cancel_oversize") {
                    cx.cancel();
                }
            }
            let Ticket::Waiting(b, request, op) = ticket else {
                panic!("{case} lost pending operation");
            };
            ticket = Ticket::Ready(op(b, request));
            let result = ticket.try_complete().ok().expect("no terminal result");
            std::println!(
                "row=seam case={case} step=2 expected={expected:?}/{count} observed={:?}/{}",
                result.value(),
                effects.get()
            );
            assert_eq!(result.value(), &expected, "{case} terminal result");
            assert_eq!(effects.get(), count, "{case} dispatched effects");
        }
    }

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
