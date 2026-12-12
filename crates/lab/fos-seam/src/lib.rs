//! Evidence types at the boundary between service code and the execution environment.
#![no_std]
#![forbid(unsafe_code)]

use core::marker::PhantomData;

pub enum Simulated {}
pub enum Hosted {}
pub enum Native {}

/// The origin is invariant. There is deliberately no generic relabel operation.
/// Producer authentication is a separate responsibility of the embedding.
///
/// ```compile_fail,E0308
/// use fos_seam::{Evidence, Native};
/// fn hardware(_: Evidence<Native, u64>) {}
/// hardware(Evidence::simulated(123_u64));
/// ```
///
/// ```compile_fail,E0308
/// use fos_seam::{Evidence, Hosted};
/// let _: Evidence<Hosted, u64> = Evidence::simulated(123_u64);
/// ```
pub struct Evidence<O, T> {
    origin: PhantomData<fn(O) -> O>,
    value: T,
}

impl<O, T> Evidence<O, T> {
    pub fn value(&self) -> &T {
        &self.value
    }
}

impl<T> Evidence<Simulated, T> {
    pub fn simulated(value: T) -> Self {
        Self {
            origin: PhantomData,
            value,
        }
    }
}

impl<T> Evidence<Hosted, T> {
    pub fn hosted(value: T) -> Self {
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

pub type Completion<B, T> = Evidence<<B as Backend>::Origin, Result<T, Failure>>;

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

    struct Ticks(u64);

    impl Backend for Ticks {
        type Origin = Simulated;
        type Cx = ();
    }

    impl Clock for Ticks {
        fn now(&self) -> Evidence<Simulated, u64> {
            Evidence::simulated(self.0)
        }
    }

    #[test]
    fn equal_samples_are_valid_but_a_backwards_step_is_not() {
        let mut clock = Ticks(0);
        assert_eq!(check_clock(&mut clock, |_| {}), Ok(()));
        assert_eq!(check_clock(&mut clock, |c| c.0 = (c.0 + 1) % 4), Err(4));
    }
}
