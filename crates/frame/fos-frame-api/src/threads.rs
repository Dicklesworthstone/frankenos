//! Kernel threads (`fos-gmu0o.3.2`, `docs/spec/smp.md`): who is on which stack.
//!
//! Each stack has one word, [`Saved`]. A processor takes a stack before it goes
//! there, and says that it has left the old one only when it has. Everything
//! else, the registers and the stack pointer, is the architecture's.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Why a processor stays on the stack that it is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchError {
    /// No stack has this number.
    NoThread,
    /// There is no thread on the stack.
    Empty,
    /// A processor is on the stack, or has not left it yet.
    Busy,
    /// Interrupts are on. One of them could switch in the middle of this.
    Unmasked,
    /// No run has called this processor, so none waits for it to leave.
    Outside,
}

impl SwitchError {
    /// The name, for the serial line. The derived `Debug` calls a function of `core` that can
    /// call itself, and the check of the boot stack refuses an image with one.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NoThread => "NoThread",
            Self::Empty => "Empty",
            Self::Busy => "Busy",
            Self::Unmasked => "Unmasked",
            Self::Outside => "Outside",
        }
    }
}

/// Whether a processor is on a stack, or where the registers of its thread lie.
#[derive(Debug)]
pub struct Saved(AtomicU64);

impl Saved {
    /// Nobody uses the stack.
    pub const EMPTY: u64 = 0;
    /// A processor is on it, or is about to be. No stack pointer is odd.
    pub const TAKEN: u64 = 1;

    /// The word of a stack without a thread.
    pub const fn empty() -> Self {
        Self(AtomicU64::new(Self::EMPTY))
    }

    /// The word of a stack that a processor is on already.
    pub const fn taken() -> Self {
        Self(AtomicU64::new(Self::TAKEN))
    }

    /// Take an empty stack to make a thread on it.
    pub fn claim(&self) -> Result<(), SwitchError> {
        self.0
            .compare_exchange(
                Self::EMPTY,
                Self::TAKEN,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .map(|_| ())
            .map_err(|_| SwitchError::Busy)
    }

    /// The registers lie at `sp`, and the processor that saved them has left the
    /// stack. From here on any other may be on it.
    pub fn publish(&self, sp: u64) {
        self.0.store(sp, Ordering::Release);
    }

    /// The thread has ended and its processor has left the stack.
    pub fn give_back(&self) {
        self.0.store(Self::EMPTY, Ordering::Release);
    }

    /// Take a thread whose registers are saved. One processor gets it.
    pub fn take(&self) -> Result<u64, SwitchError> {
        let sp = self.0.load(Ordering::Relaxed);
        match sp {
            Self::EMPTY => Err(SwitchError::Empty),
            Self::TAKEN => Err(SwitchError::Busy),
            _ => self
                .0
                .compare_exchange(sp, Self::TAKEN, Ordering::Acquire, Ordering::Relaxed)
                .map_err(|_| SwitchError::Busy),
        }
    }

    /// Whether there is no thread on the stack and no processor either.
    pub fn is_empty(&self) -> bool {
        self.0.load(Ordering::Acquire) == Self::EMPTY
    }

    /// The word itself. The switch stores in it what [`Self::publish`] or
    /// [`Self::give_back`] would, in the same order.
    pub const fn word(&self) -> &AtomicU64 {
        &self.0
    }
}

/// Where a processor goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    Thread(usize),
    /// Back to the stack that it came from when it started.
    Home,
}

/// What one processor knows about its own stacks. It alone uses this, with its
/// interrupts masked, except for the seat.
#[derive(Debug)]
pub struct Processor {
    /// Whether it takes part in a run. The run's own processor has a seat too.
    pub seat: Seat,
    /// The thread that it is on plus one, or zero on its boot stack.
    on: AtomicUsize,
    home: Saved,
}

/// A switch that nothing can refuse any more: the new stack is taken.
#[derive(Debug)]
#[must_use = "the stack that was taken belongs to nobody else"]
pub struct Switch<'a> {
    /// The word of the stack that the processor leaves.
    pub leaves: &'a Saved,
    /// Its thread has ended, so the word becomes empty.
    pub ends: bool,
    /// The stack pointer to go on with.
    pub sp: u64,
}

impl Switch<'_> {
    /// What the old word gets, once the stack is left with its registers at `sp`.
    pub const fn left_at(&self, sp: u64) -> u64 {
        sp & self.keeps()
    }

    /// All ones if the thread goes on later and zero if it has ended. The switch
    /// has no branch between leaving a stack and saying so.
    pub const fn keeps(&self) -> u64 {
        if self.ends { Saved::EMPTY } else { u64::MAX }
    }
}

impl Processor {
    /// A processor on its boot stack.
    pub const fn new() -> Self {
        Self {
            seat: Seat::new(),
            on: AtomicUsize::new(0),
            home: Saved::taken(),
        }
    }

    /// The thread that this processor is on.
    pub fn thread(&self) -> Option<usize> {
        self.on.load(Ordering::Relaxed).checked_sub(1)
    }

    /// Leave the present stack for `next`. With `ends` its thread never comes
    /// back. `masked` says whether this processor's interrupts are off, and they
    /// stay off until it is on the other stack. Only a processor that a run has
    /// called may go, because the run ends when those have left. A refusal changes
    /// nothing.
    pub fn leave<'a>(
        &'a self,
        stacks: &'a [Saved],
        next: Next,
        ends: bool,
        masked: bool,
    ) -> Result<Switch<'a>, SwitchError> {
        if !masked {
            return Err(SwitchError::Unmasked);
        }
        if !self.seat.is_called() {
            return Err(SwitchError::Outside);
        }
        let leaves = match self.thread() {
            Some(thread) => stacks.get(thread).ok_or(SwitchError::NoThread)?,
            // A boot stack is not a thread and cannot end.
            None if ends => return Err(SwitchError::NoThread),
            None => &self.home,
        };
        let (word, on) = match next {
            Next::Thread(thread) => (stacks.get(thread).ok_or(SwitchError::NoThread)?, thread + 1),
            Next::Home => (&self.home, 0),
        };
        let sp = word.take()?;
        self.on.store(on, Ordering::Relaxed);
        Ok(Switch { leaves, ends, sp })
    }
}

impl Default for Processor {
    fn default() -> Self {
        Self::new()
    }
}

/// The stack whose guard page has the address `at`. The stacks lie one after the
/// other from `first` on. Each has `pages` pages, and the lowest is its guard.
pub fn guard_of(at: u64, first: u64, pages: usize, stacks: usize) -> Option<usize> {
    let page = usize::try_from(at.checked_sub(first)? / 4096).ok()?;
    let stack = page.checked_div(pages)?;
    (stack * pages == page && stack < stacks).then_some(stack)
}

/// What runs on the stacks. Frame calls it with interrupts masked, except for
/// [`Self::main`].
pub trait Hooks: Sync {
    /// The processor is on its boot stack. It may go to threads from there and
    /// has come back when this returns.
    fn take_part(&self);
    /// The first thing on every stack that a processor comes to.
    fn arrived(&self);
    /// An interrupt has the processor look, and it was on a thread. `other` says that
    /// another processor has raised it, and not this one or its timer.
    fn look(&self, other: bool);
    /// The body of the thread on this stack.
    fn main(&self, stack: usize);
    /// That body has returned. The processor leaves the stack for good.
    fn ended(&self, stack: usize) -> Next;
}

/// Whether a processor takes part in a run. The run's own processor lends the
/// [`Hooks`] to the others for as long as the run lasts, so it calls only those
/// that wait, and it goes on only when each of them has left. One that has left
/// can wait for the next run at once.
#[derive(Debug, Default)]
pub struct Seat(AtomicU32);

impl Seat {
    const AWAY: u32 = 0;
    const WAITS: u32 = 1;
    const CALLED: u32 = 2;

    pub const fn new() -> Self {
        Self(AtomicU32::new(Self::AWAY))
    }

    /// The processor is here and waits for a call.
    pub fn wait(&self) {
        self.0.store(Self::WAITS, Ordering::Release);
    }

    pub fn is_waiting(&self) -> bool {
        self.0.load(Ordering::Acquire) == Self::WAITS
    }

    /// Call the processor. What the caller lends it was written before, and the
    /// caller sees what the processor wrote before it waited. The answer is false
    /// for one that does not wait.
    pub fn call(&self) -> bool {
        let (from, to) = (Self::WAITS, Self::CALLED);
        let called = self
            .0
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Relaxed);
        called.is_ok()
    }

    /// For the processor itself: whether it may use what was lent.
    pub fn is_called(&self) -> bool {
        self.0.load(Ordering::Acquire) == Self::CALLED
    }

    /// The processor uses nothing of the run any more.
    pub fn leave(&self) {
        self.0.store(Self::AWAY, Ordering::Release);
    }

    /// For whoever has called it: whether it has left since. It may wait again
    /// already. The caller sees all that it did in the run.
    pub fn has_left(&self) -> bool {
        !self.is_called()
    }
}

/// The rate of a counter that all processors have, in Hz. Zero until somebody
/// has measured it.
#[derive(Debug, Default)]
pub struct Rate(AtomicU64);

impl Rate {
    const SECOND: u128 = 1_000_000_000;

    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn set(&self, hz: u64) {
        self.0.store(hz, Ordering::Release);
    }

    pub fn is_known(&self) -> bool {
        self.0.load(Ordering::Acquire) != 0
    }

    /// The ns in which the counter goes on by `ticks`.
    pub fn ns(&self, ticks: u64) -> u64 {
        let hz = u128::from(self.0.load(Ordering::Acquire));
        let ns = (u128::from(ticks) * Self::SECOND).checked_div(hz);
        u64::try_from(ns.unwrap_or(0)).unwrap_or(u64::MAX)
    }

    /// The ticks that last at least `ns`, one at the least.
    pub fn ticks(&self, ns: u64) -> u64 {
        let hz = u128::from(self.0.load(Ordering::Acquire));
        let ticks = (u128::from(ns) * hz).div_ceil(Self::SECOND).max(1);
        u64::try_from(ticks).unwrap_or(u64::MAX)
    }
}
