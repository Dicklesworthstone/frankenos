//! Per-stack lock-order observer for FRM.18. The simulated subject supplies
//! contention outcomes. This observer never waits for a physical lock.
use super::{Cpu, Interrupt, Stop};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Guard {
    Sleeping(u64),
    PageTable(u64),
    Mappings(u64),
    RunQueue(usize),
    IrqShared(u64),
    Preempt,
    MaskIrq,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Wait {
    Sleep,
    Ipi,
    Component,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Violation {
    Order {
        held: Guard,
        requested: Guard,
    },
    Context(Guard),
    Release {
        top: Option<Guard>,
        requested: Guard,
    },
    WouldBlock(Wait, Option<Guard>),
    Leaked(Guard),
}

impl From<Violation> for Stop {
    fn from(reason: Violation) -> Self {
        Self::Lock(reason)
    }
}

pub(super) struct Hold {
    guard: Guard,
    frame: u8,
    reverse: bool,
    saved_mask: bool,
}

impl Cpu {
    pub fn preempt_depth(&self) -> usize {
        self.holds
            .iter()
            .filter(|h| !matches!(h.guard, Guard::Sleeping(_) | Guard::MaskIrq))
            .count()
    }

    pub(super) fn irq_masked(&self) -> bool {
        self.masked
            || self
                .holds
                .iter()
                .any(|h| matches!(h.guard, Guard::MaskIrq | Guard::IrqShared(_)))
    }

    /// Observe a normal acquisition, including nesting-only guards.
    pub fn enter(&mut self, guard: Guard) -> Result<(), Stop> {
        self.acquire(guard, None).map(|_| ())
    }

    /// Only a thief and opportunistic reclaim have special try edges.
    /// A busy try never changes the hold list or the preemption depth.
    pub fn try_enter(&mut self, guard: Guard, available: bool) -> Result<bool, Stop> {
        self.acquire(guard, Some(available))
    }

    fn acquire(&mut self, requested: Guard, attempt: Option<bool>) -> Result<bool, Stop> {
        use Guard::*;
        let allowed = match requested {
            MaskIrq | Preempt => self.active != Some(Interrupt::Nmi),
            IrqShared(_) => self.active != Some(Interrupt::Nmi) && self.irq_masked(),
            Sleeping(_) => self.active.is_none() && !self.irq_masked() && self.holds.is_empty(),
            RunQueue(owner) => self.active.is_none() && (owner == self.id || attempt.is_some()),
            PageTable(_) | Mappings(_) => self.active.is_none(),
        };
        if !allowed || (attempt.is_some() && !matches!(requested, PageTable(_) | RunQueue(_))) {
            return Err(Violation::Context(requested).into());
        }
        let mut reverse = false;
        if !matches!(requested, MaskIrq | Preempt) {
            // Check all ancestors. In particular, a try must never re-enter
            // a table already held below the mapping list.
            let mut cursor = false;
            for hold in &self.holds {
                let held = hold.guard;
                let valid = match (held, requested) {
                    (MaskIrq | Preempt, _) => true,
                    (Sleeping(_), _) => !matches!(requested, RunQueue(_)),
                    (PageTable(a), PageTable(b)) => {
                        cursor = true;
                        a < b
                    }
                    (PageTable(_), Mappings(_)) => true,
                    (Mappings(_), PageTable(_)) if attempt.is_some() && !cursor => {
                        reverse = true;
                        true
                    }
                    (_, IrqShared(_)) => !matches!(held, IrqShared(_) | RunQueue(_)),
                    _ => false,
                };
                if hold.reverse || !valid {
                    return Err(Violation::Order { held, requested }.into());
                }
            }
        }
        if attempt == Some(false) {
            return Ok(false);
        }
        self.holds.push(Hold {
            guard: requested,
            frame: self.depth,
            reverse,
            saved_mask: self.masked,
        });
        Ok(true)
    }

    pub fn leave(&mut self, requested: Guard) -> Result<(), Stop> {
        let top = self.holds.last();
        if !top.is_some_and(|h| h.guard == requested && h.frame == self.depth) {
            return Err(Violation::Release {
                top: top.map(|h| h.guard),
                requested,
            }
            .into());
        }
        if let Some(hold) = self.holds.pop()
            && hold.guard == Guard::MaskIrq
        {
            // Guard-derived masking follows the remaining hold list. Only
            // restore the explicit bit, or an inner guard could pin it on.
            self.masked = hold.saved_mask;
        }
        Ok(())
    }

    pub fn check_wait(&self, wait: Wait) -> Result<(), Stop> {
        let blocker = self
            .holds
            .iter()
            .rev()
            .map(|h| h.guard)
            .find(|g| wait != Wait::Sleep || !matches!(g, Guard::Sleeping(_)));
        if blocker.is_some() || self.active.is_some() || self.irq_masked() {
            return Err(Violation::WouldBlock(wait, blocker).into());
        }
        Ok(())
    }

    pub(super) fn check_return(&self) -> Result<(), Stop> {
        if let Some(top) = self.holds.last()
            && top.frame >= self.depth
        {
            return Err(Violation::Leaked(top.guard).into());
        }
        Ok(())
    }
}
