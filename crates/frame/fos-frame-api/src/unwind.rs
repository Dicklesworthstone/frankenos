//! `FRM.16` (`fos-odegf`, `fos-3ujm`, `fos-c288`, `docs/spec/unwind.md`):
//! Safe `#![no_std]` component stack/address-space pivot, NMI-visible ownership-change
//! transitions, allocation-free hold retirement, retired-stack reuse refusal (§7.9),
//! and separate user-only bounded unwind-table parser & walker (zero kernel unwind deps).
#![forbid(unsafe_code)]

pub mod component;

pub const MAX_COMPONENT_STACKS: usize = 16;
pub const MAX_COMPONENT_DEPTH: usize = 8;
pub const MAX_CORE_HOLDS: usize = 32;
pub const MIN_STACK_MARGIN_BYTES: usize = 4096;

pub const UNWIND_TABLE_MAGIC: u32 = 0x554E_5731; // "UNW1"
pub const MAX_UNWIND_ENTRIES: usize = 32;
pub const UNWIND_ENTRY_BYTES: usize = 24;
pub const UNWIND_HEADER_BYTES: usize = 8;

/// NMI-visible component boundary transition phase (§7.9, `fos-3ujm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionPhase {
    CoreIdle,
    EnteringComponent,
    InComponent,
    PivotingToCore,
    InCoreCall,
    ReturningToComponent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstanceKey {
    pub id: u32,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackHandle {
    pool: u64,
    slot: usize,
    generation: u64,
}

impl StackHandle {
    pub const fn slot(self) -> usize {
        self.slot
    }

    pub const fn generation(self) -> u64 {
        self.generation
    }
}

/// A sibling can acknowledge its own use exactly once. A missing acknowledgment
/// keeps the storage quarantined, even if its owner has already abandoned it.
#[must_use = "release the pin after the sibling has stopped using this stack"]
#[derive(Debug, PartialEq, Eq)]
pub struct StackPin(StackHandle);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivationFrame {
    pub owner: InstanceKey,
    pub prev_core_depth: u32,
    pub core_continuation: u64,
    pub saved_root: u64,
    pub stack: StackHandle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbandonmentReport {
    pub owner: InstanceKey,
    pub abandoned_activations: usize,
    /// Drain through the pool only after every sibling acknowledges the stop.
    pub quarantined_holds: usize,
    pub core_continuation: u64,
    pub saved_root: u64,
    pub retired_stack: StackHandle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptDisposition {
    /// Interrupt arrived while `core_depth == 0`: instance faulted & abandoned immediately.
    AbandonedImmediately(AbandonmentReport),
    /// Interrupt arrived while `core_depth > 0`: stop deferred until protected transition finishes.
    DeferredAcrossProtectedCoreCall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentError {
    CoreLockHeld,
    InterruptContextForbidden,
    InsufficientStackMargin,
    MaxNestingExceeded,
    InstanceAlreadyFaulted,
    StaleInstance,
    InstanceTableFull,
    InstanceStillActive,
    StopPending,
    NoFreeComponentStack,
    InvalidStackHandle,
    WrongStackOwner,
    StackAlreadyAttached,
    RetiredStackCannotReturn,
    StackStillReferenced { ref_count: u32 },
    StackNotRetired,
    ScrubFailed,
    InvalidPhaseTransition,
    HoldTableFull,
    DuplicateHold,
    HoldsOutstanding,
    NoActiveComponent,
    GenerationExhausted,
    RefCountOverflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StackSlot {
    generation: u64,
    owner: Option<InstanceKey>,
    attached: bool,
    retired: bool,
    ref_count: u32,
}

impl StackSlot {
    const EMPTY: Self = Self {
        generation: 0,
        owner: None,
        attached: false,
        retired: false,
        ref_count: 0,
    };
}

#[derive(Clone, Copy)]
struct InstanceSlot {
    key: InstanceKey,
    admission: Admission,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Admission {
    Open,
    Drained,
    Faulted,
}

/// Bounded component stack pool enforcing `FOS-INV-48`:
/// - A retired component stack can NEVER return/resume (`RetiredStackCannotReturn`).
/// - A stack with `ref_count > 0` can NEVER be reused (`StackStillReferenced`).
/// - Reclaiming a retired stack after its final reference drops scrubs it and bumps generation.
pub struct ComponentStackPool {
    identity: u64,
    slots: [StackSlot; MAX_COMPONENT_STACKS],
    // One high-water mark per admitted instance id. Never evict a fault
    // tombstone to make room for an unrelated id.
    instances: [Option<InstanceSlot>; MAX_COMPONENT_STACKS],
    holds: CoreHoldLedger,
}

impl ComponentStackPool {
    pub const fn new() -> Self {
        Self {
            identity: 0,
            slots: [StackSlot::EMPTY; MAX_COMPONENT_STACKS],
            instances: [None; MAX_COMPONENT_STACKS],
            holds: CoreHoldLedger::new(),
        }
    }

    fn instance_index(&self, id: u32) -> Option<usize> {
        self.instances
            .iter()
            .position(|row| row.is_some_and(|instance| instance.key.id == id))
    }

    pub fn is_faulted(&self, owner: InstanceKey) -> bool {
        self.instances
            .iter()
            .flatten()
            .any(|row| row.key == owner && row.admission == Admission::Faulted)
    }

    fn fence(&mut self, owner: InstanceKey) -> Result<(), ComponentError> {
        let row = self
            .instances
            .iter_mut()
            .flatten()
            .find(|row| row.key == owner)
            .ok_or(ComponentError::StaleInstance)?;
        row.admission = Admission::Faulted;
        // This never inspects a hold list. It is safe even before the current
        // callback has finished publishing a partial acquisition.
        for slot in &mut self.slots {
            if slot.owner == Some(owner) {
                slot.retired = true;
            }
        }
        Ok(())
    }

    pub fn acquire(&mut self, owner: InstanceKey) -> Result<StackHandle, ComponentError> {
        let index = self
            .slots
            .iter()
            .position(|slot| slot.owner.is_none() && slot.generation != u64::MAX)
            .ok_or(ComponentError::NoFreeComponentStack)?;
        self.try_reuse_slot(index, owner)
    }

    /// Explicitly attempt to reuse a specific stack slot (fails closed while `ref_count > 0`).
    pub fn try_reuse_slot(
        &mut self,
        slot_idx: usize,
        owner: InstanceKey,
    ) -> Result<StackHandle, ComponentError> {
        let slot = self
            .slots
            .get(slot_idx)
            .ok_or(ComponentError::InvalidStackHandle)?;
        if slot.ref_count > 0 {
            return Err(ComponentError::StackStillReferenced {
                ref_count: slot.ref_count,
            });
        }
        let next_gen = slot
            .generation
            .checked_add(1)
            .ok_or(ComponentError::GenerationExhausted)?;
        if owner.generation == 0 {
            return Err(ComponentError::StaleInstance);
        }
        let row = self
            .instance_index(owner.id)
            .or_else(|| self.instances.iter().position(Option::is_none))
            .ok_or(ComponentError::InstanceTableFull)?;
        if let Some(previous) = self.instances[row] {
            if owner.generation < previous.key.generation {
                return Err(ComponentError::StaleInstance);
            }
            if owner == previous.key {
                match previous.admission {
                    Admission::Open => {}
                    Admission::Drained => return Err(ComponentError::StaleInstance),
                    Admission::Faulted => return Err(ComponentError::InstanceAlreadyFaulted),
                }
            } else if self.slots.iter().any(|s| s.owner == Some(previous.key)) {
                return Err(ComponentError::InstanceStillActive);
            }
        }
        // Allocate a namespace once per pool, outside the transition path. A
        // pin from a different or destroyed pool cannot release a local pin.
        if self.identity == 0 {
            use core::sync::atomic::{AtomicU64, Ordering};
            static NEXT_POOL: AtomicU64 = AtomicU64::new(1);
            self.identity = NEXT_POOL
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                .map_err(|_| ComponentError::GenerationExhausted)?;
        }
        self.instances[row] = Some(InstanceSlot {
            key: owner,
            admission: Admission::Open,
        });
        self.slots[slot_idx] = StackSlot {
            generation: next_gen,
            owner: Some(owner),
            ref_count: 1,
            ..StackSlot::EMPTY
        };
        Ok(StackHandle {
            pool: self.identity,
            slot: slot_idx,
            generation: next_gen,
        })
    }

    fn slot(&self, handle: StackHandle) -> Result<&StackSlot, ComponentError> {
        self.slots
            .get(handle.slot)
            .filter(|slot| {
                handle.pool == self.identity
                    && slot.owner.is_some()
                    && handle.generation == slot.generation
            })
            .ok_or(ComponentError::InvalidStackHandle)
    }

    pub fn verify_resumable(&self, handle: StackHandle) -> Result<(), ComponentError> {
        if self.slot(handle).is_ok_and(|slot| !slot.retired) {
            Ok(())
        } else {
            Err(ComponentError::RetiredStackCannotReturn)
        }
    }

    fn attach(&mut self, owner: InstanceKey, handle: StackHandle) -> Result<(), ComponentError> {
        self.verify_resumable(handle)?;
        let slot = &mut self.slots[handle.slot];
        if slot.owner != Some(owner) {
            return Err(ComponentError::WrongStackOwner);
        }
        if slot.attached {
            return Err(ComponentError::StackAlreadyAttached);
        }
        slot.attached = true;
        Ok(())
    }

    pub fn add_ref(&mut self, handle: StackHandle) -> Result<StackPin, ComponentError> {
        self.verify_resumable(handle)?;
        let slot = &mut self.slots[handle.slot];
        slot.ref_count = slot
            .ref_count
            .checked_add(1)
            .ok_or(ComponentError::RefCountOverflow)?;
        Ok(StackPin(handle))
    }

    /// Refuse a foreign pin without losing the right to acknowledge it in its own pool.
    pub fn release_ref(&mut self, pin: StackPin) -> Result<(), StackPin> {
        if !self.slot(pin.0).is_ok_and(|slot| slot.ref_count > 1) {
            return Err(pin);
        }
        self.slots[pin.0.slot].ref_count -= 1;
        Ok(())
    }

    pub fn mark_retired(&mut self, handle: StackHandle) -> Result<u32, ComponentError> {
        let refs = self.slot(handle)?.ref_count;
        self.slots[handle.slot].retired = true;
        Ok(refs)
    }

    pub fn record_hold(&mut self, owner: InstanceKey, hold_id: u64) -> Result<(), ComponentError> {
        if self.is_faulted(owner) {
            return Err(ComponentError::InstanceAlreadyFaulted);
        }
        if !self
            .slots
            .iter()
            .any(|s| s.owner == Some(owner) && !s.retired)
        {
            return Err(ComponentError::StaleInstance);
        }
        self.holds.record_hold(owner, hold_id)
    }

    pub fn live_holds(&self, owner: InstanceKey) -> usize {
        self.holds.live_holds(owner)
    }

    fn check_rendezvous(
        &mut self,
        owner: InstanceKey,
    ) -> Result<&mut InstanceSlot, ComponentError> {
        let instance = self
            .instances
            .iter_mut()
            .flatten()
            .find(|row| row.key == owner)
            .ok_or(ComponentError::StaleInstance)?;
        for slot in self.slots.iter().filter(|s| s.owner == Some(owner)) {
            if !slot.retired || slot.attached {
                return Err(ComponentError::InstanceStillActive);
            }
            if slot.ref_count != 1 {
                return Err(ComponentError::StackStillReferenced {
                    ref_count: slot.ref_count,
                });
            }
        }
        Ok(instance)
    }

    /// No callback can see the ledger until the final sibling has stopped.
    /// Seal even a clean generation before discarding its first record. Once
    /// discarded it can no longer disprove a duplicate acquisition.
    pub fn drain_retired_holds(
        &mut self,
        owner: InstanceKey,
        release: impl FnMut(u64),
    ) -> Result<usize, ComponentError> {
        let instance = self.check_rendezvous(owner)?;
        if instance.admission == Admission::Open {
            instance.admission = Admission::Drained;
        }
        Ok(self.holds.retire_instance_holds(owner, release))
    }

    /// The owner reference remains live until real backing storage is scrubbed.
    /// A refused or failed scrub leaves the slot retired for a later attempt.
    pub fn reclaim(
        &mut self,
        handle: StackHandle,
        scrub: impl FnOnce(StackHandle) -> Result<(), ComponentError>,
    ) -> Result<(), ComponentError> {
        let slot = self.slot(handle)?;
        if !slot.retired {
            return Err(ComponentError::StackNotRetired);
        }
        if slot.attached || slot.ref_count != 1 {
            return Err(ComponentError::StackStillReferenced {
                ref_count: slot.ref_count,
            });
        }
        let owner = slot.owner.ok_or(ComponentError::InvalidStackHandle)?;
        if self.is_faulted(owner) {
            self.check_rendezvous(owner)?;
        }
        if self.live_holds(owner) != 0 {
            return Err(ComponentError::HoldsOutstanding);
        }
        scrub(handle)?;
        self.slots[handle.slot] = StackSlot {
            generation: handle.generation,
            ..StackSlot::EMPTY
        };
        Ok(())
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.owner.is_some()).count()
    }
}

impl Default for ComponentStackPool {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CoreHoldRecord {
    hold_id: u64,
    owner: InstanceKey,
}

/// Core-owned hold ledger guaranteeing exactly-once allocation-free retirement (§7.9, `FOS-INV-48`).
struct CoreHoldLedger {
    holds: [Option<CoreHoldRecord>; MAX_CORE_HOLDS],
}

impl CoreHoldLedger {
    const fn new() -> Self {
        Self {
            holds: [None; MAX_CORE_HOLDS],
        }
    }

    fn record_hold(&mut self, owner: InstanceKey, hold_id: u64) -> Result<(), ComponentError> {
        let record = CoreHoldRecord { hold_id, owner };
        if self.holds.contains(&Some(record)) {
            return Err(ComponentError::DuplicateHold);
        }
        let slot = self
            .holds
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(ComponentError::HoldTableFull)?;
        *slot = Some(record);
        Ok(())
    }

    fn retire_instance_holds(&mut self, owner: InstanceKey, mut release: impl FnMut(u64)) -> usize {
        let mut retired_now = 0;
        for slot in &mut self.holds {
            if let Some(rec) = slot
                && rec.owner == owner
            {
                let id = rec.hold_id;
                *slot = None;
                release(id);
                retired_now += 1;
            }
        }
        retired_now
    }

    fn live_holds(&self, owner: InstanceKey) -> usize {
        self.holds
            .iter()
            .flatten()
            .filter(|r| r.owner == owner)
            .count()
    }
}

/// Two-way component stack & address-space pivot coordinator (`fos-3ujm`, §7.9).
pub struct ComponentPivot {
    phase: TransitionPhase,
    core_depth: u32,
    pending_stop: bool,
    depth: usize,
    frames: [Option<ActivationFrame>; MAX_COMPONENT_DEPTH],
}

impl ComponentPivot {
    pub const fn new() -> Self {
        Self {
            phase: TransitionPhase::CoreIdle,
            core_depth: 0,
            pending_stop: false,
            depth: 0,
            frames: [None; MAX_COMPONENT_DEPTH],
        }
    }

    pub const fn phase(&self) -> TransitionPhase {
        self.phase
    }

    pub const fn core_depth(&self) -> u32 {
        self.core_depth
    }

    pub const fn depth(&self) -> usize {
        self.depth
    }

    fn top(&self) -> Result<ActivationFrame, ComponentError> {
        self.frames[..self.depth]
            .last()
            .copied()
            .flatten()
            .ok_or(ComponentError::NoActiveComponent)
    }

    fn pop(&mut self, pool: &mut ComponentStackPool, frame: ActivationFrame) {
        pool.slots[frame.stack.slot].attached = false;
        self.depth -= 1;
        self.frames[self.depth] = None;
        self.core_depth = frame.prev_core_depth;
        self.phase = if self.depth == 0 {
            TransitionPhase::CoreIdle
        } else {
            TransitionPhase::InCoreCall
        };
    }

    /// Begin pivoting from core into a confined component (§7.9 rules 2 & 4).
    #[allow(clippy::too_many_arguments)]
    pub fn begin_enter_component(
        &mut self,
        pool: &mut ComponentStackPool,
        owner: InstanceKey,
        stack: StackHandle,
        core_continuation: u64,
        saved_root: u64,
        held_core_locks: u32,
        in_interrupt: bool,
        available_stack_bytes: usize,
    ) -> Result<(), ComponentError> {
        if held_core_locks != 0 {
            return Err(ComponentError::CoreLockHeld);
        }
        if in_interrupt {
            return Err(ComponentError::InterruptContextForbidden);
        }
        if available_stack_bytes < MIN_STACK_MARGIN_BYTES {
            return Err(ComponentError::InsufficientStackMargin);
        }
        if self.depth >= MAX_COMPONENT_DEPTH {
            return Err(ComponentError::MaxNestingExceeded);
        }
        if !matches!(
            self.phase,
            TransitionPhase::CoreIdle | TransitionPhase::InCoreCall
        ) {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        if self.pending_stop {
            return Err(ComponentError::StopPending);
        }
        if self.depth > 0 {
            pool.verify_resumable(self.top()?.stack)?;
        }
        pool.attach(owner, stack)?;
        self.frames[self.depth] = Some(ActivationFrame {
            owner,
            prev_core_depth: self.core_depth,
            core_continuation,
            saved_root,
            stack,
        });
        self.depth += 1;
        // The outer callback is suspended. Its protection must not mask a
        // fault in the new ownership transition.
        self.core_depth = 0;
        self.phase = TransitionPhase::EnteringComponent;
        Ok(())
    }

    /// Complete the stack and root switch after the activation was published.
    pub fn finish_enter_component(
        &mut self,
        pool: &ComponentStackPool,
    ) -> Result<(), ComponentError> {
        if self.phase != TransitionPhase::EnteringComponent || self.depth == 0 {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        pool.verify_resumable(self.top()?.stack)?;
        self.phase = TransitionPhase::InComponent;
        Ok(())
    }

    /// Begin pivoting back into core (no-spill stub): publish NMI-visible phase first,
    /// THEN pivot to bounded kernel stack and raise `core_depth` in [`Self::enter_core_body`].
    pub fn begin_pivot_to_core(
        &mut self,
        pool: &ComponentStackPool,
        available_kernel_stack_bytes: usize,
    ) -> Result<(), ComponentError> {
        if self.phase != TransitionPhase::InComponent || self.depth == 0 {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        if available_kernel_stack_bytes < MIN_STACK_MARGIN_BYTES {
            return Err(ComponentError::InsufficientStackMargin);
        }
        pool.verify_resumable(self.top()?.stack)?;
        self.phase = TransitionPhase::PivotingToCore;
        Ok(())
    }

    /// Raise `core_depth` AFTER pivoting onto the bounded kernel stack (§7.9 rule 2).
    pub fn enter_core_body(&mut self, pool: &ComponentStackPool) -> Result<(), ComponentError> {
        if self.phase != TransitionPhase::PivotingToCore {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        pool.verify_resumable(self.top()?.stack)?;
        self.core_depth = 1;
        self.phase = TransitionPhase::InCoreCall;
        Ok(())
    }

    /// Begin returning from core to the component: drop `core_depth` inside the protected
    /// transition and check for any deferred stop / faulted instance BEFORE resuming!
    pub fn finish_core_call(
        &mut self,
        pool: &mut ComponentStackPool,
    ) -> Result<Option<AbandonmentReport>, ComponentError> {
        if self.phase != TransitionPhase::InCoreCall || self.depth == 0 {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        let frame = self.top()?;
        if self.pending_stop || pool.slot(frame.stack)?.retired {
            return self.abandon_active(pool).map(Some);
        }
        self.core_depth = 0;
        self.phase = TransitionPhase::ReturningToComponent;
        Ok(None)
    }

    /// Resume the component after returning from a core call; refuses retired stacks!
    pub fn resume_component(&mut self, pool: &ComponentStackPool) -> Result<(), ComponentError> {
        if self.phase != TransitionPhase::ReturningToComponent || self.depth == 0 {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        pool.verify_resumable(self.top()?.stack)?;
        self.phase = TransitionPhase::InComponent;
        Ok(())
    }

    /// Cleanly exit the component back to core.
    pub fn exit_component_clean(
        &mut self,
        pool: &mut ComponentStackPool,
    ) -> Result<ActivationFrame, ComponentError> {
        if self.phase != TransitionPhase::InComponent || self.depth == 0 {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        let frame = self.top()?;
        pool.verify_resumable(frame.stack)?;
        self.pop(pool, frame);
        Ok(frame)
    }

    /// Inject an NMI/fault at the current transition phase (`fos-3ujm`).
    ///
    /// - If `core_depth > 0`, defers stop across the protected core transition so shared
    ///   core lists are never walked mid-mutation.
    /// - If `core_depth == 0`, fence the instance and its stacks, quarantine the
    ///   hold list until rendezvous and return to the protected continuation.
    pub fn inject_interrupt_or_fault(
        &mut self,
        pool: &mut ComponentStackPool,
    ) -> Result<InterruptDisposition, ComponentError> {
        if self.core_depth > 0 {
            let frame = self.top()?;
            pool.slot(frame.stack)?;
            pool.fence(frame.owner)?;
            self.pending_stop = true;
            return Ok(InterruptDisposition::DeferredAcrossProtectedCoreCall);
        }
        let report = self.abandon_active(pool)?;
        Ok(InterruptDisposition::AbandonedImmediately(report))
    }

    fn abandon_active(
        &mut self,
        pool: &mut ComponentStackPool,
    ) -> Result<AbandonmentReport, ComponentError> {
        let top = self.top()?;
        pool.slot(top.stack)?;
        let owner = top.owner;
        // Admission and reclamation share this authority. Fence siblings,
        // suspended A in A -> B -> A and even unattached stacks of this owner.
        pool.fence(owner)?;
        self.pending_stop = false;
        // Only unwind consecutive activations. B still has its own protected
        // callback to finish. The next return into A will see its retired stack.
        let mut abandoned_activations = 0;
        let mut last = top;
        while let Ok(frame) = self.top()
            && frame.owner == owner
        {
            self.pop(pool, frame);
            abandoned_activations += 1;
            last = frame;
        }
        Ok(AbandonmentReport {
            owner,
            abandoned_activations,
            quarantined_holds: pool.live_holds(owner),
            core_continuation: last.core_continuation,
            saved_root: last.saved_root,
            retired_stack: last.stack,
        })
    }
}

impl Default for ComponentPivot {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Separate user-only bounded unwind-table parser & walker (`fos-c288`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnwindFrameKind {
    User = 0,
    ProtectedBoundary = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnwindEntry {
    pub pc_start: u64,
    pub pc_end: u64,
    pub cfa_offset: u32,
    pub destructor_id: u16,
    pub kind: UnwindFrameKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnwindError {
    CorruptTableMagic,
    CorruptTableLength,
    CorruptEntryOrderOrOverlap,
    CorruptFrameKind,
    CorruptCfaOffset,
    UnmappedPc(u64),
    CyclicOrTooDeepChain,
    PrivilegedUnwindForbidden,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestructorResult {
    Completed,
    Panicked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnwindOutcome {
    StoppedAtProtectedBoundary {
        unwound_frames: usize,
        destructors_run: usize,
        boundary_pc: u64,
    },
    StoppedAtRoot {
        unwound_frames: usize,
        destructors_run: usize,
    },
    AbortedDoublePanic {
        unwound_frames: usize,
        destructors_run: usize,
        panicking_destructor_id: u16,
    },
}

/// Pure safe `#![no_std]` user-only compact unwind table parser (`fos-c288`).
///
/// Binary layout (little-endian):
/// - Header (8 bytes): `magic: u32` (`UNWIND_TABLE_MAGIC`), `count: u32` (`<= MAX_UNWIND_ENTRIES`).
/// - Entries (`count * 24` bytes): `pc_start: u64`, `pc_end: u64`, `cfa_offset: u32`,
///   `destructor_id: u16`, `kind: u8` (`0=User`, `1=ProtectedBoundary`), `reserved: u8` (`0`).
pub struct UserUnwindTable {
    count: usize,
    entries: [Option<UnwindEntry>; MAX_UNWIND_ENTRIES],
}

impl UserUnwindTable {
    /// Encode validated entries into a deterministic compact table buffer (for tests & tooling).
    pub fn encode(entries: &[UnwindEntry], out: &mut [u8]) -> Result<usize, UnwindError> {
        if entries.len() > MAX_UNWIND_ENTRIES {
            return Err(UnwindError::CorruptTableLength);
        }
        let total = UNWIND_HEADER_BYTES + entries.len() * UNWIND_ENTRY_BYTES;
        if out.len() < total {
            return Err(UnwindError::CorruptTableLength);
        }
        out[0..4].copy_from_slice(&UNWIND_TABLE_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        for (i, e) in entries.iter().enumerate() {
            let off = UNWIND_HEADER_BYTES + i * UNWIND_ENTRY_BYTES;
            out[off..off + 8].copy_from_slice(&e.pc_start.to_le_bytes());
            out[off + 8..off + 16].copy_from_slice(&e.pc_end.to_le_bytes());
            out[off + 16..off + 20].copy_from_slice(&e.cfa_offset.to_le_bytes());
            out[off + 20..off + 22].copy_from_slice(&e.destructor_id.to_le_bytes());
            out[off + 22] = e.kind as u8;
            out[off + 23] = 0;
        }
        Ok(total)
    }

    /// Parse and validate an untrusted user unwind table fail-closed before any unwind step.
    pub fn parse(bytes: &[u8]) -> Result<Self, UnwindError> {
        if bytes.len() < UNWIND_HEADER_BYTES {
            return Err(UnwindError::CorruptTableLength);
        }
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if magic != UNWIND_TABLE_MAGIC {
            return Err(UnwindError::CorruptTableMagic);
        }
        let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        if count == 0 || count > MAX_UNWIND_ENTRIES {
            return Err(UnwindError::CorruptTableLength);
        }
        let expected_len = count
            .checked_mul(UNWIND_ENTRY_BYTES)
            .and_then(|n| n.checked_add(UNWIND_HEADER_BYTES))
            .ok_or(UnwindError::CorruptTableLength)?;
        if bytes.len() != expected_len {
            return Err(UnwindError::CorruptTableLength);
        }

        let mut entries = [None; MAX_UNWIND_ENTRIES];
        let mut prev_end = 0u64;
        for (i, slot) in entries.iter_mut().take(count).enumerate() {
            let off = UNWIND_HEADER_BYTES + i * UNWIND_ENTRY_BYTES;
            let pc_start = u64::from_le_bytes(
                bytes[off..off + 8]
                    .try_into()
                    .map_err(|_| UnwindError::CorruptTableLength)?,
            );
            let pc_end = u64::from_le_bytes(
                bytes[off + 8..off + 16]
                    .try_into()
                    .map_err(|_| UnwindError::CorruptTableLength)?,
            );
            let cfa_offset = u32::from_le_bytes(
                bytes[off + 16..off + 20]
                    .try_into()
                    .map_err(|_| UnwindError::CorruptTableLength)?,
            );
            let destructor_id = u16::from_le_bytes(
                bytes[off + 20..off + 22]
                    .try_into()
                    .map_err(|_| UnwindError::CorruptTableLength)?,
            );
            let kind_byte = bytes[off + 22];
            let reserved = bytes[off + 23];

            if reserved != 0 {
                return Err(UnwindError::CorruptFrameKind);
            }
            if pc_start >= pc_end || pc_start < prev_end {
                return Err(UnwindError::CorruptEntryOrderOrOverlap);
            }
            if cfa_offset == 0 || !cfa_offset.is_multiple_of(8) {
                return Err(UnwindError::CorruptCfaOffset);
            }
            let kind = match kind_byte {
                0 => UnwindFrameKind::User,
                1 => UnwindFrameKind::ProtectedBoundary,
                _ => return Err(UnwindError::CorruptFrameKind),
            };
            prev_end = pc_end;
            *slot = Some(UnwindEntry {
                pc_start,
                pc_end,
                cfa_offset,
                destructor_id,
                kind,
            });
        }
        Ok(Self { count, entries })
    }

    pub fn lookup(&self, pc: u64) -> Option<UnwindEntry> {
        for entry in self.entries.iter().take(self.count).flatten() {
            if pc >= entry.pc_start && pc < entry.pc_end {
                return Some(*entry);
            }
        }
        None
    }
}

/// One concrete user stack frame supplied to [`UserUnwinder::unwind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserStackFrame {
    pub pc: u64,
    pub sp: u64,
}

/// User-only unwinder that refuses privileged execution, runs exact user destructors,
/// stops cleanly at a [`UnwindFrameKind::ProtectedBoundary`], and aborts on double panic (`fos-c288`).
pub struct UserUnwinder;

impl UserUnwinder {
    pub fn unwind<F>(
        table: &UserUnwindTable,
        frames: &[UserStackFrame],
        privileged_mode: bool,
        mut run_destructor: F,
    ) -> Result<UnwindOutcome, UnwindError>
    where
        F: FnMut(u16) -> DestructorResult,
    {
        if privileged_mode {
            return Err(UnwindError::PrivilegedUnwindForbidden);
        }
        if frames.len() > MAX_UNWIND_ENTRIES {
            return Err(UnwindError::CyclicOrTooDeepChain);
        }

        // Pre-validate monotone SP progression (catches cyclic stack chains before running any destructor).
        for win in frames.windows(2) {
            if win[1].sp <= win[0].sp {
                return Err(UnwindError::CyclicOrTooDeepChain);
            }
        }

        let mut unwound_frames = 0usize;
        let mut destructors_run = 0usize;
        for frame in frames {
            let entry = table
                .lookup(frame.pc)
                .ok_or(UnwindError::UnmappedPc(frame.pc))?;
            if entry.kind == UnwindFrameKind::ProtectedBoundary {
                return Ok(UnwindOutcome::StoppedAtProtectedBoundary {
                    unwound_frames,
                    destructors_run,
                    boundary_pc: frame.pc,
                });
            }
            unwound_frames += 1;
            if entry.destructor_id != 0 {
                destructors_run += 1;
                if run_destructor(entry.destructor_id) == DestructorResult::Panicked {
                    return Ok(UnwindOutcome::AbortedDoublePanic {
                        unwound_frames,
                        destructors_run,
                        panicking_destructor_id: entry.destructor_id,
                    });
                }
            }
        }

        Ok(UnwindOutcome::StoppedAtRoot {
            unwound_frames,
            destructors_run,
        })
    }
}
