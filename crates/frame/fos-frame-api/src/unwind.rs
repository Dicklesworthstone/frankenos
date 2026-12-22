//! `FRM.16` (`fos-odegf`, `fos-3ujm`, `fos-c288`, `docs/spec/unwind.md`):
//! Safe `#![no_std]` component stack/address-space pivot, NMI-visible ownership-change
//! transitions, allocation-free hold retirement, retired-stack reuse refusal (§7.9),
//! and separate user-only bounded unwind-table parser & walker (zero kernel unwind deps).
#![forbid(unsafe_code)]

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
pub struct StackHandle {
    pub slot: usize,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivationFrame {
    pub instance_id: u32,
    pub instance_gen: u64,
    pub prev_core_depth: u32,
    pub core_continuation: u64,
    pub saved_root: u32,
    pub stack: StackHandle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbandonmentReport {
    pub instance_id: u32,
    pub abandoned_activations: usize,
    pub retired_holds: usize,
    pub core_continuation: u64,
    pub saved_root: u32,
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
    NoFreeComponentStack,
    InvalidStackHandle,
    RetiredStackCannotReturn,
    StackStillReferenced { ref_count: u32 },
    InvalidPhaseTransition,
    HoldTableFull,
    DuplicateHoldRetirement,
    NoActiveComponent,
    GenerationExhausted,
    RefCountOverflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StackSlot {
    generation: u64,
    in_use: bool,
    retired: bool,
    scrubbed: bool,
    instance_id: u32,
    ref_count: u32,
}

impl StackSlot {
    const EMPTY: Self = Self {
        generation: 0,
        in_use: false,
        retired: false,
        scrubbed: true,
        instance_id: 0,
        ref_count: 0,
    };
}

/// Bounded component stack pool enforcing `FOS-INV-48`:
/// - A retired component stack can NEVER return/resume (`RetiredStackCannotReturn`).
/// - A stack with `ref_count > 0` can NEVER be reused (`StackStillReferenced`).
/// - Reclaiming a retired stack after its final reference drops scrubs it and bumps generation.
pub struct ComponentStackPool {
    slots: [StackSlot; MAX_COMPONENT_STACKS],
}

impl ComponentStackPool {
    pub const fn new() -> Self {
        Self {
            slots: [StackSlot::EMPTY; MAX_COMPONENT_STACKS],
        }
    }

    pub fn acquire(&mut self, instance_id: u32) -> Result<StackHandle, ComponentError> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if !slot.in_use && slot.ref_count == 0 {
                let next_gen = slot
                    .generation
                    .checked_add(1)
                    .ok_or(ComponentError::GenerationExhausted)?;
                slot.generation = next_gen;
                slot.in_use = true;
                slot.retired = false;
                slot.scrubbed = false;
                slot.instance_id = instance_id;
                slot.ref_count = 1;
                return Ok(StackHandle {
                    slot: idx,
                    generation: slot.generation,
                });
            }
        }
        Err(ComponentError::NoFreeComponentStack)
    }

    /// Add a sibling/rendezvous reference keeping the stack pinned against reuse.
    pub fn add_ref(&mut self, handle: StackHandle) -> Result<u32, ComponentError> {
        let slot = self
            .slots
            .get_mut(handle.slot)
            .ok_or(ComponentError::InvalidStackHandle)?;
        if !slot.in_use || slot.generation != handle.generation {
            return Err(ComponentError::InvalidStackHandle);
        }
        let next_refs = slot
            .ref_count
            .checked_add(1)
            .ok_or(ComponentError::RefCountOverflow)?;
        slot.ref_count = next_refs;
        Ok(slot.ref_count)
    }

    /// Verify a stack is still active (not retired) before resuming into it (`fos-3ujm`).
    pub fn verify_resumable(&self, handle: StackHandle) -> Result<(), ComponentError> {
        let slot = self
            .slots
            .get(handle.slot)
            .ok_or(ComponentError::InvalidStackHandle)?;
        if slot.generation != handle.generation {
            return Err(ComponentError::RetiredStackCannotReturn);
        }
        if slot.retired || !slot.in_use {
            return Err(ComponentError::RetiredStackCannotReturn);
        }
        Ok(())
    }

    /// Mark a component stack retired immediately on abandonment (no future return allowed).
    pub fn mark_retired(&mut self, handle: StackHandle) -> Result<u32, ComponentError> {
        let slot = self
            .slots
            .get_mut(handle.slot)
            .ok_or(ComponentError::InvalidStackHandle)?;
        if !slot.in_use || slot.generation != handle.generation {
            return Err(ComponentError::InvalidStackHandle);
        }
        slot.retired = true;
        Ok(slot.ref_count)
    }

    /// Explicitly attempt to reuse a specific stack slot (fails closed while `ref_count > 0`).
    pub fn try_reuse_slot(
        &mut self,
        slot_idx: usize,
        new_instance_id: u32,
    ) -> Result<StackHandle, ComponentError> {
        let slot = self
            .slots
            .get_mut(slot_idx)
            .ok_or(ComponentError::InvalidStackHandle)?;
        if slot.ref_count > 0 {
            return Err(ComponentError::StackStillReferenced {
                ref_count: slot.ref_count,
            });
        }
        if slot.in_use && !slot.retired {
            return Err(ComponentError::StackStillReferenced { ref_count: 1 });
        }
        let next_gen = slot
            .generation
            .checked_add(1)
            .ok_or(ComponentError::GenerationExhausted)?;
        slot.generation = next_gen;
        slot.in_use = true;
        slot.retired = false;
        slot.scrubbed = false;
        slot.instance_id = new_instance_id;
        slot.ref_count = 1;
        Ok(StackHandle {
            slot: slot_idx,
            generation: slot.generation,
        })
    }

    /// Release one reference; once `retired && ref_count == 0`, scrubs and returns slot to free.
    pub fn release_ref(&mut self, handle: StackHandle) -> Result<bool, ComponentError> {
        let slot = self
            .slots
            .get_mut(handle.slot)
            .ok_or(ComponentError::InvalidStackHandle)?;
        if slot.generation != handle.generation || slot.ref_count == 0 {
            return Err(ComponentError::InvalidStackHandle);
        }
        slot.ref_count -= 1;
        if slot.retired && slot.ref_count == 0 {
            slot.in_use = false;
            slot.scrubbed = true;
            slot.instance_id = 0;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.in_use).count()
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
    instance_id: u32,
    retired: bool,
}

/// Core-owned hold ledger guaranteeing exactly-once allocation-free retirement (§7.9, `FOS-INV-48`).
pub struct CoreHoldLedger {
    holds: [Option<CoreHoldRecord>; MAX_CORE_HOLDS],
    pub total_retirements: usize,
}

impl CoreHoldLedger {
    pub const fn new() -> Self {
        Self {
            holds: [None; MAX_CORE_HOLDS],
            total_retirements: 0,
        }
    }

    pub fn record_hold(&mut self, instance_id: u32, hold_id: u64) -> Result<(), ComponentError> {
        for slot in &mut self.holds {
            if slot.is_none() {
                *slot = Some(CoreHoldRecord {
                    hold_id,
                    instance_id,
                    retired: false,
                });
                return Ok(());
            }
        }
        Err(ComponentError::HoldTableFull)
    }

    /// Retire every active hold owned by `instance_id` at most once (zero heap allocation).
    pub fn retire_instance_holds(&mut self, instance_id: u32) -> usize {
        let mut retired_now = 0;
        for slot in &mut self.holds {
            if let Some(rec) = slot
                && rec.instance_id == instance_id
                && !rec.retired
            {
                rec.retired = true;
                retired_now += 1;
                self.total_retirements += 1;
                *slot = None;
            }
        }
        retired_now
    }

    pub fn live_holds(&self, instance_id: u32) -> usize {
        self.holds
            .iter()
            .flatten()
            .filter(|r| r.instance_id == instance_id && !r.retired)
            .count()
    }
}

impl Default for CoreHoldLedger {
    fn default() -> Self {
        Self::new()
    }
}

/// Two-way component stack & address-space pivot coordinator (`fos-3ujm`, §7.9).
pub struct ComponentPivot {
    phase: TransitionPhase,
    core_depth: u32,
    pending_stop: bool,
    faulted_instance: Option<u32>,
    depth: usize,
    frames: [Option<ActivationFrame>; MAX_COMPONENT_DEPTH],
}

impl ComponentPivot {
    pub const fn new() -> Self {
        Self {
            phase: TransitionPhase::CoreIdle,
            core_depth: 0,
            pending_stop: false,
            faulted_instance: None,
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

    pub const fn is_faulted(&self, instance_id: u32) -> bool {
        matches!(self.faulted_instance, Some(id) if id == instance_id)
    }

    /// Begin pivoting from core into a confined component (§7.9 rules 2 & 4).
    #[allow(clippy::too_many_arguments)]
    pub fn begin_enter_component(
        &mut self,
        pool: &ComponentStackPool,
        instance_id: u32,
        instance_gen: u64,
        stack: StackHandle,
        core_continuation: u64,
        saved_root: u32,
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
        if self.is_faulted(instance_id) {
            return Err(ComponentError::InstanceAlreadyFaulted);
        }
        pool.verify_resumable(stack)?;
        if !matches!(
            self.phase,
            TransitionPhase::CoreIdle | TransitionPhase::InCoreCall
        ) {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        self.frames[self.depth] = Some(ActivationFrame {
            instance_id,
            instance_gen,
            prev_core_depth: self.core_depth,
            core_continuation,
            saved_root,
            stack,
        });
        self.depth += 1;
        self.phase = TransitionPhase::EnteringComponent;
        Ok(())
    }

    /// Complete the stack & root switch into the component (`core_depth` drops to 0).
    pub fn finish_enter_component(
        &mut self,
        pool: &ComponentStackPool,
    ) -> Result<(), ComponentError> {
        if self.phase != TransitionPhase::EnteringComponent || self.depth == 0 {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        let frame = self.frames[self.depth - 1].ok_or(ComponentError::NoActiveComponent)?;
        if self.is_faulted(frame.instance_id) {
            return Err(ComponentError::InstanceAlreadyFaulted);
        }
        pool.verify_resumable(frame.stack)?;
        self.core_depth = 0;
        self.phase = TransitionPhase::InComponent;
        Ok(())
    }

    /// Begin pivoting back into core (no-spill stub): publish NMI-visible phase first,
    /// THEN pivot to bounded kernel stack and raise `core_depth` in [`Self::enter_core_body`].
    pub fn begin_pivot_to_core(
        &mut self,
        available_kernel_stack_bytes: usize,
    ) -> Result<(), ComponentError> {
        if self.phase != TransitionPhase::InComponent || self.depth == 0 {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        if available_kernel_stack_bytes < MIN_STACK_MARGIN_BYTES {
            return Err(ComponentError::InsufficientStackMargin);
        }
        self.phase = TransitionPhase::PivotingToCore;
        Ok(())
    }

    /// Raise `core_depth` AFTER pivoting onto the bounded kernel stack (§7.9 rule 2).
    pub fn enter_core_body(&mut self) -> Result<(), ComponentError> {
        if self.phase != TransitionPhase::PivotingToCore {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        self.core_depth = self.core_depth.saturating_add(1);
        self.phase = TransitionPhase::InCoreCall;
        Ok(())
    }

    /// Begin returning from core to the component: drop `core_depth` inside the protected
    /// transition and check for any deferred stop / faulted instance BEFORE resuming!
    pub fn finish_core_call(
        &mut self,
        pool: &mut ComponentStackPool,
        holds: &mut CoreHoldLedger,
    ) -> Result<Option<AbandonmentReport>, ComponentError> {
        if self.phase != TransitionPhase::InCoreCall || self.depth == 0 {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        self.core_depth = self.core_depth.saturating_sub(1);
        self.phase = TransitionPhase::ReturningToComponent;

        let frame = self.frames[self.depth - 1].ok_or(ComponentError::NoActiveComponent)?;
        if self.pending_stop || self.is_faulted(frame.instance_id) {
            self.pending_stop = false;
            let report = self.abandon_active(pool, holds)?;
            return Ok(Some(report));
        }
        Ok(None)
    }

    /// Resume the component after returning from a core call; refuses retired stacks!
    pub fn resume_component(&mut self, pool: &ComponentStackPool) -> Result<(), ComponentError> {
        if self.phase != TransitionPhase::ReturningToComponent || self.depth == 0 {
            return Err(ComponentError::InvalidPhaseTransition);
        }
        let frame = self.frames[self.depth - 1].ok_or(ComponentError::NoActiveComponent)?;
        if self.is_faulted(frame.instance_id) {
            return Err(ComponentError::RetiredStackCannotReturn);
        }
        pool.verify_resumable(frame.stack)?;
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
        let frame = self.frames[self.depth - 1]
            .take()
            .ok_or(ComponentError::NoActiveComponent)?;
        self.depth -= 1;
        pool.verify_resumable(frame.stack)?;
        self.core_depth = frame.prev_core_depth;
        self.phase = if self.depth == 0 {
            TransitionPhase::CoreIdle
        } else {
            TransitionPhase::InCoreCall
        };
        Ok(frame)
    }

    /// Inject an NMI/fault at the current transition phase (`fos-3ujm`).
    ///
    /// - If `core_depth > 0`, defers stop across the protected core transition so shared
    ///   core lists are never walked mid-mutation.
    /// - If `core_depth == 0`, immediately faults the instance, retires its stack and every
    ///   core-owned hold exactly once (allocation-free), and returns to `core_continuation`.
    pub fn inject_interrupt_or_fault(
        &mut self,
        pool: &mut ComponentStackPool,
        holds: &mut CoreHoldLedger,
    ) -> Result<InterruptDisposition, ComponentError> {
        if self.depth == 0 {
            return Err(ComponentError::NoActiveComponent);
        }
        if self.core_depth > 0 {
            self.pending_stop = true;
            return Ok(InterruptDisposition::DeferredAcrossProtectedCoreCall);
        }
        let report = self.abandon_active(pool, holds)?;
        Ok(InterruptDisposition::AbandonedImmediately(report))
    }

    fn abandon_active(
        &mut self,
        pool: &mut ComponentStackPool,
        holds: &mut CoreHoldLedger,
    ) -> Result<AbandonmentReport, ComponentError> {
        if self.depth == 0 {
            return Err(ComponentError::NoActiveComponent);
        }
        let top = self.frames[self.depth - 1].ok_or(ComponentError::NoActiveComponent)?;
        let instance_id = top.instance_id;
        self.faulted_instance = Some(instance_id);
        let retired_holds = holds.retire_instance_holds(instance_id);

        // Skip every retired activation belonging to this faulted instance.
        let mut abandoned_activations = 0;
        let mut last_continuation = top.core_continuation;
        let mut last_root = top.saved_root;
        let mut last_stack = top.stack;
        while self.depth > 0 {
            let Some(frame) = self.frames[self.depth - 1] else {
                break;
            };
            if frame.instance_id != instance_id {
                break;
            }
            self.frames[self.depth - 1] = None;
            self.depth -= 1;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "retiring abandoned component stack during fault unwind; pool state already bounded"
            )]
            let _ = pool.mark_retired(frame.stack);
            abandoned_activations += 1;
            last_continuation = frame.core_continuation;
            last_root = frame.saved_root;
            last_stack = frame.stack;
            self.core_depth = frame.prev_core_depth;
        }
        self.phase = if self.depth == 0 {
            TransitionPhase::CoreIdle
        } else {
            TransitionPhase::InCoreCall
        };
        Ok(AbandonmentReport {
            instance_id,
            abandoned_activations,
            retired_holds,
            core_continuation: last_continuation,
            saved_root: last_root,
            retired_stack: last_stack,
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
