//! Shared boot and lab caller for the first isolated integer component (§7.9).
//! The crossing carries only a word. No core borrow, return address or hold
//! travels in a component argument. The only legal continuation is in Frame.

use super::{
    ComponentError, ComponentPivot, ComponentStackPool, InstanceKey, InterruptDisposition,
    MIN_STACK_MARGIN_BYTES, StackHandle, StackPin, TransitionPhase,
};

pub const PAGE: u64 = 4096;
pub const BANK_BYTES: usize = 5 * PAGE as usize;
pub const STACK_BYTES: usize = 2 * PAGE as usize;

/// A bank consists of a lower guard, two stack pages, an upper guard and one
/// arena page. Its backing is private to one activation until scrub completes.
#[repr(C, align(4096))]
pub struct Bank(pub [u8; BANK_BYTES]);

impl Bank {
    pub const EMPTY: Self = Self([0; BANK_BYTES]);
}

/// Only these identity addresses are admitted. Descriptor pages are the
/// dedicated IDT and GDT/TSS pages on x86. Arm vectors live inside the text.
#[derive(Clone, Copy)]
pub struct Layout {
    pub text: u64,
    pub bank: u64,
    pub other_bank: u64,
    pub landing: u64,
    pub transition: u64,
    pub private: u64,
    pub descriptors: Option<[u64; 2]>,
}

impl Layout {
    pub const fn top(self) -> u64 {
        self.bank + 3 * PAGE
    }

    pub const fn arena(self) -> u64 {
        self.bank + 4 * PAGE
    }

    pub const fn target(self, cut: Cut) -> u64 {
        match cut {
            Cut::Guard => self.bank + PAGE - 16,
            Cut::Foreign => self.other_bank + 4 * PAGE,
            _ => self.private,
        }
    }
}

const TABLES: usize = 16;
const ADDRESS: u64 = 0x0000_ffff_ffff_f000;

/// Fixed backing for a fresh, sparse, non-global view. The address of this
/// storage must remain fixed while the processor can use the returned root.
#[repr(C, align(4096))]
pub struct Tables([[u64; 512]; TABLES]);

impl Tables {
    pub const EMPTY: Self = Self([[0; 512]; TABLES]);

    pub fn install(
        &mut self,
        layout: Layout,
        leaf: impl Fn(u64, bool, bool) -> Option<u64>,
    ) -> Result<u64, Fault> {
        let base = self.0.as_ptr() as u64;
        let levels = if layout.descriptors.is_some() { 4 } else { 3 };
        let limit = 1_u64 << (12 + 9 * levels);
        let bank_len = BANK_BYTES as u64;
        if base & !ADDRESS != 0
            || layout.bank > limit - bank_len
            || layout.other_bank > limit - bank_len
            || layout.bank.abs_diff(layout.other_bank) < bank_len
            || layout.private >= limit
            || !(layout.private | layout.other_bank | layout.bank).is_multiple_of(PAGE)
        {
            return Err(Fault::Mapping);
        }
        for page in &mut self.0 {
            page.fill(0);
        }
        let mut used = 1;
        let mut map = |address: u64, writable: bool, execute: bool| {
            if address == 0
                || address >= limit
                || !address.is_multiple_of(PAGE)
                || address == layout.private
                || address == layout.bank
                || address == layout.top()
                || (layout.other_bank..layout.other_bank + bank_len).contains(&address)
                || (base..base + TABLES as u64 * PAGE).contains(&address)
            {
                return Err(Fault::Mapping);
            }
            let mut table = 0;
            for depth in (1..levels).rev() {
                let index = ((address >> (12 + depth * 9)) & 511) as usize;
                let link = &mut self.0[table][index];
                if *link == 0 {
                    if used >= TABLES {
                        return Err(Fault::Mapping);
                    }
                    // EL1 table descriptor and supervisor x86 P|W both use 0b11.
                    *link = (base + used as u64 * PAGE) | 3;
                    used += 1;
                }
                table = (((*link & ADDRESS) - base) / PAGE) as usize;
            }
            let entry = &mut self.0[table][((address >> 12) & 511) as usize];
            if *entry != 0 {
                return Err(Fault::Mapping);
            }
            let encoded = leaf(address, writable, execute).ok_or(Fault::Mapping)?;
            if encoded & ADDRESS != address || encoded & 1 == 0 {
                return Err(Fault::Mapping);
            }
            *entry = encoded;
            Ok(())
        };
        map(layout.text, false, true)?;
        map(layout.bank + PAGE, true, false)?;
        map(layout.bank + 2 * PAGE, true, false)?;
        map(layout.arena(), true, false)?;
        map(layout.landing, true, false)?;
        map(layout.transition, true, false)?;
        if let Some([idt, gdt]) = layout.descriptors {
            map(idt, false, false)?;
            map(gdt, false, false)?;
        }
        Ok(base)
    }
}

/// Register exchange on the *core* stack. No access to it is allowed between
/// installing the restricted root and restoring the original translation.
#[repr(C)]
pub struct Registers {
    pub operation: u64,
    pub word: u64,
    pub view: u64,
    pub top: u64,
    pub target: u64,
    pub transition: u64,
    pub landing_top: u64,
    pub core_sp: u64,
    pub active_root: u64,
    pub active_sp: u64,
    pub fault_sp: u64,
    pub syndrome: u64,
    pub fault_address: u64,
    pub fault_pc: u64,
    pub outcome: u64,
    pub flags: u64,
}

const _: () = assert!(core::mem::size_of::<Registers>() == 128);

impl Registers {
    pub fn new(layout: Layout, view: u64, transfer: Transfer) -> Self {
        let (operation, word, target) = match transfer {
            Transfer::Enter { cut, word } => (cut as u64, word, layout.target(cut)),
            Transfer::InterruptCore => (10, 0, 0),
            Transfer::Resume { interrupt, reply } => (if interrupt { 11 } else { 9 }, reply, 0),
        };
        Self {
            operation,
            word,
            view,
            top: layout.top(),
            target,
            transition: layout.transition,
            landing_top: layout.landing + PAGE,
            core_sp: 0,
            active_root: 0,
            active_sp: 0,
            fault_sp: 0,
            syndrome: 0,
            fault_address: 0,
            fault_pc: 0,
            outcome: 0,
            flags: 0,
        }
    }

    /// Decode the measured site after the architecture has checked its own
    /// exception PC, syndrome and access flags. The requested cut is never
    /// sufficient evidence that its fault actually happened.
    pub fn decode(
        &self,
        owner: Layout,
        core_root: u64,
        core_stack: core::ops::Range<u64>,
        published_phase: u64,
        trapped: Option<Cut>,
    ) -> Result<Crossing, Fault> {
        if !core_stack.contains(&self.core_sp)
            || self.core_sp - core_stack.start < MIN_STACK_MARGIN_BYTES as u64
            || self.top != owner.top()
            || self.view == core_root
            || self.landing_top != owner.landing + PAGE
        {
            return Err(Fault::Context);
        }
        let (phase, result) = match (self.outcome, trapped) {
            (1, None) => (3, Crossing::Callback(self.word)),
            (2, None) => (2, Crossing::Complete(self.word)),
            (3, Some(cut)) if cut != Cut::Clean => {
                if !(owner.landing..self.landing_top).contains(&self.fault_sp) {
                    return Err(Fault::Exception);
                }
                let phase = match cut {
                    Cut::Guard | Cut::Private | Cut::Foreign => {
                        if self.fault_address != owner.target(cut) {
                            return Err(Fault::Exception);
                        }
                        2
                    }
                    other => other as u64,
                };
                (phase, Crossing::Stopped(cut))
            }
            _ => return Err(Fault::Exception),
        };
        let sp = match trapped {
            Some(Cut::Entry | Cut::Core) => self.core_sp,
            Some(Cut::Guard) => owner.target(Cut::Guard),
            _ => self.top - 16,
        };
        let root = if trapped == Some(Cut::Core) {
            core_root
        } else {
            self.view
        };
        if self.active_root != root || self.active_sp != sp || phase != published_phase {
            return Err(Fault::Context);
        }
        Ok(result)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum Cut {
    Clean = 0,
    Entry = 1,
    Body = 2,
    Pivot = 3,
    Core = 4,
    Return = 5,
    Guard = 6,
    Private = 7,
    Foreign = 8,
}

impl Cut {
    pub const ALL: [Self; 9] = [
        Self::Clean,
        Self::Entry,
        Self::Body,
        Self::Pivot,
        Self::Core,
        Self::Return,
        Self::Guard,
        Self::Private,
        Self::Foreign,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Entry => "entry",
            Self::Body => "body",
            Self::Pivot => "pivot",
            Self::Core => "core",
            Self::Return => "return",
            Self::Guard => "guard",
            Self::Private => "private",
            Self::Foreign => "foreign",
        }
    }

    const fn phase(self) -> TransitionPhase {
        match self {
            Self::Entry => TransitionPhase::EnteringComponent,
            Self::Pivot => TransitionPhase::PivotingToCore,
            Self::Core => TransitionPhase::InCoreCall,
            Self::Return => TransitionPhase::ReturningToComponent,
            _ => TransitionPhase::InComponent,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Transfer {
    Enter { cut: Cut, word: u64 },
    InterruptCore,
    Resume { interrupt: bool, reply: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Crossing {
    Callback(u64),
    Complete(u64),
    Stopped(Cut),
}

#[derive(Clone, Copy, Debug)]
pub struct Boundary {
    pub core_root: u64,
    pub continuation: u64,
    pub core_margin: usize,
    pub component_margin: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    State(ComponentError),
    Mapping,
    Context,
    Exception,
    Callback,
    Return,
    Stop,
    Release,
}

impl From<ComponentError> for Fault {
    fn from(error: ComponentError) -> Self {
        Self::State(error)
    }
}

/// Architecture code verifies the physical stack, translation root, phase,
/// landing site and fault syndrome before returning any of these values.
/// Every return, including failure, is on the original protected core stack.
pub trait Machine {
    fn prepare(&mut self, stack: StackHandle) -> Result<Boundary, Fault>;
    fn cross(&mut self, stack: StackHandle, transfer: Transfer) -> Result<Crossing, Fault>;
    fn scrub(&mut self, stack: StackHandle) -> Result<(), ComponentError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub cut: Cut,
    pub generation: u64,
    pub callbacks: u32,
    pub resumes: u32,
    pub deferred: bool,
    pub releases: u32,
    pub scrubs: u32,
    pub result: u64,
}

impl core::fmt::Display for Observation {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            out,
            "generation={} case={} callbacks={} resumes={} deferred={} releases={} scrubs={} result={:016x}",
            self.generation,
            self.cut.name(),
            self.callbacks,
            self.resumes,
            u8::from(self.deferred),
            self.releases,
            self.scrubs,
            self.result,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Failure {
    pub step: usize,
    pub fault: Fault,
}

impl core::fmt::Display for Failure {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let case = Cut::ALL.get(self.step).map_or("unknown", |cut| cut.name());
        let issue = match self.fault {
            Fault::State(_) => "state",
            Fault::Mapping => "mapping",
            Fault::Context => "context",
            Fault::Exception => "exception",
            Fault::Callback => "callback",
            Fault::Return => "return",
            Fault::Stop => "stop",
            Fault::Release => "release",
        };
        write!(out, "step={} case={case} issue={issue} fail", self.step)
    }
}

struct Caller<'a, M> {
    machine: &'a mut M,
    pool: ComponentStackPool,
    pivot: ComponentPivot,
}

struct Activation {
    stack: StackHandle,
    boundary: Boundary,
    pin: StackPin,
    records: [Option<u64>; 2],
}

impl<M: Machine> Caller<'_, M> {
    fn stop(
        &mut self,
        stack: StackHandle,
        owner: InstanceKey,
        boundary: Boundary,
        cut: Cut,
        observed: Crossing,
    ) -> Result<bool, Fault> {
        if observed != Crossing::Stopped(cut) || self.pivot.phase() != cut.phase() {
            return Err(Fault::Exception);
        }
        let (deferred, report) = match self.pivot.inject_interrupt_or_fault(&mut self.pool)? {
            InterruptDisposition::AbandonedImmediately(report) => (false, report),
            InterruptDisposition::DeferredAcrossProtectedCoreCall => {
                if self.pivot.core_depth() != 1 || self.pool.live_holds(owner) != 2 {
                    return Err(Fault::Stop);
                }
                let report = self
                    .pivot
                    .finish_core_call(&mut self.pool)?
                    .ok_or(Fault::Stop)?;
                (true, report)
            }
        };
        if deferred != (cut == Cut::Core)
            || report.owner != owner
            || report.retired_stack != stack
            || report.core_continuation != boundary.continuation
            || report.saved_root != boundary.core_root
            || report.abandoned_activations != 1
            || report.quarantined_holds != 2
            || !self.pool.is_faulted(owner)
        {
            return Err(Fault::Stop);
        }
        Ok(deferred)
    }

    fn enter(&mut self, owner: InstanceKey, word: u64) -> Result<Activation, Fault> {
        let stack = self.pool.acquire(owner)?;
        let boundary = self.machine.prepare(stack)?;
        if boundary.core_margin < MIN_STACK_MARGIN_BYTES
            || boundary.component_margin < MIN_STACK_MARGIN_BYTES
        {
            return Err(ComponentError::InsufficientStackMargin.into());
        }
        let pin = self.pool.add_ref(stack)?;
        // Distinct core records for a complete and a partially published acquisition.
        // The component cannot address either record.
        self.pool.record_hold(owner, 1)?;
        self.pool.record_hold(owner, 2)?;
        self.pivot.begin_enter_component(
            &mut self.pool,
            owner,
            stack,
            boundary.continuation,
            boundary.core_root,
            0,
            false,
            boundary.component_margin,
        )?;
        Ok(Activation {
            stack,
            boundary,
            pin,
            records: [Some(word), Some(!word)],
        })
    }

    fn retire(
        &mut self,
        owner: InstanceKey,
        activation: Activation,
        sample: &mut Observation,
    ) -> Result<(), Fault> {
        let Activation {
            stack,
            pin,
            mut records,
            ..
        } = activation;
        if self.pool.verify_resumable(stack) != Err(ComponentError::RetiredStackCannotReturn)
            || self.pool.try_reuse_slot(stack.slot(), owner)
                != Err(ComponentError::StackStillReferenced { ref_count: 2 })
            || self.pool.drain_retired_holds(owner, |_| {})
                != Err(ComponentError::StackStillReferenced { ref_count: 2 })
        {
            return Err(Fault::Release);
        }
        self.pool.release_ref(pin).map_err(|_| Fault::Release)?;
        let drained = self.pool.drain_retired_holds(owner, |hold| {
            let record = match hold {
                1 => &mut records[0],
                2 => &mut records[1],
                _ => return,
            };
            if record.take().is_some() {
                sample.releases += 1;
            }
        })?;
        if drained != 2 || records != [None, None] || self.pool.live_holds(owner) != 0 {
            return Err(Fault::Release);
        }
        self.pool
            .reclaim(stack, |handle| self.machine.scrub(handle))?;
        sample.scrubs += 1;
        Ok(())
    }

    fn nested(&mut self, word: u64, sample: &mut Observation) -> Result<(), Fault> {
        let owner = InstanceKey {
            id: 2,
            generation: sample.generation,
        };
        let activation = self.enter(owner, !word)?;
        let stack = activation.stack;
        let observed = self.machine.cross(
            stack,
            Transfer::Enter {
                cut: Cut::Foreign,
                word: !word,
            },
        )?;
        self.pivot.finish_enter_component(&self.pool)?;
        sample.deferred = self.stop(stack, owner, activation.boundary, Cut::Foreign, observed)?;
        self.retire(owner, activation, sample)?;
        if self.pivot.depth() != 1 || self.pivot.phase() != TransitionPhase::InCoreCall {
            return Err(Fault::Return);
        }
        Ok(())
    }

    fn run(&mut self, generation: u64, word: u64, cut: Cut) -> Result<Observation, Fault> {
        let owner = InstanceKey { id: 1, generation };
        let activation = self.enter(owner, word)?;
        let stack = activation.stack;
        let boundary = activation.boundary;
        let mut sample = Observation {
            cut,
            generation: stack.generation(),
            callbacks: 0,
            resumes: 0,
            deferred: false,
            releases: 0,
            scrubs: 0,
            result: 0,
        };
        if stack.generation() != generation {
            return Err(Fault::Context);
        }
        let outer = if cut == Cut::Foreign { Cut::Clean } else { cut };
        let mut observed = self
            .machine
            .cross(stack, Transfer::Enter { cut: outer, word })?;
        // The no-spill stub publishes transitions while the core stack is
        // inaccessible. Commit only the phases reached by this physical leg.
        if outer != Cut::Entry {
            self.pivot.finish_enter_component(&self.pool)?;
        }
        if matches!(outer, Cut::Pivot | Cut::Core | Cut::Return | Cut::Clean) {
            self.pivot
                .begin_pivot_to_core(&self.pool, boundary.core_margin)?;
        }
        if matches!(outer, Cut::Core | Cut::Return | Cut::Clean) {
            self.pivot.enter_core_body(&self.pool)?;
            let Crossing::Callback(argument) = observed else {
                return Err(Fault::Callback);
            };
            if argument != word.rotate_left(7) {
                return Err(Fault::Callback);
            }
            sample.callbacks += 1;
            if cut == Cut::Foreign {
                self.nested(word, &mut sample)?;
            }
            if outer == Cut::Core {
                observed = self.machine.cross(stack, Transfer::InterruptCore)?;
            } else {
                if self.pivot.finish_core_call(&mut self.pool)?.is_some() {
                    return Err(Fault::Stop);
                }
                self.pool.verify_resumable(stack)?;
                observed = self.machine.cross(
                    stack,
                    Transfer::Resume {
                        interrupt: outer == Cut::Return,
                        reply: !argument,
                    },
                )?;
            }
        }
        if outer == Cut::Clean {
            let Crossing::Complete(value) = observed else {
                return Err(Fault::Return);
            };
            let rotated = word.rotate_left(7);
            if value != (word.wrapping_add(!rotated) ^ rotated) {
                return Err(Fault::Return);
            }
            self.pivot.resume_component(&self.pool)?;
            sample.resumes += 1;
            sample.result = value;
            let frame = self.pivot.exit_component_clean(&mut self.pool)?;
            if frame.stack != stack
                || frame.owner != owner
                || frame.core_continuation != boundary.continuation
                || frame.saved_root != boundary.core_root
            {
                return Err(Fault::Return);
            }
            self.pool.mark_retired(stack)?;
        } else {
            sample.deferred = self.stop(stack, owner, boundary, outer, observed)?;
        }
        self.retire(owner, activation, &mut sample)?;
        if self.pool.active_count() != 0
            || self.pivot.depth() != 0
            || self.pivot.core_depth() != 0
            || self.pivot.phase() != TransitionPhase::CoreIdle
        {
            return Err(Fault::Release);
        }
        Ok(sample)
    }
}

/// Exercise a fixed component before secondary startup. A failure is fatal to
/// this boot. The owner must never resume or reassign a failed machine.
pub fn exercise(
    machine: &mut impl Machine,
    attempt: &str,
    mut emit: impl FnMut(Observation),
) -> Result<(), Failure> {
    let mut caller = Caller {
        machine,
        pool: ComponentStackPool::new(),
        pivot: ComponentPivot::new(),
    };
    let nonce = attempt
        .bytes()
        .fold(1_u64, |word, byte| word.rotate_left(5) ^ u64::from(byte));
    for (step, cut) in Cut::ALL.into_iter().enumerate() {
        let generation = step as u64 + 1;
        let sample = caller
            .run(generation, nonce ^ generation, cut)
            .map_err(|fault| Failure { step, fault })?;
        emit(sample);
    }
    Ok(())
}
