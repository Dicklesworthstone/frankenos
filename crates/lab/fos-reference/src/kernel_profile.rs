//! Executable kernel-profile specification for the eight §7.11 divergences from asupersync
//! (`registries/divergences.toml`, `LAB.11`, `DEC-03`).
//!
//! Uses only `std` collections and integers inside `fos-reference`, never importing any
//! Nucleus crate or production helper (plan §29.3, Independence of the model).

use std::collections::{BTreeMap, BTreeSet};

use crate::{Budget, Model, Op, Phase, ROOT, Refusal, Region, Reply, State, Ticket};

/// Upper bound on synchronous kernel finalizer work per registered action (`DIV-ASY-08`).
pub const MAX_SYNC_FINALIZER_UNITS: u64 = 16;

/// Default capacity of the per-CPU deferred-event queue fed by `IrqCx` (`DIV-ASY-07`).
pub const DEFAULT_IRQ_QUEUE_CAPACITY: usize = 16;

/// Region terminal/active outcome (`DIV-ASY-02`).
///
/// Unlike asupersync's `catch_unwind` per task, a user thread's fatal fault yields
/// `Outcome::Panicked` for its region; kernel panics are contained only at a component
/// boundary (never inside arbitrary core kernel state).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Cancelled,
    Panicked,
}

/// Disposition of a kernel panic at a given core-depth and optional component boundary (`DIV-ASY-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainmentResult {
    /// Panic occurred at `core_depth == 0` inside a confined component; only its region fails.
    ComponentContained { region: Region, component_id: u64 },
    /// Panic occurred outside any component boundary or at non-zero core depth; core cannot unwind.
    CoreFaultCrashpack { core_depth: usize },
}

/// Audit record emitted when a region with expired cleanup is forcibly finalized at a trap
/// boundary (`DIV-ASY-01`, §7.12, `NUC.20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForcedFinalizeRecord {
    pub region: Region,
    pub leaked_permits: usize,
    pub detached_guests: usize,
    pub at_tick: u64,
}

/// Active cross-region priority donation handle (`DIV-ASY-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PriorityDonation {
    caller: Region,
    server: Region,
    active: bool,
}

/// Per-region scheduler timeslice accounting alongside the resource dimension vector (`DIV-ASY-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeslice {
    pub quantum: u64,
    pub remaining: u64,
    pub preemptions: u64,
}

/// Result of advancing a region by one metered CPU execution step (`DIV-ASY-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimesliceStep {
    /// Execution stayed within the current quantum.
    Continued { remaining: u64 },
    /// Quantum reached zero: the kernel preempts the thread and renews the quantum.
    Preempted { preemptions: u64, renewed: u64 },
}

/// Coarse effect mask carried by a kernel `Cx` (`DIV-ASY-06`, §7.11).
///
/// Replaces asupersync's five-boolean capability row when paired with per-object handles.
/// Derivation intersects masks monotonically so a derived `Cx` can never gain effect bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectMask(u8);

impl EffectMask {
    pub const NONE: Self = Self(0);
    pub const OBJECT_READ: Self = Self(1 << 0);
    pub const OBJECT_WRITE: Self = Self(1 << 1);
    pub const HANDLE_DERIVE: Self = Self(1 << 2);
    pub const HANDLE_TRANSFER: Self = Self(1 << 3);
    pub const OBJECT_REVOKE: Self = Self(1 << 4);
    pub const OBJECT_REHOME: Self = Self(1 << 5);
    pub const MEMORY_ALLOC: Self = Self(1 << 6);
    pub const IPC_SEND: Self = Self(1 << 7);
    pub const ALL: Self = Self(u8::MAX);

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn with(self, extra: Self) -> Self {
        Self(self.0 | extra.0)
    }

    pub const fn intersect(self, mask: Self) -> Self {
        Self(self.0 & mask.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }
}

/// Kernel execution context carrying a coarse effect mask (`DIV-ASY-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cx {
    region: Region,
    effects: EffectMask,
}

impl Cx {
    pub const fn new(region: Region, effects: EffectMask) -> Self {
        Self { region, effects }
    }

    pub const fn region(self) -> Region {
        self.region
    }

    pub const fn effects(self) -> EffectMask {
        self.effects
    }

    /// Monotonically attenuate this `Cx`'s coarse effect mask; bits can never be added.
    pub const fn derive(self, requested: EffectMask) -> Self {
        Self {
            region: self.region,
            effects: self.effects.intersect(requested),
        }
    }
}

/// Interrupt-handler context (`DIV-ASY-07`, §7.11, `FRM.06`).
///
/// Interrupts cannot join a region, own no obligations, and may only enqueue onto the
/// bounded deferred-event queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqCx {
    irq_line: u16,
}

impl IrqCx {
    pub const fn new(irq_line: u16) -> Self {
        Self { irq_line }
    }

    pub const fn irq_line(self) -> u16 {
        self.irq_line
    }
}

/// Event enqueued by an interrupt handler running under `IrqCx` (`DIV-ASY-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqEvent {
    pub irq_line: u16,
    pub payload: u64,
}

/// Bounded synchronous kernel finalizer registered against a region (`DIV-ASY-08`, §7.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelFinalizer {
    pub id: u64,
    pub region: Region,
    pub units: u64,
    pub completed: bool,
}

/// Complete §7.11 kernel-profile executable reference world wrapping [`Model`].
#[derive(Clone, Debug)]
pub struct KernelProfile {
    model: Model,
    outcomes: BTreeMap<Region, Outcome>,
    components: BTreeMap<u64, Region>,
    core_depth: usize,
    core_faulted: bool,
    donations: Vec<PriorityDonation>,
    timeslices: BTreeMap<Region, Timeslice>,
    irq_queue_capacity: usize,
    irq_queue: Vec<IrqEvent>,
    finalizers: Vec<KernelFinalizer>,
    forced_finalizations: Vec<ForcedFinalizeRecord>,
}

impl KernelProfile {
    pub fn new(grant: u64) -> Self {
        Self::from_model(Model::new(grant))
    }

    pub fn with_budget(grant: Budget) -> Result<Self, Refusal> {
        Ok(Self::from_model(Model::with_budget(grant)?))
    }

    pub fn with_funded_close(grant: Budget) -> Result<Self, Refusal> {
        Ok(Self::from_model(Model::with_funded_close(grant)?))
    }

    fn from_model(model: Model) -> Self {
        let mut outcomes = BTreeMap::new();
        let root_outcome = if model.state().accounts[ROOT].phase == Phase::Open {
            Outcome::Ok
        } else {
            Outcome::Cancelled
        };
        outcomes.insert(ROOT, root_outcome);
        Self {
            model,
            outcomes,
            components: BTreeMap::new(),
            core_depth: 0,
            core_faulted: false,
            donations: Vec::new(),
            timeslices: BTreeMap::new(),
            irq_queue_capacity: DEFAULT_IRQ_QUEUE_CAPACITY,
            irq_queue: Vec::new(),
            finalizers: Vec::new(),
            forced_finalizations: Vec::new(),
        }
    }

    pub fn with_irq_queue_capacity(mut self, capacity: usize) -> Self {
        self.irq_queue_capacity = capacity;
        self
    }

    pub fn state(&self) -> &State {
        self.model.state()
    }

    pub fn core_faulted(&self) -> bool {
        self.core_faulted
    }

    pub fn core_depth(&self) -> usize {
        self.core_depth
    }

    pub fn forced_finalizations(&self) -> &[ForcedFinalizeRecord] {
        &self.forced_finalizations
    }

    pub fn finalizers(&self) -> &[KernelFinalizer] {
        &self.finalizers
    }

    pub fn timeslice(&self, region: Region) -> Option<Timeslice> {
        self.timeslices.get(&region).copied()
    }

    pub fn irq_queue_len(&self) -> usize {
        self.irq_queue.len()
    }

    fn require_core_healthy(&self) -> Result<(), Refusal> {
        if self.core_faulted {
            return Err(Refusal::Denied);
        }
        Ok(())
    }

    fn sync_outcomes(&mut self) {
        for (region, account) in self.model.state().accounts.iter().enumerate() {
            let entry = self.outcomes.entry(region).or_insert(Outcome::Ok);
            if account.phase != Phase::Open && *entry == Outcome::Ok {
                *entry = Outcome::Cancelled;
            }
        }
    }

    /// Execute one core [`Op`] on the embedded [`Model`], refusing if core kernel state has
    /// already entered a crashpack fault or if `Close` is attempted with uncompleted synchronous
    /// kernel finalizers (`DIV-ASY-08`).
    pub fn step(&mut self, op: Op) -> Result<Reply, Refusal> {
        self.require_core_healthy()?;
        if let Op::Finalize(region) = op
            && self
                .model
                .state()
                .accounts
                .get(region)
                .is_some_and(|a| a.phase == Phase::Draining && a.cleanup != crate::Cleanup::Expired)
            && self
                .donations
                .iter()
                .any(|d| d.active && (d.server == region || d.caller == region))
        {
            return Err(Refusal::Busy);
        }
        if let Op::Close(region) = op
            && self
                .model
                .state()
                .accounts
                .get(region)
                .is_some_and(|a| a.phase == Phase::Finalizing && a.parent.is_some())
            && self
                .finalizers
                .iter()
                .any(|f| f.region == region && !f.completed)
        {
            return Err(Refusal::Busy);
        }
        let reply = self.model.step(op)?;
        self.sync_outcomes();
        Ok(reply)
    }

    // -------------------------------------------------------------------------
    // DIV-ASY-01: Forced finalization at trap boundaries (NUC.20)
    // -------------------------------------------------------------------------

    /// Forcibly finalize a region at a trap boundary once its cleanup allowance or cutoff has
    /// expired (`Cleanup::Expired`). Runs pending synchronous kernel finalizers, detaches any
    /// remaining inbound guests (leaving their home threads alive), leaks unsettled user permits,
    /// closes the region with exact K6 budget conservation, and records the event.
    pub fn force_finalize_at_trap(
        &mut self,
        region: Region,
    ) -> Result<ForcedFinalizeRecord, Refusal> {
        self.require_core_healthy()?;
        let (leaked_permits, detached_guests) = self.model.force_finalize_expired(region)?;
        for d in &mut self.donations {
            if d.server == region || d.caller == region {
                d.active = false;
            }
        }
        for f in &mut self.finalizers {
            if f.region == region {
                f.completed = true;
            }
        }
        self.sync_outcomes();
        let record = ForcedFinalizeRecord {
            region,
            leaked_permits,
            detached_guests,
            at_tick: self.model.state().now,
        };
        self.forced_finalizations.push(record);
        Ok(record)
    }

    // -------------------------------------------------------------------------
    // DIV-ASY-02: User fault -> Panicked; kernel panic containment at component boundary (NUC.16)
    // -------------------------------------------------------------------------

    pub fn outcome(&self, region: Region) -> Result<Outcome, Refusal> {
        if region >= self.model.state().accounts.len() {
            return Err(Refusal::NoRegion);
        }
        Ok(*self.outcomes.get(&region).unwrap_or(&Outcome::Ok))
    }

    pub fn register_component(&mut self, component_id: u64, region: Region) -> Result<(), Refusal> {
        self.require_core_healthy()?;
        if region == ROOT {
            return Err(Refusal::Denied);
        }
        let account = self
            .model
            .state()
            .accounts
            .get(region)
            .ok_or(Refusal::NoRegion)?;
        if account.phase != Phase::Open {
            return Err(Refusal::Closing);
        }
        if self.components.contains_key(&component_id) {
            return Err(Refusal::Denied);
        }
        self.components.insert(component_id, region);
        Ok(())
    }

    /// Record a fatal user-mode fault in `region`: sets its outcome to `Outcome::Panicked`
    /// and cancels its subtree without disturbing sibling regions.
    pub fn fault_user_thread(&mut self, region: Region) -> Result<Outcome, Refusal> {
        self.require_core_healthy()?;
        self.model.cancel_for_fault(region)?;
        self.outcomes.insert(region, Outcome::Panicked);
        self.sync_outcomes();
        Ok(Outcome::Panicked)
    }

    pub fn enter_core_section(&mut self) -> Result<usize, Refusal> {
        self.require_core_healthy()?;
        self.core_depth = self.core_depth.checked_add(1).ok_or(Refusal::Exhausted)?;
        Ok(self.core_depth)
    }

    pub fn leave_core_section(&mut self) -> Result<usize, Refusal> {
        self.require_core_healthy()?;
        self.core_depth = self.core_depth.checked_sub(1).ok_or(Refusal::WrongPhase)?;
        Ok(self.core_depth)
    }

    /// Model a kernel panic:
    /// - At `core_depth == 0` inside a registered confined component, contains the panic at the
    ///   component boundary (`Outcome::Panicked` + subtree cancel) while core stays healthy.
    /// - At `core_depth > 0` or outside any component (`None`), kernel cannot unwind arbitrary
    ///   core state -> latches `core_faulted = true` and emits `CoreFaultCrashpack`.
    pub fn kernel_panic_at(
        &mut self,
        component_id: Option<u64>,
    ) -> Result<ContainmentResult, Refusal> {
        self.require_core_healthy()?;
        if self.core_depth > 0 {
            self.core_faulted = true;
            return Ok(ContainmentResult::CoreFaultCrashpack {
                core_depth: self.core_depth,
            });
        }
        let Some(cid) = component_id else {
            self.core_faulted = true;
            return Ok(ContainmentResult::CoreFaultCrashpack { core_depth: 0 });
        };
        let &region = self.components.get(&cid).ok_or(Refusal::NoRegion)?;
        self.model.cancel_for_fault(region)?;
        self.outcomes.insert(region, Outcome::Panicked);
        self.sync_outcomes();
        Ok(ContainmentResult::ComponentContained {
            region,
            component_id: cid,
        })
    }

    // -------------------------------------------------------------------------
    // DIV-ASY-03: Priority donation across a call takes maximum priority (NUC.03/07)
    // -------------------------------------------------------------------------

    fn reaches_via_donations(&self, from: Region, target: Region) -> bool {
        let mut stack = vec![from];
        let mut visited = BTreeSet::new();
        while let Some(node) = stack.pop() {
            if node == target {
                return true;
            }
            if !visited.insert(node) {
                continue;
            }
            for d in &self.donations {
                if d.active && d.caller == node {
                    stack.push(d.server);
                }
            }
        }
        false
    }

    /// Effective priority of `region`, taking the **maximum** of its own `priority_ceiling`
    /// and all currently active direct and transitive caller priority donations.
    pub fn effective_priority(&self, region: Region) -> Result<u8, Refusal> {
        let accounts = &self.model.state().accounts;
        if region >= accounts.len() {
            return Err(Refusal::NoRegion);
        }
        let mut best = 0u8;
        let mut stack = vec![region];
        let mut visited = BTreeSet::new();
        while let Some(node) = stack.pop() {
            if !visited.insert(node) {
                continue;
            }
            if let Some(acc) = accounts.get(node) {
                best = best.max(acc.grant.priority_ceiling);
            }
            for d in &self.donations {
                if d.active && d.server == node {
                    stack.push(d.caller);
                }
            }
        }
        Ok(best)
    }

    /// Donate `caller`'s effective priority to `server` across an IPC call so the server
    /// never runs below its caller (`DIV-ASY-03`).
    pub fn donate_priority(
        &mut self,
        caller: Region,
        server: Region,
    ) -> Result<(CallId, u8), Refusal> {
        self.require_core_healthy()?;
        if caller == server {
            return Err(Refusal::Denied);
        }
        let caller_acc = self
            .model
            .state()
            .accounts
            .get(caller)
            .ok_or(Refusal::NoRegion)?;
        let server_acc = self
            .model
            .state()
            .accounts
            .get(server)
            .ok_or(Refusal::NoRegion)?;
        if caller_acc.phase != Phase::Open || server_acc.phase != Phase::Open {
            return Err(Refusal::Closing);
        }
        if self.reaches_via_donations(server, caller) {
            return Err(Refusal::Denied);
        }
        let call = CallId(self.donations.len());
        self.donations.push(PriorityDonation {
            caller,
            server,
            active: true,
        });
        let effective = self.effective_priority(server)?;
        Ok((call, effective))
    }

    /// End an active priority donation once the call returns, restoring the server's effective
    /// priority to the max of any remaining callers or its own ceiling.
    pub fn end_priority_donation(&mut self, call: CallId) -> Result<u8, Refusal> {
        self.require_core_healthy()?;
        let entry = self.donations.get_mut(call.0).ok_or(Refusal::Stale)?;
        if !entry.active {
            return Err(Refusal::Stale);
        }
        entry.active = false;
        let server = entry.server;
        self.effective_priority(server)
    }

    // -------------------------------------------------------------------------
    // DIV-ASY-05: Timeslice preemption alongside resource vector (NUC.02/03)
    // -------------------------------------------------------------------------

    pub fn configure_timeslice(&mut self, region: Region, quantum: u64) -> Result<(), Refusal> {
        self.require_core_healthy()?;
        if quantum == 0 {
            return Err(Refusal::Denied);
        }
        let acc = self
            .model
            .state()
            .accounts
            .get(region)
            .ok_or(Refusal::NoRegion)?;
        if acc.phase != Phase::Open {
            return Err(Refusal::Closing);
        }
        self.timeslices.insert(
            region,
            Timeslice {
                quantum,
                remaining: quantum,
                preemptions: 0,
            },
        );
        Ok(())
    }

    /// Execute `cpu_units` of work within `region`'s configured timeslice, debiting real CPU
    /// from the region's resource vector first and preempting/renewing when `remaining` hits 0.
    pub fn run_timeslice(
        &mut self,
        region: Region,
        cpu_units: u64,
    ) -> Result<TimesliceStep, Refusal> {
        self.require_core_healthy()?;
        let Some(&slice) = self.timeslices.get(&region) else {
            return Err(Refusal::NoRegion);
        };
        let acc = self
            .model
            .state()
            .accounts
            .get(region)
            .ok_or(Refusal::NoRegion)?;
        if acc.phase != Phase::Open {
            return Err(Refusal::Closing);
        }
        if cpu_units == 0 {
            return Err(Refusal::Denied);
        }
        if cpu_units > slice.remaining {
            return Err(Refusal::Exhausted);
        }
        // Charge the region's real CPU dimension first; refusal leaves timeslice untouched.
        self.step(Op::SpendCpu(region, cpu_units))?;
        let slot = self
            .timeslices
            .get_mut(&region)
            .expect("timeslice verified present");
        slot.remaining -= cpu_units;
        if slot.remaining == 0 {
            slot.preemptions += 1;
            slot.remaining = slot.quantum;
            Ok(TimesliceStep::Preempted {
                preemptions: slot.preemptions,
                renewed: slot.quantum,
            })
        } else {
            Ok(TimesliceStep::Continued {
                remaining: slot.remaining,
            })
        }
    }

    // -------------------------------------------------------------------------
    // DIV-ASY-06: Coarse effect mask in Cx + per-object handles (NUC.01/13)
    // -------------------------------------------------------------------------

    /// Authorize an object/handle operation against BOTH the caller's coarse [`Cx`] effect mask
    /// and the target handle's per-object [`crate::Rights`]. Refuses without mutation if either
    /// layer denies authority.
    pub fn authorize_handle_op(&mut self, cx: &Cx, op: Op) -> Result<Reply, Refusal> {
        self.require_core_healthy()?;
        let (required_effect, handle) = match op {
            Op::Create(home, _) => {
                if !cx.effects.contains(EffectMask::MEMORY_ALLOC) || cx.region != home {
                    return Err(Refusal::Denied);
                }
                return self.step(op);
            }
            Op::Read(h) => (EffectMask::OBJECT_READ, h),
            Op::Write(h, _) => (EffectMask::OBJECT_WRITE, h),
            Op::Duplicate(h, _) => (EffectMask::HANDLE_DERIVE, h),
            Op::Transfer(h, _) => (EffectMask::HANDLE_TRANSFER, h),
            Op::Revoke(h) => (EffectMask::OBJECT_REVOKE, h),
            Op::Rehome(h) => (EffectMask::OBJECT_REHOME, h),
            _ => return Err(Refusal::Denied),
        };
        if !cx.effects.contains(required_effect) {
            return Err(Refusal::Denied);
        }
        let entry = self.model.lookup_entry(handle)?;
        if entry.owner != cx.region {
            return Err(Refusal::Denied);
        }
        self.step(op)
    }

    // -------------------------------------------------------------------------
    // DIV-ASY-07: IrqCx owns no obligations and may only enqueue (FRM.06)
    // -------------------------------------------------------------------------

    /// Interrupt handlers cannot join a region (`DIV-ASY-07`): always refuses without mutation.
    pub fn irq_join_region(&mut self, _irq: IrqCx, _region: Region) -> Result<(), Refusal> {
        Err(Refusal::Denied)
    }

    /// Interrupt handlers own no obligations (`DIV-ASY-07`): always refuses without mutation.
    pub fn irq_reserve_obligation(
        &mut self,
        _irq: IrqCx,
        _region: Region,
        _amount: u64,
    ) -> Result<Ticket, Refusal> {
        Err(Refusal::Denied)
    }

    /// Enqueue a deferred event from an interrupt handler onto the bounded queue (`DIV-ASY-07`).
    pub fn irq_enqueue(&mut self, irq: IrqCx, payload: u64) -> Result<usize, Refusal> {
        self.require_core_healthy()?;
        if self.irq_queue.len() >= self.irq_queue_capacity {
            return Err(Refusal::Exhausted);
        }
        self.irq_queue.push(IrqEvent {
            irq_line: irq.irq_line,
            payload,
        });
        Ok(self.irq_queue.len())
    }

    /// Drain queued deferred interrupt events in FIFO order for thread-context handling.
    pub fn drain_irq_events(&mut self) -> Vec<IrqEvent> {
        std::mem::take(&mut self.irq_queue)
    }

    // -------------------------------------------------------------------------
    // DIV-ASY-08: Bounded synchronous kernel finalizers; user cleanup during Draining (NUC.02)
    // -------------------------------------------------------------------------

    /// Register a bounded synchronous kernel finalizer for `region` (pre-reserving its protected
    /// CPU teardown units in the funded profile). Refuses `units == 0` or `units > MAX_SYNC_FINALIZER_UNITS`.
    pub fn register_kernel_finalizer(
        &mut self,
        region: Region,
        units: u64,
    ) -> Result<u64, Refusal> {
        self.require_core_healthy()?;
        if units == 0 || units > MAX_SYNC_FINALIZER_UNITS {
            return Err(Refusal::Denied);
        }
        self.model.reserve_finalizer_cpu(region, units)?;
        let id = self.finalizers.len() as u64;
        self.finalizers.push(KernelFinalizer {
            id,
            region,
            units,
            completed: false,
        });
        Ok(id)
    }

    /// Run all registered bounded synchronous kernel finalizers for `region`. Permitted ONLY
    /// during `Phase::Finalizing` (never during `Draining`, where user cleanup runs), ensuring
    /// finalization terminates synchronously without scheduling user code.
    pub fn run_sync_kernel_finalizers(&mut self, region: Region) -> Result<usize, Refusal> {
        self.require_core_healthy()?;
        let account = self
            .model
            .state()
            .accounts
            .get(region)
            .ok_or(Refusal::NoRegion)?;
        if account.phase != Phase::Finalizing {
            return Err(Refusal::WrongPhase);
        }
        let pending_indices: Vec<usize> = self
            .finalizers
            .iter()
            .enumerate()
            .filter(|(_, f)| f.region == region && !f.completed)
            .map(|(idx, _)| idx)
            .collect();
        let total_units = pending_indices
            .iter()
            .try_fold(0u64, |acc, &idx| {
                acc.checked_add(self.finalizers[idx].units)
            })
            .ok_or(Refusal::Exhausted)?;
        if total_units > 0 {
            self.model.charge_finalizer_cpu(region, total_units)?;
        }
        for idx in &pending_indices {
            self.finalizers[*idx].completed = true;
        }
        Ok(pending_indices.len())
    }
}
