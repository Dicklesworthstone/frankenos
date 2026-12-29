//! `FRM.07` secondary membership, `PerCpu<T>` / `PreemptGuard`, and typed `Ipi`
//! with probed watchdog delivery (`docs/spec/smp.md`, plan §§6.2, 6.7, 7.9):
//! - the generation-stamped report word through which a started processor joins;
//! - the start count (`SmpReport`);
//! - preemption-guarded per-CPU storage (`PerCpu<T, N>`, `PreemptState`, `PreemptGuard`);
//! - typed inter-processor messages (`IpiKind`, `IpiBus`) and probed non-maskable
//!   watchdog routes (`WatchdogProbe`, `WatchdogRoute`) where an ordinary Arm
//!   maskable SGI alone never earns a non-maskable guarantee.

use core::fmt;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicU32, Ordering};

/// Where a processor sits, as far as whoever places threads has to know. Two with
/// the same `cluster` are in one package (x86_64) or one cluster (aarch64), and two
/// with the same `node` in one NUMA node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuPlace {
    pub cluster: u32,
    pub node: u32,
}

/// A secondary's report word: the start's generation in bits 63:48, the
/// state in bits 33:32 and, once reported, the processor's 32-bit ID in bits
/// 31:0. Zero is idle. The boot processor opens the word before waking the
/// processor; the secondary swaps open for reported, and on timeout the boot
/// processor swaps open for closed. Whichever swap lands first decides, once:
/// a secondary that finds the word closed, idle or of another generation
/// parks without joining.
pub mod slot {
    const OPEN: u64 = 1 << 32;
    const REPORTED: u64 = 2 << 32;
    const CLOSED: u64 = 3 << 32;

    const fn of(generation: u16, state: u64) -> u64 {
        ((generation as u64) << 48) | state
    }

    pub const fn open(generation: u16) -> u64 {
        of(generation, OPEN)
    }

    pub const fn reported(generation: u16, id: u32) -> u64 {
        of(generation, REPORTED) | id as u64
    }

    pub const fn closed(generation: u16) -> u64 {
        of(generation, CLOSED)
    }

    /// The ID `word` reports for `generation`, if it reports for it.
    pub const fn id(word: u64, generation: u16) -> Option<u32> {
        if word & !0xFFFF_FFFF == of(generation, REPORTED) {
            Some(word as u32)
        } else {
            None
        }
    }

    /// A slot's outcome once its wait has ended: the report seen in the
    /// wait or, without one, the report that beat the closing swap.
    pub fn settle(
        answer: Option<u32>,
        close: impl FnOnce() -> Result<u64, u64>,
        generation: u16,
    ) -> Option<u32> {
        answer.or_else(|| match close() {
            Ok(_) => None,
            Err(word) => id(word, generation),
        })
    }
}

/// How long the boot processor waits, in ticks of its clock. A wait that takes
/// longer than `window` uses up the `reserve`, which all waits share: a crowded
/// host can leave a virtual processor standing for seconds after its wake-up,
/// and a start in which nobody answers has to end too (`fos-gmu0o.3.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wait {
    pub window: u64,
    pub reserve: u64,
}

impl Wait {
    /// For the reports of one start, on a clock with `second` ticks a second.
    pub const fn reports(second: u64) -> Self {
        Self {
            window: second / 2,
            reserve: second.saturating_mul(10),
        }
    }

    /// Whether a wait ends after `ticks`.
    pub const fn is_over(&self, ticks: u64) -> bool {
        ticks >= self.window.saturating_add(self.reserve)
    }

    /// A wait has taken `ticks`.
    pub const fn took(&mut self, ticks: u64) {
        let beyond = ticks.saturating_sub(self.window);
        self.reserve = self.reserve.saturating_sub(beyond);
    }
}

/// How the start went.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmpReport {
    /// Processors listed as enabled, the boot processor included.
    pub listed: usize,
    pub started: usize,
    pub missing: usize,
    pub first_missing: Option<u32>,
    pub mismatched: usize,
    pub first_mismatched: Option<u32>,
}

impl SmpReport {
    pub const fn new(listed: usize) -> Self {
        Self {
            listed,
            started: 0,
            missing: 0,
            first_missing: None,
            mismatched: 0,
            first_mismatched: None,
        }
    }

    /// Count the processor with ID `id` by the ID its slot settled on.
    pub fn count(&mut self, id: u32, answer: Option<u32>) {
        match answer {
            Some(found) if found == id => self.started += 1,
            Some(_) => {
                self.mismatched += 1;
                self.first_mismatched.get_or_insert(id);
            }
            None => {
                self.missing += 1;
                self.first_missing.get_or_insert(id);
            }
        }
    }

    /// Whether every listed processor joined as itself.
    pub const fn complete(&self) -> bool {
        self.listed > 0
            && matches!(self.started.checked_add(1), Some(online) if online == self.listed)
            && self.missing == 0
            && self.mismatched == 0
    }

    /// `listed=N started=K online=K+1`, then the missing and mismatched
    /// counts and first IDs when there are any.
    pub fn write_counts(&self, out: &mut impl fmt::Write) -> fmt::Result {
        write!(
            out,
            "listed={} started={} online={}",
            self.listed,
            self.started,
            self.started + 1
        )?;
        if let Some(id) = self.first_missing {
            write!(out, " missing={} first_missing={id}", self.missing)?;
        }
        if let Some(id) = self.first_mismatched {
            write!(out, " mismatched={} first_mismatched={id}", self.mismatched)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// `PerCpu<T>`, `PreemptGuard`, and typed `Ipi` with probed watchdog route
// (`FRM.07`, plan §§6.2, 6.7, 7.9, `#![forbid(unsafe_code)]`, `#![no_std]`)
// ---------------------------------------------------------------------------

/// Default logical processor capacity for static per-CPU arrays (`docs/spec/smp.md`).
pub const MAX_LOGICAL_CPUS: usize = 128;
/// Bounded per-CPU maskable IPI queue depth (fail closed on overflow).
pub const MAX_IPI_QUEUE: usize = 16;

/// Typed refusals from [`PerCpu`], [`PreemptGuard`], [`WatchdogProbe`], and [`IpiBus`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmpError {
    EmptyTopology,
    InvalidCpu { cpu: usize, limit: usize },
    CpuOffline(usize),
    MigratableContext,
    PreemptDepthOverflow,
    WatchdogNotNonMaskable,
    WatchdogUnsupported,
    WatchdogOnMaskableLane,
    IpiQueueFull(usize),
}

/// Per-CPU preemption depth counter owned by one logical CPU.
#[derive(Debug)]
pub struct PreemptState {
    cpu_id: usize,
    depth: AtomicU32,
}

impl PreemptState {
    pub const fn new(cpu_id: usize) -> Self {
        Self {
            cpu_id,
            depth: AtomicU32::new(0),
        }
    }

    #[inline]
    pub const fn cpu_id(&self) -> usize {
        self.cpu_id
    }

    #[inline]
    pub fn depth(&self) -> u32 {
        self.depth.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_preempt_disabled(&self) -> bool {
        self.depth() > 0
    }

    /// Disable preemption on this CPU and return a `!Send` [`PreemptGuard`].
    /// Fails closed on depth overflow without mutating the counter.
    pub fn disable(&self) -> Result<PreemptGuard<'_>, SmpError> {
        self.depth
            .try_update(Ordering::AcqRel, Ordering::Acquire, |d| d.checked_add(1))
            .map_err(|_| SmpError::PreemptDepthOverflow)?;
        Ok(PreemptGuard {
            state: self,
            _not_send: PhantomData,
        })
    }
}

/// Active preemption-disabled guard bound to one logical CPU.
///
/// Carries `PhantomData<*const ()>` so `PreemptGuard` is `!Send` and `!Sync`
/// without any `unsafe` code: a guard cannot be migrated to another CPU while
/// guarding per-CPU data (plan §6.2).
#[derive(Debug)]
pub struct PreemptGuard<'a> {
    state: &'a PreemptState,
    _not_send: PhantomData<*const ()>,
}

impl PreemptGuard<'_> {
    #[inline]
    pub const fn cpu_id(&self) -> usize {
        self.state.cpu_id()
    }

    #[inline]
    pub fn depth(&self) -> u32 {
        self.state.depth()
    }
}

impl Drop for PreemptGuard<'_> {
    fn drop(&mut self) {
        let _prev = self
            .state
            .depth
            .try_update(Ordering::AcqRel, Ordering::Acquire, |d| d.checked_sub(1))
            .expect("PreemptGuard drop always balances a prior increment");
    }
}

/// Per-CPU storage enforcing preemption-disabled access via [`PreemptGuard`].
#[derive(Debug)]
pub struct PerCpu<T, const N: usize = MAX_LOGICAL_CPUS> {
    slots: [T; N],
    cpu_count: usize,
}

impl<T, const N: usize> PerCpu<T, N> {
    /// Build a per-CPU table covering `cpu_count` logical CPUs (`1..=N`).
    pub fn try_new(cpu_count: usize, mut init: impl FnMut(usize) -> T) -> Result<Self, SmpError> {
        if cpu_count == 0 {
            return Err(SmpError::EmptyTopology);
        }
        if cpu_count > N {
            return Err(SmpError::InvalidCpu {
                cpu: cpu_count,
                limit: N,
            });
        }
        let slots = core::array::from_fn(&mut init);
        Ok(Self { slots, cpu_count })
    }

    /// Construct in `const` context (for static BSS storage of atomic per-CPU cells).
    /// Caps `cpu_count` at `N` so accessors can never index out of bounds.
    pub const fn from_array(slots: [T; N], cpu_count: usize) -> Self {
        let bounded = if cpu_count <= N { cpu_count } else { N };
        Self {
            slots,
            cpu_count: bounded,
        }
    }

    #[inline]
    pub const fn cpu_count(&self) -> usize {
        self.cpu_count
    }

    /// Access this CPU's slot while holding a `!Send` [`PreemptGuard`].
    pub fn get(&self, guard: &PreemptGuard<'_>) -> Result<&T, SmpError> {
        let cpu = guard.cpu_id();
        if !guard.state.is_preempt_disabled() {
            return Err(SmpError::MigratableContext);
        }
        if cpu >= self.cpu_count {
            return Err(SmpError::InvalidCpu {
                cpu,
                limit: self.cpu_count,
            });
        }
        self.slots.get(cpu).ok_or(SmpError::InvalidCpu {
            cpu,
            limit: self.cpu_count,
        })
    }

    /// Mutable access to this CPU's slot while holding a [`PreemptGuard`].
    pub fn get_mut(&mut self, guard: &PreemptGuard<'_>) -> Result<&mut T, SmpError> {
        let cpu = guard.cpu_id();
        if !guard.state.is_preempt_disabled() {
            return Err(SmpError::MigratableContext);
        }
        let limit = self.cpu_count;
        if cpu >= limit {
            return Err(SmpError::InvalidCpu { cpu, limit });
        }
        self.slots.get_mut(cpu).ok_or(SmpError::InvalidCpu { cpu, limit })
    }

    /// Runtime-checked per-CPU access against [`PreemptState`]: fails closed with
    /// [`SmpError::MigratableContext`] if preemption is currently enabled.
    pub fn get_checked(&self, state: &PreemptState) -> Result<&T, SmpError> {
        if !state.is_preempt_disabled() {
            return Err(SmpError::MigratableContext);
        }
        let cpu = state.cpu_id();
        if cpu >= self.cpu_count {
            return Err(SmpError::InvalidCpu {
                cpu,
                limit: self.cpu_count,
            });
        }
        self.slots.get(cpu).ok_or(SmpError::InvalidCpu {
            cpu,
            limit: self.cpu_count,
        })
    }

    /// Quiescent read-only inspection of any configured CPU slot (e.g. audit/census).
    pub fn inspect_slot(&self, cpu: usize) -> Result<&T, SmpError> {
        if cpu >= self.cpu_count {
            return Err(SmpError::InvalidCpu {
                cpu,
                limit: self.cpu_count,
            });
        }
        self.slots.get(cpu).ok_or(SmpError::InvalidCpu {
            cpu,
            limit: self.cpu_count,
        })
    }
}

/// Typed inter-processor interrupt payload (plan §6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpiKind {
    Reschedule,
    TlbShootdown { generation: u64 },
    FunctionCall { tag: u64 },
    Halt,
    WatchdogNmi { epoch: u64 },
}

/// Hardware mechanism backing the watchdog delivery route (plan §§6.2, 7.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchdogRouteKind {
    /// x86_64 x2APIC NMI delivery mode (non-maskable under `CLI`).
    X86Nmi,
    /// Arm GICv3.3 FEAT_NMI / `GICR_INMIR0` non-maskable SGI.
    ArmGicv3NmiSgi { intid: u8 },
    /// Arm GICv3 Group-0 FIQ / priority-0 SGI verified distinct from `DAIF.I`.
    ArmGicv3Group0Sgi { intid: u8 },
    /// Ordinary maskable GIC SGI: earns NO non-maskable watchdog guarantee.
    MaskableSgiOnly { intid: u8 },
}

/// Result of probing the platform's interrupt controller for watchdog delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchdogRoute {
    kind: WatchdogRouteKind,
    non_maskable: bool,
}

impl WatchdogRoute {
    #[inline]
    pub const fn kind(&self) -> WatchdogRouteKind {
        self.kind
    }

    #[inline]
    pub const fn is_non_maskable(&self) -> bool {
        self.non_maskable
    }

    /// Require a verified non-maskable delivery path; a maskable SGI fails closed.
    pub const fn require_non_maskable(&self) -> Result<(), SmpError> {
        if self.non_maskable {
            Ok(())
        } else {
            Err(SmpError::WatchdogNotNonMaskable)
        }
    }
}

/// Pure hardware-probe classifier for watchdog delivery routes (plan §§6.2, 7.9).
pub struct WatchdogProbe;

impl WatchdogProbe {
    /// Classify x86_64 x2APIC NMI watchdog capability.
    pub const fn x86_nmi(
        x2apic_active: bool,
        nmi_delivery_supported: bool,
    ) -> Result<WatchdogRoute, SmpError> {
        if !x2apic_active || !nmi_delivery_supported {
            return Err(SmpError::WatchdogUnsupported);
        }
        Ok(WatchdogRoute {
            kind: WatchdogRouteKind::X86Nmi,
            non_maskable: true,
        })
    }

    /// Classify Arm GIC SGI watchdog capability from probed hardware registers.
    /// An ordinary maskable SGI returns `non_maskable = false` and never earns a
    /// non-maskable guarantee.
    pub const fn arm_gic(
        gic_version: u8,
        feat_nmi: bool,
        inmir_supported: bool,
        group0_distinct_from_irq: bool,
        sgi_intid: u8,
    ) -> Result<WatchdogRoute, SmpError> {
        if gic_version < 2 || gic_version > 4 || sgi_intid >= 16 {
            return Err(SmpError::WatchdogUnsupported);
        }
        if gic_version >= 3 && feat_nmi && inmir_supported {
            return Ok(WatchdogRoute {
                kind: WatchdogRouteKind::ArmGicv3NmiSgi { intid: sgi_intid },
                non_maskable: true,
            });
        }
        if gic_version >= 3 && group0_distinct_from_irq {
            return Ok(WatchdogRoute {
                kind: WatchdogRouteKind::ArmGicv3Group0Sgi { intid: sgi_intid },
                non_maskable: true,
            });
        }
        Ok(WatchdogRoute {
            kind: WatchdogRouteKind::MaskableSgiOnly { intid: sgi_intid },
            non_maskable: false,
        })
    }
}

/// One queued typed IPI message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpiEnvelope {
    pub from_cpu: usize,
    pub target_cpu: usize,
    pub kind: IpiKind,
}

#[derive(Clone, Copy, Debug)]
struct IpiMailbox {
    entries: [Option<IpiEnvelope>; MAX_IPI_QUEUE],
    head: usize,
    len: usize,
    watchdog_deliveries: u64,
    last_watchdog_epoch: Option<u64>,
}

impl IpiMailbox {
    const EMPTY: Self = Self {
        entries: [None; MAX_IPI_QUEUE],
        head: 0,
        len: 0,
        watchdog_deliveries: 0,
        last_watchdog_epoch: None,
    };

    fn push(&mut self, env: IpiEnvelope, target: usize) -> Result<(), SmpError> {
        if self.len >= MAX_IPI_QUEUE {
            return Err(SmpError::IpiQueueFull(target));
        }
        let tail = (self.head + self.len) % MAX_IPI_QUEUE;
        self.entries[tail] = Some(env);
        self.len += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<IpiEnvelope> {
        if self.len == 0 {
            return None;
        }
        let item = self.entries[self.head].take();
        self.head = (self.head + 1) % MAX_IPI_QUEUE;
        self.len -= 1;
        item
    }

    fn clear_queue(&mut self) {
        self.entries = [None; MAX_IPI_QUEUE];
        self.head = 0;
        self.len = 0;
    }
}

/// Result of broadcasting a typed IPI to every online peer CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BroadcastOutcome {
    pub delivered_to_queue: usize,
    pub skipped_offline: usize,
}

/// Deterministic bounded typed-IPI router and non-maskable watchdog lane for
/// `FRM.07` seam/lab/kernel verification (`#![no_std]`, zero heap allocation).
#[derive(Debug)]
pub struct IpiBus<const N: usize = 16> {
    cpu_count: usize,
    online: [bool; N],
    irq_masked: [bool; N],
    mailboxes: [IpiMailbox; N],
    watchdog_route: Option<WatchdogRoute>,
}

impl<const N: usize> IpiBus<N> {
    /// Create a router for `cpu_count` configured CPUs (`1..=N`) with CPU 0 online.
    pub fn try_new(cpu_count: usize) -> Result<Self, SmpError> {
        if cpu_count == 0 {
            return Err(SmpError::EmptyTopology);
        }
        if cpu_count > N {
            return Err(SmpError::InvalidCpu {
                cpu: cpu_count,
                limit: N,
            });
        }
        let mut online = [false; N];
        online[0] = true;
        Ok(Self {
            cpu_count,
            online,
            irq_masked: [false; N],
            mailboxes: [IpiMailbox::EMPTY; N],
            watchdog_route: None,
        })
    }

    fn check_cpu(&self, cpu: usize) -> Result<(), SmpError> {
        if cpu >= self.cpu_count {
            return Err(SmpError::InvalidCpu {
                cpu,
                limit: self.cpu_count,
            });
        }
        Ok(())
    }

    pub fn set_online(&mut self, cpu: usize, is_online: bool) -> Result<(), SmpError> {
        self.check_cpu(cpu)?;
        self.online[cpu] = is_online;
        if !is_online {
            self.mailboxes[cpu].clear_queue();
        }
        Ok(())
    }

    pub fn set_irq_masked(&mut self, cpu: usize, masked: bool) -> Result<(), SmpError> {
        self.check_cpu(cpu)?;
        self.irq_masked[cpu] = masked;
        Ok(())
    }

    pub fn install_watchdog_route(&mut self, route: WatchdogRoute) {
        self.watchdog_route = Some(route);
    }

    pub fn watchdog_route(&self) -> Option<WatchdogRoute> {
        self.watchdog_route
    }

    /// Send an ordinary typed IPI to one online target CPU.
    /// Refuses offline CPUs, overflowed mailboxes, and `WatchdogNmi` on the maskable lane.
    pub fn send(&mut self, from_cpu: usize, target_cpu: usize, kind: IpiKind) -> Result<(), SmpError> {
        self.check_cpu(from_cpu)?;
        self.check_cpu(target_cpu)?;
        if !self.online[from_cpu] {
            return Err(SmpError::CpuOffline(from_cpu));
        }
        if !self.online[target_cpu] {
            return Err(SmpError::CpuOffline(target_cpu));
        }
        if matches!(kind, IpiKind::WatchdogNmi { .. }) {
            return Err(SmpError::WatchdogOnMaskableLane);
        }
        self.mailboxes[target_cpu].push(
            IpiEnvelope {
                from_cpu,
                target_cpu,
                kind,
            },
            target_cpu,
        )
    }

    /// Broadcast an ordinary typed IPI to every online CPU other than `from_cpu`.
    /// Offline CPUs are skipped and counted cleanly (never failing the broadcast).
    pub fn broadcast_except(
        &mut self,
        from_cpu: usize,
        kind: IpiKind,
    ) -> Result<BroadcastOutcome, SmpError> {
        self.check_cpu(from_cpu)?;
        if !self.online[from_cpu] {
            return Err(SmpError::CpuOffline(from_cpu));
        }
        if matches!(kind, IpiKind::WatchdogNmi { .. }) {
            return Err(SmpError::WatchdogOnMaskableLane);
        }
        // Pre-check all online peer mailboxes so a full queue fails atomically
        // without partial delivery to earlier CPUs.
        for target in 0..self.cpu_count {
            if target != from_cpu && self.online[target] && self.mailboxes[target].len >= MAX_IPI_QUEUE {
                return Err(SmpError::IpiQueueFull(target));
            }
        }
        let mut delivered = 0usize;
        let mut skipped_offline = 0usize;
        for target in 0..self.cpu_count {
            if target == from_cpu {
                continue;
            }
            if !self.online[target] {
                skipped_offline += 1;
                continue;
            }
            self.mailboxes[target].push(
                IpiEnvelope {
                    from_cpu,
                    target_cpu: target,
                    kind,
                },
                target,
            )?;
            delivered += 1;
        }
        Ok(BroadcastOutcome {
            delivered_to_queue: delivered,
            skipped_offline,
        })
    }

    /// Number of queued maskable IPIs pending on `cpu`.
    pub fn pending_count(&self, cpu: usize) -> Result<usize, SmpError> {
        self.check_cpu(cpu)?;
        Ok(self.mailboxes[cpu].len)
    }

    /// Deliver queued maskable IPIs on `cpu` in FIFO order if IRQs are unmasked.
    /// Returns `0` (leaving IPIs queued) while `irq_masked[cpu]` is `true`.
    pub fn drain_maskable(
        &mut self,
        cpu: usize,
        mut handler: impl FnMut(IpiEnvelope),
    ) -> Result<usize, SmpError> {
        self.check_cpu(cpu)?;
        if !self.online[cpu] {
            return Err(SmpError::CpuOffline(cpu));
        }
        if self.irq_masked[cpu] {
            return Ok(0);
        }
        let mut count = 0usize;
        while let Some(env) = self.mailboxes[cpu].pop() {
            handler(env);
            count += 1;
        }
        Ok(count)
    }

    /// Deliver a watchdog NMI independently of ordinary interrupt masking.
    /// Fails closed with [`SmpError::WatchdogNotNonMaskable`] unless a verified
    /// non-maskable [`WatchdogRoute`] is installed.
    pub fn send_watchdog(
        &mut self,
        from_cpu: usize,
        target_cpu: usize,
        epoch: u64,
    ) -> Result<IpiEnvelope, SmpError> {
        self.check_cpu(from_cpu)?;
        self.check_cpu(target_cpu)?;
        if !self.online[from_cpu] {
            return Err(SmpError::CpuOffline(from_cpu));
        }
        if !self.online[target_cpu] {
            return Err(SmpError::CpuOffline(target_cpu));
        }
        let route = self
            .watchdog_route
            .ok_or(SmpError::WatchdogNotNonMaskable)?;
        route.require_non_maskable()?;
        let mb = &mut self.mailboxes[target_cpu];
        mb.watchdog_deliveries += 1;
        mb.last_watchdog_epoch = Some(epoch);
        Ok(IpiEnvelope {
            from_cpu,
            target_cpu,
            kind: IpiKind::WatchdogNmi { epoch },
        })
    }

    pub fn watchdog_deliveries(&self, cpu: usize) -> Result<(u64, Option<u64>), SmpError> {
        self.check_cpu(cpu)?;
        let mb = &self.mailboxes[cpu];
        Ok((mb.watchdog_deliveries, mb.last_watchdog_epoch))
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn offline_cpu_rejects_drain_and_clears_stale_queued_ipis() {
        let mut bus = IpiBus::<4>::try_new(2).unwrap();
        bus.set_online(1, true).unwrap();
        bus.set_irq_masked(1, true).unwrap();
        bus.send(0, 1, IpiKind::TlbShootdown { generation: 7 })
            .unwrap();
        assert_eq!(bus.pending_count(1), Ok(1));

        // Taking CPU 1 offline clears stale queued maskable IPIs and rejects drain.
        bus.set_online(1, false).unwrap();
        assert_eq!(bus.pending_count(1), Ok(0));
        assert_eq!(bus.drain_maskable(1, |_| {}), Err(SmpError::CpuOffline(1)));

        // Re-onlining and unmasking must NOT replay stale IPIs from the prior epoch.
        bus.set_online(1, true).unwrap();
        bus.set_irq_masked(1, false).unwrap();
        let mut seen = 0usize;
        assert_eq!(bus.drain_maskable(1, |_| seen += 1), Ok(0));
        assert_eq!(seen, 0);
    }
}
