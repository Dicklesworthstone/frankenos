//! `FRM.14` (`fos-uf3v8`, `docs/spec/power-and-idle.md`):
//! How a processor rests and how the machine ends (§6.12, §8.10, `OQ-62`).
//!
//! [`IdleController`] lets a processor halt only on the kernel's own root and
//! with an empty inbox, and tells a cancelled wake from a live one. [`after_ready`]
//! is what the boot processor does once the guest is ready: it rests, and then
//! powers off or resets. The hardware is behind [`LastCpu`], so the whole
//! sequence runs in `tests/frm14_power.rs` on a simulated machine.
#![forbid(unsafe_code)]

use crate::mmu::{KERNEL_ONLY_ROOT, RootId};
use crate::time::TimeError;
use crate::trap::Isa;

pub const PSCI_SYSTEM_OFF: u32 = 0x8400_0008;
pub const PSCI_SYSTEM_RESET: u32 = 0x8400_0009;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleMethod {
    /// HLT on x86_64, WFI on aarch64.
    PlainHalt,
    Mwait {
        hint: u32,
        max_wake_us: u32,
    },
}

impl IdleMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PlainHalt => "halt",
            Self::Mwait { .. } => "mwait",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MwaitCaps {
    pub monitor_mwait_supported: bool,
    pub invariant_apic_timer: bool,
    pub firmware_permits_substate: bool,
    pub policy_allow_mwait: bool,
    pub candidate_hint: u32,
    pub measured_wake_us: u32,
    pub max_allowed_wake_us: u32,
}

impl MwaitCaps {
    /// `OQ-62`: no deeper state until somebody has measured its wake.
    pub const NONE: Self = Self {
        monitor_mwait_supported: false,
        invariant_apic_timer: false,
        firmware_permits_substate: false,
        policy_allow_mwait: false,
        candidate_hint: 0,
        measured_wake_us: 0,
        max_allowed_wake_us: 0,
    };

    /// Choose enumerated `MWAIT` substate only when every firmware, timer, wake-bound,
    /// and policy (`OQ-62`) condition holds; otherwise fall back deterministically to `PlainHalt`.
    pub const fn select_idle_method(&self, isa: Isa) -> IdleMethod {
        match isa {
            Isa::X86_64 => {
                if self.monitor_mwait_supported
                    && self.invariant_apic_timer
                    && self.firmware_permits_substate
                    && self.policy_allow_mwait
                    && self.measured_wake_us <= self.max_allowed_wake_us
                {
                    IdleMethod::Mwait {
                        hint: self.candidate_hint,
                        max_wake_us: self.measured_wake_us,
                    }
                } else {
                    IdleMethod::PlainHalt
                }
            }
            Isa::Aarch64 => IdleMethod::PlainHalt,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeToken {
    pub generation: u64,
    pub deadline_tick: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuIdleState {
    Active,
    Idle {
        method: IdleMethod,
        armed_wake: Option<WakeToken>,
        entered_tick: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeDelivery {
    IgnoredCancelled,
    WokeLive {
        generation: u64,
        idle_ticks: u64,
        method: IdleMethod,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerError {
    SafeRootNotInstalled,
    InboxNonEmpty,
    AlreadyIdle,
    NotIdle,
    StaleWakeToken,
    GenerationExhausted,
    NotQuiesced,
    UnsupportedPlatformMethod,
    /// The live wake never came.
    NeverWoke,
    Time(TimeError),
}

impl From<TimeError> for PowerError {
    fn from(e: TimeError) -> Self {
        Self::Time(e)
    }
}

impl PowerError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SafeRootNotInstalled => "not_kernel_root",
            Self::InboxNonEmpty => "inbox",
            Self::AlreadyIdle | Self::NotIdle | Self::StaleWakeToken => "idle_order",
            Self::GenerationExhausted => "generations",
            Self::NotQuiesced => "not_quiesced",
            Self::UnsupportedPlatformMethod => "no_method",
            Self::NeverWoke => "never_woke",
            Self::Time(TimeError::OneShotFault(reason)) => reason,
            Self::Time(_) => "clock",
        }
    }
}

/// Per-CPU pre-idle safety & wake-cancellation state machine (`fos-uf3v8`, §8.10, §9.6).
pub struct IdleController {
    isa: Isa,
    state: CpuIdleState,
    next_wake_gen: u64,
    pub idle_entries: u64,
    pub cancelled_wakes: u64,
    pub live_wakes: u64,
    pub total_idle_ticks: u64,
    pub last_method: IdleMethod,
}

impl IdleController {
    pub const fn new(isa: Isa) -> Self {
        Self {
            isa,
            state: CpuIdleState::Active,
            next_wake_gen: 1,
            idle_entries: 0,
            cancelled_wakes: 0,
            live_wakes: 0,
            total_idle_ticks: 0,
            last_method: IdleMethod::PlainHalt,
        }
    }

    pub const fn state(&self) -> CpuIdleState {
        self.state
    }

    /// Enter low-power idle after verifying:
    /// 1. `active_root == KERNEL_ONLY_ROOT` (§9.6 safe replacement translation context),
    /// 2. `inbox_pending == 0` (mandatory pre-halt inbox recheck),
    /// 3. arming a generation-stamped wake source and choosing `MWAIT` vs `PlainHalt`.
    pub fn prepare_idle(
        &mut self,
        active_root: RootId,
        inbox_pending: usize,
        now_tick: u64,
        deadline_tick: Option<u64>,
        caps: &MwaitCaps,
    ) -> Result<(IdleMethod, Option<WakeToken>), PowerError> {
        if self.state != CpuIdleState::Active {
            return Err(PowerError::AlreadyIdle);
        }
        if active_root != KERNEL_ONLY_ROOT {
            return Err(PowerError::SafeRootNotInstalled);
        }
        if inbox_pending != 0 {
            return Err(PowerError::InboxNonEmpty);
        }
        let method = caps.select_idle_method(self.isa);
        let armed_wake = match deadline_tick {
            Some(dt) => {
                let wake_gen = self.next_wake_gen;
                self.next_wake_gen = wake_gen
                    .checked_add(1)
                    .ok_or(PowerError::GenerationExhausted)?;
                Some(WakeToken {
                    generation: wake_gen,
                    deadline_tick: dt,
                })
            }
            None => None,
        };
        self.state = CpuIdleState::Idle {
            method,
            armed_wake,
            entered_tick: now_tick,
        };
        self.idle_entries = self.idle_entries.saturating_add(1);
        self.last_method = method;
        Ok((method, armed_wake))
    }

    /// Cancel a pending wake while this vCPU remains idle (`fos-uf3v8`).
    /// The CPU stays safely idle waiting for the next live wake event.
    pub fn cancel_pending_wake(&mut self, token: WakeToken) -> Result<(), PowerError> {
        let CpuIdleState::Idle { armed_wake, .. } = &mut self.state else {
            return Err(PowerError::NotIdle);
        };
        match *armed_wake {
            Some(live) if live.generation == token.generation => {
                *armed_wake = None;
                self.cancelled_wakes = self.cancelled_wakes.saturating_add(1);
                Ok(())
            }
            _ => Err(PowerError::StaleWakeToken),
        }
    }

    /// Arm a fresh live wake event while already idle (e.g. after cancelling an older wake).
    pub fn arm_live_wake(&mut self, deadline_tick: u64) -> Result<WakeToken, PowerError> {
        let CpuIdleState::Idle { armed_wake, .. } = &mut self.state else {
            return Err(PowerError::NotIdle);
        };
        let wake_gen = self.next_wake_gen;
        self.next_wake_gen = wake_gen
            .checked_add(1)
            .ok_or(PowerError::GenerationExhausted)?;
        let tok = WakeToken {
            generation: wake_gen,
            deadline_tick,
        };
        *armed_wake = Some(tok);
        Ok(tok)
    }

    /// Deliver a wake event carrying `token` at `now_tick`.
    /// A cancelled or stale wake token returns [`WakeDelivery::IgnoredCancelled`] and
    /// leaves the CPU idle; a matching live token wakes the CPU and records residency.
    pub fn deliver_wake(
        &mut self,
        token: WakeToken,
        now_tick: u64,
    ) -> Result<WakeDelivery, PowerError> {
        let CpuIdleState::Idle {
            method,
            armed_wake,
            entered_tick,
        } = self.state
        else {
            return Err(PowerError::NotIdle);
        };
        match armed_wake {
            Some(live) if live.generation == token.generation => {
                let idle_ticks = now_tick.saturating_sub(entered_tick);
                self.total_idle_ticks = self.total_idle_ticks.saturating_add(idle_ticks);
                self.live_wakes = self.live_wakes.saturating_add(1);
                self.state = CpuIdleState::Active;
                Ok(WakeDelivery::WokeLive {
                    generation: token.generation,
                    idle_ticks,
                    method,
                })
            }
            _ => Ok(WakeDelivery::IgnoredCancelled),
        }
    }
}

/// How the machine ends once the guest is ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    Off,
    Reset,
}

impl Ending {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Reset => "reset",
        }
    }
}

/// A defect of the idle phase that `scripts/test_frm14_e2e.py` must catch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleDefect {
    /// Wait in a loop instead of halting.
    Spin,
    /// Take the cancelled wake for a live one.
    Early,
}

/// The longest idle phase that BOOT.CFG may ask for.
pub const MAX_IDLE_MS: u32 = 60_000;

/// What BOOT.CFG asks of a guest that is ready. By default nothing: the guest
/// powers off and prints no `FOS_POWER:` line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AfterReady {
    /// Rest this long first.
    pub idle_ms: Option<u32>,
    pub idle_defect: Option<IdleDefect>,
    pub ending: Option<Ending>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndMethod {
    /// S5 through the PM1a control port of QEMU's q35.
    AcpiPm1a,
    /// The FADT's reset register, where it is an I/O port.
    FadtReset {
        port: u16,
        value: u8,
    },
    /// Port 0xCF9 of Intel chipsets: the last resort.
    ChipsetReset,
    PsciSystemOff,
    PsciSystemReset,
}

impl EndMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AcpiPm1a => "acpi_pm1a",
            Self::FadtReset { .. } => "fadt_reset",
            Self::ChipsetReset => "chipset_reset",
            Self::PsciSystemOff => "psci_system_off",
            Self::PsciSystemReset => "psci_system_reset",
        }
    }

    /// What to try when the machine went on after this method.
    const fn next(self) -> Option<Self> {
        match self {
            Self::FadtReset { .. } => Some(Self::ChipsetReset),
            _ => None,
        }
    }
}

/// The means of this machine to end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerCaps {
    pub isa: Isa,
    /// The port and value of the FADT's reset register.
    pub fadt_reset: Option<(u16, u8)>,
    /// The firmware answers PSCI calls through HVC.
    pub psci_hvc: bool,
}

impl PowerCaps {
    /// `quiesced` says that the guest came to be ready: its regions are closed
    /// and its devices given back. A guest that failed is never reset, because
    /// it would fail again, for ever.
    pub const fn plan(&self, ending: Ending, quiesced: bool) -> Result<EndMethod, PowerError> {
        if !quiesced {
            return Err(PowerError::NotQuiesced);
        }
        Ok(match (self.isa, ending, self.fadt_reset) {
            (Isa::X86_64, Ending::Off, _) => EndMethod::AcpiPm1a,
            (Isa::X86_64, Ending::Reset, Some((port, value))) => {
                EndMethod::FadtReset { port, value }
            }
            (Isa::X86_64, Ending::Reset, None) => EndMethod::ChipsetReset,
            (Isa::Aarch64, _, _) if !self.psci_hvc => {
                return Err(PowerError::UnsupportedPlatformMethod);
            }
            (Isa::Aarch64, Ending::Off, _) => EndMethod::PsciSystemOff,
            (Isa::Aarch64, Ending::Reset, _) => EndMethod::PsciSystemReset,
        })
    }
}

/// The boot processor after `ready`, while every other processor is parked.
pub trait LastCpu {
    /// Nanoseconds since a fixed start.
    fn now(&mut self) -> Result<u64, TimeError>;

    /// The translation root in use.
    fn root(&mut self) -> RootId;

    /// Arm the timer for `delay_ns` at most and halt until an interrupt came.
    fn halt_for(&mut self, delay_ns: u64) -> Result<(), TimeError>;

    fn print(&mut self, line: core::fmt::Arguments<'_>);

    /// Carry out `method`. This returns only if the machine went on.
    fn end(&mut self, method: EndMethod);
}

/// One idle phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rest {
    pub method: IdleMethod,
    pub idle_ns: u64,
    pub halts: u32,
    /// Interrupts of cancelled wakes, after which the processor rested on.
    pub ignored: u32,
}

/// Interrupts that nobody asked for cannot keep a processor busy for ever.
pub const MAX_HALTS: u32 = 1_000;

/// Rest for `ms`. A wake a quarter of the way in is cancelled too late to stop
/// its interrupt: the processor must halt again and wait for the live one.
pub fn rest(
    cpu: &mut impl LastCpu,
    isa: Isa,
    ms: u32,
    defect: Option<IdleDefect>,
) -> Result<Rest, PowerError> {
    let asked_ns = u64::from(ms) * 1_000_000;
    let mut idle = IdleController::new(isa);
    let (root, start) = (cpu.root(), cpu.now()?);
    // The boot image gives its processors no inbox yet, so none is pending.
    let early = Some(
        start
            .checked_add(asked_ns / 4)
            .ok_or(TimeError::TimeOutOfRange)?,
    );
    let live_deadline = start
        .checked_add(asked_ns)
        .ok_or(TimeError::TimeOutOfRange)?;
    let (method, cancelled) = idle.prepare_idle(root, 0, start, early, &MwaitCaps::NONE)?;
    let mut wakes = [cancelled, None];
    if let Some(token) = cancelled
        && defect != Some(IdleDefect::Early)
    {
        idle.cancel_pending_wake(token)?;
        wakes[1] = Some(idle.arm_live_wake(live_deadline)?);
    }
    let (mut halts, mut ignored) = (0, 0);
    for token in wakes.into_iter().flatten() {
        let mut now = cpu.now()?;
        while now < token.deadline_tick {
            if halts == MAX_HALTS {
                return Err(PowerError::NeverWoke);
            }
            cpu.halt_for(token.deadline_tick - now)?;
            halts += 1;
            now = cpu.now()?;
        }
        match idle.deliver_wake(token, now)? {
            WakeDelivery::IgnoredCancelled => ignored += 1,
            WakeDelivery::WokeLive { idle_ticks, .. } => {
                return Ok(Rest {
                    method,
                    idle_ns: idle_ticks,
                    halts,
                    ignored,
                });
            }
        }
    }
    Err(PowerError::NeverWoke)
}

/// Do what BOOT.CFG asks once the guest is ready, with a `FOS_POWER:` line for
/// each step. This returns when nothing was asked, or the end was refused or
/// did not come. The caller then powers off.
pub fn after_ready(
    cpu: &mut impl LastCpu,
    after: AfterReady,
    caps: &PowerCaps,
    arch: &str,
    attempt: &str,
    quiesced: bool,
) {
    if let Some(ms) = after.idle_ms.filter(|_| quiesced) {
        // The harness takes QEMU's processor time from this line to the next.
        cpu.print(format_args!(
            "FOS_POWER:rest arch={arch} attempt={attempt} asked_ms={ms} ok\n"
        ));
        match rest(cpu, caps.isa, ms, after.idle_defect) {
            Ok(rest) => cpu.print(format_args!(
                "FOS_POWER:idle arch={arch} attempt={attempt} method={} idle_us={} halts={} ignored={} ok\n",
                rest.method.as_str(),
                rest.idle_ns / 1_000,
                rest.halts,
                rest.ignored,
            )),
            Err(e) => cpu.print(format_args!(
                "FOS_POWER:idle arch={arch} attempt={attempt} reason={} fail\n",
                e.as_str()
            )),
        }
    }
    let Some(ending) = after.ending else { return };
    let want = ending.as_str();
    let mut next = match caps.plan(ending, quiesced) {
        Ok(method) => Some(method),
        Err(e) => {
            cpu.print(format_args!(
                "FOS_POWER:end arch={arch} attempt={attempt} want={want} reason={} fail\n",
                e.as_str()
            ));
            None
        }
    };
    while let Some(method) = next {
        let name = method.as_str();
        // The plan, not the outcome: only the outside sees the machine end.
        cpu.print(format_args!(
            "FOS_POWER:end arch={arch} attempt={attempt} want={want} method={name} ok\n"
        ));
        cpu.end(method);
        cpu.print(format_args!(
            "FOS_POWER:end arch={arch} attempt={attempt} want={want} method={name} reason=went_on fail\n"
        ));
        next = method.next();
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    struct HighClockCpu(u64);

    impl LastCpu for HighClockCpu {
        fn root(&mut self) -> RootId {
            RootId(0x1000)
        }

        fn now(&mut self) -> Result<u64, TimeError> {
            Ok(self.0)
        }

        fn halt_for(&mut self, _wait_ns: u64) -> Result<(), TimeError> {
            Ok(())
        }

        fn end(&mut self, _method: EndMethod) {}

        fn print(&mut self, _args: core::fmt::Arguments<'_>) {}
    }

    #[test]
    fn rest_refuses_u64_deadline_overflow_without_panic_or_wrap() {
        let mut cpu = HighClockCpu(u64::MAX - 500_000_000);
        assert_eq!(
            rest(&mut cpu, Isa::X86_64, 1_000, None),
            Err(PowerError::Time(TimeError::TimeOutOfRange))
        );
    }
}
