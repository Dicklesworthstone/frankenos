//! `FRM.14` (`fos-uf3v8`, `docs/spec/power-and-idle.md`):
//! Safe `#![no_std]` shutdown, reboot, and low-power idle state machine (§8.10, §6.12, `OQ-62`).
//!
//! Enforces safe-root installation (`KERNEL_ONLY_ROOT`) and inbox recheck before halting,
//! handles cancelled wakes while one vCPU idles without losing subsequent live wake events,
//! selects CPUID-enumerated `MWAIT` substates with deterministic fallback to plain halt,
//! and plans platform shutdown/reset transitions (`AcpiFadtReset`/`LastResort`, PSCI).
#![forbid(unsafe_code)]

use crate::mmu::{KERNEL_ONLY_ROOT, RootId};
use crate::trap::Isa;

pub const PSCI_SYSTEM_OFF: u32 = 0x8400_0008;
pub const PSCI_SYSTEM_RESET: u32 = 0x8400_0009;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleMethod {
    PlainHalt,
    Mwait { hint: u32, max_wake_us: u32 },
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
    SystemNotQuiesced {
        active_regions: usize,
        unflushed_writes: usize,
    },
    UnsupportedPlatformMethod,
    InvalidRebootCount,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownMethod {
    QemuIsaDebugExit,
    AcpiPm1aSleep5,
    PsciSystemOff { function_id: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetMethod {
    AcpiFadtReset { address: u64, value: u8 },
    PlatformLastResort,
    PsciSystemReset { function_id: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatformPowerCaps {
    pub isa: Isa,
    pub fadt_reset: Option<(u64, u8)>,
    pub acpi_s5_available: bool,
    pub qemu_isa_exit: bool,
    pub psci_conduit_valid: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerState {
    Running,
    PoweredOff(ShutdownMethod),
    Rebooting {
        method: ResetMethod,
        completed_reboots: u32,
        target_reboots: u32,
    },
}

/// Platform shutdown & bounded reboot-sequence coordinator (`fos-uf3v8`, §6.12).
pub struct PowerController {
    caps: PlatformPowerCaps,
    state: PowerState,
    completed_reboots: u32,
}

impl PowerController {
    pub const fn new(caps: PlatformPowerCaps) -> Self {
        Self {
            caps,
            state: PowerState::Running,
            completed_reboots: 0,
        }
    }

    pub const fn state(&self) -> PowerState {
        self.state
    }

    pub const fn completed_reboots(&self) -> u32 {
        self.completed_reboots
    }

    pub fn request_shutdown(
        &mut self,
        active_regions: usize,
        unflushed_writes: usize,
    ) -> Result<ShutdownMethod, PowerError> {
        if active_regions != 0 || unflushed_writes != 0 {
            return Err(PowerError::SystemNotQuiesced {
                active_regions,
                unflushed_writes,
            });
        }
        let method = match self.caps.isa {
            Isa::X86_64 => {
                if self.caps.acpi_s5_available {
                    ShutdownMethod::AcpiPm1aSleep5
                } else if self.caps.qemu_isa_exit {
                    ShutdownMethod::QemuIsaDebugExit
                } else {
                    return Err(PowerError::UnsupportedPlatformMethod);
                }
            }
            Isa::Aarch64 => {
                if self.caps.psci_conduit_valid {
                    ShutdownMethod::PsciSystemOff {
                        function_id: PSCI_SYSTEM_OFF,
                    }
                } else {
                    return Err(PowerError::UnsupportedPlatformMethod);
                }
            }
        };
        self.state = PowerState::PoweredOff(method);
        Ok(method)
    }

    pub fn request_reboot(
        &mut self,
        active_regions: usize,
        unflushed_writes: usize,
        target_reboots: u32,
    ) -> Result<ResetMethod, PowerError> {
        if target_reboots == 0 {
            return Err(PowerError::InvalidRebootCount);
        }
        if active_regions != 0 || unflushed_writes != 0 {
            return Err(PowerError::SystemNotQuiesced {
                active_regions,
                unflushed_writes,
            });
        }
        let method = match self.caps.isa {
            Isa::X86_64 => match self.caps.fadt_reset {
                Some((address, value)) if address != 0 => {
                    ResetMethod::AcpiFadtReset { address, value }
                }
                _ => ResetMethod::PlatformLastResort,
            },
            Isa::Aarch64 => {
                if self.caps.psci_conduit_valid {
                    ResetMethod::PsciSystemReset {
                        function_id: PSCI_SYSTEM_RESET,
                    }
                } else {
                    return Err(PowerError::UnsupportedPlatformMethod);
                }
            }
        };
        self.completed_reboots = self.completed_reboots.saturating_add(1);
        self.state = PowerState::Rebooting {
            method,
            completed_reboots: self.completed_reboots,
            target_reboots,
        };
        Ok(method)
    }
}
