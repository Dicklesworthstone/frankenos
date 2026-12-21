//! `FRM.14` (`fos-uf3v8`) shutdown, reboot, and low-power idle unit & negative-control suite.

use fos_frame_api::mmu::{KERNEL_ONLY_ROOT, RootId};
use fos_frame_api::power::{
    CpuIdleState, IdleController, IdleMethod, MwaitCaps, PSCI_SYSTEM_OFF, PSCI_SYSTEM_RESET,
    PlatformPowerCaps, PowerController, PowerError, PowerState, ResetMethod, ShutdownMethod,
    WakeDelivery,
};
use fos_frame_api::trap::Isa;

#[test]
fn fos_uf3v8_idle_cancel_wake_mwait_fallback_and_power_transitions() {
    let mwait_disabled = MwaitCaps {
        monitor_mwait_supported: true,
        invariant_apic_timer: true,
        firmware_permits_substate: true,
        policy_allow_mwait: false, // OQ-62 conservative fallback
        candidate_hint: 0x10,
        measured_wake_us: 15,
        max_allowed_wake_us: 50,
    };
    let mwait_allowed = MwaitCaps {
        policy_allow_mwait: true,
        ..mwait_disabled
    };
    assert_eq!(
        mwait_disabled.select_idle_method(Isa::X86_64),
        IdleMethod::PlainHalt
    );
    assert_eq!(
        mwait_allowed.select_idle_method(Isa::X86_64),
        IdleMethod::Mwait {
            hint: 0x10,
            max_wake_us: 15,
        }
    );
    assert_eq!(
        mwait_allowed.select_idle_method(Isa::Aarch64),
        IdleMethod::PlainHalt
    );

    // 1. Refuse idle without KERNEL_ONLY_ROOT and when inbox is non-empty (§8.10, §9.6).
    let mut idle = IdleController::new(Isa::X86_64);
    assert_eq!(
        idle.prepare_idle(RootId(5), 0, 100, Some(200), &mwait_disabled),
        Err(PowerError::SafeRootNotInstalled)
    );
    assert_eq!(
        idle.prepare_idle(KERNEL_ONLY_ROOT, 1, 100, Some(200), &mwait_disabled),
        Err(PowerError::InboxNonEmpty)
    );
    assert_eq!(idle.state(), CpuIdleState::Active);

    // 2. Enter idle with pending wake, CANCEL that pending wake while idle, confirm delivering
    //    the cancelled wake stays idle, then deliver a fresh live event and wake cleanly!
    let (method, tok1) = idle
        .prepare_idle(KERNEL_ONLY_ROOT, 0, 100, Some(250), &mwait_disabled)
        .expect("enter idle");
    assert_eq!(method, IdleMethod::PlainHalt);
    let tok1 = tok1.expect("armed wake token");
    assert_eq!(idle.cancel_pending_wake(tok1), Ok(()));
    assert_eq!(idle.cancelled_wakes, 1);

    // Stale/cancelled delivery MUST NOT wake the vCPU.
    assert_eq!(
        idle.deliver_wake(tok1, 250),
        Ok(WakeDelivery::IgnoredCancelled)
    );
    assert!(matches!(idle.state(), CpuIdleState::Idle { .. }));

    // Fresh live event wakes the CPU cleanly and records residency.
    let tok2 = idle.arm_live_wake(300).expect("arm live wake");
    assert_eq!(
        idle.deliver_wake(tok2, 310),
        Ok(WakeDelivery::WokeLive {
            generation: tok2.generation,
            idle_ticks: 210,
            method: IdleMethod::PlainHalt,
        })
    );
    assert_eq!(idle.state(), CpuIdleState::Active);
    assert_eq!(idle.live_wakes, 1);
    assert_eq!(idle.total_idle_ticks, 210);

    // 3. Platform shutdown and bounded reboot sequence on x86_64 (FADT reset vs LastResort).
    let mut x86_pwr = PowerController::new(PlatformPowerCaps {
        isa: Isa::X86_64,
        fadt_reset: Some((0xCF9, 0x06)),
        acpi_s5_available: false,
        qemu_isa_exit: true,
        psci_conduit_valid: false,
    });
    assert_eq!(
        x86_pwr.request_shutdown(1, 0),
        Err(PowerError::SystemNotQuiesced {
            active_regions: 1,
            unflushed_writes: 0,
        })
    );
    for _ in 0..3 {
        assert_eq!(
            x86_pwr.request_reboot(0, 0, 3),
            Ok(ResetMethod::AcpiFadtReset {
                address: 0xCF9,
                value: 0x06,
            })
        );
    }
    assert_eq!(x86_pwr.completed_reboots(), 3);
    assert_eq!(
        x86_pwr.request_shutdown(0, 0),
        Ok(ShutdownMethod::QemuIsaDebugExit)
    );
    assert_eq!(
        x86_pwr.state(),
        PowerState::PoweredOff(ShutdownMethod::QemuIsaDebugExit)
    );

    // Fallback to PlatformLastResort when FADT reset register is absent.
    let mut x86_fallback = PowerController::new(PlatformPowerCaps {
        isa: Isa::X86_64,
        fadt_reset: None,
        acpi_s5_available: false,
        qemu_isa_exit: true,
        psci_conduit_valid: false,
    });
    assert_eq!(
        x86_fallback.request_reboot(0, 0, 1),
        Ok(ResetMethod::PlatformLastResort)
    );

    // 4. Platform shutdown and reset on aarch64 (PSCI SYSTEM_OFF / SYSTEM_RESET).
    let mut arm_bad = PowerController::new(PlatformPowerCaps {
        isa: Isa::Aarch64,
        fadt_reset: None,
        acpi_s5_available: false,
        qemu_isa_exit: false,
        psci_conduit_valid: false,
    });
    assert_eq!(
        arm_bad.request_shutdown(0, 0),
        Err(PowerError::UnsupportedPlatformMethod)
    );

    let mut arm_pwr = PowerController::new(PlatformPowerCaps {
        isa: Isa::Aarch64,
        fadt_reset: None,
        acpi_s5_available: false,
        qemu_isa_exit: false,
        psci_conduit_valid: true,
    });
    assert_eq!(
        arm_pwr.request_reboot(0, 0, 2),
        Ok(ResetMethod::PsciSystemReset {
            function_id: PSCI_SYSTEM_RESET,
        })
    );
    assert_eq!(
        arm_pwr.request_shutdown(0, 0),
        Ok(ShutdownMethod::PsciSystemOff {
            function_id: PSCI_SYSTEM_OFF,
        })
    );
}
