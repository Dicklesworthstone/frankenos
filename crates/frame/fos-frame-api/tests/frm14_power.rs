//! `FRM.14` (`fos-uf3v8`) shutdown, reboot, and low-power idle unit & negative-control suite.

use fos_frame_api::mmu::{KERNEL_ONLY_ROOT, RootId};
use fos_frame_api::power::{
    AfterReady, CpuIdleState, EndMethod, Ending, IdleController, IdleDefect, IdleMethod, LastCpu,
    MAX_HALTS, MwaitCaps, PowerCaps, PowerError, WakeDelivery, after_ready, rest,
};
use fos_frame_api::time::TimeError;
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

    // 3. A machine ends by its own means, and only once it is quiet.
    assert_eq!(FADT.plan(Ending::Reset, true), Ok(FADT_RESET));
    assert_eq!(FADT.plan(Ending::Off, true), Ok(EndMethod::AcpiPm1a));
    let psci_off = PSCI.plan(Ending::Off, true);
    assert_eq!(psci_off, Ok(EndMethod::PsciSystemOff));
    for caps in [FADT, PSCI] {
        for ending in [Ending::Off, Ending::Reset] {
            assert_eq!(caps.plan(ending, false), Err(PowerError::NotQuiesced));
        }
    }
}

/// A machine with one timer, whose clock moves only while it halts.
struct Simulated {
    now: u64,
    root: RootId,
    /// The longest delay its timer can count.
    longest: u64,
    /// Interrupts that nobody asked for come this often.
    noise: Option<u64>,
    /// The end that this machine obeys.
    obeys: Option<EndMethod>,
    ended: Option<EndMethod>,
    lines: Vec<String>,
}

impl Simulated {
    const QUIET: Self = Self {
        now: 5_000,
        root: KERNEL_ONLY_ROOT,
        longest: u64::MAX,
        noise: None,
        obeys: None,
        ended: None,
        lines: Vec::new(),
    };
}

impl LastCpu for Simulated {
    fn now(&mut self) -> Result<u64, TimeError> {
        Ok(self.now)
    }

    fn root(&mut self) -> RootId {
        self.root
    }

    fn halt_for(&mut self, delay_ns: u64) -> Result<(), TimeError> {
        assert!(self.ended.is_none(), "it halts after its end");
        self.now += delay_ns
            .min(self.longest)
            .min(self.noise.unwrap_or(u64::MAX));
        Ok(())
    }

    fn print(&mut self, line: std::fmt::Arguments<'_>) {
        if self.ended.is_none() {
            self.lines.push(line.to_string());
        }
    }

    fn end(&mut self, method: EndMethod) {
        if self.obeys == Some(method) {
            self.ended = Some(method);
        }
    }
}

const FADT: PowerCaps = PowerCaps {
    isa: Isa::X86_64,
    fadt_reset: Some((0xCF9, 0x0F)),
    psci_hvc: false,
};
const FADT_RESET: EndMethod = EndMethod::FadtReset {
    port: 0xCF9,
    value: 0x0F,
};
const PSCI: PowerCaps = PowerCaps {
    isa: Isa::Aarch64,
    fadt_reset: None,
    psci_hvc: true,
};

/// The live wake ends the phase and the cancelled one does not, however often
/// the timer has to be armed again and whatever else interrupts the processor.
#[test]
fn fos_uf3v8_a_cancelled_wake_never_ends_the_rest() {
    const MS: u64 = 1_000_000;
    let slow = Simulated {
        longest: 100 * MS,
        ..Simulated::QUIET
    };
    let noisy = Simulated {
        noise: Some(3 * MS),
        ..Simulated::QUIET
    };
    for (mut cpu, halts) in [(Simulated::QUIET, 2), (slow, 11), (noisy, 334)] {
        for isa in [Isa::X86_64, Isa::Aarch64] {
            let start = cpu.now;
            let rested = rest(&mut cpu, isa, 1_000, None).unwrap();
            assert_eq!(rested.method, IdleMethod::PlainHalt);
            assert_eq!((rested.halts, rested.ignored), (halts, 1));
            assert_eq!(rested.idle_ns, 1_000 * MS);
            assert_eq!(cpu.now - start, rested.idle_ns);
        }
    }
    // The defect ends it a quarter of the way in, and it shows.
    let mut cpu = Simulated::QUIET;
    let early = rest(&mut cpu, Isa::X86_64, 1_000, Some(IdleDefect::Early)).unwrap();
    assert_eq!((early.idle_ns, early.ignored), (250 * MS, 0));

    let mut storm = Simulated {
        noise: Some(1),
        ..Simulated::QUIET
    };
    let kept_awake = rest(&mut storm, Isa::X86_64, 1_000, None);
    assert_eq!(kept_awake, Err(PowerError::NeverWoke));
    assert_eq!(storm.now, 5_000 + u64::from(MAX_HALTS));

    let mut elsewhere = Simulated {
        root: RootId(1),
        ..Simulated::QUIET
    };
    let refused = rest(&mut elsewhere, Isa::X86_64, 1_000, None);
    assert_eq!(refused, Err(PowerError::SafeRootNotInstalled));
    assert_eq!(elsewhere.now, 5_000);
}

#[test]
fn fos_uf3v8_the_guest_ends_as_asked_and_never_resets_after_a_failure() {
    let run = |mut cpu: Simulated, after: AfterReady, caps: PowerCaps, quiesced| {
        let arch = match caps.isa {
            Isa::X86_64 => "x86_64",
            Isa::Aarch64 => "aarch64",
        };
        after_ready(&mut cpu, after, &caps, arch, "a-1", quiesced);
        let head = format!(" arch={arch} attempt=a-1 ");
        for line in &cpu.lines {
            assert!(line.starts_with("FOS_POWER:") && line.ends_with('\n'));
            assert_eq!(line.matches(&head).count(), 1, "{line}");
        }
        let short = |line: String| line.trim_end().replace(&head, " ")["FOS_POWER:".len()..].into();
        (
            cpu.ended,
            cpu.lines.into_iter().map(short).collect::<Vec<String>>(),
        )
    };
    let obeying = |method| Simulated {
        obeys: Some(method),
        ..Simulated::QUIET
    };
    let ask = |ending| AfterReady {
        ending: Some(ending),
        ..AfterReady::default()
    };

    // Nothing asked: nothing printed and nothing done.
    let nothing = run(Simulated::QUIET, AfterReady::default(), FADT, true);
    assert_eq!(nothing, (None, vec![]));

    let bare = PowerCaps {
        fadt_reset: None,
        ..FADT
    };
    for (caps, ending, method, line) in [
        (
            FADT,
            Ending::Reset,
            FADT_RESET,
            "end want=reset method=fadt_reset ok",
        ),
        (
            bare,
            Ending::Reset,
            EndMethod::ChipsetReset,
            "end want=reset method=chipset_reset ok",
        ),
        (
            FADT,
            Ending::Off,
            EndMethod::AcpiPm1a,
            "end want=off method=acpi_pm1a ok",
        ),
        (
            PSCI,
            Ending::Reset,
            EndMethod::PsciSystemReset,
            "end want=reset method=psci_system_reset ok",
        ),
        (
            PSCI,
            Ending::Off,
            EndMethod::PsciSystemOff,
            "end want=off method=psci_system_off ok",
        ),
    ] {
        let (ended, lines) = run(obeying(method), ask(ending), caps, true);
        assert_eq!((ended, lines), (Some(method), vec![line.to_string()]));
    }

    // The register of the FADT does nothing: the chipset's port is next, once.
    let (ended, lines) = run(
        obeying(EndMethod::ChipsetReset),
        ask(Ending::Reset),
        FADT,
        true,
    );
    assert_eq!(ended, Some(EndMethod::ChipsetReset));
    assert_eq!(
        lines,
        [
            "end want=reset method=fadt_reset ok",
            "end want=reset method=fadt_reset reason=went_on fail",
            "end want=reset method=chipset_reset ok",
        ]
    );
    let (ended, lines) = run(Simulated::QUIET, ask(Ending::Reset), FADT, true);
    assert_eq!((ended, lines.len()), (None, 4));
    assert_eq!(
        lines[3],
        "end want=reset method=chipset_reset reason=went_on fail"
    );

    // Rest first, then end.
    let both = AfterReady {
        idle_ms: Some(2_000),
        ..ask(Ending::Reset)
    };
    let (ended, lines) = run(obeying(EndMethod::PsciSystemReset), both, PSCI, true);
    assert_eq!(ended, Some(EndMethod::PsciSystemReset));
    assert_eq!(
        lines,
        [
            "rest asked_ms=2000 ok",
            "idle method=halt idle_us=2000000 halts=2 ignored=1 ok",
            "end want=reset method=psci_system_reset ok",
        ]
    );

    // A guest that failed would fail again after a reset, for ever.
    for (caps, method) in [(FADT, FADT_RESET), (PSCI, EndMethod::PsciSystemReset)] {
        let (ended, lines) = run(obeying(method), both, caps, false);
        assert_eq!(ended, None);
        assert_eq!(lines, ["end want=reset reason=not_quiesced fail"]);
    }
    let no_hvc = PowerCaps {
        psci_hvc: false,
        ..PSCI
    };
    let (ended, lines) = run(
        obeying(EndMethod::PsciSystemReset),
        ask(Ending::Reset),
        no_hvc,
        true,
    );
    assert_eq!(
        (ended, lines),
        (
            None,
            vec!["end want=reset reason=no_method fail".to_string()]
        )
    );
}
