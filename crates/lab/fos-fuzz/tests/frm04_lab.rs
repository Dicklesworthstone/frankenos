//! FRM.04 G1 (`fos-gmu0o.8`): drive the real `fos-frame-mm::BootFrames`
//! allocator and `fos-frame-sync::IrqSpinLock` under `fos-lab` multi-CPU
//! schedules, complete symmetry-reduced 4-frame/2-CPU exploration, and all four
//! seeded allocator fault controls.
#![forbid(unsafe_code)]

use fos_fuzz::frm04::{
    CrowdedHost, DEFAULT_EXHAUSTIVE_DEPTH, DEFAULT_OPS_PER_SEED, DEFAULT_SEEDS, HeapCampaign,
    HeapSlip, run_crowded_host_campaign, run_exhaustive_small_case, run_heap_campaign,
    run_lab_multicpu_campaign, run_seeded_fault_controls,
};

#[test]
fn fos_gmu0o_8_exhaustive_small_case_4_frames_2_cpus_symmetry_reduced() {
    let report = run_exhaustive_small_case(DEFAULT_EXHAUSTIVE_DEPTH);
    assert!(report.passed(), "exhaustive small case failed: {report:?}");
    // C(4 + 6 - 1, 4) = C(9, 4) = 126 distinct canonical states under frame S_4 symmetry.
    assert_eq!(report.distinct_states, 126);
    assert!(report.complete_closure);
    assert_eq!(report.drained_states_verified, 126);
    assert_eq!(report.leaks, 0);
    assert_eq!(report.double_frees, 0);
    assert_eq!(report.shared_frames, 0);
    assert_eq!(report.quarantine_reuses, 0);
    assert!(report.transitions_checked >= 1000);
    assert!(report.lock_acquires > 0);
}

#[test]
fn fos_gmu0o_8_lab_multicpu_seeded_campaign_with_ram_above_512m() {
    let report_2 = run_lab_multicpu_campaign(DEFAULT_SEEDS, DEFAULT_OPS_PER_SEED, 2);
    assert!(report_2.passed(), "2-CPU lab campaign failed: {report_2:?}");
    assert!(report_2.total_ops >= 8192);
    assert!(report_2.high_ram_ops > 0);
    assert!(report_2.overflow_extent_ops > 0);
    assert!(report_2.double_frees_refused > 0);
    assert_eq!(report_2.shared_frames, 0);
    assert_eq!(report_2.quarantine_reuses, 0);
    assert_eq!(report_2.leaks, 0);
    assert!(report_2.lock_stats.acquires > 0);
    assert!(report_2.lock_stats.contended > 0);
    assert_eq!(report_2.lock_stats.irq_violations, 0);

    let report_4 = run_lab_multicpu_campaign(16, DEFAULT_OPS_PER_SEED, 4);
    assert!(report_4.passed(), "4-CPU lab campaign failed: {report_4:?}");
    assert!(report_4.high_ram_ops > 0);
    assert_eq!(report_4.leaks, 0);
}

#[test]
fn fos_gmu0o_8_all_four_seeded_allocator_faults_are_caught() {
    let report = run_seeded_fault_controls();
    assert!(
        report.passed(),
        "seeded fault controls missed a defect: {report:?}"
    );
    let names: Vec<&str> = report.controls.iter().map(|c| c.name).collect();
    assert_eq!(
        names,
        vec![
            "frame_returned_twice",
            "missing_lock",
            "quarantined_frame_reused",
            "interrupt_while_lock_held",
        ]
    );
    for ctrl in &report.controls {
        assert!(
            ctrl.caught,
            "control {} missed: {}",
            ctrl.name, ctrl.diagnostic
        );
    }
}

/// The next in line stands still, because the host runs something else. The
/// others get the lock all the same, and nobody passes them at will.
#[test]
fn fos_ay93u_nobody_waits_long_for_a_free_lock_on_a_crowded_host() {
    let crowded = CrowdedHost {
        cpus: 4,
        rounds: 12,
        lock_turns: 4,
        allowed_turns: 4,
        nap_ticks: 256,
        nap_one_in: 64,
    };
    let report = run_crowded_host_campaign(64, crowded);
    println!("crowded: {report:?}");
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.acquisitions, 64 * 4 * 12);
    assert!(report.naps > 0 && report.passings > 0, "{report:?}");

    // With every processor running, the order of arrival holds.
    let calm = CrowdedHost {
        lock_turns: 64,
        allowed_turns: 64,
        nap_ticks: 0,
        ..crowded
    };
    let report = run_crowded_host_campaign(64, calm);
    println!("calm: {report:?}");
    assert!(report.passed(), "{report:?}");
    assert_eq!(report.passings, 0, "{report:?}");

    // Defects: the strict queue of before, and one that everybody may jump.
    for (lock_turns, what) in [(u32::MAX, "for a free lock"), (0, "nobody had waited")] {
        let planted = CrowdedHost {
            lock_turns,
            ..crowded
        };
        let report = run_crowded_host_campaign(64, planted);
        println!("lock_turns={lock_turns}: {report:?}");
        let found = report.first_divergence.unwrap_or_default();
        assert!(found.contains(what), "{lock_turns}: `{found}`");
    }
}

/// The heap grows and shrinks while several processors use it. Nobody gets memory that somebody
/// else has, no page is lost, and with enough of them nobody is refused.
#[test]
fn fos_7pojb_the_heap_takes_and_returns_blocks_while_others_use_it() {
    let mut reports = Vec::new();
    for cpus in 2..=4 {
        for plenty in [true, false] {
            let how = HeapCampaign {
                cpus,
                plenty,
                slip: HeapSlip::None,
            };
            let report = run_heap_campaign(0..48, how);
            println!("{how:?}: {report:?}");
            reports.push((how, report));
        }
    }
    for (how, report) in reports {
        assert_eq!(report.first_divergence, None);
        assert_eq!(report.seeds, 48);
        assert_eq!(report.refusals == 0, how.plenty, "{how:?}");
        // Whatever the number of processors, the heap grew in vain at times, and somebody waited for
        // each lock. With plenty of memory a processor has up to two runs that never share a block,
        // so more blocks than processors are needed as soon as most of them have both.
        assert!(report.taken > 0 && report.unused > 0, "{how:?}");
        assert!(report.contended.iter().all(|&waits| waits > 0), "{how:?}");
        if how.plenty {
            assert!(report.most_blocks > how.cpus, "{how:?}");
        }
    }
}

/// Each mistake is found with a seed that passes without it.
#[test]
fn fos_7pojb_mistakes_around_the_heap_are_noticed() {
    for (slip, what) in [
        (HeapSlip::InUse, ["zeroes"].as_slice()),
        (HeapSlip::Dirty, &["comes back to the pool"]),
        // The pool gets the block back that it has, or somebody else gets it as well.
        (
            HeapSlip::Twice,
            &["DoubleFree", "leaves the pool", "single"],
        ),
        (HeapSlip::Lost, &["is missing"]),
    ] {
        let found: Vec<String> = (0..24)
            .filter_map(|seed| {
                let how = HeapCampaign {
                    cpus: 3,
                    plenty: true,
                    slip,
                };
                let right = HeapCampaign {
                    slip: HeapSlip::None,
                    ..how
                };
                let sound = run_heap_campaign(seed..seed + 1, right).first_divergence;
                assert_eq!(sound, None);
                run_heap_campaign(seed..seed + 1, how).first_divergence
            })
            .collect();
        println!("{slip:?}: {} of 24, first {:?}", found.len(), found.first());
        assert!(!found.is_empty(), "{slip:?}");
        let expected = |found: &String| what.iter().any(|what| found.contains(what));
        assert!(found.iter().all(expected), "{found:?}");
    }
}
