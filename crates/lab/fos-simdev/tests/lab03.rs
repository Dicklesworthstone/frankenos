//! LAB.03 G0 unit tests covering fos-8x4 and fos-f7f.
#![forbid(unsafe_code)]

use fos_simdev::clock::{EntropyTape, VirtualClock, VirtualIrqController};
use fos_simdev::faults::{
    CompletionSide, FAULT_RESPONSE_TABLE, FaultClass, FaultPlan, FaultRule, execute_boot_plan,
};

#[test]
fn fos_8x4_simultaneous_timers_delayed_irq_and_entropy_exhaustion() {
    let mut clock = VirtualClock::new();
    // Insert out of timer_id order; simultaneous expiry at tick 10 must fire id 1 then id 2.
    clock.schedule_timer(2, 10, 0x22);
    clock.schedule_timer(1, 10, 0x21);
    let fired = clock.advance_to(10).expect("advance to 10");
    assert_eq!(fired.len(), 2);
    assert_eq!(fired[0].timer_id, 1);
    assert_eq!(fired[1].timer_id, 2);
    assert_eq!(clock.advance_to(9), Err("BackwardsClockTick"));

    // Delayed & masked IRQ ordering.
    let mut irqc = VirtualIrqController::new();
    irqc.enqueue(5, 0x30, 4, false);
    irqc.enqueue(5, 0x31, 8, false);
    irqc.set_mask_floor(6);
    let first = irqc.poll_deliverable(5);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].vector, 0x31);
    assert_eq!(irqc.deferred_count(), 1);
    irqc.set_mask_floor(0);
    let second = irqc.poll_deliverable(5);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].vector, 0x30);

    // Exhaust scenario entropy tape during scheduled IRQ -> deterministic refusal, zero host RNG.
    let mut tape = EntropyTape::new(vec![0xaa, 0xbb, 0xcc, 0xdd]);
    let mut ok_buf = [0u8; 4];
    tape.fill(&mut ok_buf, 5, Some(0x30))
        .expect("4 bytes available");
    assert_eq!(ok_buf, [0xaa, 0xbb, 0xcc, 0xdd]);
    let mut next_buf = [0u8; 4];
    let refusal = tape
        .fill(&mut next_buf, 5, Some(0x30))
        .expect_err("exhausted tape must refuse");
    assert_eq!(refusal.code, "EntropyExhausted");
    assert_eq!(refusal.remaining, 0);
    assert_eq!(refusal.irq_vector, Some(0x30));
}

#[test]
fn fos_f7f_fault_table_and_saved_fault_plan_boot_replay() {
    let pre_count = FAULT_RESPONSE_TABLE
        .iter()
        .filter(|r| r.side == CompletionSide::PreCompletion)
        .count();
    let post_count = FAULT_RESPONSE_TABLE
        .iter()
        .filter(|r| r.side == CompletionSide::PostCompletion)
        .count();
    assert!(pre_count >= 4 && post_count >= 4);

    let plan = FaultPlan {
        schema: 1,
        seed: 42,
        entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
        deadline_tick: 20,
        rules: vec![FaultRule {
            device: "boot-block".to_string(),
            request_id: 1,
            class: FaultClass::LostCompletion,
            side: CompletionSide::PreCompletion,
            delay_ticks: 0,
        }],
    };
    let rep1 = execute_boot_plan(&plan).expect("execute drop plan");
    assert_eq!(rep1.status, "faulted");
    assert_eq!(rep1.missing_completions, vec![1]);

    // Round-trip fault plan through canonical text and replay -> bit-for-bit identical trace!
    let serialized = plan.to_canonical_text();
    let reloaded = FaultPlan::from_canonical_text(&serialized).expect("reload plan");
    assert_eq!(reloaded, plan);
    let rep2 = execute_boot_plan(&reloaded).expect("replay reloaded plan");
    assert_eq!(rep1.trace_sha256, rep2.trace_sha256);
    assert_eq!(rep1.events, rep2.events);
}

#[test]
fn pass1_event_driven_ticks_short_deadline_and_post_completion_faults() {
    // 1. DelayedIrq (+5 ticks) MUST deliver at exact tick 13 (not wait for deadline tick 20)!
    let delayed_plan = FaultPlan {
        schema: 1,
        seed: 7,
        entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
        deadline_tick: 20,
        rules: vec![FaultRule {
            device: "boot-block".to_string(),
            request_id: 1,
            class: FaultClass::DelayedIrq,
            side: CompletionSide::PostCompletion,
            delay_ticks: 5,
        }],
    };
    let rep_del = execute_boot_plan(&delayed_plan).expect("delayed plan");
    assert_eq!(rep_del.status, "passed");
    assert!(
        rep_del
            .events
            .iter()
            .any(|e| e == "t=13:dev=boot-block:complete:req=1"),
        "expected completion at exact tick 13, got {:?}",
        rep_del.events
    );

    // 2. Short deadline_tick = 7 MUST NOT step past deadline to tick 8!
    let short_plan = FaultPlan {
        schema: 1,
        seed: 7,
        entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
        deadline_tick: 7,
        rules: Vec::new(),
    };
    let rep_short = execute_boot_plan(&short_plan).expect("short deadline plan");
    assert_eq!(rep_short.status, "faulted");
    assert_eq!(rep_short.missing_completions, vec![1]);
    assert!(
        !rep_short.events.iter().any(|e| e.starts_with("t=8:")),
        "simulation stepped past deadline_tick=7: {:?}",
        rep_short.events
    );

    // 3. Post-completion TornWrite actually faults with IntegrityMismatch after completion!
    let torn_plan = FaultPlan {
        schema: 1,
        seed: 7,
        entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
        deadline_tick: 20,
        rules: vec![FaultRule {
            device: "boot-block".to_string(),
            request_id: 1,
            class: FaultClass::TornWrite,
            side: CompletionSide::PostCompletion,
            delay_ticks: 0,
        }],
    };
    let rep_torn = execute_boot_plan(&torn_plan).expect("torn write plan");
    assert_eq!(rep_torn.status, "faulted");
    assert!(rep_torn.missing_completions.is_empty());
    assert!(
        rep_torn
            .earliest_fault
            .as_deref()
            .is_some_and(|f| f.starts_with("IntegrityMismatch:")),
        "expected IntegrityMismatch, got {:?}",
        rep_torn.earliest_fault
    );

    // 4. DeviceDisappeared faults with DeviceGone (not generic MissingCompletion).
    let gone_plan = FaultPlan {
        schema: 1,
        seed: 7,
        entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
        deadline_tick: 20,
        rules: vec![FaultRule {
            device: "boot-block".to_string(),
            request_id: 1,
            class: FaultClass::DeviceDisappeared,
            side: CompletionSide::PreCompletion,
            delay_ticks: 0,
        }],
    };
    let rep_gone = execute_boot_plan(&gone_plan).expect("device gone plan");
    assert_eq!(rep_gone.status, "faulted");
    assert!(
        rep_gone
            .earliest_fault
            .as_deref()
            .is_some_and(|f| f.starts_with("DeviceGone:"))
    );

    // 5. Duplicate header key and signed hex rejected on parse.
    let dup = "schema=1\nschema=1\nseed=1\nentropy_hex=aa\ndeadline_tick=10\n";
    assert!(FaultPlan::from_canonical_text(dup).is_err());
    let signed_hex = "schema=1\nseed=1\nentropy_hex=+a\ndeadline_tick=10\n";
    assert!(FaultPlan::from_canonical_text(signed_hex).is_err());

    // 6. `fos-mmz` (LAB.03 G1): Tear last unflushed block, reorder uncommitted write, drop
    // flush + write completions, inject bit-flip, verify recovery against independent durable
    // prefix model, round-trip canonical storage plan, and confirm seeded bad recovery fails!
    use fos_simdev::devices_g1::{
        NetScenarioPlan, StorageScenarioPlan, run_net_scenario, run_storage_scenario,
    };
    let splan = StorageScenarioPlan::default_g1();
    let sraw = splan.to_canonical_text();
    let srel = StorageScenarioPlan::from_canonical_text(&sraw).expect("reload storage plan");
    assert_eq!(srel, splan);
    assert!(StorageScenarioPlan::from_canonical_text(&format!("{sraw}rogue=1\n")).is_err());
    assert!(
        StorageScenarioPlan::from_canonical_text(
            &sraw.replace("sector_count=4", "sector_count=999999")
        )
        .is_err()
    );
    let srep1 = run_storage_scenario(&splan).expect("storage scenario 1");
    let srep2 = run_storage_scenario(&srel).expect("storage scenario 2");
    assert_eq!(srep1, srep2);
    assert_eq!(srep1.status, "passed");
    assert!(srep1.oracle_match);
    assert_eq!(srep1.recovered_sha256, srep1.expected_durable_sha256);
    assert_eq!(srep1.committed_epoch, 1);
    assert_eq!(srep1.dropped_flush_epochs, vec![2]);
    assert!(srep1.dropped_write_completions.contains(&4));
    assert!(srep1.raw_corrupted_lbas.contains(&0));
    assert!(srep1.raw_corrupted_lbas.contains(&2));
    // Seeded negative control: exposing uncommitted block MUST fail independent durable-prefix oracle.
    let mut bad_splan = splan.clone();
    bad_splan.seed_bad_recovery = true;
    let bad_srep = run_storage_scenario(&bad_splan).expect("seeded bad storage");
    assert_eq!(bad_srep.status, "faulted");
    assert!(!bad_srep.oracle_match);
    assert!(bad_srep.first_mismatch.is_some());

    // 7. `fos-uwx` (LAB.03 G1): Reorder two packets, delay IRQ, drop, duplicate, corrupt,
    // flap link, round-trip canonical net plan, verify identical peer observations on replay,
    // and verify seeded delivery-order perturbation diverges!
    let nplan = NetScenarioPlan::default_g1();
    let nraw = nplan.to_canonical_text();
    let nrel = NetScenarioPlan::from_canonical_text(&nraw).expect("reload net plan");
    assert_eq!(nrel, nplan);
    assert!(NetScenarioPlan::from_canonical_text(&format!("{nraw}rogue=1\n")).is_err());
    let mut extreme_net = nplan.clone();
    extreme_net.delay_irq_for_seq = Some((2, u64::MAX));
    assert!(run_net_scenario(&extreme_net).is_ok());
    let nrep1 = run_net_scenario(&nplan).expect("net scenario 1");
    let nrep2 = run_net_scenario(&nrel).expect("net scenario 2");
    assert_eq!(nrep1, nrep2);
    assert_eq!(nrep1.status, "passed");
    assert!(nrep1.wire_reordered);
    assert!(nrep1.irq_delay_shifted_order);
    assert_eq!(nrep1.delivery_order_seqs, vec![4, 1, 4, 5, 2]);
    assert_eq!(nrep1.flap_refused_seqs, vec![6]);
    let mut bad_nplan = nplan;
    bad_nplan.perturb_swap = true;
    let bad_nrep = run_net_scenario(&bad_nplan).expect("perturbed net");
    assert_eq!(bad_nrep.status, "faulted");
    assert_ne!(bad_nrep.delivery_order_seqs, nrep1.delivery_order_seqs);

    // 8. Fresh-eyes regressions:
    // (a) DelayedIrq overflowing past u64::MAX must time out with MissingCompletion, never saturate to deadline.
    let overflow_delay = FaultPlan {
        schema: 1,
        seed: 7,
        entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
        deadline_tick: u64::MAX,
        rules: vec![FaultRule {
            device: "boot-block".to_string(),
            request_id: 1,
            class: FaultClass::DelayedIrq,
            side: CompletionSide::PostCompletion,
            delay_ticks: u64::MAX - 7,
        }],
    };
    let rep_ovf = execute_boot_plan(&overflow_delay).expect("overflow delay plan");
    assert_eq!(rep_ovf.status, "faulted");
    assert_eq!(rep_ovf.missing_completions, vec![1]);

    // (b) Epoch-2 device disappearance must refuse flush rather than claiming a lost flush completion.
    let mut gone_epoch2 = StorageScenarioPlan::default_g1();
    gone_epoch2.disappear_after_writes = Some(2);
    let rep_gone2 = run_storage_scenario(&gone_epoch2).expect("epoch2 gone");
    assert!(rep_gone2.dropped_flush_epochs.is_empty());
    assert!(
        rep_gone2
            .events
            .iter()
            .any(|e| e == "storage:flush:refused:DeviceDisappeared")
    );

    // (c) Net scenario wire_reordered / irq_delay_shifted_order honor arbitrary plan.reorder_pair
    // and verify exact delivery order + corruption rejection against the independent schedule oracle.
    let mut pair45 = NetScenarioPlan::default_g1();
    pair45.reorder_pair = Some((4, 5));
    pair45.delay_irq_for_seq = Some((5, 6));
    let rep45 = run_net_scenario(&pair45).expect("pair (4,5) net scenario");
    assert_eq!(rep45.status, "passed");
    assert!(rep45.wire_reordered);
    assert!(rep45.irq_delay_shifted_order);
    assert_eq!(rep45.delivery_order_seqs, vec![1, 2, 4, 4, 5]);
    assert_eq!(
        rep45
            .observations
            .iter()
            .filter(|o| !o.accepted)
            .map(|o| o.seq)
            .collect::<Vec<_>>(),
        vec![5]
    );

    // (d) Wave F14c regressions: rescheduling a timer removes its stale deadline, mixed-tick
    // unmasked IRQs deliver strictly by priority, and invalid tear/bit_flip plans fail closed.
    let mut rc = VirtualClock::new();
    rc.schedule_timer(9, 10, 0x41);
    rc.schedule_timer(9, 20, 0x42);
    assert!(rc.advance_to(10).unwrap().is_empty());
    let late = rc.advance_to(20).unwrap();
    assert_eq!(late.len(), 1);
    assert_eq!(late[0].vector, 0x42);

    let mut pq = VirtualIrqController::new();
    pq.enqueue(5, 0x50, 2, false);
    pq.enqueue(6, 0x51, 9, false);
    let prio_out = pq.poll_deliverable(6);
    assert_eq!(prio_out.len(), 2);
    assert_eq!(prio_out[0].vector, 0x51);
    assert_eq!(prio_out[1].vector, 0x50);

    let mut bad_tear = StorageScenarioPlan::default_g1();
    bad_tear.tear_last_unflushed_at = Some(0);
    assert!(run_storage_scenario(&bad_tear).is_err());
    let mut bad_flip = StorageScenarioPlan::default_g1();
    bad_flip.bit_flip = Some((0, 0, 0));
    assert!(run_storage_scenario(&bad_flip).is_err());

    // (e) Boot fault plans must fail closed on unknown device/request targets or mismatched
    //     completion sides (including when deadline_tick < 5), never silently ignoring rules.
    for (label, deadline_tick, rule) in [
        (
            "unknown device",
            20,
            FaultRule {
                device: "boot-blk".to_string(),
                request_id: 1,
                class: FaultClass::LostCompletion,
                side: CompletionSide::PreCompletion,
                delay_ticks: 0,
            },
        ),
        (
            "unknown request_id",
            20,
            FaultRule {
                device: "boot-block".to_string(),
                request_id: 2,
                class: FaultClass::TornWrite,
                side: CompletionSide::PostCompletion,
                delay_ticks: 0,
            },
        ),
        (
            "mismatched side pre on post-completion fault",
            20,
            FaultRule {
                device: "boot-block".to_string(),
                request_id: 1,
                class: FaultClass::TornWrite,
                side: CompletionSide::PreCompletion,
                delay_ticks: 0,
            },
        ),
        (
            "mismatched side post on pre-completion fault",
            20,
            FaultRule {
                device: "boot-block".to_string(),
                request_id: 1,
                class: FaultClass::LostCompletion,
                side: CompletionSide::PostCompletion,
                delay_ticks: 0,
            },
        ),
        (
            "invalid rule under short deadline_tick < 5",
            3,
            FaultRule {
                device: "wrong-dev".to_string(),
                request_id: 9,
                class: FaultClass::BitFlip,
                side: CompletionSide::PostCompletion,
                delay_ticks: 0,
            },
        ),
    ] {
        let bad_plan = FaultPlan {
            schema: 1,
            seed: 7,
            entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
            deadline_tick,
            rules: vec![rule],
        };
        assert!(
            execute_boot_plan(&bad_plan).is_err(),
            "execute_boot_plan silently accepted invalid rule ({label})"
        );
    }

    // (f) Net scenario plans must fail closed on degenerate flap windows, zero/OOB corruption,
    //     self/unknown reorder pairs, or unknown packet sequence targets.
    let mut bad_flap = NetScenarioPlan::default_g1();
    bad_flap.link_flap_window = Some((25, 25));
    assert!(run_net_scenario(&bad_flap).is_err());
    let mut bad_corrupt_mask = NetScenarioPlan::default_g1();
    bad_corrupt_mask.corrupt_seq = Some((5, 0, 0));
    assert!(run_net_scenario(&bad_corrupt_mask).is_err());
    let mut bad_corrupt_off = NetScenarioPlan::default_g1();
    bad_corrupt_off.corrupt_seq = Some((5, 999, 1));
    assert!(run_net_scenario(&bad_corrupt_off).is_err());
    let mut bad_reorder = NetScenarioPlan::default_g1();
    bad_reorder.reorder_pair = Some((2, 2));
    assert!(run_net_scenario(&bad_reorder).is_err());
    let mut bad_drop = NetScenarioPlan::default_g1();
    bad_drop.drop_seq = Some(99);
    assert!(run_net_scenario(&bad_drop).is_err());
}
