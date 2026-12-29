//! Focused unit controls for `LAB.11` G0 (`fos-t6oo6`) and `LAB.04` G0
//! (`fos-3iml4`, `fos-vfw`, `fos-1iq`, `fos-lt0`, `fos-ofj`) against the real
//! `fos-reference::Model` and `fos-lab::oracle::check`.
#![forbid(unsafe_code)]

use fos_oracle_readiness::{
    CensusDrift, VALID_PAGE_SIZES, first_census_break, run_fos_1iq_double_refund,
    run_fos_lt0_controls, run_fos_lt0_rehome, run_fos_lt0_revoked_ancestor, run_fos_ofj_controls,
    run_fos_vfw_foreign_reference_survival, run_fos_vfw_omitted_retained_mapping,
    run_hand_worked_12_unit_trace,
};

#[test]
fn fos_t6oo6_hand_worked_12_unit_trace_passes_at_4k_and_16k_with_tombstone_check() {
    for page_size in VALID_PAGE_SIZES {
        let rep1 = run_hand_worked_12_unit_trace(page_size).expect("hand-worked trace must pass");
        let rep2 = run_hand_worked_12_unit_trace(page_size).expect("replay must pass");
        assert_eq!(rep1.page_size, page_size);
        assert_eq!(rep1.root_free, 10);
        assert_eq!(rep1.root_spent, 2);
        assert_eq!(rep1.root_escrow, 0);
        assert_eq!(rep1.child_live_resources, 0);
        assert!(rep1.child_tombstone_verified);
        assert_eq!(rep1.closed_tombstones, 1);
        assert_eq!(rep1.trace_sha256, rep2.trace_sha256);
    }
    assert!(run_hand_worked_12_unit_trace(8192).is_err());
}

#[test]
fn fos_vfw_live_census_and_foreign_reference_survival() {
    run_fos_vfw_foreign_reference_survival().expect("foreign ref must survive sender release");
    for page_size in VALID_PAGE_SIZES {
        let rep = run_fos_vfw_omitted_retained_mapping(page_size).expect("fos-vfw control");
        assert!(rep.detected, "omitted retained mapping must be caught");
        assert_eq!(rep.missing_owner, Some(2));
        assert_eq!(rep.observed_fault, "Budget");

        // The census is checked after every step of the foreign-reference trace.
        let clean = first_census_break(page_size, None).expect("clean walk");
        assert_eq!(
            clean, None,
            "page {page_size}: the clean trace broke the census"
        );
        let first = |at, region, delta| {
            first_census_break(page_size, Some(CensusDrift { at, region, delta }))
                .expect("walk")
                .unwrap_or_else(|| panic!("page {page_size}: drift at step {at} went unseen"))
        };
        // Unmatched retirement: releasing the sender's entry (step 6) retires a second,
        // nonexistent entry. The walk stops there, naming the sender's region.
        let retire = first(6, 1, -1);
        assert_eq!((retire.step, retire.owner), (6, 1), "{retire:?}");
        assert_eq!((retire.expected, retire.observed), (1, 0), "{retire:?}");
        assert!(retire.oracle_fault.is_some(), "oracle missed {retire:?}");
        // Untracked reference: the transfer (step 5) never reaches the receiver's census.
        let untracked = first(5, 2, -1);
        assert_eq!((untracked.step, untracked.owner), (5, 2), "{untracked:?}");
        assert!(
            untracked.oracle_fault.is_some(),
            "oracle missed {untracked:?}"
        );
        // At its first occurrence: a drift seeded at any step is reported at that step,
        // never earlier and never later.
        for at in 1..=7 {
            let hit = first(at, 1, 1);
            assert_eq!((hit.step, hit.owner), (at, 1), "{hit:?}");
        }
    }

    // Dangling out-of-bounds object home and entry owner must fail live census verification.
    let mut dangling_model = fos_reference::Model::new(4);
    dangling_model
        .step(fos_reference::Op::Create(fos_reference::ROOT, 7))
        .expect("create object");
    let mut bad_home = dangling_model.state().clone();
    bad_home.objects[0].home = 99;
    assert_eq!(
        fos_oracle_readiness::verify_live_census(&bad_home),
        Err((99, 1, 0))
    );
    let mut bad_owner = dangling_model.state().clone();
    bad_owner.entries.get_mut(&0).expect("slot 0").owner = 77;
    assert_eq!(
        fos_oracle_readiness::verify_live_census(&bad_owner),
        Err((77, 1, 0))
    );
    // Dangling entry.object, dangling active guest, and live resources owned by a Closed region
    // must all fail live census verification.
    let mut bad_obj = dangling_model.state().clone();
    bad_obj.entries.get_mut(&0).expect("slot 0").object = 99;
    assert!(fos_oracle_readiness::verify_live_census(&bad_obj).is_err());

    let mut bad_guest = dangling_model.state().clone();
    bad_guest.guests.push(fos_reference::Guest {
        home: fos_reference::ROOT,
        region: 88,
        active: true,
    });
    assert_eq!(
        fos_oracle_readiness::verify_live_census(&bad_guest),
        Err((88, 1, 0))
    );
    let mut bad_guest_home = dangling_model.state().clone();
    bad_guest_home.guests.push(fos_reference::Guest {
        home: 66,
        region: fos_reference::ROOT,
        active: true,
    });
    assert_eq!(
        fos_oracle_readiness::verify_live_census(&bad_guest_home),
        Err((66, 1, 0))
    );

    let mut closed_with_entry = dangling_model.state().clone();
    closed_with_entry.accounts[fos_reference::ROOT].phase = fos_reference::Phase::Closed;
    assert!(fos_oracle_readiness::verify_live_census(&closed_with_entry).is_err());

    let mut closed_ob_model = fos_reference::Model::new(4);
    closed_ob_model
        .step(fos_reference::Op::Carve(fos_reference::ROOT, 2))
        .expect("carve child");
    closed_ob_model
        .step(fos_reference::Op::Reserve(1, 1))
        .expect("reserve obligation");
    let mut closed_with_ob = closed_ob_model.state().clone();
    closed_with_ob.accounts[1].phase = fos_reference::Phase::Closed;
    assert_eq!(
        fos_oracle_readiness::verify_live_census(&closed_with_ob),
        Err((1, 0, 1))
    );

    let mut closed_guest_model = fos_reference::Model::new(4);
    closed_guest_model
        .step(fos_reference::Op::Carve(fos_reference::ROOT, 2))
        .expect("carve child");
    let mut closed_with_guest = closed_guest_model.state().clone();
    closed_with_guest.accounts[1].phase = fos_reference::Phase::Closed;
    closed_with_guest.guests.push(fos_reference::Guest {
        home: fos_reference::ROOT,
        region: 1,
        active: true,
    });
    assert_eq!(
        fos_oracle_readiness::verify_live_census(&closed_with_guest),
        Err((1, 0, 1))
    );
}

#[test]
fn fos_1iq_budget_terms_and_double_refund_detection() {
    for page_size in VALID_PAGE_SIZES {
        let rep = run_fos_1iq_double_refund(page_size).expect("fos-1iq control");
        assert!(rep.detected, "double refund must be caught immediately");
        assert_eq!(rep.observed_fault, "Budget");
    }
}

#[test]
fn fos_lt0_attenuated_transferred_handle_and_obsolete_generation_controls() {
    for page_size in VALID_PAGE_SIZES {
        let (revived, stale_gen) = run_fos_lt0_controls(page_size).expect("fos-lt0 controls");
        assert!(revived.detected, "revived rights must trip Rights oracle");
        assert_eq!(revived.observed_fault, "Rights");
        assert_eq!(revived.failing_step, 5);
        assert!(
            stale_gen.detected,
            "obsolete generation after slot reuse must trip Authority oracle"
        );
        assert_eq!(stale_gen.observed_fault, "Authority");
        // Both vacant slots are filled before the stale read, at steps 7 and 8.
        assert_eq!(stale_gen.failing_step, 9);
        assert_eq!(
            stale_gen.trace_sha256,
            fos_oracle_readiness::sha256::sha256_hex(
                format!("fos-lt0|obsolete-gen|page={page_size}|step=9|fault=Authority").as_bytes()
            )
        );

        // Revoked-ancestor reuse: the moved child's first use after the ancestor's revoke
        // is refused; a forged success there and an un-revoke at the revoke are both caught
        // at that step.
        let (forged_read, unrevoked) =
            run_fos_lt0_revoked_ancestor(page_size).expect("fos-lt0 revoked-ancestor control");
        assert!(forged_read.detected, "{forged_read:?}");
        assert_eq!(forged_read.failing_step, 7);
        assert!(unrevoked.detected, "{unrevoked:?}");
        assert_eq!(unrevoked.failing_step, 6);

        // Valid rehome with unchanged holder and rights (`fos-3xbya`), plus seeded
        // missing-right, forged-holder, omitted-home, unfunded, and closing controls.
        let rehome_reports = run_fos_lt0_rehome(page_size).expect("fos-lt0 rehome controls");
        for (rep, expected_step, expected_fault) in rehome_reports
            .iter()
            .zip([9, 10, 10, 14, 16])
            .zip(["Authority", "Rights", "Ownership", "Budget", "Phase"])
            .map(|((r, s), f)| (r, s, f))
        {
            assert!(rep.detected, "{rep:?}");
            assert_eq!(rep.failing_step, expected_step, "{rep:?}");
            assert_eq!(rep.observed_fault, expected_fault, "{rep:?}");
        }
    }
}

#[test]
fn fos_ofj_quiescence_and_obligation_linearity_controls() {
    for page_size in VALID_PAGE_SIZES {
        let (past_close, dup_settle, active_guest) =
            run_fos_ofj_controls(page_size).expect("fos-ofj controls");
        assert!(
            past_close.detected,
            "obligation retained past Closed must be caught"
        );
        assert!(
            dup_settle.detected,
            "duplicate obligation settlement must trip Settlement oracle"
        );
        assert_eq!(dup_settle.observed_fault, "Settlement");
        assert!(
            active_guest.detected,
            "premature finalize with active guest must trip Quiescence oracle"
        );
        assert_eq!(active_guest.observed_fault, "Quiescence");
    }

    // `LAB.04 G1 readiness` (`fos-qpdoa`: `fos-xrf8`, `fos-1t1z`): verify all 15 frozen G1 cases
    // deterministically and prove every seeded defect stops at its exact first invalid transition!
    for &case_id in fos_oracle_readiness::g1::FROZEN_G1_CASE_IDS {
        let rep1 = fos_oracle_readiness::g1::run_g1_case(case_id).expect("G1 case runs");
        let rep2 = fos_oracle_readiness::g1::run_g1_case(case_id).expect("G1 replay runs");
        if let Ok(run) = std::env::var("FOS_G1_RUN") {
            println!(
                "row=g1-observation {run} {case_id} {} {} {}-{}",
                rep1.step_count,
                rep1.failing_step.unwrap_or(0),
                rep1.observed_fault.as_deref().unwrap_or("clean"),
                rep1.page_size,
            );
        }
        assert!(rep1.passed, "G1 case `{case_id}` failed: {rep1:?}");
        assert_eq!(rep1.trace_sha256, rep2.trace_sha256, "replay determinism");
        assert_eq!(rep1, rep2, "G1 replay changed a transition");
        if rep1.expects_fault {
            assert!(
                rep1.failing_step.is_some() && rep1.observed_fault.is_some(),
                "seeded fault `{case_id}` must report failing_step and observed_fault"
            );
        } else {
            assert_eq!(rep1.failing_step, None);
            assert_eq!(rep1.observed_fault, None);
        }
    }
    assert!(fos_oracle_readiness::g1::run_g1_case("unknown-case").is_err());

    // Regression checks for hardened G1 oracles:
    use fos_oracle_readiness::g1::{
        CancelEvent, DirtyEvent, DriverEvent, check_cancel_bound_trace,
        check_dirty_page_census_trace, check_driver_trace,
    };
    // ORA-1: duplicate DeviceComplete, un-armed DeliverIrqWake / coalesced_count==0, WaitForIrq woke without irq_pending.
    let dup_complete = check_driver_trace(&[
        DriverEvent::SubmitDma { buf_id: 1, desc_id: 1 },
        DriverEvent::DeviceComplete { buf_id: 1, desc_id: 1 },
        DriverEvent::DeviceComplete { buf_id: 1, desc_id: 1 },
    ])
    .expect_err("duplicate DeviceComplete must fail");
    assert_eq!(
        (dup_complete.step, dup_complete.fault),
        (3, "DmaOwnershipViolation")
    );
    let unarmed_wake = check_driver_trace(&[
        DriverEvent::SubmitDma {
            buf_id: 1,
            desc_id: 1,
        },
        DriverEvent::DeviceComplete {
            buf_id: 1,
            desc_id: 1,
        },
        DriverEvent::DeliverIrqWake { coalesced_count: 1 },
    ])
    .expect_err("DeliverIrqWake without irq_pending must fail");
    assert_eq!(
        (unarmed_wake.step, unarmed_wake.fault),
        (3, "MissedProgress")
    );
    let zero_coalesced = check_driver_trace(&[
        DriverEvent::SubmitDma {
            buf_id: 1,
            desc_id: 1,
        },
        DriverEvent::ArmIrq {
            recheck_empty: true,
        },
        DriverEvent::DeviceComplete {
            buf_id: 1,
            desc_id: 1,
        },
        DriverEvent::DeliverIrqWake { coalesced_count: 0 },
    ])
    .expect_err("DeliverIrqWake with coalesced_count=0 must fail");
    assert_eq!(
        (zero_coalesced.step, zero_coalesced.fault),
        (4, "MissedProgress")
    );
    let spurious_wait = check_driver_trace(&[
        DriverEvent::SubmitDma {
            buf_id: 1,
            desc_id: 1,
        },
        DriverEvent::DeviceComplete {
            buf_id: 1,
            desc_id: 1,
        },
        DriverEvent::ArmIrq {
            recheck_empty: false,
        },
        DriverEvent::WaitForIrq { woke: true },
    ])
    .expect_err("WaitForIrq woke=true without irq_pending must fail");
    assert_eq!(
        (spurious_wait.step, spurious_wait.fault),
        (4, "MissedProgress")
    );

    // ORA-2: forged protected_settled=true on unsettled page must fail.
    let forged_settled = check_dirty_page_census_trace(
        4096,
        &[
            DirtyEvent::MarkDirty {
                page_id: 1,
                new_gen: 1,
            },
            DirtyEvent::DropRetainedCharge {
                page_id: 1,
                protected_settled: true,
                loss_recorded: false,
            },
        ],
    )
    .expect_err("forged protected_settled must fail");
    assert_eq!(
        (forged_settled.step, forged_settled.fault),
        (2, "DirtyPageCensus")
    );

    // ORA-3: ticket_gen==0, duplicate IssueTicket, and valid out-of-order stale completion after newer gen settled.
    assert_eq!(
        check_dirty_page_census_trace(
            4096,
            &[
                DirtyEvent::MarkDirty {
                    page_id: 1,
                    new_gen: 1
                },
                DirtyEvent::IssueTicket {
                    page_id: 1,
                    ticket_gen: 0
                },
            ],
        )
        .expect_err("ticket_gen=0 must fail")
        .step,
        2
    );
    assert_eq!(
        check_dirty_page_census_trace(
            4096,
            &[
                DirtyEvent::MarkDirty {
                    page_id: 1,
                    new_gen: 1
                },
                DirtyEvent::IssueTicket {
                    page_id: 1,
                    ticket_gen: 1
                },
                DirtyEvent::IssueTicket {
                    page_id: 1,
                    ticket_gen: 1
                },
            ],
        )
        .expect_err("duplicate ticket must fail")
        .step,
        3
    );
    check_dirty_page_census_trace(
        4096,
        &[
            DirtyEvent::MarkDirty {
                page_id: 1,
                new_gen: 1,
            },
            DirtyEvent::IssueTicket {
                page_id: 1,
                ticket_gen: 1,
            },
            DirtyEvent::MarkDirty {
                page_id: 1,
                new_gen: 2,
            },
            DirtyEvent::IssueTicket {
                page_id: 1,
                ticket_gen: 2,
            },
            DirtyEvent::CompleteWriteback {
                page_id: 1,
                ticket_gen: 2,
                clears_dirty: true,
            },
            DirtyEvent::CompleteWriteback {
                page_id: 1,
                ticket_gen: 1,
                clears_dirty: false,
            },
        ],
    )
    .expect("valid out-of-order stale completion after newer gen settled must pass");

    // ORA-4: overlapping RequestCancel reset and u64::MAX cleanup_spent saturation bypass.
    let overlap_cancel = check_cancel_bound_trace(&[
        CancelEvent::RequestCancel {
            cleanup_budget: 2,
            starvation_bound: 1,
        },
        CancelEvent::DispatchLane {
            is_cancel_lane: false,
            cleanup_cost: 0,
        },
        CancelEvent::RequestCancel {
            cleanup_budget: 2,
            starvation_bound: 1,
        },
    ])
    .expect_err("overlapping RequestCancel must fail");
    assert_eq!(
        (overlap_cancel.step, overlap_cancel.fault),
        (3, "CancelBound")
    );
    let sat_overrun = check_cancel_bound_trace(&[
        CancelEvent::RequestCancel {
            cleanup_budget: u64::MAX,
            starvation_bound: 1,
        },
        CancelEvent::DispatchLane {
            is_cancel_lane: true,
            cleanup_cost: u64::MAX,
        },
        CancelEvent::DispatchLane {
            is_cancel_lane: true,
            cleanup_cost: 1,
        },
    ])
    .expect_err("u64::MAX + 1 cleanup_spent must fail");
    assert_eq!((sat_overrun.step, sat_overrun.fault), (3, "CancelBound"));

    // Wave 8 G1 oracle soundness regressions:
    // 1. Driver oracle: armed wait with in-flight DMA passes; disarmed sleep with in-flight DMA
    //    and duplicate active desc_id aliasing across buffers both fail closed.
    check_driver_trace(&[
        DriverEvent::SubmitDma {
            buf_id: 1,
            desc_id: 10,
        },
        DriverEvent::ArmIrq {
            recheck_empty: true,
        },
        DriverEvent::WaitForIrq { woke: false },
    ])
    .expect("armed wait with in-flight DMA and no completions must pass");
    let disarmed_sleep = check_driver_trace(&[
        DriverEvent::SubmitDma {
            buf_id: 1,
            desc_id: 10,
        },
        DriverEvent::WaitForIrq { woke: false },
    ])
    .expect_err("disarmed WaitForIrq with in-flight DMA must fail");
    assert_eq!(
        (disarmed_sleep.step, disarmed_sleep.fault),
        (2, "MissedProgress")
    );
    let dup_desc = check_driver_trace(&[
        DriverEvent::SubmitDma {
            buf_id: 1,
            desc_id: 10,
        },
        DriverEvent::SubmitDma {
            buf_id: 2,
            desc_id: 10,
        },
    ])
    .expect_err("aliasing active desc_id across two buffers must fail");
    assert_eq!(
        (dup_desc.step, dup_desc.fault),
        (2, "DmaOwnershipViolation")
    );

    // 2. Dirty-page census oracle: unsupported page_size (0 or 8192) cannot bypass retained-charge
    //    checks, and re-issuing a ticket for an already-settled generation fails closed.
    let zero_page_bypass = check_dirty_page_census_trace(
        0,
        &[
            DirtyEvent::MarkDirty {
                page_id: 1,
                new_gen: 1,
            },
            DirtyEvent::DropRetainedCharge {
                page_id: 1,
                protected_settled: false,
                loss_recorded: false,
            },
        ],
    )
    .expect_err("page_size=0 must be rejected before tracking charges");
    assert_eq!(
        (zero_page_bypass.step, zero_page_bypass.fault),
        (0, "DirtyPageCensus")
    );
    let bad_page =
        check_dirty_page_census_trace(8192, &[]).expect_err("unsupported page_size=8192 must fail");
    assert_eq!((bad_page.step, bad_page.fault), (0, "DirtyPageCensus"));
    let reissue_settled = check_dirty_page_census_trace(
        4096,
        &[
            DirtyEvent::MarkDirty {
                page_id: 1,
                new_gen: 1,
            },
            DirtyEvent::IssueTicket {
                page_id: 1,
                ticket_gen: 1,
            },
            DirtyEvent::CompleteWriteback {
                page_id: 1,
                ticket_gen: 1,
                clears_dirty: true,
            },
            DirtyEvent::MarkDirty {
                page_id: 1,
                new_gen: 2,
            },
            DirtyEvent::IssueTicket {
                page_id: 1,
                ticket_gen: 1,
            },
        ],
    )
    .expect_err("re-issuing ticket for already-settled gen must fail");
    assert_eq!(
        (reissue_settled.step, reissue_settled.fault),
        (5, "DirtyPageCensus")
    );

    // 3. Cancel-bound oracle: pre-cancel non-cancel dispatch is valid; finalize without cancel,
    //    double finalize, cancel-lane dispatch without active cancel, and nonzero cleanup_cost on
    //    non-cancel lane all fail closed.
    check_cancel_bound_trace(&[
        CancelEvent::DispatchLane {
            is_cancel_lane: false,
            cleanup_cost: 0,
        },
        CancelEvent::RequestCancel {
            cleanup_budget: 2,
            starvation_bound: 1,
        },
        CancelEvent::DispatchLane {
            is_cancel_lane: true,
            cleanup_cost: 2,
        },
        CancelEvent::CleanFinalize,
    ])
    .expect("valid pre-cancel work followed by bounded cancel and clean finalize must pass");
    assert_eq!(
        check_cancel_bound_trace(&[CancelEvent::CleanFinalize])
            .expect_err("CleanFinalize without RequestCancel must fail")
            .step,
        1
    );
    assert_eq!(
        check_cancel_bound_trace(&[CancelEvent::ForcedFinalize])
            .expect_err("ForcedFinalize without RequestCancel must fail")
            .step,
        1
    );
    assert_eq!(
        check_cancel_bound_trace(&[
            CancelEvent::RequestCancel {
                cleanup_budget: 2,
                starvation_bound: 1,
            },
            CancelEvent::CleanFinalize,
            CancelEvent::ForcedFinalize,
        ])
        .expect_err("double finalize must fail")
        .step,
        3
    );
    assert_eq!(
        check_cancel_bound_trace(&[CancelEvent::DispatchLane {
            is_cancel_lane: true,
            cleanup_cost: 0,
        }])
        .expect_err("cancel-lane dispatch without active cancel must fail")
        .step,
        1
    );
    assert_eq!(
        check_cancel_bound_trace(&[CancelEvent::DispatchLane {
            is_cancel_lane: false,
            cleanup_cost: 5,
        }])
        .expect_err("nonzero cleanup_cost on non-cancel lane must fail")
        .step,
        1
    );
}
