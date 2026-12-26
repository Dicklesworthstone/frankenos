//! `NUC.15 G2` integration tests (`fos-ep73i`: `fos-ijbq`, `fos-wvnr`, `fos-qur2`, `fos-dz8i`, `fos-s5kz`).
#![forbid(unsafe_code)]

use fos_nucleus_region::reclaim_ctrl::{
    AccessedBitSampler, IsaSamplingMode, PageClass, ReclaimController, S3Queue,
};

#[test]
fn fos_ijbq_foreign_mapping_charges_home_once_and_preserves_sealed_cache_floor() {
    let mut rc = ReclaimController::new(4, 2);
    rc.register_region(1, 2); // home region 1 has mapped-sealed floor of 2 pages!
    rc.register_region(2, 0); // foreign mapper region 2

    // Insert 1 anonymous page owned by region 1 and 3 sealed-cache pages owned by region 1
    rc.insert_page(10, 1, PageClass::Anonymous, S3Queue::Small, false, false)
        .unwrap();
    rc.insert_page(20, 1, PageClass::SealedCache, S3Queue::Small, false, false)
        .unwrap();
    rc.insert_page(21, 1, PageClass::SealedCache, S3Queue::Small, false, false)
        .unwrap();
    rc.insert_page(22, 1, PageClass::SealedCache, S3Queue::Small, false, false)
        .unwrap();

    // Touch anonymous page 10 TWICE through foreign region 2 -> charges home region 1 ONCE, foreign 0!
    assert_eq!(rc.touch_page_via_mapping(10, 2), Ok(1));
    assert_eq!(rc.touch_page_via_mapping(10, 2), Ok(1));
    assert_eq!(rc.region_ledger(1).unwrap().anonymous_pages_charged, 1);
    assert_eq!(rc.region_ledger(2).unwrap().anonymous_pages_charged, 0);

    // Reclaim under pressure -> at most 1 sealed page evicted; 2 sealed pages preserved for floor!
    rc.adaptation_enabled = false;
    let evicted = rc.reclaim_clean(4);
    assert!(evicted.contains(&10));
    assert_eq!(
        rc.region_ledger(1).unwrap().sealed_mapped_pages,
        2,
        "reclaim must never drop mapped sealed cache below sealed_floor_pages"
    );

    // Regression: re-inserting an existing page_id unwinds its old region charge cleanly
    // without inflating `sealed_mapped_pages` or duplicating queue entries.
    let surviving_sealed = if evicted.contains(&20) { 21 } else { 20 };
    rc.insert_page(
        surviving_sealed,
        1,
        PageClass::SealedCache,
        S3Queue::Main,
        false,
        false,
    )
    .unwrap();
    assert_eq!(
        rc.region_ledger(1).unwrap().sealed_mapped_pages,
        2,
        "re-inserting a tracked sealed page must not double-count sealed_mapped_pages"
    );

    // Regression: re-registering an existing region to adjust its floor must preserve live charges.
    rc.register_region(1, 3);
    let ledger_after_rereg = rc.region_ledger(1).unwrap();
    assert_eq!(ledger_after_rereg.sealed_floor_pages, 3);
    assert_eq!(ledger_after_rereg.sealed_mapped_pages, 2);
}

#[test]
fn fos_wvnr_fixed_fallback_reclaims_clean_pages_deterministically_with_adaptation_disabled() {
    let run_fixed = || {
        let mut rc = ReclaimController::new(0, 2);
        rc.adaptation_enabled = false; // Doctrine C7 single off switch!
        rc.register_region(1, 0);
        // Dirty page 100, clean Small pages 101, 102, clean Main page 200
        rc.insert_page(100, 1, PageClass::CleanFile, S3Queue::Small, true, false)
            .unwrap();
        rc.insert_page(101, 1, PageClass::CleanFile, S3Queue::Small, false, false)
            .unwrap();
        rc.insert_page(102, 1, PageClass::CleanFile, S3Queue::Small, false, false)
            .unwrap();
        rc.insert_page(200, 1, PageClass::CleanFile, S3Queue::Main, false, false)
            .unwrap();
        // Touch 101 heavily; with adaptation disabled, fixed fallback still evicts 101 before Main 200!
        let _ = rc.touch_page_via_mapping(101, 1);
        let evicted = rc.reclaim_clean(3);
        (evicted, rc.decision_log().to_vec())
    };
    let (ev1, log1) = run_fixed();
    let (ev2, log2) = run_fixed();
    assert_eq!(ev1, vec![101, 102, 200], "clean Small then Main, skipping dirty 100");
    assert_eq!(ev1, ev2, "fixed fallback must be bit-for-bit reproducible");
    assert_eq!(log1, log2);
}

#[test]
fn fos_qur2_fos_dz8i_reserved_writeback_under_zero_credits_and_cross_isa_sampling() {
    // fos-qur2: 0 free pages, 0 ordinary credits, pre-reserved writeback slots flush dirty pages cleanly!
    let mut rc = ReclaimController::new(0, 2);
    rc.register_region(1, 0);
    rc.insert_page(301, 1, PageClass::CleanFile, S3Queue::Small, true, false)
        .unwrap();
    rc.insert_page(302, 1, PageClass::CleanFile, S3Queue::Small, true, false)
        .unwrap();
    assert_eq!(rc.free_pages, 0);
    assert_eq!(rc.ordinary_alloc_credits, 0);

    let flushed = rc
        .flush_dirty_with_reserve(2)
        .expect("reserved writeback must make progress");
    assert_eq!(flushed, vec![301, 302]);
    assert_eq!(rc.fresh_allocations_during_writeback, 0);
    assert_eq!(rc.lazy_faults_during_writeback, 0);
    assert_eq!(rc.dirty_pages_flushed, 2);
    // Now those flushed pages are clean and reclaimable!
    assert_eq!(rc.reclaim_clean(2), vec![301, 302]);
    assert_eq!(rc.free_pages, 2);
    // A page passed over because it was dirty is found again once it is clean, and the
    // reserve is as large as before.
    for (page, dirty) in [(303, true), (304, false)] {
        rc.insert_page(page, 1, PageClass::CleanFile, S3Queue::Small, dirty, false)
            .unwrap();
    }
    assert_eq!(rc.reclaim_clean(2), vec![304]);
    assert_eq!(rc.flush_dirty_with_reserve(2), Ok(vec![303]));
    assert_eq!(rc.reclaim_clean(2), vec![303]);

    // fos-dz8i: cross-ISA accessed-bit sampling on BOTH x86_64 and aarch64!
    for mode in [
        IsaSamplingMode::X86HardwarePteA,
        IsaSamplingMode::Aarch64SoftwareAfFault,
    ] {
        let mut sampler = AccessedBitSampler::new(mode, &[1, 2]);
        assert!(sampler.simulate_memory_touch(1));
        assert_eq!(sampler.sample_and_rearm(), vec![1]);
        // Second touchless interval observes 0 accesses (rearmed cleanly!)
        assert!(sampler.sample_and_rearm().is_empty());
        if mode == IsaSamplingMode::X86HardwarePteA {
            assert_eq!(sampler.af_traps_for(1), 0);
        } else {
            assert_eq!(sampler.af_traps_for(1), 1);
            assert_eq!(sampler.af_traps_for(2), 0);
        }
    }
}

/// `fos-gmu0o.7`: each decision of the controller has its own step, in order,
/// and a flush hands back every reserve slot it took.
#[test]
fn fos_gmu0o_7_reclaim_decisions_have_their_own_steps_and_writeback_returns_its_slots() {
    let mut rc = ReclaimController::new(0, 2);
    rc.register_region(1, 0);
    for id in [401, 402, 403] {
        rc.insert_page(id, 1, PageClass::CleanFile, S3Queue::Small, true, false)
            .unwrap();
    }
    assert_eq!(rc.flush_dirty_with_reserve(3), Ok(vec![401, 402]));
    assert_eq!(rc.writeback_reserve_slots, 2);
    assert_eq!(rc.flush_dirty_with_reserve(3), Ok(vec![403]));
    assert_eq!(rc.writeback_reserve_slots, 2);
    assert_eq!(rc.reclaim_clean(3), vec![401, 402, 403]);
    assert!(rc.reclaim_clean(1).is_empty());
    let steps: Vec<u64> = rc.decision_log().iter().map(|d| d.step).collect();
    assert_eq!(steps, (1..=7).collect::<Vec<u64>>());
}
