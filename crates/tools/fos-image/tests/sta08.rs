//! `STA.08 G3` integration tests (`fos-3uook`: `fos-uwmif`, `fos-g6uik`,
//! `fos-hgl71`, `fos-sj7rg`, `fos-0c1ty`, `fos-sulbf`, `fos-jtrdg`).
#![forbid(unsafe_code)]

use fos_image::ed25519_sign::public_key_from_seed;
use fos_image::installer::validate_disposable_target;
use fos_image::journal::{JournalError, SlotId};
use fos_image::update::{
    BootResult, ExecutionPhase, FloorTransitionAuth, FormatTable, HealthCreditOutcome, HealthCut,
    SignedChannelIndex, SignedSlotManifest, SlotStatus, UpdateEngine, UpdateError,
    WarmHealthDeclaration, run_sta08_case,
};
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn fos_uwmif_fos_g6uik_inactive_staging_cold_warm_separation_and_witness_endurance() {
    let r1 = run_sta08_case("fos-uwmif").expect("fos-uwmif");
    assert!(r1.contains("\"status\":\"passed\""), "unexpected: {r1}");
    assert!(r1.contains("\"esp_writes\":0"), "expected 0 FAT writes: {r1}");

    let r2 = run_sta08_case("fos-g6uik").expect("fos-g6uik");
    assert!(r2.contains("\"status\":\"passed\""), "unexpected: {r2}");
    assert!(r2.contains("\"cold_writes_during_seals\":0"), "unexpected: {r2}");
}

#[test]
fn fos_hgl71_fos_sj7rg_thresholds_crash_cuts_and_floor_pending_reconciliation() {
    let r1 = run_sta08_case("fos-hgl71").expect("fos-hgl71");
    assert!(r1.contains("\"thresholds_verified\":3"), "unexpected: {r1}");
    assert!(r1.contains("\"fourth_trial_boot_prohibited\":true"), "unexpected: {r1}");

    let r2 = run_sta08_case("fos-sj7rg").expect("fos-sj7rg");
    assert!(r2.contains("\"final_floor\":3"), "unexpected: {r2}");
    assert!(r2.contains("\"physical_nv_writes\":2"), "unexpected: {r2}");

    // Fresh-eyes regression: reject host-bricking FloorTransitionAuth (wrong old_floor or
    // target_floor above committed/candidate rollback_counter) and traversal/double-slash device paths.
    let root_seed = [0x11u8; 32];
    let admin_seed = [0x22u8; 32];
    let payload_a = b"STA08-FLOOR-A".to_vec();
    let man_a = SignedSlotManifest::create_signed(
        "1.0.0",
        "b1",
        &payload_a,
        2,
        false,
        FormatTable::v1(),
        &root_seed,
    );
    let mut eng = UpdateEngine::bootstrap(
        "host-floor-check",
        public_key_from_seed(&root_seed),
        public_key_from_seed(&admin_seed),
        [0x33; 32],
        [0x44; 32],
        man_a.clone(),
        payload_a,
    )
    .unwrap();
    // Raising floor above committed SlotA rollback_counter=2 MUST be refused (would brick host!).
    let brick_idle = FloorTransitionAuth::create_signed(
        901,
        "host-floor-check",
        2,
        5,
        man_a.payload_digest,
        true,
        2500,
        &admin_seed,
    );
    assert_eq!(
        eng.initiate_floor_raise(brick_idle, 1500),
        Err(UpdateError::RollbackBelowFloor {
            candidate: 2,
            floor: 5
        })
    );
    let payload_b = b"STA08-FLOOR-B".to_vec();
    let man_b = SignedSlotManifest::create_signed(
        "1.1.0",
        "b2",
        &payload_b,
        3,
        true,
        FormatTable::v1(),
        &root_seed,
    );
    let idx_b = SignedChannelIndex::create_signed("stable", &man_b, 1000, 2000, &root_seed);
    eng.stage_inactive_slot(&idx_b, man_b.clone(), &payload_b, 1500, 2, None)
        .unwrap();
    // Wrong old_floor (1 != 2) and target_floor above candidate rollback (4 > 3) MUST fail!
    let bad_old = FloorTransitionAuth::create_signed(
        902,
        "host-floor-check",
        1,
        3,
        man_b.payload_digest,
        true,
        2500,
        &admin_seed,
    );
    assert_eq!(
        eng.arm_trial(90, 1, BTreeMap::new(), Some(bad_old), 1500),
        Err(UpdateError::InvalidFloorAuthorization)
    );
    let bad_target = FloorTransitionAuth::create_signed(
        903,
        "host-floor-check",
        2,
        4,
        man_b.payload_digest,
        true,
        2500,
        &admin_seed,
    );
    assert_eq!(
        eng.arm_trial(90, 1, BTreeMap::new(), Some(bad_target), 1500),
        Err(UpdateError::InvalidFloorAuthorization)
    );
    for evil in [
        "//dev/sda.img",
        "/tmp/../dev/sda.img",
        "/private/etc/pwn.img",
        "/private/var/db/pwn.raw",
        "/var/db/pwn.img",
        "/sbin/pwn.img",
        "/root/pwn.raw",
    ] {
        assert!(
            validate_disposable_target(Path::new(evil)).is_err(),
            "disposable target guardrail must reject {evil}"
        );
    }

    // Fresh-eyes regressions:
    // (1) Inverted channel validity window (expires_at < issued_at) must fail closed.
    let inverted_idx = SignedChannelIndex::create_signed("stable", &man_b, 2000, 1000, &root_seed);
    assert!(matches!(
        inverted_idx.verify(&public_key_from_seed(&root_seed), 500),
        Err(UpdateError::ChannelIndexExpired { .. })
    ));

    // (2) stage_inactive_slot must refuse overwriting an active Trial slot.
    let ok_auth = FloorTransitionAuth::create_signed(
        904,
        "host-floor-check",
        2,
        3,
        man_b.payload_digest,
        true,
        2500,
        &admin_seed,
    );
    eng.arm_trial(91, 1, BTreeMap::new(), Some(ok_auth.clone()), 1500)
        .unwrap();
    let payload_c = b"STA08-OVERWRITE-TRIAL".to_vec();
    let man_c = SignedSlotManifest::create_signed(
        "1.2.0",
        "b3",
        &payload_c,
        3,
        false,
        FormatTable::v1(),
        &root_seed,
    );
    let idx_c = SignedChannelIndex::create_signed("stable", &man_c, 1000, 2000, &root_seed);
    assert_eq!(
        eng.stage_inactive_slot(&idx_c, man_c.clone(), &payload_c, 1500, 1, None),
        Err(UpdateError::Journal(JournalError::TrialAlreadyActive(91)))
    );

    // (3) submit_health_declaration commit failure (corrupt candidate slot) must not mutate
    // credited_boots, slot statuses, or floor_pending.
    let BootResult::LaunchedTrial { boot_id, .. } = eng.loader_select_and_boot(100, false).unwrap()
    else {
        panic!("expected trial boot");
    };
    let saved_byte = eng.slot_b.as_ref().unwrap().payload[0];
    eng.slot_b.as_mut().unwrap().payload[0] ^= 0xff;
    let decl = WarmHealthDeclaration::create(
        &[0x44; 32],
        91,
        boot_id,
        SlotId::SlotB,
        man_b.payload_digest,
        50,
    );
    assert_eq!(
        eng.submit_health_declaration(decl.clone(), None),
        Err(UpdateError::PayloadDigestMismatch)
    );
    assert!(!eng.credited_boots.contains_key(&boot_id));
    assert!(eng.floor_pending.is_none());
    assert_eq!(eng.slot_a.as_ref().unwrap().status, SlotStatus::Committed);
    assert_eq!(eng.slot_b.as_ref().unwrap().status, SlotStatus::Trial);
    // Restoring the corrupted byte allows the exact same health declaration to commit cleanly.
    eng.slot_b.as_mut().unwrap().payload[0] = saved_byte;
    // A recovered terminal declaration sets the same floor fence as a
    // direct submission. It cannot launch the committed slot in this call.
    let mut recovered = eng.clone();
    assert_eq!(
        recovered.submit_health_declaration(decl.clone(), Some(HealthCut::AfterWarmWrite)),
        Ok(HealthCreditOutcome::InterruptedAfterWarmWrite { boot_id })
    );
    assert_eq!(recovered.cold_selector(), eng.cold_selector());
    assert!(recovered.floor_pending.is_none());
    let next = recovered.next_boot_id;
    assert_eq!(
        recovered.loader_select_and_boot(200, false),
        Ok(BootResult::AwaitingFloor {
            slot: SlotId::SlotB
        })
    );
    assert_eq!(recovered.next_boot_id, next);
    assert_eq!(recovered.active_boot_id, None);
    assert_eq!(
        recovered.loader_select_and_boot(200, false),
        Err(UpdateError::FloorPendingBlocksOperation)
    );
    let mut cut = eng.clone();
    cut.submit_health_declaration(decl.clone(), Some(HealthCut::BeforeWitness))
        .unwrap();
    assert_eq!(cut.witness_records, eng.witness_records);
    assert_eq!(
        cut.loader_select_and_boot(200, false),
        Err(UpdateError::FloorPendingBlocksOperation)
    );
    assert!(eng.submit_health_declaration(decl, None).is_ok());
    assert!(eng.floor_pending.is_some());
    assert_eq!(recovered.floor_pending, eng.floor_pending);
    assert_eq!(recovered.cold_selector(), eng.cold_selector());
    assert_eq!(recovered.witness_records, eng.witness_records);
    assert_eq!(
        cut.step_floor_pending(ExecutionPhase::PreSeparatorLoader, false),
        Ok(true)
    );
    assert!(cut.witness_records.starts_with(&eng.witness_records));
    assert_eq!(cut.witness_records.len(), eng.witness_records.len() + 1);

    // A different signed image with the same counter cannot satisfy the
    // pending transition. No NV increment or selector change is permitted.
    let mut replaced = eng.clone();
    let slot = replaced.slot_b.as_mut().unwrap();
    slot.manifest = man_c.clone();
    slot.payload = payload_c.clone();
    assert_eq!(
        replaced.step_floor_pending(ExecutionPhase::PreSeparatorLoader, false),
        Err(UpdateError::SlotSelectionMismatch)
    );
    assert_eq!(replaced.nv_floor.read(), eng.nv_floor.read());
    assert_eq!(
        replaced.nv_floor.physical_writes(),
        eng.nv_floor.physical_writes()
    );
    assert_eq!(replaced.cold_selector(), eng.cold_selector());
    assert_eq!(replaced.cold_partition, eng.cold_partition);
    assert_eq!(replaced.floor_pending, eng.floor_pending);
    assert_eq!(
        eng.step_floor_pending(ExecutionPhase::PreSeparatorLoader, false),
        Ok(true)
    );
    assert_eq!(eng.nv_floor.read(), 3);
    // An ordinary update cannot consume a security release's floor decision.
    eng.stage_inactive_slot(&idx_c, man_c, &payload_c, 1500, 1, None)
        .unwrap();
    let before = eng.cold_selector();
    assert_eq!(
        eng.arm_trial(92, 1, BTreeMap::new(), Some(ok_auth), 1500),
        Err(UpdateError::InvalidFloorAuthorization)
    );
    assert_eq!(eng.cold_selector(), before);
    assert!(eng.pending_security_floor_auth.is_none());
    eng.arm_trial(92, 1, BTreeMap::new(), None, 1500).unwrap();
}

#[test]
fn fos_0c1ty_fos_sulbf_spent_grant_migration_fence_and_dual_journal_recovery() {
    let r1 = run_sta08_case("fos-0c1ty").expect("fos-0c1ty");
    assert!(r1.contains("\"spent_grant_refused_after_rollback\":true"), "unexpected: {r1}");

    let r2 = run_sta08_case("fos-sulbf").expect("fos-sulbf");
    assert!(r2.contains("\"missing_reader_blocked\":true"), "unexpected: {r2}");
    assert!(r2.contains("\"stale_writer_fenced\":true"), "unexpected: {r2}");
    assert!(r2.contains("\"dual_corrupt_recovered_slot\":\"SLOT-B\""), "unexpected: {r2}");

    // Fresh-eyes regression: earlier failed trial digest MUST stay excluded even after a
    // second distinct trial fails (overwriting the single cold.excluded_digest slot), AND
    // dual-corrupt recovery MUST advance the external cold selector generation monotonically.
    let root_seed = [0x11u8; 32];
    let admin_seed = [0x22u8; 32];
    let pay_a = b"MULTI-FAIL-A".to_vec();
    let man_a = SignedSlotManifest::create_signed(
        "1.0.0",
        "mf-a",
        &pay_a,
        1,
        false,
        FormatTable::v1(),
        &root_seed,
    );
    let mut eng = UpdateEngine::bootstrap(
        "host-mf",
        public_key_from_seed(&root_seed),
        public_key_from_seed(&admin_seed),
        [0x33; 32],
        [0x44; 32],
        man_a,
        pay_a,
    )
    .unwrap();
    let pay_f1 = b"MULTI-FAIL-CAND-1".to_vec();
    let man_f1 = SignedSlotManifest::create_signed(
        "1.1.0",
        "mf-1",
        &pay_f1,
        2,
        false,
        FormatTable::v1(),
        &root_seed,
    );
    let idx_f1 = SignedChannelIndex::create_signed("stable", &man_f1, 1000, 2000, &root_seed);
    let pay_f2 = b"MULTI-FAIL-CAND-2".to_vec();
    let man_f2 = SignedSlotManifest::create_signed(
        "1.2.0",
        "mf-2",
        &pay_f2,
        2,
        false,
        FormatTable::v1(),
        &root_seed,
    );
    let idx_f2 = SignedChannelIndex::create_signed("stable", &man_f2, 1000, 2000, &root_seed);

    for (tid, idx, man, pay) in [
        (11u64, &idx_f1, &man_f1, &pay_f1),
        (12u64, &idx_f2, &man_f2, &pay_f2),
    ] {
        eng.stage_inactive_slot(idx, man.clone(), pay, 1500, 1, None)
            .unwrap();
        if tid == 12 {
            let before = eng.cold_selector();
            assert_eq!(
                eng.arm_trial(11, 1, BTreeMap::new(), None, 1500),
                Err(UpdateError::Journal(JournalError::ExcludedFailedTrial(11)))
            );
            assert_eq!(eng.cold_selector(), before);
        }
        eng.arm_trial(tid, 1, BTreeMap::new(), None, 1500).unwrap();
        for _ in 0..4 {
            let _ = eng.loader_select_and_boot(100, true).unwrap();
        }
    }
    // Report the original failure, even after a later rollback took its
    // place in the sector's single exclusion field.
    eng.stage_inactive_slot(&idx_f1, man_f1, &pay_f1, 1500, 1, None)
        .unwrap();
    assert_eq!(
        eng.arm_trial(13, 1, BTreeMap::new(), None, 1500),
        Err(UpdateError::Journal(JournalError::ExcludedFailedTrial(11)))
    );

    // Corrupt both cold-journal sectors -> authenticated recovery MUST advance cold_selector generation!
    let prev_gen = eng.cold_selector().0;
    eng.cold_partition[0..512].fill(0x55);
    eng.cold_partition[8192..8704].fill(0x66);
    assert_eq!(
        eng.authenticated_recover_dual_corrupt_journal().unwrap(),
        SlotId::SlotA
    );
    assert_eq!(eng.cold_selector().0, prev_gen + 1);
    assert_eq!(eng.recover_cold().unwrap().generation, prev_gen + 1);
    let recovered = eng.cold_selector();
    assert_eq!(
        eng.arm_trial(13, 1, BTreeMap::new(), None, 1500),
        Err(UpdateError::Journal(JournalError::ExcludedFailedTrial(11)))
    );
    let next = b"MULTI-FAIL-FRESH";
    let manifest = SignedSlotManifest::create_signed(
        "1.3.0",
        "fresh",
        next,
        3,
        false,
        FormatTable::v1(),
        &root_seed,
    );
    let index = SignedChannelIndex::create_signed("stable", &manifest, 1000, 2000, &root_seed);
    eng.stage_inactive_slot(&index, manifest, next, 1500, 2, None)
        .unwrap();
    for id in [11, 12] {
        assert_eq!(
            eng.arm_trial(id, 1, BTreeMap::new(), None, 1500),
            Err(UpdateError::Journal(JournalError::ExcludedFailedTrial(id)))
        );
        assert_eq!(eng.cold_selector(), recovered);
    }
    assert_eq!(
        eng.arm_trial(13, 1, BTreeMap::new(), None, 1500),
        Ok(SlotId::SlotB)
    );
    assert!(matches!(
        eng.loader_select_and_boot(100, false),
        Ok(BootResult::LaunchedTrial {
            trial_id: 13,
            slot: SlotId::SlotB,
            remaining_attempts: 2,
            ..
        })
    ));
}

#[test]
fn fos_jtrdg_python_e2e_harness_passes() {
    let bin = env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-image").to_string());
    let repo_root = env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .expect("repo root")
                .to_path_buf()
        });
    let out = Command::new("python3")
        .arg("-IB")
        .arg(repo_root.join("scripts/test_sta08_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sta08_e2e.py");
    assert!(
        out.status.success(),
        "test_sta08_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
