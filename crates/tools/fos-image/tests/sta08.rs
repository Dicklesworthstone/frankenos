//! `STA.08 G3` integration tests (`fos-3uook`: `fos-uwmif`, `fos-g6uik`,
//! `fos-hgl71`, `fos-sj7rg`, `fos-0c1ty`, `fos-sulbf`, `fos-jtrdg`).
#![forbid(unsafe_code)]

use fos_image::ed25519_sign::{G0_FIXTURE_TEST_PUBLIC_KEY, public_key_from_seed};
use fos_image::installer::validate_disposable_target;
use fos_image::journal::{JournalError, SlotId};
use fos_image::update::{
    BootResult, ExecutionPhase, FallbackPolicy, FloorTransitionAuth, FormatTable,
    HealthCreditOutcome, HealthCut, MigrationIntent, RecoveryReader, SignedChannelIndex,
    SignedSlotManifest, SlotStatus, UpdateEngine, UpdateError, WarmHealthDeclaration,
    run_sta08_case,
};
use fos_kernel_crypto::sha256::sha256;
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn fos_uwmif_fos_g6uik_inactive_staging_cold_warm_separation_and_witness_endurance() {
    let r1 = run_sta08_case("fos-uwmif").expect("fos-uwmif");
    assert!(r1.contains("\"status\":\"passed\""), "unexpected: {r1}");
    assert!(
        r1.contains("\"esp_writes\":0"),
        "expected 0 FAT writes: {r1}"
    );

    let r2 = run_sta08_case("fos-g6uik").expect("fos-g6uik");
    assert!(r2.contains("\"status\":\"passed\""), "unexpected: {r2}");
    assert!(
        r2.contains("\"cold_writes_during_seals\":0"),
        "unexpected: {r2}"
    );
}

#[test]
fn fos_hgl71_fos_sj7rg_thresholds_crash_cuts_and_floor_pending_reconciliation() {
    let r1 = run_sta08_case("fos-hgl71").expect("fos-hgl71");
    assert!(r1.contains("\"thresholds_verified\":3"), "unexpected: {r1}");
    assert!(
        r1.contains("\"fourth_trial_boot_prohibited\":true"),
        "unexpected: {r1}"
    );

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
    check_ordinary_floor(eng.clone(), &root_seed, &admin_seed);
    // Raising floor above committed SlotA rollback_counter=2 MUST be refused (would brick host!).
    let brick_idle = FloorTransitionAuth::create_signed(
        901,
        "host-floor-check",
        2,
        5,
        &man_a,
        None,
        FallbackPolicy::AllowLoss,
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
        &man_b,
        Some(90),
        FallbackPolicy::AllowLoss,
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
        &man_b,
        Some(90),
        FallbackPolicy::AllowLoss,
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
        &man_b,
        Some(91),
        FallbackPolicy::AllowLoss,
        2500,
        &admin_seed,
    );
    let denied = FloorTransitionAuth::create_signed(
        905,
        "host-floor-check",
        2,
        3,
        &man_b,
        Some(91),
        FallbackPolicy::Preserve {
            manifest_digest: man_a.manifest_digest(),
        },
        2500,
        &admin_seed,
    );
    let mut no_loss = eng.clone();
    let loss = no_loss.arm_trial(91, 1, BTreeMap::new(), Some(denied), 1500);
    assert_eq!(loss, Err(UpdateError::FallbackUnavailable));
    assert_eq!(no_loss.cold_selector(), eng.cold_selector());
    assert_eq!(no_loss.slot_b, eng.slot_b);
    assert_eq!(
        no_loss.arm_trial(92, 1, BTreeMap::new(), Some(ok_auth.clone()), 1500),
        Err(UpdateError::InvalidFloorAuthorization)
    );
    let mut modified = ok_auth.clone();
    modified.trial_id = Some(92);
    assert_eq!(
        no_loss.arm_trial(92, 1, BTreeMap::new(), Some(modified), 1500),
        Err(UpdateError::InvalidFloorAuthorization)
    );
    assert!(no_loss.consumed_floor_auths.is_empty());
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
    let mut missing = eng.clone();
    missing.slot_b.as_mut().unwrap().payload[0] = saved_byte;
    missing.pending_security_floor_auth = None;
    let missing_result = missing.submit_health_declaration(decl.clone(), None);
    assert_eq!(
        missing_result,
        Err(UpdateError::SecurityReleaseRequiresFloorAuth)
    );
    assert_eq!(missing.cold_selector(), eng.cold_selector());
    assert!(missing.pending_warm_health.is_none());
    assert!(missing.credited_boots.is_empty());
    assert_eq!(
        eng.submit_health_declaration(decl.clone(), None),
        Err(UpdateError::PayloadDigestMismatch)
    );
    assert!(!eng.credited_boots.contains_key(&boot_id));
    assert!(eng.floor_pending().is_none());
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
    assert!(recovered.floor_pending().is_none());
    let mut expired = recovered.clone();
    expired.advance_authorization_time(2501);
    expired.advance_authorization_time(2000);
    assert_eq!(
        expired.loader_select_and_boot(200, false),
        Err(UpdateError::FloorAuthorizationExpired)
    );
    assert_eq!(expired.pending_warm_health, recovered.pending_warm_health);
    assert_eq!(expired.cold_selector(), recovered.cold_selector());
    assert_eq!(expired.slot_a, recovered.slot_a);
    assert!(expired.consumed_floor_auths.is_empty());
    assert!(expired.floor_pending().is_none());
    recovered.advance_authorization_time(2500);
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
    assert_eq!(&eng.floor_pending().unwrap().authorization, &ok_auth);
    assert_eq!(recovered.floor_pending(), eng.floor_pending());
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
    assert_eq!(replaced.floor_pending(), eng.floor_pending());
    let mut renamed = eng.clone();
    renamed.slot_b.as_mut().unwrap().manifest = SignedSlotManifest::create_signed(
        "1.1.1",
        "different-build",
        &payload_b,
        3,
        true,
        FormatTable::v1(),
        &root_seed,
    );
    assert_eq!(
        renamed.step_floor_pending(ExecutionPhase::PreSeparatorLoader, false),
        Err(UpdateError::SlotSelectionMismatch)
    );
    assert_eq!(renamed.nv_floor, eng.nv_floor);
    assert_eq!(renamed.floor_pending(), eng.floor_pending());
    assert_eq!(renamed.cold_selector(), eng.cold_selector());
    // After publication the operator decision is already spent.
    eng.advance_authorization_time(2501);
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

fn check_ordinary_floor(mut eng: UpdateEngine, root_seed: &[u8; 32], admin_seed: &[u8; 32]) {
    // With floor 2, first commit B at 4, then A at 5. B can still
    // serve as a healthy fallback for a raise to 4, but not to 5.
    for (counter, slot) in [(4u64, SlotId::SlotB), (5, SlotId::SlotA)] {
        let bytes = counter.to_le_bytes();
        let manifest = SignedSlotManifest::create_signed(
            "ordinary",
            "floor",
            &bytes,
            counter,
            false,
            if slot == SlotId::SlotA {
                FormatTable::dual_reader_v1_v2(1)
            } else {
                FormatTable::v1()
            },
            root_seed,
        );
        let index = SignedChannelIndex::create_signed("stable", &manifest, 1000, 2000, root_seed);
        let digest = manifest.payload_digest;
        eng.stage_inactive_slot(&index, manifest, &bytes, 1500, 2, None)
            .unwrap();
        eng.arm_trial(counter, 1, BTreeMap::new(), None, 1500)
            .unwrap();
        let BootResult::LaunchedTrial { boot_id, .. } =
            eng.loader_select_and_boot(100, false).unwrap()
        else {
            panic!("expected trial");
        };
        let health =
            WarmHealthDeclaration::create(&eng.warm_key, counter, boot_id, slot, digest, 50);
        assert_eq!(
            eng.submit_health_declaration(health, None),
            Ok(HealthCreditOutcome::Committed {
                slot,
                floor_pending: false
            })
        );
        assert_eq!(eng.recover_cold().unwrap().anti_rollback_floor, 2);
        assert_eq!(eng.nv_floor.read(), 2);
        assert_eq!(eng.nv_floor.physical_writes(), 0);
        assert!(eng.consumed_floor_auths.is_empty());
    }
    let selected = eng.slot(SlotId::SlotA).unwrap().manifest.clone();
    let alternate = eng.slot(SlotId::SlotB).unwrap().manifest.clone();
    let keep = FallbackPolicy::Preserve {
        manifest_digest: alternate.manifest_digest(),
    };
    let decision = |target, policy| {
        FloorTransitionAuth::create_signed(
            906,
            "host-floor-check",
            2,
            target,
            &selected,
            None,
            policy,
            2500,
            admin_seed,
        )
    };
    assert_eq!(
        eng.initiate_floor_raise(decision(5, keep), 1500),
        Err(UpdateError::FallbackUnavailable)
    );
    assert!(eng.floor_pending().is_none());
    assert!(eng.consumed_floor_auths.is_empty());
    let mut retire = eng.clone();
    retire
        .initiate_floor_raise(decision(5, FallbackPolicy::AllowLoss), 1500)
        .unwrap();
    let phase = ExecutionPhase::PreSeparatorLoader;
    for done in [false, false, true] {
        assert_eq!(retire.step_floor_pending(phase, false), Ok(done));
    }
    assert_eq!(retire.nv_floor.read(), 5);
    assert_eq!(
        retire.slot(SlotId::SlotB).unwrap().status,
        SlotStatus::Retired
    );
    let mut staged = eng.clone();
    let index = SignedChannelIndex::create_signed("stable", &alternate, 1000, 2000, root_seed);
    let bytes = staged.slot(SlotId::SlotB).unwrap().payload.clone();
    staged
        .stage_inactive_slot(&index, alternate, &bytes, 1500, 1, None)
        .unwrap();
    assert_eq!(
        staged.initiate_floor_raise(decision(4, keep), 1500),
        Err(UpdateError::FallbackUnavailable)
    );
    let auth = decision(4, keep);
    eng.initiate_floor_raise(auth.clone(), 1500).unwrap();
    assert_eq!(
        eng.step_floor_pending(phase, true),
        Err(UpdateError::LostCounterReply)
    );
    let mut damaged = eng.clone();
    damaged.slot_b.as_mut().unwrap().payload[0] ^= 1;
    assert_eq!(
        damaged.step_floor_pending(phase, false),
        Err(UpdateError::FallbackUnavailable)
    );
    assert_eq!(damaged.nv_floor, eng.nv_floor);
    assert_eq!(damaged.floor_pending(), eng.floor_pending());
    assert_eq!(eng.step_floor_pending(phase, false), Ok(true));
    assert_eq!(eng.nv_floor.read(), 4);
    assert_eq!(eng.recover_cold().unwrap().anti_rollback_floor, 4);
    assert_eq!(eng.nv_floor.physical_writes(), 2);
    assert_eq!(
        eng.slot(SlotId::SlotB).unwrap().status,
        SlotStatus::Fallback
    );
    assert_eq!(
        eng.initiate_floor_raise(auth, 1500),
        Err(UpdateError::FloorAuthAlreadyConsumed(906))
    );
    let reader = RecoveryReader {
        reader_id: "dual".into(),
        formats: FormatTable::dual_reader_v1_v2(2),
        pinned_on_recovery_medium: true,
    };
    retire.register_recovery_reader(reader.clone()).unwrap();
    assert!(retire.prepare_irreversible_migration(2).is_ok());
    eng.register_recovery_reader(reader).unwrap();
    // B is exactly at the floor. It cannot read v2, and even restaging
    // identical bytes cannot turn the signed Preserve decision into AllowLoss.
    assert_eq!(
        eng.prepare_irreversible_migration(2),
        Err(UpdateError::FallbackUnavailable)
    );
    let prior = eng.slot(SlotId::SlotB).unwrap().manifest.clone();
    eng.stage_inactive_slot(&index, prior, &bytes, 1500, 1, None)
        .unwrap();
    assert_eq!(
        eng.prepare_irreversible_migration(2),
        Err(UpdateError::FallbackUnavailable)
    );
    assert_eq!(eng.pending_migration(), None);
}

#[test]
fn fos_0c1ty_fos_sulbf_spent_grant_migration_fence_and_dual_journal_recovery() {
    let r1 = run_sta08_case("fos-0c1ty").expect("fos-0c1ty");
    assert!(
        r1.contains("\"spent_grant_refused_after_rollback\":true"),
        "unexpected: {r1}"
    );

    let r2 = run_sta08_case("fos-sulbf").expect("fos-sulbf");
    assert!(
        r2.contains("\"missing_reader_blocked\":true"),
        "unexpected: {r2}"
    );
    assert!(
        r2.contains("\"stale_writer_fenced\":true"),
        "unexpected: {r2}"
    );
    assert!(
        r2.contains("\"dual_corrupt_recovered_slot\":\"SLOT-B\""),
        "unexpected: {r2}"
    );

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
    check_migration_cuts(eng.clone(), &root_seed, &admin_seed);
    // The same bytes can carry a different version and rollback counter.
    // A trial failure must never disqualify the only committed fallback.
    let mut mirror = eng.clone();
    let bytes = b"MULTI-FAIL-A";
    let copy = SignedSlotManifest::create_signed(
        "1.0.1",
        "mf-copy",
        bytes,
        2,
        false,
        FormatTable::v1(),
        &root_seed,
    );
    let index = SignedChannelIndex::create_signed("stable", &copy, 1000, 2000, &root_seed);
    mirror
        .stage_inactive_slot(&index, copy, bytes, 1500, 2, None)
        .unwrap();
    assert_eq!(
        mirror.arm_trial(10, 1, BTreeMap::new(), None, 1500),
        Err(UpdateError::TrialMatchesCommittedPayload)
    );
    assert_eq!(mirror.cold_selector(), eng.cold_selector());
    assert_eq!(mirror.cold_partition, eng.cold_partition);
    assert_eq!(mirror.slot_a, eng.slot_a);
    assert_eq!(mirror.slot_b.as_ref().unwrap().status, SlotStatus::Staged);
    mirror.cold_partition.fill(0x55);
    assert_eq!(
        mirror.authenticated_recover_dual_corrupt_journal(),
        Ok(SlotId::SlotA)
    );
    assert!(matches!(
        mirror.loader_select_and_boot(100, false).unwrap(),
        BootResult::LaunchedCommitted {
            slot: SlotId::SlotA,
            ..
        }
    ));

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

fn check_migration_cuts(mut eng: UpdateEngine, root: &[u8; 32], admin: &[u8; 32]) {
    let stage = |engine: &mut UpdateEngine, payload: &[u8], formats: FormatTable| {
        let man = SignedSlotManifest::create_signed("2", "b", payload, 3, false, formats, root);
        let index = SignedChannelIndex::create_signed("stable", &man, 1000, 2000, root);
        engine.stage_inactive_slot(&index, man, payload, 1500, 2, None)
    };
    let reader = RecoveryReader {
        reader_id: "rescue".into(),
        formats: FormatTable::dual_reader_v1_v2(2),
        pinned_on_recovery_medium: true,
    };
    eng.register_recovery_reader(reader.clone()).unwrap();
    // A rescue reader is insufficient if the operational slot cannot read v2.
    assert_eq!(
        eng.prepare_irreversible_migration(2),
        Err(UpdateError::IncompatibleFormatTable)
    );
    stage(&mut eng, b"dual", FormatTable::dual_reader_v1_v2(1)).unwrap();
    eng.arm_trial(17, 1, BTreeMap::new(), None, 1500).unwrap();
    let BootResult::LaunchedTrial { boot_id, .. } = eng.loader_select_and_boot(200, false).unwrap()
    else {
        panic!("expected trial boot");
    };
    let man = eng.slot_b.as_ref().unwrap().manifest.clone();
    let health = WarmHealthDeclaration::create(
        &eng.warm_key,
        17,
        boot_id,
        SlotId::SlotB,
        man.payload_digest,
        100,
    );
    eng.append_witness_record(1, 1, "Trial", 17, boot_id, man.payload_digest)
        .unwrap();
    let mut faulty = eng.clone();
    faulty.witness_records[0].format_version = 2;
    assert_eq!(
        faulty.submit_health_declaration(health.clone(), None),
        Err(UpdateError::TrialLogUndecodableByCommitted {
            seq: 1,
            format_ver: 2
        })
    );
    assert_eq!(faulty.cold_selector(), eng.cold_selector());
    assert!(faulty.pending_warm_health.is_none());
    eng.submit_health_declaration(health, None).unwrap();
    // Stage v1 while it is still legal. Its bytes survive the floor raise.
    stage(&mut eng, b"old", FormatTable::v1()).unwrap();
    assert_eq!(
        eng.prepare_irreversible_migration(2),
        Err(UpdateError::MigrationRequiresFinalizedFloor)
    );
    let auth = FloorTransitionAuth::create_signed(
        88,
        "host-mf",
        1,
        2,
        &man,
        None,
        FallbackPolicy::AllowLoss,
        2000,
        admin,
    );
    eng.initiate_floor_raise(auth, 1500).unwrap();
    assert_eq!(
        eng.prepare_irreversible_migration(2),
        Err(UpdateError::FloorPendingBlocksOperation)
    );
    assert_eq!(
        eng.step_floor_pending(ExecutionPhase::PreSeparatorLoader, false),
        Ok(true)
    );
    for target in [0, 1, 3] {
        assert_eq!(
            eng.prepare_irreversible_migration(target),
            Err(UpdateError::IncompatibleFormatTable)
        );
        assert_eq!(eng.pending_migration(), None);
    }
    eng.spend_single_use_grant("once").unwrap();
    let intent = MigrationIntent {
        floor_auth_id: 88,
        target_format_ver: 2,
    };
    assert_eq!(eng.prepare_irreversible_migration(2), Ok(intent));
    assert_eq!(
        stage(&mut eng, b"other", FormatTable::v1()),
        Err(UpdateError::MigrationPending)
    );
    assert_eq!(
        eng.arm_trial(18, 1, BTreeMap::new(), None, 1500),
        Err(UpdateError::MigrationPending)
    );
    assert_eq!(
        eng.publish_irreversible_migration(MigrationIntent {
            floor_auth_id: 89,
            ..intent
        }),
        Err(UpdateError::MigrationIntentMismatch)
    );
    let mut damaged = eng.clone();
    damaged.slot_b.as_mut().unwrap().payload[0] ^= 1;
    assert_eq!(
        damaged.publish_irreversible_migration(intent),
        Err(UpdateError::PayloadDigestMismatch)
    );
    assert_eq!(damaged.writer_generation(), 1);
    // Rebuild the journal on either side of publication. The retained
    // intent or receipt must lead to the same generation and grant state.
    for published in [false, true] {
        let mut cut = eng.clone();
        if published {
            assert_eq!(cut.publish_irreversible_migration(intent), Ok(2));
        }
        cut.cold_partition.fill(0x55);
        assert_eq!(
            cut.authenticated_recover_dual_corrupt_journal(),
            Ok(SlotId::SlotB)
        );
        assert_eq!(cut.pending_migration(), (!published).then_some(intent));
        assert_eq!(cut.writer_generation(), if published { 2 } else { 1 });
        assert_eq!(
            cut.spend_single_use_grant("once"),
            Err(UpdateError::GrantAlreadySpent("once".into()))
        );
        assert_eq!(cut.publish_irreversible_migration(intent), Ok(2));
        assert_eq!(cut.pending_migration(), None);
        assert_eq!(cut.nv_floor.read(), 2);
        assert_eq!(
            cut.arm_trial(18, 1, BTreeMap::new(), None, 1500),
            Err(UpdateError::IncompatibleFormatTable)
        );
        let records = cut.witness_records.clone();
        assert_eq!(
            cut.append_witness_record(2, 1, "Old", 17, boot_id, man.payload_digest),
            Err(UpdateError::IncompatibleFormatTable)
        );
        assert_eq!(
            cut.append_witness_record(1, 2, "Stale", 17, boot_id, man.payload_digest),
            Err(UpdateError::StaleWriterGenerationFenced {
                writer_gen: 1,
                active_gen: 2
            })
        );
        assert_eq!(cut.witness_records, records);
        let mut replacement = reader.clone();
        replacement.formats.fs_read_max = 1;
        assert!(matches!(
            cut.register_recovery_reader(replacement),
            Err(UpdateError::MissingCompatibleRecoveryReader { .. })
        ));
        // A reader handoff is legal once a second pinned reader is available.
        let mut backup = reader.clone();
        backup.reader_id = "backup".into();
        cut.register_recovery_reader(backup).unwrap();
        assert_eq!(cut.withdraw_recovery_reader("rescue"), Ok(true));
        assert!(matches!(
            cut.loader_select_and_boot(300, false),
            Ok(BootResult::LaunchedCommitted {
                slot: SlotId::SlotB,
                ..
            })
        ));
        let fresh = cut
            .append_witness_record(2, 2, "New", 17, boot_id, man.payload_digest)
            .unwrap();
        assert_eq!(fresh.prev_hash, records.last().unwrap().record_hash);
        assert_eq!(
            cut.verify_trial_log_decodable_by_committed(),
            Ok(records.len() + 1)
        );
    }

    // Regression (`C-04`): G0 fixture public key MUST be refused as root/admin trust anchor across
    // UpdateEngine::bootstrap, SignedSlotManifest, SignedChannelIndex, and FloorTransitionAuth
    // EVEN WHEN signed with the real public G0 fixture test seed so the denylist is never shadowed
    // by a wrong-key signature mismatch.
    let g0_root_seed = sha256(b"frankenos public probe test seed v1");
    assert_eq!(
        public_key_from_seed(&g0_root_seed),
        G0_FIXTURE_TEST_PUBLIC_KEY,
        "public G0 test seed must derive G0_FIXTURE_TEST_PUBLIC_KEY"
    );
    let other_root_seed = [0x11u8; 32];
    let g0_payload = b"G0-KEY-TEST-PAYLOAD".to_vec();
    let g0_man = SignedSlotManifest::create_signed(
        "1.0.0",
        "g0-test",
        &g0_payload,
        1,
        false,
        FormatTable::v1(),
        &g0_root_seed,
    );
    let other_man = SignedSlotManifest::create_signed(
        "1.0.0",
        "g0-other",
        &g0_payload,
        1,
        false,
        FormatTable::v1(),
        &other_root_seed,
    );
    assert!(other_man.verify_signature(&public_key_from_seed(&other_root_seed)));
    assert!(!g0_man.verify_signature(&G0_FIXTURE_TEST_PUBLIC_KEY));
    let g0_chan = SignedChannelIndex::create_signed("stable", &g0_man, 100, 200, &g0_root_seed);
    assert_eq!(
        g0_chan.verify(&G0_FIXTURE_TEST_PUBLIC_KEY, 150),
        Err(UpdateError::InvalidChannelSignature)
    );
    let g0_floor = FloorTransitionAuth::create_signed(
        7,
        "host-g0",
        1,
        2,
        &g0_man,
        None,
        FallbackPolicy::AllowLoss,
        200,
        &g0_root_seed,
    );
    assert_eq!(
        g0_floor.verify(&G0_FIXTURE_TEST_PUBLIC_KEY, "host-g0", 150),
        Err(UpdateError::InvalidFloorAuthorization)
    );
    assert!(matches!(
        UpdateEngine::bootstrap(
            "host-g0",
            public_key_from_seed(&other_root_seed),
            G0_FIXTURE_TEST_PUBLIC_KEY,
            [0x33u8; 32],
            [0x44u8; 32],
            other_man,
            g0_payload.clone(),
        ),
        Err(UpdateError::InvalidFloorAuthorization)
    ));
    assert!(matches!(
        UpdateEngine::bootstrap(
            "host-g0",
            G0_FIXTURE_TEST_PUBLIC_KEY,
            public_key_from_seed(&other_root_seed),
            [0x33u8; 32],
            [0x44u8; 32],
            g0_man,
            g0_payload,
        ),
        Err(UpdateError::InvalidManifestSignature)
    ));

    // Regression: dual-corrupt journal recovery during an active trial boot MUST clear stale
    // SlotStatus::Trial on the aborted candidate slot and clear active_boot_id/deadline.
    let mut trial_eng = UpdateEngine::bootstrap(
        "host-dual-trial",
        public_key_from_seed(&[0x11u8; 32]),
        public_key_from_seed(&[0x22u8; 32]),
        [0x33u8; 32],
        [0x44u8; 32],
        SignedSlotManifest::create_signed(
            "1.0.0",
            "build-a",
            b"SLOT-A-COMMITTED",
            1,
            false,
            FormatTable::v1(),
            &[0x11u8; 32],
        ),
        b"SLOT-A-COMMITTED".to_vec(),
    )
    .expect("bootstrap dual-trial engine");
    let man_b = SignedSlotManifest::create_signed(
        "2.0.0",
        "build-b",
        b"SLOT-B-TRIAL",
        2,
        false,
        FormatTable::v1(),
        &[0x11u8; 32],
    );
    let idx_b = SignedChannelIndex::create_signed("stable", &man_b, 100, 1000, &[0x11u8; 32]);
    trial_eng
        .stage_inactive_slot(&idx_b, man_b, b"SLOT-B-TRIAL", 200, 2, None)
        .expect("stage slot b");
    trial_eng
        .arm_trial(50, 1, BTreeMap::new(), None, 200)
        .expect("arm slot b trial");
    assert!(matches!(
        trial_eng.loader_select_and_boot(500, false),
        Ok(BootResult::LaunchedTrial {
            slot: SlotId::SlotB,
            boot_id: 1,
            ..
        })
    ));
    assert_eq!(trial_eng.slot_b.as_ref().unwrap().status, SlotStatus::Trial);
    trial_eng.cold_partition.fill(0xAA);
    assert_eq!(
        trial_eng.authenticated_recover_dual_corrupt_journal(),
        Ok(SlotId::SlotA)
    );
    assert_eq!(
        trial_eng.slot_b.as_ref().unwrap().status,
        SlotStatus::Unverified
    );
    assert_eq!(trial_eng.active_boot_id, None);
    assert_eq!(trial_eng.active_boot_deadline, 0);
}

#[test]
fn fos_jtrdg_python_e2e_harness_passes() {
    let bin =
        env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-image").to_string());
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

#[test]
fn step_floor_pending_recovers_from_crash_after_cold_publish_and_refuses_premature_cold_floor() {
    let root_seed = [0x41u8; 32];
    let admin_seed = [0x42u8; 32];
    let pay_v1 = b"FLOOR-CRASH-V1".to_vec();
    let man_v1 = SignedSlotManifest::create_signed(
        "1.0.0",
        "fc-v1",
        &pay_v1,
        1,
        false,
        FormatTable::v1(),
        &root_seed,
    );
    let mut eng = UpdateEngine::bootstrap(
        "host-floor-crash",
        public_key_from_seed(&root_seed),
        public_key_from_seed(&admin_seed),
        [0x43; 32],
        [0x44; 32],
        man_v1,
        pay_v1,
    )
    .expect("bootstrap");

    let pay_v2 = b"FLOOR-CRASH-V2".to_vec();
    let man_v2 = SignedSlotManifest::create_signed(
        "2.0.0",
        "fc-v2",
        &pay_v2,
        2,
        false,
        FormatTable::v1(),
        &root_seed,
    );
    let idx_v2 = SignedChannelIndex::create_signed("stable", &man_v2, 100, 2000, &root_seed);
    eng.stage_inactive_slot(&idx_v2, man_v2.clone(), &pay_v2, 200, 1, None)
        .expect("stage v2");
    eng.arm_trial(7, 1, BTreeMap::new(), None, 200)
        .expect("arm v2");
    let BootResult::LaunchedTrial { boot_id, .. } = eng.loader_select_and_boot(300, false).unwrap()
    else {
        panic!("expected trial boot");
    };
    let decl = WarmHealthDeclaration::create(
        &eng.warm_key,
        7,
        boot_id,
        SlotId::SlotB,
        man_v2.payload_digest,
        250,
    );
    assert_eq!(
        eng.submit_health_declaration(decl, None),
        Ok(HealthCreditOutcome::Committed {
            slot: SlotId::SlotB,
            floor_pending: false,
        })
    );

    let auth = FloorTransitionAuth::create_signed(
        901,
        "host-floor-crash",
        1,
        2,
        &man_v2,
        None,
        FallbackPolicy::AllowLoss,
        2000,
        &admin_seed,
    );
    eng.initiate_floor_raise(auth, 400)
        .expect("initiate floor raise");

    // Refusal control: cold claiming target floor (2) BEFORE hardware NV counter reaches 2
    // MUST still fail closed with SlotSelectionMismatch.
    let mut premature = eng.clone();
    assert_eq!(premature.nv_floor.read(), 1);
    let mut cold_pre = premature.recover_cold().expect("recover pre");
    cold_pre.anti_rollback_floor = 2;
    cold_pre.generation += 1;
    cold_pre
        .write_to_partition(&mut premature.cold_partition, &premature.cold_key)
        .expect("write premature cold");
    premature.cold_selector_generation = cold_pre.generation;
    premature.cold_selector_digest = cold_pre.sector_digest(&premature.cold_key);
    assert_eq!(
        premature.step_floor_pending(ExecutionPhase::PreSeparatorLoader, false),
        Err(UpdateError::SlotSelectionMismatch)
    );
    assert!(premature.floor_pending().is_some());

    // Capture the cold sector while nv_floor == 1, then advance hardware NV counter to target=2
    // (with lost reply) and simulate power cut immediately AFTER publish_cold landed
    // (cold.anti_rollback_floor == 2) and BEFORE floor_pending cleared or SlotA retired.
    let base_cold = eng.recover_cold().expect("recover base cold");
    let lost = eng.step_floor_pending(ExecutionPhase::PreSeparatorLoader, true);
    assert!(matches!(lost, Err(UpdateError::LostCounterReply)));
    assert_eq!(eng.nv_floor.read(), 2);
    assert!(eng.floor_pending().is_some());

    let mut crashed_after_cold = eng.clone();
    let mut cold_after = base_cold.clone();
    cold_after.anti_rollback_floor = 2;
    cold_after.generation += 1;
    cold_after
        .write_to_partition(
            &mut crashed_after_cold.cold_partition,
            &crashed_after_cold.cold_key,
        )
        .expect("write raised cold");
    crashed_after_cold.cold_selector_generation = cold_after.generation;
    crashed_after_cold.cold_selector_digest =
        cold_after.sector_digest(&crashed_after_cold.cold_key);
    let sel_before = crashed_after_cold.cold_selector();
    let pubs_before = crashed_after_cold.cold_publications;

    // Also test crash at cold.generation == u64::MAX so retry must not fail GenerationExhausted.
    let mut crashed_at_max = eng.clone();
    let mut cold_max = base_cold;
    cold_max.anti_rollback_floor = 2;
    cold_max.generation = u64::MAX;
    cold_max
        .write_to_partition(&mut crashed_at_max.cold_partition, &crashed_at_max.cold_key)
        .expect("write max-gen raised cold");
    crashed_at_max.cold_selector_generation = u64::MAX;
    crashed_at_max.cold_selector_digest = cold_max.sector_digest(&crashed_at_max.cold_key);

    // Booting is blocked while floor_pending is set, then step_floor_pending recovers cleanly!
    assert_eq!(
        crashed_after_cold.loader_select_and_boot(500, false),
        Err(UpdateError::FloorPendingBlocksOperation)
    );
    assert_eq!(
        crashed_after_cold.step_floor_pending(ExecutionPhase::PreSeparatorLoader, false),
        Ok(true)
    );
    assert!(crashed_after_cold.floor_pending().is_none());
    assert_eq!(crashed_after_cold.cold_selector(), sel_before);
    assert_eq!(crashed_after_cold.cold_publications, pubs_before);
    assert_eq!(
        crashed_after_cold.slot(SlotId::SlotA).unwrap().status,
        SlotStatus::Retired
    );
    assert_eq!(
        crashed_after_cold
            .witness_records
            .iter()
            .filter(|r| r.kind == "StateChange.FloorAdvanced" && r.trial_id == 901)
            .count(),
        1
    );
    assert!(matches!(
        crashed_after_cold.loader_select_and_boot(600, false),
        Ok(BootResult::LaunchedCommitted {
            slot: SlotId::SlotB,
            ..
        })
    ));

    // Max-generation crash also recovers cleanly without GenerationExhausted!
    assert_eq!(
        crashed_at_max.step_floor_pending(ExecutionPhase::PreSeparatorLoader, false),
        Ok(true)
    );
    assert!(crashed_at_max.floor_pending().is_none());
    assert_eq!(crashed_at_max.cold_selector().0, u64::MAX);
    assert!(matches!(
        crashed_at_max.loader_select_and_boot(600, false),
        Ok(BootResult::LaunchedCommitted {
            slot: SlotId::SlotB,
            ..
        })
    ));
    assert_authenticated_recover_dual_corrupt_journal_refuses_ambiguous_dual_committed_slots();
}

fn assert_authenticated_recover_dual_corrupt_journal_refuses_ambiguous_dual_committed_slots() {
    let root_seed = [0x51u8; 32];
    let admin_seed = [0x52u8; 32];
    let pay_a = b"DUAL-COMMIT-A".to_vec();
    let man_a = SignedSlotManifest::create_signed(
        "1.0.0",
        "dc-a",
        &pay_a,
        1,
        false,
        FormatTable::v1(),
        &root_seed,
    );
    let mut eng = UpdateEngine::bootstrap(
        "host-dual-commit",
        public_key_from_seed(&root_seed),
        public_key_from_seed(&admin_seed),
        [0x53; 32],
        [0x54; 32],
        man_a,
        pay_a,
    )
    .expect("bootstrap");

    let pay_b = b"DUAL-COMMIT-B".to_vec();
    let man_b = SignedSlotManifest::create_signed(
        "2.0.0",
        "dc-b",
        &pay_b,
        2,
        false,
        FormatTable::v1(),
        &root_seed,
    );
    let idx_b = SignedChannelIndex::create_signed("stable", &man_b, 100, 2000, &root_seed);
    eng.stage_inactive_slot(&idx_b, man_b.clone(), &pay_b, 200, 1, None)
        .expect("stage B");
    eng.arm_trial(3, 1, BTreeMap::new(), None, 200)
        .expect("arm B");
    let BootResult::LaunchedTrial { boot_id, .. } = eng.loader_select_and_boot(300, false).unwrap()
    else {
        panic!("expected trial boot");
    };
    let decl = WarmHealthDeclaration::create(
        &eng.warm_key,
        3,
        boot_id,
        SlotId::SlotB,
        man_b.payload_digest,
        250,
    );
    eng.submit_health_declaration(decl, None).expect("commit B");

    // Positive control: sole committed SlotB with Fallback SlotA recovers cleanly.
    let mut clean = eng.clone();
    clean.cold_partition.fill(0xaa);
    assert_eq!(
        clean.authenticated_recover_dual_corrupt_journal(),
        Ok(SlotId::SlotB)
    );

    // Planted negative: two valid slots both claiming SlotStatus::Committed MUST fail closed
    // instead of arbitrarily picking one and leaving two committed slots in memory.
    let mut ambiguous = eng;
    ambiguous.slot_a.as_mut().expect("slot_a").status = SlotStatus::Committed;
    let sel_before = ambiguous.cold_selector();
    ambiguous.cold_partition.fill(0xbb);
    assert_eq!(
        ambiguous.authenticated_recover_dual_corrupt_journal(),
        Err(UpdateError::SlotSelectionMismatch)
    );
    assert_eq!(ambiguous.cold_selector(), sel_before);
    assert_floor_transition_refuses_drifted_cold_floor();
}

fn assert_floor_transition_refuses_drifted_cold_floor() {
    let root_seed = [0x61u8; 32];
    let admin_seed = [0x62u8; 32];
    let pay_d = b"DRIFT-FLOOR-D".to_vec();
    let man_d = SignedSlotManifest::create_signed(
        "1.0.2",
        "df-d",
        &pay_d,
        6,
        false,
        FormatTable::v1(),
        &root_seed,
    );
    let mut eng_d = UpdateEngine::bootstrap(
        "host-drift-floor",
        public_key_from_seed(&root_seed),
        public_key_from_seed(&admin_seed),
        [0x63; 32],
        [0x64; 32],
        man_d.clone(),
        pay_d,
    )
    .expect("bootstrap d");

    // Set hardware NV floor to 4, then test aligned cold floor == 4 (positive control)
    // vs drifted cold floor == 5 (planted negative).
    eng_d.nv_floor = fos_image::update::MonotonicNvCounter::new(4);
    let mut aligned = eng_d.clone();
    let mut aligned_cold = aligned.recover_cold().expect("recover aligned");
    aligned_cold.anti_rollback_floor = 4;
    aligned_cold.generation += 1;
    aligned_cold
        .write_to_partition(&mut aligned.cold_partition, &aligned.cold_key)
        .expect("write aligned cold");
    aligned.cold_selector_generation = aligned_cold.generation;
    aligned.cold_selector_digest = aligned_cold.sector_digest(&aligned.cold_key);
    let auth_ok = FloorTransitionAuth::create_signed(
        701,
        "host-drift-floor",
        4,
        6,
        &man_d,
        None,
        FallbackPolicy::AllowLoss,
        2500,
        &admin_seed,
    );
    assert_eq!(aligned.initiate_floor_raise(auth_ok, 1500), Ok(()));
    assert!(aligned.floor_pending().is_some());

    // Planted negative 1: cold floor drifted to 5 while nv_floor == 4; initiate_floor_raise
    // must fail closed without consuming auth_id or installing a stuck floor_pending fence.
    let mut drifted_d = eng_d.recover_cold().expect("recover d");
    drifted_d.anti_rollback_floor = 5;
    drifted_d.generation += 1;
    drifted_d
        .write_to_partition(&mut eng_d.cold_partition, &eng_d.cold_key)
        .expect("write drifted d");
    eng_d.cold_selector_generation = drifted_d.generation;
    eng_d.cold_selector_digest = drifted_d.sector_digest(&eng_d.cold_key);
    let auth_d = FloorTransitionAuth::create_signed(
        703,
        "host-drift-floor",
        4,
        6,
        &man_d,
        None,
        FallbackPolicy::AllowLoss,
        2500,
        &admin_seed,
    );
    assert_eq!(
        eng_d.initiate_floor_raise(auth_d, 1500),
        Err(UpdateError::SlotSelectionMismatch)
    );
    assert!(eng_d.floor_pending().is_none());
    assert!(!eng_d.consumed_floor_auths.contains(&703));

    // Planted negative 2: arm_trial on a security release must also refuse drifted cold floor
    // atomically without mutating the selector or pending_security_floor_auth.
    let man_v6 = SignedSlotManifest::create_signed(
        "1.2.0",
        "df-v6",
        b"DRIFT-FLOOR-V6",
        6,
        true,
        FormatTable::v1(),
        &root_seed,
    );
    let idx_v6 = SignedChannelIndex::create_signed("stable", &man_v6, 1000, 2000, &root_seed);
    eng_d
        .stage_inactive_slot(&idx_v6, man_v6.clone(), b"DRIFT-FLOOR-V6", 1500, 1, None)
        .expect("stage v6");
    let auth_trial = FloorTransitionAuth::create_signed(
        704,
        "host-drift-floor",
        4,
        6,
        &man_v6,
        Some(88),
        FallbackPolicy::AllowLoss,
        2500,
        &admin_seed,
    );
    let sel_before = eng_d.cold_selector();
    assert_eq!(
        eng_d.arm_trial(88, 1, BTreeMap::new(), Some(auth_trial), 1500),
        Err(UpdateError::SlotSelectionMismatch)
    );
    assert_eq!(eng_d.cold_selector(), sel_before);
    assert!(eng_d.pending_security_floor_auth.is_none());
}
