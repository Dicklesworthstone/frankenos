//! `REL.06 G2` integration tests (`fos-se6vq`: `fos-644h7`, `fos-qzqix`, `fos-9ocx0`).
#![forbid(unsafe_code)]

use hosted_plane::crash::run_rel06_integrated;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_644h7_fos_qzqix_clearance_crash_views_and_fallback_harvest() {
    let dir = env::temp_dir().join(format!("fos-rel06-unit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile");
    let report = run_rel06_integrated(&dir, "unit-rel06", 1).expect("rel06 integrated");
    assert_eq!(
        report.get("fos_644h7").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        report.get("fos_qzqix").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(report.get("egress_bytes").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(
        report.get("all_passed").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Regression: SealedCrashBlob keystream MUST vary in bytes 0..3 across distinct keys
    // (previously `hex_to_bytes("blake3:...")` yielded fixed `[0xb0, 0xa0, 0xe3]`), and
    // flipping `nested_fault_metadata_only` MUST fail MAC verification!
    let rec = hosted_plane::crash::CrashRecord::capture(
        "crash-ks-1",
        hosted_plane::crash::CrashKind::CoreFault,
        "test-comp",
        hosted_plane::crash::CrashOrigin::Boot(hosted_plane::crash::BootSlot::SlotA),
        "TRAP",
        1,
        vec![],
        1,
        "secret-payload",
        false,
    );
    let b1 = hosted_plane::crash::SealedCrashBlob::seal(&rec, 0, "key-alpha", "seed-1");
    let b2 = hosted_plane::crash::SealedCrashBlob::seal(&rec, 0, "key-beta", "seed-1");
    assert_ne!(
        &b1.ciphertext_hex[..6],
        &b2.ciphertext_hex[..6],
        "first 3 ciphertext bytes must depend on vault key, not fixed blake3: prefix"
    );
    let mut meta_tampered = b1.clone();
    meta_tampered.kind = hosted_plane::crash::CrashKind::ServiceCrash;
    assert_eq!(
        meta_tampered.open("key-alpha"),
        Err(hosted_plane::crash::CrashError::TamperedRecord)
    );
    let mut meta_tampered = b1.clone();
    meta_tampered.nested_fault_metadata_only = true;
    assert_eq!(
        meta_tampered.verify_outer("key-alpha"),
        Err(hosted_plane::crash::CrashError::TamperedRecord)
    );
    assert_eq!(
        meta_tampered.open("key-alpha"),
        Err(hosted_plane::crash::CrashError::TamperedRecord)
    );

    // Plan §31.5 HPKE asymmetric separation & pre-unlock outer verification:
    // sealing uses only recipient_pk + outer_mac_key (no recipient_sk);
    // pre-unlock verification uses only outer_mac_key; inner HPKE AEAD rejects
    // wrong recipient_sk and tampered enc/ciphertext even if outer_mac_key matches.
    let recipient_pk = hosted_plane::crash::SealedCrashBlob::derive_recipient_pk("key-alpha");
    let outer_key = hosted_plane::crash::SealedCrashBlob::derive_outer_mac_key("key-alpha");
    let asym_blob = hosted_plane::crash::SealedCrashBlob::try_seal_with_public_key(
        &rec,
        3,
        &recipient_pk,
        outer_key,
        "seed-asym",
    )
    .expect("public-key HPKE crash seal");
    assert_eq!(asym_blob.nonce_hex.len(), 64, "32-byte HPKE enc");
    assert_eq!(asym_blob.mac_hex.len(), 64, "32-byte outer HMAC-SHA256");
    let hdr = asym_blob
        .verify_outer_with_key(&outer_key)
        .expect("pre-unlock outer verify succeeds without recipient private key");
    assert_eq!(hdr.cpu_id, 3);
    assert_eq!(hdr.flags, 0);
    assert_eq!(asym_blob.open("key-alpha").expect("HPKE open"), rec);
    assert_eq!(
        asym_blob.open("key-beta"),
        Err(hosted_plane::crash::CrashError::TamperedRecord)
    );
    // Wrong recipient_sk with valid outer_key still fails inner HPKE AEAD.
    assert_eq!(
        asym_blob.open_with_keys(&[0x42u8; 32], &outer_key),
        Err(hosted_plane::crash::CrashError::TamperedRecord)
    );
    // Tampering HPKE enc (`nonce_hex`) or `cpu_id` fails both outer verify and open.
    let mut enc_tampered = asym_blob.clone();
    let enc_flip = if enc_tampered.nonce_hex.starts_with("aa") {
        "55"
    } else {
        "aa"
    };
    enc_tampered.nonce_hex.replace_range(0..2, enc_flip);
    assert_eq!(
        enc_tampered.verify_outer_with_key(&outer_key),
        Err(hosted_plane::crash::CrashError::TamperedRecord)
    );
    assert_eq!(
        enc_tampered.open("key-alpha"),
        Err(hosted_plane::crash::CrashError::TamperedRecord)
    );
    let mut cpu_tampered = asym_blob.clone();
    cpu_tampered.cpu_id = 4;
    assert_eq!(
        cpu_tampered.verify_outer_with_key(&outer_key),
        Err(hosted_plane::crash::CrashError::TamperedRecord)
    );
    // Low-order all-zero recipient public key must fail closed on arming.
    assert!(matches!(
        hosted_plane::crash::SealedCrashBlob::try_seal_with_public_key(
            &rec,
            0,
            &[0u8; 32],
            outer_key,
            "seed-low-order",
        ),
        Err(hosted_plane::crash::CrashError::Io(_))
    ));
    // Oversized payload (> MAX_CRASH_PAYLOAD) fails closed without panicking.
    let huge_payload = "X".repeat(70_000);
    let huge_rec = hosted_plane::crash::CrashRecord::capture(
        "crash-huge-1",
        hosted_plane::crash::CrashKind::CoreFault,
        "test-comp",
        hosted_plane::crash::CrashOrigin::Boot(hosted_plane::crash::BootSlot::SlotA),
        "TRAP",
        1,
        vec![],
        1,
        &huge_payload,
        false,
    );
    assert!(matches!(
        hosted_plane::crash::SealedCrashBlob::try_seal(&huge_rec, 0, "key-alpha", "seed-huge"),
        Err(hosted_plane::crash::CrashError::Io(_))
    ));

    // Regression: newlines, commas (Rust generic frames), pipes, and colons must round-trip
    // cleanly without corrupting framing or colliding record digests.
    let tricky = hosted_plane::crash::CrashRecord::capture(
        "crash-framing-1",
        hosted_plane::crash::CrashKind::ComponentFault,
        "comp\nwith|pipe:colon",
        hosted_plane::crash::CrashOrigin::Boot(hosted_plane::crash::BootSlot::SlotB),
        "TRAP\nSECOND_LINE",
        42,
        vec![
            "alloc::vec::Vec<u8, Global>::push".into(),
            "frame\nwith\nnewlines,and,commas".into(),
        ],
        99,
        "line1\nline2\nsecret=abc",
        false,
    );
    let sealed_tricky =
        hosted_plane::crash::SealedCrashBlob::seal(&tricky, 2, "vault:key:with:colons", "seed:1");
    let opened = sealed_tricky
        .open("vault:key:with:colons")
        .expect("round-trip multiline/comma crash record");
    assert_eq!(opened, tricky);

    // Pipe/delimiter boundary ambiguity in record_digest must not collide.
    let d1 = hosted_plane::crash::CrashRecord::capture(
        "cid",
        hosted_plane::crash::CrashKind::ComponentFault,
        "a|b",
        hosted_plane::crash::CrashOrigin::Boot(hosted_plane::crash::BootSlot::SlotA),
        "c",
        1,
        vec!["x,y".into()],
        1,
        "",
        false,
    );
    let d2 = hosted_plane::crash::CrashRecord::capture(
        "cid",
        hosted_plane::crash::CrashKind::ComponentFault,
        "a",
        hosted_plane::crash::CrashOrigin::Boot(hosted_plane::crash::BootSlot::SlotA),
        "b|c",
        1,
        vec!["x".into(), "y".into()],
        1,
        "",
        false,
    );
    assert_ne!(d1.record_digest, d2.record_digest);

    // Batch N32: `Public` probe against a nonexistent harvested crash_id MUST return
    // `UnauthorizedReader` (never `NotFound`), eliminating the existence oracle!
    let oracle_store = hosted_plane::crash::LocalCrashStore::new();
    assert!(matches!(
        oracle_store.read_harvested_core_fault(
            "nonexistent-crash-id-999",
            hosted_plane::crash::ClearanceLevel::Public,
            None
        ),
        Err(hosted_plane::crash::CrashError::UnauthorizedReader { .. })
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_9ocx0_python_e2e_harness_passes() {
    let bin =
        env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_hosted-plane").to_string());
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
        .arg(repo_root.join("scripts/test_rel06_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_rel06_e2e.py");
    assert!(
        out.status.success(),
        "test_rel06_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

mod fos_644h7_persistence_tests {
    use hosted_plane::crash::{
        BootSlot, CRASH_PARTITION_FILE, CRASH_STORE_FILE, ClearanceLevel, CrashError, CrashKind,
        CrashOrigin, CrashRecord, LocalCrashStore, MAX_RETAINED_CRASH_RECORDS, PerCpuCrashContext,
    };
    use hosted_plane::json::JsonValue;
    use hosted_plane::witness::ProfileJail;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(1);

    struct TempProfile(PathBuf);

    impl TempProfile {
        fn new(tag: &str) -> Self {
            let n = NEXT_TEST_DIR.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir()
                .join(format!("fos-rel06-644h7-{}-{n}-{tag}", std::process::id()));
            if dir.exists() {
                fs::remove_dir_all(&dir).expect("clean stale temp profile");
            }
            fs::create_dir_all(&dir).expect("create temp profile");
            Self(dir)
        }

        fn jail(&self) -> ProfileJail {
            ProfileJail::open(&self.0).expect("open temp profile jail")
        }
    }

    impl Drop for TempProfile {
        fn drop(&mut self) {
            if self.0.exists() {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    /// Recursively scan every regular file under `root` and assert `canary` never appears in the clear.
    fn assert_canary_absent_in_profile(root: &Path, canary: &str) {
        let mut dirs = vec![root.to_path_buf()];
        let mut files_checked = 0usize;
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(&dir).expect("read profile dir") {
                let path = entry.expect("dir entry").path();
                let meta = fs::symlink_metadata(&path).expect("stat profile entry");
                if meta.is_dir() {
                    dirs.push(path);
                } else if meta.is_file() {
                    files_checked += 1;
                    let bytes = fs::read(&path).expect("read profile file");
                    assert!(
                        !bytes
                            .windows(canary.len())
                            .any(|window| window == canary.as_bytes()),
                        "private canary `{canary}` leaked in plaintext file {}",
                        path.display()
                    );
                }
            }
        }
        assert!(files_checked > 0, "expected persisted files under profile");
    }

    /// Catches in-memory-only crash storage, plaintext private_payload leaks to disk, and
    /// an unread `crash_partition.sealed` file: local Boot + Worker metadata, pending sealed
    /// partition blobs, and harvested records survive restarts with zero plaintext private
    /// canaries anywhere in the profile, explicit notification that unsealed private payloads
    /// were not kept across restart, vault re-locking, and once-only deduplication.
    #[test]
    fn crash_records_and_sealed_partition_survive_restart() {
        let dir = TempProfile::new("restart");
        let jail = dir.jail();
        let local_canary = "CANARY_REL06_RESTART_LOCAL_917";
        let worker_canary = "CANARY_REL06_RESTART_WORKER_918";
        let core_canary = "CANARY_REL06_RESTART_CORE_919";
        let vault_key = "rel06-restart-vault-key-v1";

        let worker_status = Command::new("sh")
            .args(["-c", "exit 7"])
            .status()
            .expect("spawn exit-7 worker");
        assert_eq!(worker_status.code(), Some(7));

        let boot_rec = CrashRecord::capture(
            "crash-boot-0001",
            CrashKind::ComponentFault,
            "ffsd.journal",
            CrashOrigin::Boot(BootSlot::SlotA),
            "SIGSEGV_CONFINED",
            41,
            vec!["ffsd::journal::commit".into(), "ffsd::worker::step".into()],
            105,
            &format!("token={local_canary}"),
            false,
        );
        let worker_rec = CrashRecord::capture(
            "crash-worker-0002",
            CrashKind::ServiceCrash,
            "service.alpha",
            CrashOrigin::Worker(worker_status),
            &worker_status.to_string(),
            42,
            vec![],
            106,
            &format!("worker_pid=4242 secret={worker_canary}"),
            false,
        );
        let expected_boot_digest = boot_rec.record_digest.clone();
        let expected_worker_digest = worker_rec.record_digest.clone();

        let mut cpu = PerCpuCrashContext::new(2);
        let core_blob = cpu.capture_core_fault(
            "crash-core-0003",
            "fos-nucleus-trap",
            BootSlot::SlotB,
            "KERNEL_GUARD_FAULT",
            55,
            vec!["nucleus::trap::dispatch".into()],
            701,
            &format!("core_secret={core_canary}"),
            vault_key,
            false,
        );

        let part_path = {
            let mut store = LocalCrashStore::open(&jail).expect("open empty store");
            store
                .store_local_crash_durable(boot_rec)
                .expect("persist boot crash");
            store
                .store_local_crash_durable(worker_rec)
                .expect("persist worker crash");
            // Live in-memory PrivateSecret view works before restart.
            let live_priv = store
                .view_local_crash("crash-boot-0001", ClearanceLevel::PrivateSecret)
                .expect("live private view before restart");
            assert_eq!(
                live_priv.private_payload.as_deref(),
                Some(format!("token={local_canary}").as_str())
            );
            store
                .write_partition_blob_durable(core_blob.clone())
                .expect("persist sealed partition")
        };

        // Search EVERY file of the profile for every private canary: none may reach disk in the clear!
        for canary in [local_canary, worker_canary, core_canary] {
            assert_canary_absent_in_profile(&dir.0, canary);
        }

        // Restart #1 (between seal and harvest): both local records and pending partition survive.
        {
            let mut reopened = LocalCrashStore::open(&jail).expect("reopen after seal");
            assert_eq!(reopened.external_egress_bytes, 0);
            assert!(!reopened.vault_is_unlocked());
            assert!(reopened.has_pending_partition());
            assert_eq!(reopened.harvested_count(), 0);

            let boot_op = reopened
                .view_local_crash("crash-boot-0001", ClearanceLevel::Operator)
                .expect("boot record after restart");
            assert_eq!(boot_op.record_digest, expected_boot_digest);
            assert_eq!(boot_op.origin, CrashOrigin::Boot(BootSlot::SlotA));
            assert_eq!(boot_op.region_id, Some(41));
            assert_eq!(boot_op.witness_seq, Some(105));
            assert!(boot_op.private_payload.is_none());

            // After restart, a PrivateSecret reader of an unsealed local record must be told
            // the private payload was not kept (never an empty string that looks like "none").
            assert_eq!(
                reopened.view_local_crash("crash-boot-0001", ClearanceLevel::PrivateSecret),
                Err(CrashError::PrivatePayloadNotKept("crash-boot-0001".into()))
            );
            assert_eq!(
                reopened.view_local_crash("crash-worker-0002", ClearanceLevel::PrivateSecret),
                Err(CrashError::PrivatePayloadNotKept(
                    "crash-worker-0002".into()
                ))
            );

            let worker_op = reopened
                .view_local_crash("crash-worker-0002", ClearanceLevel::Operator)
                .expect("worker record after restart");
            assert_eq!(worker_op.record_digest, expected_worker_digest);
            assert_eq!(worker_op.origin, CrashOrigin::Worker(worker_status));
            let worker_json = CrashRecord::view_to_json(&worker_op);
            assert_eq!(
                worker_json.get("exit_code").and_then(JsonValue::as_i64),
                Some(7)
            );
            assert_eq!(
                worker_json
                    .get("backtrace_state")
                    .and_then(JsonValue::as_str),
                Some("unavailable")
            );
            assert!(worker_json.get("private_payload").is_none());

            // Harvest BEFORE vault unlock on fallback Slot A.
            let harvested_id = reopened
                .harvest_on_fallback_boot(BootSlot::SlotA)
                .expect("harvest restored partition");
            assert_eq!(harvested_id, "crash-core-0003");
            assert!(!reopened.has_pending_partition());
            assert!(!part_path.exists());
        }

        // Still zero plaintext canaries anywhere in the profile after harvest.
        for canary in [local_canary, worker_canary, core_canary] {
            assert_canary_absent_in_profile(&dir.0, canary);
        }

        // Restart #2 (after harvest): harvested record survives, duplicate harvest is refused,
        // vault starts locked, and unlock decrypts with strict clearance separation.
        {
            let mut reopened = LocalCrashStore::open(&jail).expect("reopen after harvest");
            assert_eq!(reopened.external_egress_bytes, 0);
            assert!(!reopened.vault_is_unlocked());
            assert!(!reopened.has_pending_partition());
            assert_eq!(reopened.harvested_count(), 1);
            assert!(reopened.harvested_ids().contains("crash-core-0003"));
            assert_eq!(
                reopened.harvest_explicit_blob(BootSlot::SlotA, core_blob.clone()),
                Err(CrashError::AlreadyHarvested("crash-core-0003".into()))
            );
            assert_eq!(
                reopened.read_harvested_core_fault(
                    "crash-core-0003",
                    ClearanceLevel::Operator,
                    None
                ),
                Err(CrashError::VaultLocked)
            );

            reopened.unlock_vault(vault_key);
            let op_view = reopened
                .read_harvested_core_fault(
                    "crash-core-0003",
                    ClearanceLevel::Operator,
                    Some(vault_key),
                )
                .expect("operator decrypt after restart");
            assert_eq!(op_view.origin, CrashOrigin::Boot(BootSlot::SlotB));
            assert_eq!(op_view.region_id, Some(55));
            assert_eq!(op_view.witness_seq, Some(701));
            assert_eq!(
                op_view.symbolized_frames.as_deref(),
                Some(&["nucleus::trap::dispatch".to_string()][..])
            );
            assert!(op_view.private_payload.is_none());
            assert!(
                !CrashRecord::view_to_json(&op_view)
                    .to_canonical_string()
                    .contains(core_canary)
            );

            let priv_view = reopened
                .read_harvested_core_fault(
                    "crash-core-0003",
                    ClearanceLevel::PrivateSecret,
                    Some(vault_key),
                )
                .expect("private_secret decrypt after restart");
            assert_eq!(
                priv_view.private_payload.as_deref(),
                Some(format!("core_secret={core_canary}").as_str())
            );
        }

        // Restart #3: vault is locked again, and a leftover already-harvested partition file
        // (simulating a power cut before partition removal) is deduplicated instead of re-exposed.
        fs::write(
            &part_path,
            LocalCrashStore::encode_partition_blob(&core_blob),
        )
        .expect("simulate leftover partition after crash");
        let reopened = LocalCrashStore::open(&jail).expect("reopen with leftover partition");
        assert!(!reopened.vault_is_unlocked());
        assert!(!reopened.has_pending_partition());
        assert_eq!(reopened.harvested_count(), 1);
        assert_eq!(
            reopened.read_harvested_core_fault("crash-core-0003", ClearanceLevel::Operator, None),
            Err(CrashError::VaultLocked)
        );
        assert_eq!(reopened.external_egress_bytes, 0);
    }

    /// Catches unbounded `crash_store.json` growth: storing more than 256 records retains
    /// only the newest 256, counts the evicted ones, preserves both across restart, and
    /// never leaks private canaries to disk.
    #[test]
    fn crash_store_bounds_to_newest_256_and_counts_evicted() {
        let dir = TempProfile::new("bounded-256");
        let jail = dir.jail();
        let canary = "CANARY_BOUNDED_EVICT_731";
        let total = MAX_RETAINED_CRASH_RECORDS + 4;

        {
            let mut store = LocalCrashStore::open(&jail).expect("open store");
            for i in 1..=total {
                let rec = CrashRecord::capture(
                    &format!("crash-bound-{i:04}"),
                    CrashKind::ComponentFault,
                    "service.flaky",
                    CrashOrigin::Boot(BootSlot::SlotA),
                    "SIGSEGV",
                    i as u64,
                    vec![],
                    i as u64,
                    &format!("secret={canary}-{i}"),
                    false,
                );
                store.store_local_crash(rec);
            }
            store.persist().expect("persist bounded store");
            assert_eq!(store.local_records().len(), MAX_RETAINED_CRASH_RECORDS);
            assert_eq!(store.evicted_record_count(), 4);
        }

        assert_canary_absent_in_profile(&dir.0, canary);

        let reopened = LocalCrashStore::open(&jail).expect("reopen bounded store");
        assert_eq!(reopened.local_records().len(), MAX_RETAINED_CRASH_RECORDS);
        assert_eq!(reopened.evicted_record_count(), 4);
        for evicted in 1..=4 {
            assert_eq!(
                reopened
                    .view_local_crash(&format!("crash-bound-{evicted:04}"), ClearanceLevel::Public),
                Err(CrashError::NotFound(format!("crash-bound-{evicted:04}")))
            );
        }
        for kept in 5..=total {
            let id = format!("crash-bound-{kept:04}");
            let view = reopened
                .view_local_crash(&id, ClearanceLevel::Operator)
                .expect("newest 256 records must remain readable");
            assert_eq!(view.region_id, Some(kept as u64));
            assert_eq!(
                reopened.view_local_crash(&id, ClearanceLevel::PrivateSecret),
                Err(CrashError::PrivatePayloadNotKept(id))
            );
        }
    }

    /// Catches silent recovery or partial-state invention when either `crash_partition.sealed`
    /// or `crash_store.json` is cut in the middle, tampered, or swapped for a symlink.
    #[test]
    fn cut_crash_files_in_middle_fail_closed() {
        let dir = TempProfile::new("cut-files");
        let jail = dir.jail();
        let vault_key = "rel06-cut-vault-key-v1";

        let rec = CrashRecord::capture(
            "crash-cut-0001",
            CrashKind::ComponentFault,
            "ffsd.worker",
            CrashOrigin::Boot(BootSlot::SlotA),
            "SIGABRT",
            9,
            vec!["ffsd::step".into()],
            50,
            "secret-cut-payload",
            false,
        );
        let mut cpu = PerCpuCrashContext::new(0);
        let blob = cpu.capture_core_fault(
            "crash-cut-core-0002",
            "fos-nucleus-mm",
            BootSlot::SlotB,
            "PAGE_FAULT",
            1,
            vec!["nucleus::mm::fault".into()],
            51,
            "secret-core-cut",
            vault_key,
            false,
        );

        let part_path = {
            let mut store = LocalCrashStore::open(&jail).expect("open store");
            store.store_local_crash_durable(rec).expect("persist local");
            store
                .write_partition_blob_durable(blob)
                .expect("persist partition")
        };
        let store_path = jail.resolve_rel(CRASH_STORE_FILE).expect("store path");
        assert_eq!(
            part_path,
            jail.resolve_rel(CRASH_PARTITION_FILE).expect("part path")
        );
        let good_part = fs::read(&part_path).expect("read good partition");
        let good_store = fs::read(&store_path).expect("read good store");
        assert!(good_part.len() > 20);
        assert!(good_store.len() > 20);

        // 1. Cut `crash_partition.sealed` at multiple positions and flip a byte.
        for cut_len in [1, good_part.len() / 2, good_part.len() - 1] {
            fs::write(&part_path, &good_part[..cut_len]).expect("write cut partition");
            assert_eq!(
                LocalCrashStore::open(&jail).unwrap_err(),
                CrashError::TamperedRecord,
                "cut partition at {cut_len} bytes must fail closed"
            );
        }
        let mut flipped_part = good_part.clone();
        let mid = flipped_part.len() / 2;
        flipped_part[mid] ^= 0x01;
        fs::write(&part_path, &flipped_part).expect("write flipped partition");
        assert_eq!(
            LocalCrashStore::open(&jail).unwrap_err(),
            CrashError::TamperedRecord
        );
        // Restore good partition before testing `crash_store.json`.
        fs::write(&part_path, &good_part).expect("restore good partition");
        assert!(LocalCrashStore::open(&jail).is_ok());

        // 2. Cut `crash_store.json` at multiple positions, flip a byte, inject extra key & CRLF.
        for cut_len in [1, good_store.len() / 2, good_store.len() - 1] {
            fs::write(&store_path, &good_store[..cut_len]).expect("write cut store");
            assert_eq!(
                LocalCrashStore::open(&jail).unwrap_err(),
                CrashError::TamperedRecord,
                "cut store at {cut_len} bytes must fail closed"
            );
        }
        let mut flipped_store = good_store.clone();
        let mid_s = flipped_store.len() / 2;
        flipped_store[mid_s] ^= 0x01;
        fs::write(&store_path, &flipped_store).expect("write flipped store");
        assert_eq!(
            LocalCrashStore::open(&jail).unwrap_err(),
            CrashError::TamperedRecord
        );
        let good_text = String::from_utf8(good_store.clone()).expect("utf8 store");
        let extra_key = good_text.replacen("}\n", ",\"extra\":\"evil\"}\n", 1);
        fs::write(&store_path, &extra_key).expect("write extra-key store");
        assert_eq!(
            LocalCrashStore::open(&jail).unwrap_err(),
            CrashError::TamperedRecord
        );
        let crlf = good_text.replacen('\n', "\r\n", 1);
        fs::write(&store_path, &crlf).expect("write crlf store");
        assert_eq!(
            LocalCrashStore::open(&jail).unwrap_err(),
            CrashError::TamperedRecord
        );

        // 3. Symlink replacement on persisted crash files must fail closed.
        let decoy = jail.root().join("decoy.json");
        fs::write(&decoy, &good_store).expect("write decoy");
        fs::remove_file(&store_path).expect("remove store before symlink");
        symlink(&decoy, &store_path).expect("symlink store");
        assert_eq!(
            LocalCrashStore::open(&jail).unwrap_err(),
            CrashError::TamperedRecord
        );
        fs::remove_file(&store_path).expect("remove symlink");
        fs::write(&store_path, &good_store).expect("restore store");
        let decoy_part = jail.root().join("decoy.sealed");
        fs::write(&decoy_part, &good_part).expect("write decoy part");
        fs::remove_file(&part_path).expect("remove part before symlink");
        symlink(&decoy_part, &part_path).expect("symlink part");
        assert_eq!(
            LocalCrashStore::open(&jail).unwrap_err(),
            CrashError::TamperedRecord
        );
    }

    /// Catches clearance leakage or missing authorization checks after restart:
    /// `Public` readers never see operator frames or private payloads and are refused on
    /// harvested records even after unlock; `Operator` never sees private payloads.
    #[test]
    fn reader_without_clearance_refused_after_restart() {
        let dir = TempProfile::new("clearance");
        let jail = dir.jail();
        let local_canary = "CANARY_CLEARANCE_LOCAL_812";
        let core_canary = "CANARY_CLEARANCE_CORE_813";
        let frame_secret = "ffsd::internal::secret_frame";
        let vault_key = "rel06-clearance-vault-key-v1";

        let rec = CrashRecord::capture(
            "crash-clr-0001",
            CrashKind::ComponentFault,
            "ffsd.worker",
            CrashOrigin::Boot(BootSlot::SlotA),
            "SIGSEGV",
            88,
            vec![frame_secret.into()],
            333,
            &format!("priv={local_canary}"),
            false,
        );
        let mut cpu = PerCpuCrashContext::new(1);
        let core_blob = cpu.capture_core_fault(
            "crash-clr-core-0002",
            "fos-nucleus-sched",
            BootSlot::SlotB,
            "TRAP_GUARD",
            7,
            vec!["nucleus::sched::tick".into()],
            444,
            &format!("core_priv={core_canary}"),
            vault_key,
            false,
        );

        {
            let mut store = LocalCrashStore::open(&jail).expect("open store");
            store
                .store_local_crash_durable(rec)
                .expect("persist local crash");
            store
                .write_partition_blob_durable(core_blob)
                .expect("persist sealed core");
            assert_eq!(
                store
                    .harvest_on_fallback_boot(BootSlot::SlotA)
                    .expect("harvest"),
                "crash-clr-core-0002"
            );
            // Unlock BEFORE restart to prove unlock state does NOT persist across restart.
            store.unlock_vault(vault_key);
        }

        assert_canary_absent_in_profile(&dir.0, local_canary);
        assert_canary_absent_in_profile(&dir.0, core_canary);

        let mut reopened = LocalCrashStore::open(&jail).expect("reopen store");
        assert!(!reopened.vault_is_unlocked());

        // Local record: Public gets zero operator/private fields.
        let pub_local = reopened
            .view_local_crash("crash-clr-0001", ClearanceLevel::Public)
            .expect("public local view");
        assert!(pub_local.region_id.is_none());
        assert!(pub_local.symbolized_frames.is_none());
        assert!(pub_local.witness_seq.is_none());
        assert!(pub_local.private_payload.is_none());
        let pub_local_json = CrashRecord::view_to_json(&pub_local).to_canonical_string();
        assert!(!pub_local_json.contains(local_canary));
        assert!(!pub_local_json.contains(frame_secret));

        // Local record: Operator gets frames/region/seq, never private_payload.
        let op_local = reopened
            .view_local_crash("crash-clr-0001", ClearanceLevel::Operator)
            .expect("operator local view");
        assert_eq!(op_local.region_id, Some(88));
        assert_eq!(op_local.witness_seq, Some(333));
        assert_eq!(
            op_local.symbolized_frames.as_deref(),
            Some(&[frame_secret.to_string()][..])
        );
        assert!(op_local.private_payload.is_none());
        assert!(
            !CrashRecord::view_to_json(&op_local)
                .to_canonical_string()
                .contains(local_canary)
        );
        assert_eq!(
            reopened.view_local_crash("crash-clr-0001", ClearanceLevel::PrivateSecret),
            Err(CrashError::PrivatePayloadNotKept("crash-clr-0001".into()))
        );

        // Harvested record BEFORE unlock: Public -> UnauthorizedReader (including nonexistent ID),
        // Operator -> VaultLocked.
        for id in ["crash-clr-core-0002", "nonexistent-after-restart"] {
            assert_eq!(
                reopened.read_harvested_core_fault(id, ClearanceLevel::Public, None),
                Err(CrashError::UnauthorizedReader {
                    required: ClearanceLevel::Operator,
                    got: ClearanceLevel::Public,
                })
            );
        }
        assert_eq!(
            reopened.read_harvested_core_fault(
                "crash-clr-core-0002",
                ClearanceLevel::Operator,
                None
            ),
            Err(CrashError::VaultLocked)
        );

        // Wrong vault key fails closed on decrypt.
        reopened.unlock_vault("wrong-vault-key");
        assert_eq!(
            reopened.read_harvested_core_fault(
                "crash-clr-core-0002",
                ClearanceLevel::Operator,
                None
            ),
            Err(CrashError::TamperedRecord)
        );

        // Correct vault key: Public STILL refused; wrong provided key -> WrongVaultKey;
        // Operator succeeds without private_payload/canary.
        reopened.unlock_vault(vault_key);
        assert_eq!(
            reopened.read_harvested_core_fault(
                "crash-clr-core-0002",
                ClearanceLevel::Public,
                Some(vault_key)
            ),
            Err(CrashError::UnauthorizedReader {
                required: ClearanceLevel::Operator,
                got: ClearanceLevel::Public,
            })
        );
        assert_eq!(
            reopened.read_harvested_core_fault(
                "crash-clr-core-0002",
                ClearanceLevel::Operator,
                Some("mismatched-key")
            ),
            Err(CrashError::WrongVaultKey)
        );
        let op_harvest = reopened
            .read_harvested_core_fault(
                "crash-clr-core-0002",
                ClearanceLevel::Operator,
                Some(vault_key),
            )
            .expect("operator read harvested");
        assert_eq!(op_harvest.region_id, Some(7));
        assert_eq!(op_harvest.witness_seq, Some(444));
        assert!(op_harvest.private_payload.is_none());
        assert!(
            !CrashRecord::view_to_json(&op_harvest)
                .to_canonical_string()
                .contains(core_canary)
        );
    }

    #[test]
    fn leftover_harvested_partition_must_not_resurrect_after_256_evictions() {
        use hosted_plane::crash::SealedCrashBlob;

        let dir = TempProfile::new("evict-resurrect");
        let jail = dir.jail();
        let vault_key = "rel06-evict-vault-key-v1";

        let make_blob = |n: usize| {
            let rec = CrashRecord::capture(
                &format!("crash-evict-{n:04}"),
                CrashKind::CoreFault,
                "fos-nucleus-mm",
                CrashOrigin::Boot(BootSlot::SlotB),
                "PAGE_FAULT",
                n as u64,
                vec![],
                n as u64,
                "secret-payload",
                false,
            );
            SealedCrashBlob::seal(&rec, 0, vault_key, &format!("seed-{n}"))
        };

        let blob_1 = make_blob(1);
        let part_path = {
            let mut store = LocalCrashStore::open(&jail).expect("open store");
            let part_path = store
                .write_partition_blob_durable(blob_1.clone())
                .expect("write partition");
            assert_eq!(
                store
                    .harvest_on_fallback_boot(BootSlot::SlotA)
                    .expect("first harvest"),
                "crash-evict-0001"
            );
            part_path
        };

        // Simulate a kill between persisting crash_store.json and removing crash_partition.sealed.
        fs::write(&part_path, LocalCrashStore::encode_partition_blob(&blob_1))
            .expect("restore leftover partition");

        // Reopen deduplicates it initially, then 256 newer harvests evict crash-evict-0001.
        {
            let mut store = LocalCrashStore::open(&jail).expect("reopen with leftover partition");
            assert!(!store.has_pending_partition());
            for n in 2..=(MAX_RETAINED_CRASH_RECORDS + 1) {
                let id = store
                    .harvest_explicit_blob(BootSlot::SlotA, make_blob(n))
                    .expect("harvest newer blob");
                assert_eq!(id, format!("crash-evict-{n:04}"));
            }
            // Direct replay of already-harvested blob_1 must still be refused.
            assert_eq!(
                store.harvest_explicit_blob(BootSlot::SlotA, blob_1.clone()),
                Err(CrashError::AlreadyHarvested("crash-evict-0001".into()))
            );
        }

        // Reopen again: stale crash_partition.sealed must NOT resurrect as pending.
        let mut reopened = LocalCrashStore::open(&jail).expect("reopen after eviction");
        assert!(
            !reopened.has_pending_partition(),
            "already-harvested crash_partition.sealed resurrected after 256 evictions"
        );
        assert_eq!(
            reopened.harvest_on_fallback_boot(BootSlot::SlotA),
            Err(CrashError::NotFound("crash partition empty".into()))
        );
    }

    #[test]
    fn legacy_partition_strict_8_field_store_and_prefix_scoped_floor() {
        use hosted_plane::crash::{CRASH_PARTITION_FILE, CRASH_STORE_FILE, SealedCrashBlob};

        let dir = TempProfile::new("legacy-prefix-8f");
        let jail = dir.jail();
        let vault_key = "rel06-prefix-vault-key-v1";
        let make_blob = |prefix: &str, n: usize| {
            let rec = CrashRecord::capture(
                &format!("{prefix}-{n:04}"),
                CrashKind::CoreFault,
                "fos-nucleus-mm",
                CrashOrigin::Boot(BootSlot::SlotB),
                "PAGE_FAULT",
                n as u64,
                vec![],
                n as u64,
                "secret-payload",
                false,
            );
            SealedCrashBlob::seal(&rec, 0, vault_key, &format!("seed-{prefix}-{n}"))
        };

        // 1. Legacy raw-hex `crash_partition.sealed` opens cleanly, stays untouched,
        //    refuses harvest as LegacyPartitionUnopenable, and reports replacement on seal.
        let part_path = jail.resolve_rel(CRASH_PARTITION_FILE).unwrap();
        let legacy_blob = make_blob("crash-old", 1);
        let legacy_raw = legacy_blob.ciphertext_hex.as_bytes().to_vec();
        fs::write(&part_path, &legacy_raw).unwrap();
        {
            let mut store = LocalCrashStore::open(&jail).expect("legacy raw-hex must open");
            assert!(store.has_legacy_unopenable_partition());
            assert!(!store.has_pending_partition());
            assert_eq!(fs::read(&part_path).unwrap(), legacy_raw);
            assert_eq!(
                store.harvest_on_fallback_boot(BootSlot::SlotA),
                Err(CrashError::LegacyPartitionUnopenable)
            );
            store
                .write_partition_blob_durable(make_blob("crash-svc", 1))
                .expect("seal replaces legacy partition");
            assert!(!store.has_legacy_unopenable_partition());
            assert!(store.last_seal_replaced_legacy());
            assert_eq!(
                store.harvest_on_fallback_boot(BootSlot::SlotA).unwrap(),
                "crash-svc-0001"
            );
        }

        // 2. Prefix-scoped floor: 259 newer `crash-svc-*` harvests evict 1..=4,
        //    reject replay of `crash-svc-0001`, and do NOT reject a new `crash-x-0003`.
        {
            let mut store = LocalCrashStore::open(&jail).expect("reopen");
            for n in 2..=(MAX_RETAINED_CRASH_RECORDS + 4) {
                store
                    .harvest_explicit_blob(BootSlot::SlotA, make_blob("crash-svc", n))
                    .expect("harvest crash-svc");
            }
            assert_eq!(
                store.harvest_explicit_blob(BootSlot::SlotA, make_blob("crash-svc", 1)),
                Err(CrashError::AlreadyHarvested("crash-svc-0001".into()))
            );
            assert_eq!(
                store
                    .harvest_explicit_blob(BootSlot::SlotA, make_blob("crash-x", 3))
                    .expect("distinct prefix crash-x-0003 must not be blocked by crash-svc floor"),
                "crash-x-0003"
            );
        }

        // 3. Strict 8-field `crash_store.json`: a 7-field state missing `evicted_harvest_floors`
        //    must fail closed as TamperedRecord.
        let store_path = jail.resolve_rel(CRASH_STORE_FILE).unwrap();
        let store_text = fs::read_to_string(&store_path).unwrap();
        let mut parsed = hosted_plane::json::parse_json(store_text.trim()).unwrap();
        if let hosted_plane::json::JsonValue::Object(ref mut root) = parsed
            && let Some(hosted_plane::json::JsonValue::Object(state)) = root.get_mut("state")
        {
            state.remove("evicted_harvest_floors");
            let canonical_state =
                hosted_plane::json::JsonValue::Object(state.clone()).to_canonical_string();
            let mut digest_input = b"fos-crash-store-v1\0".to_vec();
            digest_input.extend_from_slice(canonical_state.as_bytes());
            root.insert(
                "digest".into(),
                hosted_plane::json::JsonValue::str_val(depotd::blake3_hex(&digest_input)),
            );
        }
        let mut forged = parsed.to_canonical_string();
        forged.push('\n');
        fs::write(&store_path, forged.as_bytes()).unwrap();
        assert_eq!(
            LocalCrashStore::open(&jail).unwrap_err(),
            CrashError::TamperedRecord
        );
    }

    #[test]
    fn evicted_harvest_floors_full_refuses_new_prefix_without_forgetting_old() {
        use hosted_plane::crash::SealedCrashBlob;

        let dir = TempProfile::new("prefix-full");
        let jail = dir.jail();
        let vault_key = "rel06-full-vault-key-v1";
        let make_blob = |prefix: &str, n: usize| {
            let rec = CrashRecord::capture(
                &format!("{prefix}-{n:04}"),
                CrashKind::CoreFault,
                "fos-nucleus-mm",
                CrashOrigin::Boot(BootSlot::SlotB),
                "PAGE_FAULT",
                n as u64,
                vec![],
                n as u64,
                "secret-payload",
                false,
            );
            SealedCrashBlob::seal(&rec, 0, vault_key, &format!("seed-{prefix}-{n}"))
        };

        let mut store = LocalCrashStore::open(&jail).unwrap();
        // Fill all MAX_RETAINED_CRASH_RECORDS (256) distinct evicted prefix slots:
        // first 256 harvests each have a distinct prefix `p000..p255`, then 256 `crash-svc`
        // harvests evict all 256 distinct prefixes into `evicted_harvest_floors`.
        for i in 0..MAX_RETAINED_CRASH_RECORDS {
            store
                .harvest_explicit_blob(BootSlot::SlotA, make_blob(&format!("p{i:03}"), 1))
                .expect("seed distinct prefix");
        }
        for i in 1..=MAX_RETAINED_CRASH_RECORDS {
            store
                .harvest_explicit_blob(BootSlot::SlotA, make_blob("crash-svc", i))
                .expect("evict seeded prefixes into floor map");
        }
        // Now the floor map is full (256 prefixes). Trying to introduce or evict a
        // 257th distinct prefix must fail closed rather than silently dropping any floor.
        let overflow = store.harvest_explicit_blob(BootSlot::SlotA, make_blob("crash-svc", 257));
        assert!(
            overflow.is_err(),
            "full evicted_harvest_floors map must refuse a new evicted prefix instead of forgetting it: {overflow:?}"
        );
        let fresh_prefix = store.harvest_explicit_blob(BootSlot::SlotA, make_blob("extra", 1));
        assert!(
            fresh_prefix.is_err(),
            "full evicted_harvest_floors map must also refuse a fresh prefix: {fresh_prefix:?}"
        );
        // Existing floors must still reject replays both live and after restart,
        // and the refused IDs must not have been marked harvested.
        assert_eq!(
            store.harvest_explicit_blob(BootSlot::SlotA, make_blob("p000", 1)),
            Err(CrashError::AlreadyHarvested("p000-0001".into()))
        );
        let mut reopened = LocalCrashStore::open(&jail).unwrap();
        assert!(!reopened.is_harvested("crash-svc-0257"));
        assert!(!reopened.is_harvested("extra-0001"));
        assert_eq!(
            reopened.harvest_explicit_blob(BootSlot::SlotA, make_blob("p000", 1)),
            Err(CrashError::AlreadyHarvested("p000-0001".into()))
        );
    }
}
