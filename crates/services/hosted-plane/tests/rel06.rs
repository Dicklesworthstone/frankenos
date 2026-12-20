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
