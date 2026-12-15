//! `STA.05 G1` unit tests covering all 5 work units (`fos-fxx`, `fos-ls4`, `fos-o51`, `fos-s6s`, `fos-uuz`)
//! across both `Simulated` and `Hosted` embeddings (`docs/spec/depot.md`, plan §21.1).
#![forbid(unsafe_code)]

use depotd::{Depot, DepotError, Embedding, KernelPin, ObjectKind, PinState};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn hosted_dir(tag: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    PathBuf::from(format!("/tmp/fos-sta05-{tag}-{}-{ns}", std::process::id()))
}

#[test]
fn fos_fxx_tampered_payload_fails_seal_and_leaves_manifest_unreachable() {
    for (mut d, emb) in [
        (Depot::new_simulated(), Embedding::Simulated),
        (
            Depot::open_hosted(&hosted_dir("fxx")).expect("open hosted"),
            Embedding::Hosted,
        ),
    ] {
        assert_eq!(d.embedding(), emb);
        let blob = d
            .put(
                "dom-a",
                ObjectKind::Blob,
                b"verified-bytes-page0",
                &[],
                "tx1",
                "alice",
            )
            .expect("put blob");
        let manifest = d
            .put(
                "dom-a",
                ObjectKind::Manifest,
                b"root-manifest",
                std::slice::from_ref(&blob.digest),
                "tx1",
                "alice",
            )
            .expect("put manifest");
        assert!(d.seal("dom-a", &manifest.digest).is_ok());

        // Cross-domain read MUST return NotFound identically to an absent digest (zero existence oracle!)
        // and identical put in dom-b MUST NOT dedup-hit dom-a.
        let bogus = "blake3:0000000000000000000000000000000000000000000000000000000000000000";
        assert!(matches!(
            d.seal("dom-b", &blob.digest),
            Err(DepotError::NotFound(_))
        ));
        assert!(matches!(
            d.seal("dom-b", bogus),
            Err(DepotError::NotFound(_))
        ));
        let b_put = d
            .put(
                "dom-b",
                ObjectKind::Blob,
                b"verified-bytes-page0",
                &[],
                "tx2",
                "bob",
            )
            .expect("put dom-b");
        assert!(!b_put.dedup_hit);

        // Alter 1 payload byte after digest recording -> seal refuses & manifest stays unreachable!
        d.inject_payload_tamper("dom-a", &blob.digest, 3, 0xFF)
            .expect("tamper byte");
        assert!(matches!(
            d.seal("dom-a", &manifest.digest),
            Err(DepotError::DigestMismatch { .. })
        ));
        assert!(
            d.publish_root(
                "pkg-a",
                &manifest.pub_id,
                &manifest.digest,
                manifest.generation,
                false
            )
            .is_err()
        );
    }
}

#[test]
fn fos_ls4_cancelled_install_reclaims_orphan_preserving_rooted_neighbor() {
    for mut d in [
        Depot::new_simulated(),
        Depot::open_hosted(&hosted_dir("ls4")).expect("open hosted"),
    ] {
        let keep = d
            .put(
                "dom-a",
                ObjectKind::Blob,
                b"rooted-neighbor-v1",
                &[],
                "tx-k",
                "alice",
            )
            .expect("put keep");
        d.publish_root(
            "root-keep",
            &keep.pub_id,
            &keep.digest,
            keep.generation,
            false,
        )
        .expect("publish keep");

        let orphan = d
            .put(
                "dom-a",
                ObjectKind::Blob,
                b"aborted-install-v1",
                &[],
                "tx-o",
                "bob",
            )
            .expect("put orphan");
        d.cancel_publish(&orphan.pub_id).expect("cancel");
        assert!(matches!(
            d.publish_root(
                "root-o",
                &orphan.pub_id,
                &orphan.digest,
                orphan.generation,
                false
            ),
            Err(DepotError::PublicationAborted(_))
        ));

        let sw = d.sweep().expect("sweep");
        assert!(!d.has_object("dom-a", &orphan.digest));
        assert!(sw.reclaimed.iter().any(|(_, h)| h == &orphan.digest));
        let h = d.seal("dom-a", &keep.digest).expect("neighbor sealed");
        assert_eq!(
            d.read_sealed(&h).expect("read neighbor"),
            b"rooted-neighbor-v1"
        );
    }
}

#[test]
fn fos_o51_restart_fences_sweep_and_reopen_pins_preserves_live_kernel_mapping() {
    for mut d in [
        Depot::new_simulated(),
        Depot::open_hosted(&hosted_dir("o51")).expect("open hosted"),
    ] {
        let payload = vec![0x5Au8; 6000]; // Spans 2 pages (4096 + 1904)
        let put = d
            .put(
                "dom-a",
                ObjectKind::SealedExecutable,
                &payload,
                &[],
                "tx-e",
                "sys",
            )
            .expect("put exec");
        d.publish_root("pkg-exec", &put.pub_id, &put.digest, put.generation, false)
            .expect("publish");
        let handle = d.seal("dom-a", &put.digest).expect("seal");
        assert_eq!(handle.page_count, 2);
        d.register_kernel_pin("vmo-1", "dom-a", &put.digest)
            .expect("reg kernel pin");
        d.remove_root("dom-a", "pkg-exec").expect("remove root");

        let mut d2 = d.restart().expect("restart");
        assert!(d2.is_sweep_fenced());
        assert!(matches!(d2.sweep(), Err(DepotError::SweepFenced(_))));

        // Wrong collector generation MUST fail ReopenDepotPins!
        assert!(matches!(
            d2.reopen_depot_pins(d.collector_gen(), &[]),
            Err(DepotError::StaleCollectorGeneration { .. })
        ));
        let cg = d2.collector_gen();
        d2.reopen_depot_pins(
            cg,
            &[KernelPin {
                mapping_id: "vmo-1".into(),
                domain: "dom-a".into(),
                digest: put.digest.clone(),
            }],
        )
        .expect("reopen pins");
        let sw1 = d2.sweep().expect("sweep after reopen");
        assert!(sw1.reclaimed.is_empty());
        assert_eq!(d2.read_sealed(&handle).expect("refault exact"), payload);

        d2.release_kernel_pin("vmo-1");
        let sw2 = d2.sweep().expect("sweep after release");
        assert!(!d2.has_object("dom-a", &put.digest));
        assert!(sw2.reclaimed.iter().any(|(_, h)| h == &put.digest));
    }
}

#[test]
fn fos_s6s_crash_on_both_sides_of_provisional_pin_transfer() {
    for is_hosted in [false, true] {
        // Side A: crash after WAL sync BEFORE owner root commit
        let mut d_a = if is_hosted {
            Depot::open_hosted(&hosted_dir("s6s_a")).expect("hosted a")
        } else {
            Depot::new_simulated()
        };
        let p_a = d_a
            .put(
                "dom-a",
                ObjectKind::Blob,
                b"provisional-before-commit",
                &[],
                "tx-a",
                "alice",
            )
            .expect("put a");
        let mut r_a = d_a.restart().expect("restart a");
        let cg = r_a.collector_gen();
        r_a.reopen_depot_pins(cg, &[]).expect("reopen a");
        assert_eq!(
            r_a.provisional_pin_state(&p_a.pub_id),
            Some(PinState::Provisional)
        );
        assert!(r_a.sweep().expect("sweep a").reclaimed.is_empty());
        assert!(r_a.has_object("dom-a", &p_a.digest));

        // Side B: crash AFTER durable root commit BEFORE WAL TRANSFER drop
        let mut d_b = if is_hosted {
            Depot::open_hosted(&hosted_dir("s6s_b")).expect("hosted b")
        } else {
            Depot::new_simulated()
        };
        let p_b = d_b
            .put(
                "dom-a",
                ObjectKind::Blob,
                b"provisional-after-commit",
                &[],
                "tx-b",
                "bob",
            )
            .expect("put b");
        d_b.publish_root("root-b", &p_b.pub_id, &p_b.digest, p_b.generation, true)
            .expect("publish crash cut");
        let mut r_b = d_b.restart().expect("restart b");
        let cg_b = r_b.collector_gen();
        r_b.reopen_depot_pins(cg_b, &[]).expect("reopen b");
        assert_eq!(
            r_b.provisional_pin_state(&p_b.pub_id),
            Some(PinState::Transferred)
        );
        assert!(r_b.sweep().expect("sweep b").reclaimed.is_empty());
        assert!(r_b.has_object("dom-a", &p_b.digest));
    }
}

#[test]
fn fos_uuz_paused_mark_dedup_recreate_and_restart_block_stale_sweep() {
    for mut d in [
        Depot::new_simulated(),
        Depot::open_hosted(&hosted_dir("uuz")).expect("open hosted"),
    ] {
        let payload = b"raced-mark-dedup-object";
        let old = d
            .put("dom-a", ObjectKind::Blob, payload, &[], "tx-1", "old-owner")
            .expect("put old");
        d.cancel_publish(&old.pub_id).expect("cancel old");
        let stale_mark = d.begin_mark().expect("begin mark");
        assert!(
            stale_mark
                .candidates
                .iter()
                .any(|(_, h, _)| h == &old.digest)
        );

        // Recreate exact same digest while sweep is paused after mark!
        let recreated = d
            .put("dom-a", ObjectKind::Blob, payload, &[], "tx-2", "new-owner")
            .expect("recreate");
        assert!(recreated.dedup_hit);
        assert!(recreated.generation > old.generation);
        assert!(recreated.gc_epoch > stale_mark.mark_epoch);

        // Finishing stale mark in-process preserves at barrier!
        let sw1 = d.finish_sweep(&stale_mark).expect("finish stale mark");
        assert!(d.has_object("dom-a", &recreated.digest));
        assert!(
            sw1.preserved_by_barrier
                .iter()
                .any(|(_, h)| h == &recreated.digest)
        );

        // Restart invalidates stale collector generation AND fresh sweep preserves recreated gen!
        let mut r = d.restart().expect("restart");
        let cg = r.collector_gen();
        r.reopen_depot_pins(cg, &[]).expect("reopen");
        assert!(matches!(
            r.finish_sweep(&stale_mark),
            Err(DepotError::StaleCollectorGeneration { .. })
        ));
        assert!(r.sweep().expect("fresh sweep").reclaimed.is_empty());
        assert!(r.has_object("dom-a", &recreated.digest));
    }
}

#[test]
fn sta05_fresh_eyes_hardening_reopen_monotonic_gen_pub_seq_and_input_validation() {
    // 1. Hosted reopen across multiple cold opens advances collector_gen and next_pub_seq monotonically!
    let dir = hosted_dir("reopen_mono");
    let (p1_id, p1_digest) = {
        let mut d1 = Depot::open_hosted(&dir).expect("open 1");
        assert_eq!(d1.collector_gen(), 1);
        let r = d1
            .put(
                "dom-a",
                ObjectKind::Blob,
                b"cold-open-1",
                &[],
                "tx-1",
                "alice",
            )
            .expect("put 1");
        assert_eq!(r.pub_id, "pub_1");
        (r.pub_id, r.digest)
    };
    let (gen2, p2_id) = {
        let mut d2 = Depot::open_hosted(&dir).expect("open 2");
        assert!(d2.is_sweep_fenced());
        assert!(d2.collector_gen() > 1);
        let cg = d2.collector_gen();
        d2.reopen_depot_pins(cg, &[]).expect("reopen 2");
        let r2 = d2
            .put(
                "dom-a",
                ObjectKind::Blob,
                b"cold-open-2",
                &[],
                "tx-2",
                "alice",
            )
            .expect("put 2");
        // Must NEVER collide with `pub_1`!
        assert_ne!(r2.pub_id, p1_id);
        assert_eq!(r2.pub_id, "pub_2");
        assert!(d2.has_object("dom-a", &p1_digest));
        (cg, r2.pub_id)
    };
    {
        let d3 = Depot::open_hosted(&dir).expect("open 3");
        assert!(d3.collector_gen() > gen2);
        assert_eq!(
            d3.provisional_pin_state(&p1_id),
            Some(PinState::Provisional)
        );
        assert_eq!(
            d3.provisional_pin_state(&p2_id),
            Some(PinState::Provisional)
        );
    }

    // 2. WAL injection / path traversal / dangling child / cross-domain child / cancel-after-transfer rejected!
    let mut sim = Depot::new_simulated();
    assert!(matches!(
        sim.put("../escape", ObjectKind::Blob, b"x", &[], "tx", "own"),
        Err(DepotError::InvalidDomain(_))
    ));
    assert!(matches!(
        sim.put("dom-a", ObjectKind::Blob, b"x", &[], "tx\tbad", "own"),
        Err(DepotError::InvalidInput(_))
    ));
    assert!(matches!(
        sim.put("dom-a", ObjectKind::Blob, b"x", &[], "tx", "own|pipe"),
        Err(DepotError::InvalidInput(_))
    ));
    let a = sim
        .put(
            "dom-a",
            ObjectKind::Blob,
            b"only-in-a",
            &[],
            "tx-a",
            "alice",
        )
        .expect("put a");
    // dom-b cannot reference dom-a's digest as a manifest child!
    assert!(matches!(
        sim.put(
            "dom-b",
            ObjectKind::Manifest,
            b"cross-manifest",
            std::slice::from_ref(&a.digest),
            "tx-b",
            "bob",
        ),
        Err(DepotError::NotFound(_))
    ));
    // Publishing a root transitions pin to Transferred; subsequent cancel MUST fail!
    sim.publish_root("root-a", &a.pub_id, &a.digest, a.generation, false)
        .expect("publish a");
    assert!(matches!(
        sim.cancel_publish(&a.pub_id),
        Err(DepotError::PublicationAlreadyTransferred(_))
    ));
    // Re-putting clean bytes after disk tamper repairs the quarantined blob instead of skipping write!
    sim.inject_payload_tamper("dom-a", &a.digest, 0, 0xFF)
        .expect("tamper");
    assert!(matches!(
        sim.seal("dom-a", &a.digest),
        Err(DepotError::DigestMismatch { .. })
    ));
    let repaired = sim
        .put(
            "dom-a",
            ObjectKind::Blob,
            b"only-in-a",
            &[],
            "tx-fix",
            "alice",
        )
        .expect("repair put");
    assert!(!repaired.dedup_hit);
    assert!(sim.seal("dom-a", &a.digest).is_ok());
}
