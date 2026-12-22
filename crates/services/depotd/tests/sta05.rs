//! `STA.05 G1` unit tests covering all 5 work units (`fos-fxx`, `fos-ls4`, `fos-o51`, `fos-s6s`, `fos-uuz`)
//! across both `Simulated` and `Hosted` embeddings (`docs/spec/depot.md`, plan §21.1).
#![forbid(unsafe_code)]

use depotd::{
    Depot, DepotError, Embedding, KernelPin, ObjectKind, PinState, PublisherScope, blake3_hex,
};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn hosted_dir(tag: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    PathBuf::from(format!("/tmp/fos-sta05-{tag}-{}-{ns}", std::process::id()))
}

// Independent fixture: b3sum and Python cryptography, Ed25519 seed
// bytes(range(32)), FOS-DEPOT-V1, dom-a, SealedExecutable, 8193 x 'X'.
const SCOPE: PublisherScope<'static> = PublisherScope {
    domain: "dom-a",
    kind: ObjectKind::SealedExecutable,
    public_key: [
        3, 161, 7, 191, 243, 206, 16, 190, 29, 112, 221, 24, 231, 75, 192, 153, 103, 228, 214, 48,
        155, 165, 13, 95, 29, 220, 134, 100, 18, 85, 49, 184,
    ],
};
const DIGEST: &str = "blake3:8fa07b0472a463e9031cbe9847df9d6eadbe3d9f533ec77db6baa2fe823e6420";
const SIG: [u8; 64] = [
    244, 93, 210, 202, 126, 90, 198, 245, 43, 223, 196, 169, 245, 184, 181, 109, 178, 136, 212,
    217, 125, 172, 229, 79, 34, 176, 244, 1, 233, 214, 135, 1, 13, 236, 11, 115, 63, 252, 2, 94,
    112, 98, 217, 147, 29, 20, 137, 232, 224, 250, 40, 7, 250, 194, 15, 91, 155, 29, 19, 27, 26,
    244, 136, 10,
];

#[test]
fn fos_247_writable_alias_cannot_change_a_sealed_source() -> Result<(), Box<dyn std::error::Error>>
{
    use std::io::Write;
    let path = hosted_dir("247");
    for mut d in [
        Depot::new_simulated(),
        Depot::open_hosted(&path).expect("hosted depot"),
    ] {
        let mut bytes = vec![b'X'; 8193];
        let unsigned = d
            .put(SCOPE.domain, SCOPE.kind, &bytes, &[], "local", "alice")
            .expect("unsigned");
        d.publish_root(
            "plain",
            &unsigned.pub_id,
            &unsigned.digest,
            unsigned.generation,
            false,
        )
        .expect("unsigned root");
        assert!(matches!(
            d.open_signed(&SCOPE, "plain"),
            Err(DepotError::InvalidManifest)
        ));
        let offer = d
            .promote_signed(&SCOPE, DIGEST, &SIG, &bytes, "tx", "alice")
            .expect("signed import");
        d.publish_root("app", &offer.pub_id, &offer.digest, offer.generation, false)
            .expect("root");
        let mut alias = if d.embedding() == Embedding::Hosted {
            let hex = DIGEST.strip_prefix("blake3:").expect("fixture digest");
            let file = path.join("domains/dom-a/objects").join(&hex[..2]).join(hex);
            Some(std::fs::OpenOptions::new().write(true).open(file)?)
        } else {
            None
        };
        let source = d.open_signed(&SCOPE, "app").expect("open");
        assert_eq!(source.handle().digest, DIGEST);
        assert_eq!(source.handle().page_count, 3);
        assert_eq!(source.handle().byte_len, 8193);
        assert_eq!(source.kind(), SCOPE.kind);
        assert_eq!(source.as_bytes(), bytes);
        bytes.fill(0);
        if let Some(writer) = &mut alias {
            writer.write_all(b"changed")?;
            writer.set_len(4096)?;
            writer.sync_all()?;
        } else {
            d.inject_payload_tamper(SCOPE.domain, DIGEST, 8192, 1)
                .expect("mutate last byte");
        }
        assert!(matches!(
            d.read_sealed(source.handle()),
            Err(DepotError::DigestMismatch { .. })
        ));
        let mut reopened = d.restart().expect("restart");
        assert!(matches!(
            reopened.open_signed(&SCOPE, "app"),
            Err(DepotError::ManifestUnreachable(_))
        ));
        assert_eq!(source.as_bytes(), [b'X'; 8193]);
        assert_eq!(blake3_hex(source.as_bytes()), DIGEST);
    }
    Ok(())
}

#[test]
fn fos_3dj_layers_mask_only_inherited_paths_and_reject_bad_archives() -> Result<(), DepotError> {
    use depotd::oci::{Content, Layer};
    use fos_kernel_crypto::sha256::sha256;
    fn tar(entries: &[(&str, u8, &str)]) -> Vec<u8> {
        let mut tar = Vec::new();
        for &(path, kind, content) in entries {
            let mut h = [0u8; 512];
            h[..path.len()].copy_from_slice(path.as_bytes());
            h[100..108].copy_from_slice(b"0000755\0");
            h[108..116].copy_from_slice(b"0000001\0");
            h[116..124].copy_from_slice(b"0000002\0");
            let data = if kind == b'2' {
                h[157..157 + content.len()].copy_from_slice(content.as_bytes());
                ""
            } else {
                content
            };
            h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
            h[136..148].copy_from_slice(b"00000000007\0");
            h[148..156].fill(b' ');
            h[156] = kind;
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
            let sum: usize = h.iter().map(|&c| usize::from(c)).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            tar.extend_from_slice(&h);
            tar.extend_from_slice(data.as_bytes());
            tar.resize(tar.len().next_multiple_of(512), 0);
        }
        tar.resize(tar.len() + 1024, 0);
        tar
    }
    fn layer(data: &[u8]) -> Layer<'_> {
        Layer {
            sha256: sha256(data),
            archive: data,
        }
    }
    let lower = tar(&[
        ("d/", b'5', ""),
        ("d/a", b'0', "old"),
        ("gone", b'0', "remove"),
        ("d2", b'0', "keep"),
    ]);
    let upper = tar(&[
        ("d/b", b'0', "new"),
        ("d/.wh..wh..opq", b'0', ""),
        (".wh.gone", b'0', ""),
    ]);
    let mut checksum = upper.clone();
    checksum[0] ^= 1;
    let mut d = Depot::new_simulated();
    for bad in [
        checksum,
        upper[..upper.len() - 512].to_vec(),
        upper[1..].to_vec(),
        tar(&[("../escape", b'0', "x")]),
        tar(&[("/abs", b'0', "x")]),
        tar(&[("a", b'0', ""), ("./a", b'0', "")]),
        tar(&[("d/.wh...", b'0', "")]),
        tar(&[(".wh.gone", b'0', "bad")]),
        tar(&[("link", b'2', "d"), ("link/child", b'0', "x")]),
        tar(&[("d", b'2', "../out")]),
        tar(&[("pax", b'x', "unsupported")]),
    ] {
        assert!(matches!(
            d.import_oci_layers("dom-a", &[layer(&lower), layer(&bad)], "bad", "user"),
            Err(DepotError::InvalidLayer(_))
        ));
        assert_eq!(d.live_object_count("dom-a"), 0);
    }
    let layers = [layer(&lower), layer(&upper)];
    let old = d.import_oci_layers("dom-a", &layers, "first", "user")?;
    let new = d.import_oci_layers("dom-a", &layers, "second", "user")?;
    assert!(matches!(
        d.publish_root("img", &old.pub_id, &old.digest, old.generation, false),
        Err(DepotError::GenerationMismatch { .. })
    ));
    d.cancel_publish(&old.pub_id)?;
    let mut d = d.restart()?;
    assert!(matches!(
        d.open_oci("dom-a", "img"),
        Err(DepotError::NotFound(_))
    ));
    d.publish_root("img", &new.pub_id, &new.digest, new.generation, false)?;
    let mut d = d.restart()?;
    let img = d.open_oci("dom-a", "img")?;
    assert_eq!(
        img.entries.keys().map(String::as_str).collect::<Vec<_>>(),
        ["d", "d/b", "d2"]
    );
    assert_eq!(img.entries["d/b"].content, Content::File(b"new".to_vec()));
    assert_eq!(img.aliases[&sha256(&lower)], blake3_hex(&lower));
    d.inject_payload_tamper("dom-a", &blake3_hex(&lower), 100, 1)?;
    assert!(matches!(
        d.open_oci("dom-a", "img"),
        Err(DepotError::DigestMismatch { .. })
    ));
    // Batch N33 (D2): failed `open_oci` on a tampered child layer MUST quarantine the parent OciImage!
    assert!(
        !d.has_object("dom-a", &new.digest),
        "parent OciImage must be quarantined after child tamper"
    );

    // Batch N33 (D1/D4): oversized OciImage index rejected before reading, and whiteouts
    // with illegal octal mode/uid/gid/mtime headers MUST be rejected!
    let mut bad_wh = tar(&[(".wh.gone", b'0', "")]);
    bad_wh[100..108].copy_from_slice(b"0010000\0"); // mode > 0o7777
    bad_wh[148..156].fill(b' ');
    let bad_wh_sum: usize = bad_wh[..512].iter().map(|&c| usize::from(c)).sum();
    bad_wh[148..156].copy_from_slice(format!("{bad_wh_sum:06o}\0 ").as_bytes());
    assert!(matches!(
        d.import_oci_layers("dom-a", &[layer(&lower), layer(&bad_wh)], "bad-wh", "user"),
        Err(DepotError::InvalidLayer("invalid mode"))
    ));
    let mut d_idx = Depot::new_simulated();
    let child_blob = d_idx.put("dom-a", ObjectKind::Blob, &lower, &[], "tx-b", "user")?;
    let bogus_idx = d_idx.put(
        "dom-a",
        ObjectKind::OciImage,
        &vec![0xAAu8; 4096],
        std::slice::from_ref(&child_blob.digest),
        "tx-idx",
        "user",
    )?;
    d_idx.publish_root(
        "bad-oci-idx",
        &bogus_idx.pub_id,
        &bogus_idx.digest,
        bogus_idx.generation,
        false,
    )?;
    assert!(matches!(
        d_idx.open_oci("dom-a", "bad-oci-idx"),
        Err(DepotError::InvalidManifest)
    ));

    // Regression: mid-import failure must release all prior layer holds and return primary error.
    let mut clean = Depot::new_simulated();
    let conflict = clean.put(
        "dom-a",
        ObjectKind::SealedExecutable,
        &upper,
        &[],
        "seed",
        "user",
    )?;
    assert!(matches!(
        clean.import_oci_layers("dom-a", &layers, "fail-second", "user"),
        Err(DepotError::ConflictingMetadata(_))
    ));
    let sw = clean.sweep()?;
    assert!(
        sw.reclaimed.iter().any(|(_, h)| h == &blake3_hex(&lower)),
        "first layer hold must be cancelled when second layer put fails"
    );
    assert!(clean.has_object("dom-a", &conflict.digest));
    Ok(())
}

#[test]
fn fos_7iv_only_verified_quarantine_reaches_a_signed_root() -> Result<(), DepotError> {
    for mut d in [
        Depot::new_simulated(),
        Depot::open_hosted(&hosted_dir("7iv"))?,
    ] {
        let mut bytes = vec![b'X'; 8193];
        bytes[4096] ^= 1;
        assert!(matches!(
            d.promote_signed(&SCOPE, DIGEST, &SIG, &bytes, "tx", "user"),
            Err(DepotError::DigestMismatch { .. })
        ));
        assert_eq!(
            d.promote_signed(&SCOPE, &blake3_hex(&bytes), &SIG, &bytes, "tx", "user"),
            Err(DepotError::InvalidSignature)
        );
        bytes[4096] ^= 1;
        let mut bad = SIG;
        bad[63] ^= 128;
        assert_eq!(
            d.promote_signed(&SCOPE, DIGEST, &bad, &bytes, "tx", "user"),
            Err(DepotError::InvalidSignature)
        );
        for scope in [
            PublisherScope {
                domain: "dom-b",
                ..SCOPE
            },
            PublisherScope {
                kind: ObjectKind::Blob,
                ..SCOPE
            },
        ] {
            assert_eq!(
                d.promote_signed(&scope, DIGEST, &SIG, &bytes, "tx", "user"),
                Err(DepotError::InvalidSignature)
            );
            assert_eq!(d.live_object_count(scope.domain), 0);
        }
        assert_eq!(d.gc_epoch(), 1);
        let mut d = d.restart()?;
        assert!(matches!(
            d.open_signed(&SCOPE, "app"),
            Err(DepotError::NotFound(_))
        ));
        let offer = d.promote_signed(&SCOPE, DIGEST, &SIG, &bytes, "ok", "user")?;
        assert_eq!(
            offer.digest,
            "blake3:8a242e76a17198e393dbc672149d5aa75f6e35d265694668d74a9f699374e67d"
        );
        assert!(matches!(
            d.open_signed(&SCOPE, "app"),
            Err(DepotError::NotFound(_))
        ));
        d.publish_root("app", &offer.pub_id, &offer.digest, offer.generation, true)?;
        let mut d = d.restart()?;
        d.publish_root("app", &offer.pub_id, &offer.digest, offer.generation, false)?;
        assert!(matches!(
            d.publish_root(
                "alias",
                &offer.pub_id,
                &offer.digest,
                offer.generation,
                false
            ),
            Err(DepotError::PublicationAlreadyTransferred(_))
        ));
        d.reopen_depot_pins(d.collector_gen(), &[])?;
        assert!(d.sweep()?.reclaimed.is_empty());
        let revoked = PublisherScope {
            public_key: [0; 32],
            ..SCOPE
        };
        assert!(matches!(
            d.open_signed(&revoked, "app"),
            Err(DepotError::InvalidSignature)
        ));
        assert_eq!(d.open_signed(&SCOPE, "app")?.as_bytes(), bytes);
        assert!(matches!(
            d.put("dom-a", ObjectKind::Blob, &bytes, &[], "replace", "user"),
            Err(DepotError::ConflictingMetadata(_))
        ));
        assert!(matches!(
            d.put(
                "dom-a",
                SCOPE.kind,
                &bytes,
                std::slice::from_ref(&offer.digest),
                "cycle",
                "user"
            ),
            Err(DepotError::ConflictingMetadata(_))
        ));
        bytes[0] ^= 1;
        assert!(matches!(
            d.promote_signed(&SCOPE, DIGEST, &SIG, &bytes, "repeat", "user"),
            Err(DepotError::DigestMismatch { .. })
        ));
        d.inject_payload_tamper("dom-a", &offer.digest, 0, 1)?;
        assert!(matches!(
            d.open_signed(&SCOPE, "app"),
            Err(DepotError::DigestMismatch { .. })
        ));
        assert!(matches!(
            d.restart()?.open_signed(&SCOPE, "app"),
            Err(DepotError::ManifestUnreachable(_))
        ));
        d.remove_root("dom-a", "app")?;
        d.sweep()?;
        assert!(!d.has_object("dom-a", DIGEST));
        // Re-putting a swept digest under a conflicting ObjectKind must fail closed before
        // appending to pin_wal.log so subsequent restart/WAL replay is never bricked.
        bytes[0] ^= 1;
        assert!(matches!(
            d.put("dom-a", ObjectKind::Blob, &bytes, &[], "rekind", "user"),
            Err(DepotError::ConflictingMetadata(_))
        ));
        let mut d = d.restart()?;
        let retry = d.promote_signed(&SCOPE, DIGEST, &SIG, &bytes, "new", "user")?;
        assert!(retry.generation > offer.generation);
        let mut d = d.restart()?;
        assert_eq!(
            d.provisional_pin_state(&retry.pub_id),
            Some(PinState::Provisional)
        );
        d.publish_root("new", &retry.pub_id, &retry.digest, retry.generation, false)?;
        assert_eq!(d.open_signed(&SCOPE, "new")?.as_bytes(), bytes);
    }
    Ok(())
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
        let mut recovered = d.restart().expect("replay quarantined child");
        let cg = recovered.collector_gen();
        recovered.cancel_publish(&blob.pub_id).expect("abort blob");
        // The manifest alone must protect its damaged child across recovery.
        assert!(matches!(
            recovered.reopen_depot_pins(cg, &[]),
            Err(DepotError::ManifestUnreachable(_))
        ));
        assert!(recovered.is_sweep_fenced());
        recovered
            .cancel_publish(&manifest.pub_id)
            .expect("abort manifest");
        recovered
            .reopen_depot_pins(cg, &[])
            .expect("healthy holds only");

        // Batch N33 (D2): even when the child blob is quarantined FIRST (e.g. via direct seal
        // or restart), sealing a parent manifest MUST also quarantine the parent manifest!
        let b2 = recovered
            .put(
                "dom-a",
                ObjectKind::Blob,
                b"child-first",
                &[],
                "tx-q",
                "alice",
            )
            .expect("put b2");
        let m2 = recovered
            .put(
                "dom-a",
                ObjectKind::Manifest,
                b"parent-of-q",
                std::slice::from_ref(&b2.digest),
                "tx-q",
                "alice",
            )
            .expect("put m2");
        recovered
            .inject_payload_tamper("dom-a", &b2.digest, 0, 0xFF)
            .expect("tamper b2");
        assert!(matches!(
            recovered.seal("dom-a", &b2.digest),
            Err(DepotError::DigestMismatch { .. })
        ));
        assert!(matches!(
            recovered.seal("dom-a", &m2.digest),
            Err(DepotError::ManifestUnreachable(_))
        ));
        assert!(
            !recovered.has_object("dom-a", &m2.digest),
            "parent manifest must be quarantined when child was already quarantined"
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

        check_pin_census(d2).expect("atomic census and ordered changes");
    }
}

fn check_pin_census(mut d: Depot) -> Result<(), DepotError> {
    let a = d.put("dom-a", ObjectKind::Blob, b"mapped", &[], "tx-a", "sys")?;
    let b = d.put("dom-a", ObjectKind::Blob, b"retired", &[], "tx-b", "sys")?;
    let c = d.put("dom-a", ObjectKind::Blob, b"late", &[], "tx-c", "sys")?;
    d.cancel_publish(&a.pub_id)?;
    d.cancel_publish(&b.pub_id)?;
    d.cancel_publish(&c.pub_id)?;
    let pin = |id: &str, digest: &str| KernelPin {
        mapping_id: id.into(),
        domain: "dom-a".into(),
        digest: digest.into(),
    };
    let live = pin("live", &a.digest);
    let retired = pin("retired", &b.digest);
    let mut d = d.restart()?;
    let cg = d.collector_gen();
    let invalid = KernelPin {
        domain: "dom-b".into(),
        ..live.clone()
    };
    // A bad last entry must neither unfreeze sweep nor leak the first hold.
    for bad in [
        invalid,
        pin("", &a.digest),
        pin("missing", &blake3_hex(b"absent")),
        pin("duplicate", &a.digest),
        pin("duplicate", &b.digest),
    ] {
        assert!(
            d.reopen_depot_pins(cg, &[pin("duplicate", &b.digest), bad])
                .is_err()
        );
        assert!(matches!(d.begin_mark(), Err(DepotError::SweepFenced(_))));
    }

    // Changes after the snapshot can precede its delivery. A released ID
    // may already name a different live mapping when the census arrives.
    d.release_kernel_pin("retired");
    d.release_kernel_pin("reused");
    d.register_kernel_pin("reused", "dom-a", &a.digest)?;
    d.register_kernel_pin("late", "dom-a", &c.digest)?;
    assert!(d.reopen_depot_pins(cg, &[pin("late", &b.digest)]).is_err());
    assert!(d.is_sweep_fenced());
    let accepted = d.reopen_depot_pins(cg, &[live.clone(), retired, pin("reused", &b.digest)])?;
    assert_eq!(accepted, 3);
    d.register_kernel_pin("live", "dom-a", &a.digest)?;
    assert_eq!(
        d.register_kernel_pin("live", "dom-a", &b.digest),
        Err(DepotError::ConflictingMetadata("live".into()))
    );
    assert!(matches!(
        d.register_kernel_pin("foreign", "dom-b", &a.digest),
        Err(DepotError::NotFound(_))
    ));
    assert_eq!(d.sweep()?.reclaimed, [("dom-a".into(), b.digest)]);
    d.release_kernel_pin("live");
    assert!(d.reopen_depot_pins(cg, &[live]).is_err());
    d.release_kernel_pin("late");
    assert_eq!(d.sweep()?.reclaimed, [("dom-a".into(), c.digest)]);
    let handle = d.seal("dom-a", &a.digest)?;
    assert_eq!(d.read_sealed(&handle)?, b"mapped");
    d.release_kernel_pin("reused");
    assert_eq!(d.sweep()?.reclaimed, [("dom-a".into(), a.digest)]);
    Ok(())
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

        // Retrying an acknowledged root is a read of its original decision.
        // A later dedup hit only invalidates uncommitted offers.
        let later = r_b
            .put(
                "dom-a",
                ObjectKind::Blob,
                b"provisional-after-commit",
                &[],
                "tx-c",
                "alice",
            )
            .expect("dedup");
        assert!(later.generation > p_b.generation);
        let decision = r_b
            .publish_root("root-b", &p_b.pub_id, &p_b.digest, p_b.generation, false)
            .expect("replay original decision");
        assert_eq!(decision.generation, p_b.generation);
        r_b.remove_root("dom-a", "root-b").expect("retire");
        assert!(matches!(
            r_b.publish_root("root-b", &p_b.pub_id, &p_b.digest, p_b.generation, false),
            Err(DepotError::PublicationAlreadyTransferred(_))
        ));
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

        check_nested_dedup(&mut r).expect("nested manifest survives the paused sweep");
    }
}

fn check_nested_dedup(d: &mut Depot) -> Result<(), DepotError> {
    let leaf = d.put("dom-a", ObjectKind::Blob, b"leaf", &[], "tx", "sys")?;
    let tree = d.put(
        "dom-a",
        ObjectKind::Tree,
        b"tree",
        std::slice::from_ref(&leaf.digest),
        "tx",
        "sys",
    )?;
    let manifest = |d: &mut Depot| {
        d.put(
            "dom-a",
            ObjectKind::Manifest,
            b"manifest",
            std::slice::from_ref(&tree.digest),
            "tx",
            "sys",
        )
    };
    let first = manifest(d)?;
    for id in [&leaf.pub_id, &tree.pub_id, &first.pub_id] {
        d.cancel_publish(id)?;
    }
    let mark = d.begin_mark()?;
    assert_eq!(mark.candidates.len(), 3);
    let renewed = manifest(d)?;
    assert!(renewed.dedup_hit);
    d.cancel_publish(&renewed.pub_id)?;
    let swept = d.finish_sweep(&mark)?;
    assert!(swept.reclaimed.is_empty(), "lost descendant: {swept:?}");
    d.seal("dom-a", &renewed.digest)?;
    let handle = d.seal("dom-a", &leaf.digest)?;
    assert_eq!(d.read_sealed(&handle)?, b"leaf");
    assert_eq!(d.sweep()?.reclaimed.len(), 3);
    Ok(())
}

#[test]
fn sta05_fresh_eyes_hardening_reopen_monotonic_gen_pub_seq_and_input_validation() {
    check_log_recovery().expect("replay refuses inconsistent records");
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
    // Two instances on one store: each is told when the other one wrote.
    {
        let mut old = Depot::open_hosted(&dir).expect("open 4");
        assert_eq!(old.behind_journals(), Ok(false));
        let mut new = Depot::open_hosted(&dir).expect("open 5");
        assert_eq!(old.behind_journals(), Ok(true), "opening is a record");
        old = Depot::open_hosted(&dir).expect("open 6");
        assert_eq!(new.behind_journals(), Ok(true));
        let put = old
            .put("dom-a", ObjectKind::Blob, b"mine", &[], "tx-3", "alice")
            .expect("put 3");
        old.publish_root("own", &put.pub_id, &put.digest, put.generation, false)
            .expect("publish 3");
        assert_eq!(old.behind_journals(), Ok(false), "own writes are known");
        new = Depot::open_hosted(&dir).expect("open 7");
        assert_eq!(new.behind_journals(), Ok(false));
        for name in ["pin_wal.log", "roots.log"] {
            let journal = dir.join(name);
            let whole = fs::read(&journal).expect("journal");
            fs::write(&journal, &whole[..whole.len() - 1]).expect("shorten");
            assert!(new.behind_journals().is_err(), "{name} lost a byte");
            fs::write(&journal, &whole).expect("restore");
        }
        assert_eq!(new.behind_journals(), Ok(false));
        assert_eq!(Depot::new_simulated().behind_journals(), Ok(false));
    }
    // Without its opening record an instance reads everything, checks the
    // journals as strictly, writes no byte and changes nothing.
    {
        let state = |dir: &PathBuf| {
            let journals = ["pin_wal.log", "roots.log"].map(|name| fs::read(dir.join(name)).ok());
            (journals, fs::read_dir(dir).expect("store").count())
        };
        let before = state(&dir);
        let mut reader = Depot::read_hosted(&dir).expect("read only");
        assert_eq!(reader.list_roots("dom-a").len(), 1);
        reader.seal("dom-a", &p1_digest).expect("read an object");
        assert!(reader.is_sweep_fenced());
        for refused in [
            reader
                .put("dom-a", ObjectKind::Blob, b"new", &[], "tx-4", "alice")
                .map(|_| ()),
            reader.remove_root("dom-a", "own").map(|_| ()),
            reader.cancel_publish(&p1_id),
            reader.sweep().map(|_| ()),
        ] {
            assert!(refused.is_err());
        }
        assert_eq!(reader.behind_journals(), Ok(false));
        assert_eq!(state(&dir), before, "reading wrote something");
        for (name, at) in [("pin_wal.log", 3), ("roots.log", 3), ("roots.log", 0)] {
            let journal = dir.join(name);
            let whole = fs::read(&journal).expect("journal");
            let mut damaged = whole.clone();
            if at == 0 {
                damaged.pop();
            } else {
                damaged[at] ^= 1;
            }
            fs::write(&journal, &damaged).expect("damage");
            assert!(Depot::read_hosted(&dir).is_err(), "{name} damaged");
            fs::write(&journal, &whole).expect("restore");
        }
        let none = dir.join("absent");
        assert!(Depot::read_hosted(&none).is_ok_and(|d| d.list_roots("dom-a").is_empty()));
        assert!(!none.exists());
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

    // 3. Regression: empty-name USTAR header with non-empty prefix MUST be rejected by OCI parser!
    let mut bad_tar = vec![0u8; 1536];
    bad_tar[100..108].copy_from_slice(b"0000755\0");
    bad_tar[108..116].copy_from_slice(b"0000000\0");
    bad_tar[116..124].copy_from_slice(b"0000000\0");
    bad_tar[124..136].copy_from_slice(b"00000000000\0");
    bad_tar[136..148].copy_from_slice(b"00000000000\0");
    bad_tar[148..156].copy_from_slice(b"        ");
    bad_tar[156] = b'5';
    bad_tar[257..263].copy_from_slice(b"ustar\0");
    bad_tar[263..265].copy_from_slice(b"00");
    bad_tar[345..348].copy_from_slice(b"foo");
    let chksum: u64 = bad_tar[..512].iter().map(|&b| u64::from(b)).sum();
    let chksum_str = format!("{chksum:06o}\0 ");
    bad_tar[148..156].copy_from_slice(chksum_str.as_bytes());
    let bad_layer = depotd::oci::Layer {
        sha256: fos_kernel_crypto::sha256::sha256(&bad_tar),
        archive: &bad_tar,
    };
    assert_eq!(
        sim.import_oci_layers("dom-a", &[bad_layer], "tx-empty-name", "alice"),
        Err(DepotError::InvalidLayer("empty name"))
    );
}

fn check_log_recovery() -> Result<(), std::io::Error> {
    use std::io::Write;

    // Make the root log unwritable without modifying an existing file.
    // An append error must not allow a conflicting cancellation or sweep.
    let dir = hosted_dir("failed-append");
    let mut d = Depot::open_hosted(&dir).expect("fresh depot");
    let offer = d
        .put("dom-a", ObjectKind::Blob, b"offered", &[], "tx", "alice")
        .expect("offer");
    let sealed_before = d.seal("dom-a", &offer.digest).expect("seal before");
    let mark = d.begin_mark().expect("mark");
    std::fs::create_dir(dir.join("roots.log"))?;
    assert!(matches!(
        d.publish_root(
            "root",
            &offer.pub_id,
            &offer.digest,
            offer.generation,
            false
        ),
        Err(DepotError::IoError(_))
    ));
    assert!(d.cancel_publish(&offer.pub_id).is_err());
    assert!(d.reopen_depot_pins(d.collector_gen(), &[]).is_err());
    assert!(matches!(
        d.open_signed(&SCOPE, "root"),
        Err(DepotError::IoError(_))
    ));
    assert!(matches!(
        d.open_oci("dom-a", "root"),
        Err(DepotError::IoError(_))
    ));
    // Batch N33 (D3): `seal` and `read_sealed` MUST also fail closed under `ReplayRequired`!
    assert!(matches!(
        d.seal("dom-a", &offer.digest),
        Err(DepotError::IoError(_))
    ));
    assert!(matches!(
        d.read_sealed(&sealed_before),
        Err(DepotError::IoError(_))
    ));
    assert!(matches!(
        d.register_kernel_pin("map-x", "dom-a", &offer.digest),
        Err(DepotError::IoError(_))
    ));
    // Batch N33 (D3): CRLF (`\r\n`) tampering in `pin_wal.log` MUST fail closed on `open_hosted`!
    let cr_dir = hosted_dir("crlf-wal");
    {
        let mut cr_d = Depot::open_hosted(&cr_dir).expect("open cr depot");
        cr_d.put("dom-a", ObjectKind::Blob, b"cr-test", &[], "tx", "alice")
            .expect("put cr");
    }
    let wal_path = cr_dir.join("pin_wal.log");
    let orig_wal = std::fs::read_to_string(&wal_path)?;
    std::fs::write(&wal_path, orig_wal.replace('\n', "\r\n"))?;
    assert!(
        Depot::open_hosted(&cr_dir).is_err(),
        "CRLF carriage return in pin_wal.log must be rejected"
    );
    assert!(matches!(
        d.finish_sweep(&mark),
        Err(DepotError::SweepFenced(_))
    ));
    assert_eq!(
        d.provisional_pin_state(&offer.pub_id),
        Some(PinState::Provisional)
    );

    // Valid frame checksums must not turn an unknown record, a torn append,
    // a self-cycle / conflicting metadata replay, or a transfer with no
    // authoritative root into permission to sweep.
    let digest = blake3_hex(b"live");
    let wrong_owner = format!("ADD_ROOT\tdom-a\tother\t{digest}\t1\tbob\t{digest}");
    let wrong_closure = format!("ADD_ROOT\tdom-a\tother\t{digest}\t1\talice\t{digest},{digest}");
    let self_cycle_put =
        format!("PUT\tpub_2\ttx2\talice\tdom-a\t{digest}\tManifest\t2\t3\t{digest}");
    let conflicting_kind_put = format!("PUT\tpub_2\ttx2\talice\tdom-a\t{digest}\tManifest\t2\t3\t");
    for (file, body, terminator) in [
        ("pin_wal.log", "TRANSFER\tpub_1", "\n"),
        ("pin_wal.log", "TRANSFER\tpub_2", "\n"),
        ("pin_wal.log", "ABORT\tpub_1\textra", "\n"),
        ("pin_wal.log", "ABORT\tpub_1", ""),
        ("pin_wal.log", "COLLECTOR_GEN\tbad", "\n"),
        ("pin_wal.log", "COLLECTOR_GEN\t18446744073709551615", "\n"),
        ("pin_wal.log", self_cycle_put.as_str(), "\n"),
        ("pin_wal.log", conflicting_kind_put.as_str(), "\n"),
        ("roots.log", "UNKNOWN", "\n"),
        ("roots.log", "ADD_ROOT\tdom-a\tname", "\n"),
        ("roots.log", wrong_owner.as_str(), "\n"),
        ("roots.log", wrong_closure.as_str(), "\n"),
    ] {
        let dir = hosted_dir("bad-record");
        let mut d = Depot::open_hosted(&dir).expect("fresh depot");
        d.put("dom-a", ObjectKind::Blob, b"live", &[], "tx", "alice")
            .expect("offer");
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(file))?;
        write!(log, "{}|{body}{terminator}", blake3_hex(body.as_bytes()))?;
        log.sync_all()?;
        let error = Depot::open_hosted(&dir).expect_err(body);
        if terminator.is_empty() {
            assert!(matches!(error, DepotError::IoError(_)));
        } else {
            assert_eq!(error, DepotError::InvalidManifest, "{body:?}");
        }
    }
    Ok(())
}
