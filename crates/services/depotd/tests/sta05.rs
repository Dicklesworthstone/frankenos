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
        // Forged SealedHandle metadata (byte_len / page_count) must fail closed.
        let mut forged_len = source.handle().clone();
        forged_len.byte_len = 4096;
        assert_eq!(d.read_sealed(&forged_len), Err(DepotError::InvalidManifest));
        let mut forged_pages = source.handle().clone();
        forged_pages.page_count = 1;
        assert_eq!(
            d.read_sealed(&forged_pages),
            Err(DepotError::InvalidManifest)
        );
        // Invalid tx_id/owner tokens fail closed before mutating store state.
        assert!(matches!(
            d.promote_signed(&SCOPE, DIGEST, &SIG, &bytes, "bad\ttx", "alice"),
            Err(DepotError::InvalidInput(_))
        ));
        assert!(matches!(
            d.promote_signed(&SCOPE, DIGEST, &SIG, &bytes, "tx-ok", "bad|owner"),
            Err(DepotError::InvalidInput(_))
        ));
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
    // Truncating a signed manifest file itself on disk and restarting must still return
    // ManifestUnreachable (never InvalidManifest from the byte_len pre-check).
    let trunc_path = hosted_dir("247_trunc_manifest");
    let mut td = Depot::open_hosted(&trunc_path).expect("hosted trunc depot");
    let bytes = vec![b'X'; 8193];
    let offer = td
        .promote_signed(&SCOPE, DIGEST, &SIG, &bytes, "tx-t", "alice")
        .expect("signed import");
    td.publish_root("app", &offer.pub_id, &offer.digest, offer.generation, false)
        .expect("publish root");
    let mhex = offer.digest.strip_prefix("blake3:").expect("blake3 prefix");
    let mpath = trunc_path
        .join("domains/dom-a/objects")
        .join(&mhex[..2])
        .join(mhex);
    fs::write(&mpath, b"short")?;
    let mut td2 = td.restart().expect("restart after manifest truncate");
    assert!(
        matches!(
            td2.open_signed(&SCOPE, "app"),
            Err(DepotError::ManifestUnreachable(_))
        ),
        "truncated signed manifest after restart must return ManifestUnreachable"
    );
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

    // Regression: truncated OciImage index on disk after restart returns ManifestUnreachable,
    // and tampered + overgrown child layer quarantines the parent OciImage with ManifestUnreachable.
    let oci_dir = hosted_dir("3dj_trunc_oci");
    let mut od = Depot::open_hosted(&oci_dir)?;
    let offer_oci = od.import_oci_layers("dom-a", &layers, "tx-oci-1", "user")?;
    od.publish_root(
        "img-trunc",
        &offer_oci.pub_id,
        &offer_oci.digest,
        offer_oci.generation,
        false,
    )?;
    let idx_hex = offer_oci
        .digest
        .strip_prefix("blake3:")
        .expect("blake3 prefix");
    let idx_path = oci_dir
        .join("domains/dom-a/objects")
        .join(&idx_hex[..2])
        .join(idx_hex);
    fs::write(&idx_path, b"cut").expect("truncate oci index");
    let mut od2 = od.restart()?;
    assert!(matches!(
        od2.open_oci("dom-a", "img-trunc"),
        Err(DepotError::ManifestUnreachable(_))
    ));

    let oci_dir2 = hosted_dir("3dj_overgrown_child");
    let mut od3 = Depot::open_hosted(&oci_dir2)?;
    let offer_oci2 = od3.import_oci_layers("dom-a", &layers, "tx-oci-2", "user")?;
    od3.publish_root(
        "img-over",
        &offer_oci2.pub_id,
        &offer_oci2.digest,
        offer_oci2.generation,
        false,
    )?;
    let lower_digest = blake3_hex(&lower);
    let child_hex = lower_digest.strip_prefix("blake3:").expect("blake3 prefix");
    let child_path = oci_dir2
        .join("domains/dom-a/objects")
        .join(&child_hex[..2])
        .join(child_hex);
    let mut tampered_child = lower.clone();
    tampered_child.extend_from_slice(&[0xABu8; 64]);
    fs::write(&child_path, &tampered_child).expect("tamper child layer");
    let mut od4 = od3.restart()?;
    assert!(matches!(
        od4.open_oci("dom-a", "img-over"),
        Err(DepotError::ManifestUnreachable(_))
    ));
    assert!(
        !od4.has_object("dom-a", &offer_oci2.digest),
        "parent OciImage must be quarantined when child was already quarantined on restart"
    );

    // Regression: invalid tx/owner tokens fail closed upfront without storing any layer,
    // and vanishing a child blob file on disk before open_oci quarantines BOTH child & parent.
    let oci_dir3 = hosted_dir("3dj_missing_child");
    let mut od5 = Depot::open_hosted(&oci_dir3)?;
    assert!(matches!(
        od5.import_oci_layers("dom-a", &layers, "bad\ttx", "user"),
        Err(DepotError::InvalidInput(_))
    ));
    assert!(matches!(
        od5.import_oci_layers("dom-a", &layers, "tx-ok", "bad|owner"),
        Err(DepotError::InvalidInput(_))
    ));
    assert_eq!(od5.live_object_count("dom-a"), 0);
    let offer_oci3 = od5.import_oci_layers("dom-a", &layers, "tx-oci-3", "user")?;
    od5.publish_root(
        "img-vanish",
        &offer_oci3.pub_id,
        &offer_oci3.digest,
        offer_oci3.generation,
        false,
    )?;
    let vanish_path = oci_dir3
        .join("domains/dom-a/objects")
        .join(&child_hex[..2])
        .join(child_hex);
    fs::remove_file(&vanish_path).expect("delete child layer on disk");
    assert!(matches!(
        od5.open_oci("dom-a", "img-vanish"),
        Err(DepotError::NotFound(_))
    ));
    assert!(
        !od5.has_object("dom-a", &lower_digest),
        "vanished child blob must be quarantined in metadata"
    );
    assert!(
        !od5.has_object("dom-a", &offer_oci3.digest),
        "parent OciImage must be quarantined when child blob vanished on disk"
    );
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
        let mut stale = d;
        let mut d = stale.restart()?;
        assert!(matches!(
            d.open_signed(&SCOPE, "app"),
            Err(DepotError::ManifestUnreachable(_))
        ));
        if d.embedding() == Embedding::Hosted {
            let roots_before = d.list_roots("dom-a");
            assert!(roots_before.iter().any(|r| r.root_name == "app"));
            assert!(matches!(stale.sweep(), Err(DepotError::SweepFenced(_))));
            assert!(matches!(
                stale.remove_root("dom-a", "app"),
                Err(DepotError::IoError(_))
            ));
            assert_eq!(d.list_roots("dom-a"), roots_before);
            assert!(d.has_object("dom-a", DIGEST));
            assert_eq!(d.behind_journals(), Ok(false));
        }
        d.remove_root("dom-a", "app")?;
        let cg = d.collector_gen();
        d.reopen_depot_pins(cg, &[])?;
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
            reader.restart().map(|_| ()),
            reader.inject_payload_tamper("dom-a", &p1_digest, 0, 1),
        ] {
            assert!(refused.is_err());
        }
        assert_eq!(reader.behind_journals(), Ok(false));
        assert_eq!(state(&dir), before, "reading wrote something");

        // Positive + planted-negative BLAKE3 multi-chunk streaming parity (with wiping Drop).
        let mut big = [0u8; 2100];
        for (i, b) in big.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let oneshot = depotd::blake3::hash(&big);
        let mut h = depotd::blake3::Hasher::new();
        h.update(&big[..33]);
        h.update(&big[33..1057]);
        h.update(&big[1057..2057]);
        h.update(&big[2057..]);
        assert_eq!(h.finalize(), oneshot);
        big[2099] ^= 0x01;
        assert_ne!(depotd::blake3::hash(&big), oneshot);

        let mut b3_key = [0x4du8; 32];
        let keyed_one = depotd::blake3::keyed_hash(&b3_key, &big[..1200]);
        let mut hkey = depotd::blake3::Hasher::new_keyed(&b3_key);
        hkey.update(&big[..1024]);
        hkey.update(&big[1024..1200]);
        assert_eq!(hkey.finalize(), keyed_one);
        b3_key[0] ^= 0x01;
        assert_ne!(depotd::blake3::keyed_hash(&b3_key, &big[..1200]), keyed_one);

        let der_one = depotd::blake3::derive_key("fos.depotd.w10.v1", b"seed-material");
        let mut hder = depotd::blake3::Hasher::new_derive_key("fos.depotd.w10.v1");
        hder.update(b"seed-");
        hder.update(b"material");
        assert_eq!(hder.finalize(), der_one);
        assert_ne!(
            depotd::blake3::derive_key("fos.depotd.w10.v2", b"seed-material"),
            der_one
        );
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
    let stale_gc_epoch_put = format!(
        "PUT\tpub_2\ttx2\talice\tdom-a\t{}\tBlob\t1\t2\t",
        blake3_hex(b"second-stale-epoch")
    );
    for (file, body, terminator) in [
        ("pin_wal.log", "TRANSFER\tpub_1", "\n"),
        ("pin_wal.log", "TRANSFER\tpub_2", "\n"),
        ("pin_wal.log", "ABORT\tpub_1\textra", "\n"),
        ("pin_wal.log", "ABORT\tpub_1", ""),
        ("pin_wal.log", "COLLECTOR_GEN\tbad", "\n"),
        ("pin_wal.log", "COLLECTOR_GEN\t18446744073709551615", "\n"),
        ("pin_wal.log", self_cycle_put.as_str(), "\n"),
        ("pin_wal.log", conflicting_kind_put.as_str(), "\n"),
        ("pin_wal.log", stale_gc_epoch_put.as_str(), "\n"),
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

#[test]
fn hosted_stale_handle_cannot_sweep_newly_rooted_object_or_corrupt_wal() {
    let dir = hosted_dir("stale_hosted_sweep");
    let payload = b"re-pinned-by-successor-instance";

    // Old instance stages and cancels `payload`, then captures a mark snapshot.
    let mut old = Depot::open_hosted(&dir).expect("open old");
    let first = old
        .put("dom-a", ObjectKind::Blob, payload, &[], "tx-old", "alice")
        .expect("put old");
    old.cancel_publish(&first.pub_id).expect("cancel old");
    let stale_mark = old.begin_mark().expect("old begin_mark");
    assert!(
        stale_mark
            .candidates
            .iter()
            .any(|(_, h, _)| h == &first.digest)
    );

    // Successor instance opens the same hosted store, advances collector_gen,
    // re-puts the exact digest (dedup hit), and publishes a live root.
    let mut current = Depot::open_hosted(&dir).expect("open successor");
    let cg = current.collector_gen();
    current.reopen_depot_pins(cg, &[]).expect("reopen pins");
    let revived = current
        .put("dom-a", ObjectKind::Blob, payload, &[], "tx-new", "bob")
        .expect("put successor");
    assert!(revived.dedup_hit);
    current
        .publish_root(
            "live-root",
            &revived.pub_id,
            &revived.digest,
            revived.generation,
            false,
        )
        .expect("publish successor root");

    // Stale instance MUST refuse to mark or sweep once journals advanced.
    assert!(matches!(old.begin_mark(), Err(DepotError::SweepFenced(_))));
    assert!(matches!(
        old.finish_sweep(&stale_mark),
        Err(DepotError::SweepFenced(_))
    ));
    // While `current` is still the latest opener, its published object verifies cleanly.
    let handle = current
        .seal("dom-a", &revived.digest)
        .expect("successor object must survive stale sweep");
    assert_eq!(
        current.read_sealed(&handle).expect("read successor object"),
        payload
    );

    // A separate stale handle that has not yet tripped ReplayRequired MUST also
    // refuse mutating appends rather than writing a colliding pub_id to pin_wal.log.
    let mut stale_writer = Depot::open_hosted(&dir).expect("open stale_writer");
    let _newer = Depot::open_hosted(&dir).expect("advance collector_gen");
    assert!(matches!(
        stale_writer.put(
            "dom-a",
            ObjectKind::Blob,
            b"collide",
            &[],
            "tx-stale",
            "alice"
        ),
        Err(DepotError::IoError(_))
    ));
    // Once `_newer` advanced journals on disk, superseded `current` must also refuse `seal`.
    assert!(matches!(
        current.seal("dom-a", &revived.digest),
        Err(DepotError::IoError(_))
    ));

    // Reopening the store MUST succeed (no duplicate pub_id WAL corruption) and verify payload.
    let mut reopened = Depot::open_hosted(&dir).expect("reopen after stale refusal");
    let reopened_handle = reopened
        .seal("dom-a", &revived.digest)
        .expect("reopened object intact");
    assert_eq!(
        reopened
            .read_sealed(&reopened_handle)
            .expect("read reopened object"),
        payload
    );

    // Refusal check: a non-regular file at a journal path fails `behind_journals`.
    let dir_bad = hosted_dir("journal_dir_refusal");
    let d_bad = Depot::open_hosted(&dir_bad).expect("open bad");
    fs::create_dir(dir_bad.join("roots.log")).expect("create roots.log dir");
    assert!(matches!(
        d_bad.behind_journals(),
        Err(DepotError::IoError(_))
    ));
}

#[cfg(unix)]
#[test]
fn hosted_write_object_syncs_ancestor_dirs_and_rejects_symlink_ancestors() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    // 1. Ancestor directory sync check: put one object so `domains/dom-a/objects`
    // exists, then chmod `objects` to 0o300 (wx only: mkdir/rename inside it still
    // succeed, but File::open(objects) for fsync fails with PermissionDenied for
    // non-root callers). Old code only synced `<fan>` and silently succeeded here.
    let dir = hosted_dir("ancestor_sync");
    let mut d = Depot::open_hosted(&dir).expect("open hosted");
    d.put(
        "dom-a",
        ObjectKind::Blob,
        b"seed-object",
        &[],
        "tx-1",
        "alice",
    )
    .expect("seed put");
    let objects_dir = dir.join("domains").join("dom-a").join("objects");
    fs::set_permissions(&objects_dir, fs::Permissions::from_mode(0o300))
        .expect("chmod objects 0o300");
    let non_root_blocked = fs::File::open(&objects_dir).is_err();
    let res = d.put(
        "dom-a",
        ObjectKind::Blob,
        b"second-object-needs-ancestor-sync",
        &[],
        "tx-2",
        "alice",
    );
    fs::set_permissions(&objects_dir, fs::Permissions::from_mode(0o700))
        .expect("restore objects 0o700");
    if non_root_blocked {
        assert!(
            matches!(res, Err(DepotError::IoError(_))),
            "put must fail when ancestor `objects` dir cannot be opened for fsync"
        );
        assert!(
            !d.has_object("dom-a", &blake3_hex(b"second-object-needs-ancestor-sync")),
            "failed ancestor sync must not record the object in Depot metadata"
        );
    }

    // 2. Refusal check: a symlinked ancestor directory (`domains/dom-a/objects`)
    // MUST be rejected before creating files or writing bytes through it.
    let dir_sym = hosted_dir("ancestor_symlink");
    let escape_dir = hosted_dir("ancestor_escape_target");
    fs::create_dir_all(&escape_dir).expect("create escape target");
    let mut d_sym = Depot::open_hosted(&dir_sym).expect("open sym depot");
    let dom_dir = dir_sym.join("domains").join("dom-a");
    fs::create_dir_all(&dom_dir).expect("create dom-a");
    symlink(&escape_dir, dom_dir.join("objects")).expect("symlink objects");
    assert!(matches!(
        d_sym.put(
            "dom-a",
            ObjectKind::Blob,
            b"escaped",
            &[],
            "tx-sym",
            "alice"
        ),
        Err(DepotError::IoError(_))
    ));
    assert_eq!(
        fs::read_dir(&escape_dir)
            .expect("read escape target")
            .count(),
        0,
        "symlinked ancestor must never receive written files"
    );
}

#[cfg(unix)]
#[test]
fn hosted_object_reads_refuse_symlinks_and_bound_dedup_reads() {
    use std::os::unix::fs::symlink;

    let dir = hosted_dir("read_symlink_refusal");
    let mut d = Depot::open_hosted(&dir).expect("open hosted");
    let payload = b"domain-isolated-object-bytes";
    let a = d
        .put("dom-a", ObjectKind::Blob, payload, &[], "tx-a", "alice")
        .expect("put dom-a");
    let b = d
        .put("dom-b", ObjectKind::Blob, payload, &[], "tx-b", "bob")
        .expect("put dom-b");
    let hex = a.digest.strip_prefix("blake3:").expect("blake3 prefix");
    let a_path = dir
        .join("domains")
        .join("dom-a")
        .join("objects")
        .join(&hex[..2])
        .join(hex);
    let b_path = dir
        .join("domains")
        .join("dom-b")
        .join("objects")
        .join(&hex[..2])
        .join(hex);

    // Replace dom-b's object file with a symlink pointing to dom-a's object file.
    fs::remove_file(&b_path).expect("remove dom-b file");
    symlink(&a_path, &b_path).expect("symlink dom-b -> dom-a");

    // Dedup put (while still unquarantined), sealing, and restart replay MUST all
    // refuse the symlink.
    assert!(matches!(
        d.put("dom-b", ObjectKind::Blob, payload, &[], "tx-b2", "bob"),
        Err(DepotError::IoError(_))
    ));
    assert!(matches!(
        d.seal("dom-b", &b.digest),
        Err(DepotError::IoError(_))
    ));
    assert!(matches!(
        Depot::open_hosted(&dir),
        Err(DepotError::IoError(_))
    ));

    // Oversized corrupt file on disk is caught by the bounded dedup read and repaired cleanly.
    let mut overgrown = payload.to_vec();
    overgrown.extend_from_slice(&[0xEEu8; 256]);
    fs::write(&a_path, &overgrown).expect("corrupt dom-a with extra bytes");
    let repaired = d
        .put("dom-a", ObjectKind::Blob, payload, &[], "tx-a2", "alice")
        .expect("repair overgrown dom-a object");
    assert!(!repaired.dedup_hit);
    let handle = d.seal("dom-a", &a.digest).expect("seal repaired dom-a");
    assert_eq!(d.read_sealed(&handle).expect("read repaired"), payload);
}

#[test]
fn hosted_store_lock_bounds_wait_and_returns_store_busy() {
    use std::thread;
    use std::time::{Duration, Instant};

    let dir = hosted_dir("store_lock_busy");
    let limit = Duration::from_millis(50);
    let mut d = Depot::open_hosted_with_timeout(&dir, limit).expect("open hosted");
    let put = d
        .put(
            "dom-a",
            ObjectKind::Blob,
            b"before-lock",
            &[],
            "tx-1",
            "alice",
        )
        .expect("initial put");
    d.cancel_publish(&put.pub_id).expect("cancel initial put");

    // Hold the store directory lock as a stuck peer would.
    let stuck = fs::File::open(&dir).expect("open store dir");
    stuck.lock().expect("hold exclusive directory lock");

    let start = Instant::now();
    assert!(matches!(
        Depot::open_hosted_with_timeout(&dir, limit),
        Err(DepotError::StoreBusy(_))
    ));
    assert!(start.elapsed() >= limit);

    let start = Instant::now();
    assert!(matches!(
        d.put("dom-a", ObjectKind::Blob, b"blocked", &[], "tx-2", "alice"),
        Err(DepotError::StoreBusy(_))
    ));
    assert!(start.elapsed() >= limit);

    let start = Instant::now();
    assert!(matches!(d.sweep(), Err(DepotError::StoreBusy(_))));
    assert!(start.elapsed() >= limit);

    // Releasing the lock lets the same instance proceed without poisoning its state.
    stuck.unlock().expect("release exclusive directory lock");
    drop(stuck);
    let sw = d.sweep().expect("sweep after unlock");
    assert!(sw.reclaimed.iter().any(|(_, h)| h == &put.digest));

    // Brief contention resolves before the timeout expires.
    let brief = fs::File::open(&dir).expect("open dir for brief hold");
    brief.lock().expect("hold brief lock");
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        brief.unlock().expect("unlock brief hold");
    });
    let mut reopened = Depot::open_hosted_with_timeout(&dir, Duration::from_millis(500))
        .expect("acquire lock after brief contention");
    releaser.join().expect("join releaser");
    assert!(reopened.is_sweep_fenced());
    let _ = reopened
        .put(
            "dom-a",
            ObjectKind::Blob,
            b"after-wait",
            &[],
            "tx-3",
            "alice",
        )
        .expect("put after brief wait");

    // Zero timeout returns StoreBusy immediately when contended.
    let zero_hold = fs::File::open(&dir).expect("open dir for zero hold");
    zero_hold.lock().expect("hold zero lock");
    assert!(matches!(
        Depot::open_hosted_with_timeout(&dir, Duration::ZERO),
        Err(DepotError::StoreBusy(_))
    ));
    zero_hold.unlock().expect("unlock zero hold");
    drop(zero_hold);

    // Multi-thread contention stress test: 6 concurrent threads reopening and writing
    // through store.lock must never corrupt journals or livelock.
    let stress_dir = hosted_dir("store_lock_stress");
    let _ = Depot::open_hosted(&stress_dir).expect("seed stress dir");
    let mut handles = Vec::new();
    for worker in 0..6u32 {
        let dpath = stress_dir.clone();
        handles.push(thread::spawn(move || {
            for step in 0..4u32 {
                let mut d = Depot::open_hosted_with_timeout(&dpath, Duration::from_secs(5))
                    .expect("open under contention");
                let payload = format!("worker-{worker}-step-{step}");
                match d.put(
                    "dom-a",
                    ObjectKind::Blob,
                    payload.as_bytes(),
                    &[],
                    &format!("tx-{worker}-{step}"),
                    "stress",
                ) {
                    Ok(_) => {}
                    Err(DepotError::IoError(msg)) if msg.contains("journals advanced on disk") => {}
                    Err(other) => panic!("unexpected contention error: {other:?}"),
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("join stress worker");
    }
    let verify = Depot::open_hosted(&stress_dir).expect("reopen clean after contention stress");
    assert_eq!(verify.behind_journals(), Ok(false));
    assert!(verify.live_object_count("dom-a") >= 1);

    // TOCTOU regression (Class 6/7): replacing root_dir while a waiter is blocked on
    // the old inode's flock must fail closed instead of locking an unlinked/moved inode.
    #[cfg(unix)]
    {
        use std::sync::{Arc, Barrier};

        let swap_dir = hosted_dir("store_lock_swap");
        let moved_dir = hosted_dir("store_lock_moved");
        let replacement_dir = hosted_dir("store_lock_replacement");
        fs::create_dir_all(&replacement_dir).expect("create replacement");
        let _ = Depot::open_hosted(&swap_dir).expect("seed swap dir");
        let holder = fs::File::open(&swap_dir).expect("open swap dir");
        holder.lock().expect("lock swap dir");

        let ready = Arc::new(Barrier::new(2));
        let ready_waiter = Arc::clone(&ready);
        let swap_clone = swap_dir.clone();
        let waiter = thread::spawn(move || {
            ready_waiter.wait();
            Depot::open_hosted_with_timeout(&swap_clone, Duration::from_secs(2))
        });
        ready.wait();
        thread::sleep(Duration::from_millis(50));
        fs::rename(&swap_dir, &moved_dir).expect("move old store dir");
        fs::rename(&replacement_dir, &swap_dir).expect("swap replacement store dir");
        holder.unlock().expect("release old inode lock");
        drop(holder);

        let res = waiter.join().expect("join swap waiter");
        assert!(
            matches!(res, Err(DepotError::IoError(_))),
            "waiter that acquired flock on swapped-out inode must fail closed, got {res:?}"
        );
    }
}

#[test]
fn hosted_stale_handle_must_not_serve_revoked_signed_root_or_clear_fence() {
    let dir = hosted_dir("stale_signed_root_open");
    let bytes = vec![b'X'; 8193];

    let mut old = Depot::open_hosted(&dir).expect("open old");
    let offer = old
        .promote_signed(&SCOPE, DIGEST, &SIG, &bytes, "tx-1", "alice")
        .expect("promote signed");
    old.publish_root("app", &offer.pub_id, &offer.digest, offer.generation, false)
        .expect("publish signed root");
    let mut reader = Depot::read_hosted(&dir).expect("open read_hosted");

    // Successor opens (writes COLLECTOR_GEN=2) and revokes the signed root before any sweep.
    let mut current = Depot::open_hosted(&dir).expect("open successor");
    current
        .remove_root("dom-a", "app")
        .expect("revoke signed root");

    // Neither the stale writable handle nor the stale read_hosted handle may serve the revoked root.
    assert!(
        old.open_signed(&SCOPE, "app").is_err(),
        "stale handle served a revoked signed root without checking behind_journals"
    );
    assert!(
        reader.open_signed(&SCOPE, "app").is_err(),
        "stale read_hosted handle served a revoked signed root"
    );
    assert!(
        old.publish_root("app", &offer.pub_id, &offer.digest, offer.generation, false)
            .is_err(),
        "stale handle returned Ok on retry for a root removed on disk"
    );

    // A third opener advances collector_gen to 3; `current` (gen 2) must not clear its fence.
    let _newest = Depot::open_hosted(&dir).expect("open newest");
    let stale_cg = current.collector_gen();
    assert!(
        current.reopen_depot_pins(stale_cg, &[]).is_err(),
        "superseded collector_gen must not complete ReopenDepotPins and clear sweep fence"
    );
    assert!(current.is_sweep_fenced());
}

#[test]
fn hosted_promote_signed_and_publish_root_hold_store_lock_atomically() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;
    use std::time::Duration;

    let bytes = vec![b'X'; 8193];
    for round in 0..8 {
        let dir = hosted_dir(&format!("atomic_publish_{round}"));
        let mut d = Depot::open_hosted(&dir).expect("open seed");
        // Seed pin_wal.log so concurrent open_hosted writes COLLECTOR_GEN (pub_1 is Aborted;
        // promote_signed will use pub_2 for payload and pub_3 for manifest).
        let seed = d
            .put("dom-a", ObjectKind::Blob, b"seed", &[], "tx-seed", "alice")
            .expect("seed put");
        d.cancel_publish(&seed.pub_id).expect("seed cancel");

        let stop = Arc::new(AtomicBool::new(false));
        let stop_peer = Arc::clone(&stop);
        let peer_dir = dir.clone();
        let peer = thread::spawn(move || {
            while !stop_peer.load(Ordering::Relaxed) {
                let _ = Depot::open_hosted_with_timeout(&peer_dir, Duration::from_secs(2));
                thread::yield_now();
            }
        });

        let promote = d.promote_signed(&SCOPE, DIGEST, &SIG, &bytes, "tx-1", "alice");
        let publish = match &promote {
            Ok(offer) => {
                Some(d.publish_root("app", &offer.pub_id, &offer.digest, offer.generation, false))
            }
            Err(_) => None,
        };

        stop.store(true, Ordering::Relaxed);
        peer.join().expect("join peer");

        let check = Depot::open_hosted(&dir).expect("reopen after race");
        if promote.is_err() {
            // A failed promote_signed must never leak intermediate Provisional holds on disk.
            assert_ne!(
                check.provisional_pin_state("pub_2"),
                Some(PinState::Provisional),
                "round {round}: failed promote_signed leaked payload provisional pin pub_2"
            );
            assert_ne!(
                check.provisional_pin_state("pub_3"),
                Some(PinState::Provisional),
                "round {round}: failed promote_signed leaked manifest provisional pin pub_3"
            );
        }
        if let Some(Err(DepotError::IoError(msg))) = publish
            && msg.contains("advanced on disk")
        {
            // If publish_root refused because journals advanced, ADD_ROOT must not have landed.
            assert!(
                !check
                    .list_roots("dom-a")
                    .iter()
                    .any(|r| r.root_name == "app"),
                "round {round}: publish_root returned `{msg}` AFTER durably writing ADD_ROOT"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn hosted_open_refuses_symlinked_journal_without_writing_target() {
    use std::os::unix::fs::symlink;

    let dir = hosted_dir("journal_symlink_open");
    let outside = hosted_dir("journal_symlink_target");
    fs::create_dir_all(&dir).expect("create depot dir");
    fs::create_dir_all(&outside).expect("create outside dir");
    let target = outside.join("victim.log");
    fs::write(&target, b"").expect("create victim file");
    symlink(&target, dir.join("pin_wal.log")).expect("symlink pin_wal.log");

    assert!(
        matches!(Depot::open_hosted(&dir), Err(DepotError::IoError(_))),
        "open_hosted must refuse symlinked pin_wal.log"
    );
    assert!(
        matches!(Depot::read_hosted(&dir), Err(DepotError::IoError(_))),
        "read_hosted must refuse symlinked pin_wal.log"
    );
    assert_eq!(
        fs::read(&target).expect("read victim"),
        b"",
        "open_hosted must never append COLLECTOR_GEN through a symlinked journal"
    );

    // Dangling symlink at pin_wal.log must also fail closed on open_hosted and read_hosted.
    let dangling_dir = hosted_dir("journal_dangling_symlink");
    fs::create_dir_all(&dangling_dir).expect("create dangling dir");
    symlink(
        outside.join("does-not-exist.log"),
        dangling_dir.join("pin_wal.log"),
    )
    .expect("dangling symlink");
    assert!(matches!(
        Depot::open_hosted(&dangling_dir),
        Err(DepotError::IoError(_))
    ));
    assert!(matches!(
        Depot::read_hosted(&dangling_dir),
        Err(DepotError::IoError(_))
    ));
}

#[cfg(unix)]
#[test]
fn hosted_object_reads_and_dedup_refuse_symlinked_store_dirs() {
    use std::os::unix::fs::symlink;

    let dir = hosted_dir("symlink_obj_dir_read");
    let mut d = Depot::open_hosted(&dir).expect("open hosted");
    let payload = b"cross-domain-or-outside-target-bytes";
    let payload2 = b"second-object-for-read-sealed-symlink-check";
    let a = d
        .put("dom-a", ObjectKind::Blob, payload, &[], "tx-a", "alice")
        .expect("put dom-a");
    let _a2 = d
        .put("dom-a", ObjectKind::Blob, payload2, &[], "tx-a2", "alice")
        .expect("put dom-a 2");
    let b = d
        .put("dom-b", ObjectKind::Blob, payload, &[], "tx-b", "bob")
        .expect("put dom-b");
    let b2 = d
        .put("dom-b", ObjectKind::Blob, payload2, &[], "tx-b2", "bob")
        .expect("put dom-b 2");
    let handle_b2 = d.seal("dom-b", &b2.digest).expect("initial seal dom-b 2");

    let signed_bytes = vec![b'X'; 8193];
    let offer = d
        .promote_signed(&SCOPE, DIGEST, &SIG, &signed_bytes, "tx-s", "alice")
        .expect("promote signed");
    d.publish_root("app", &offer.pub_id, &offer.digest, offer.generation, false)
        .expect("publish signed root");

    // Replace `domains/dom-b/objects` with a symlink pointing to `domains/dom-a/objects`.
    let dom_a_objects = dir.join("domains").join("dom-a").join("objects");
    let dom_b_objects = dir.join("domains").join("dom-b").join("objects");
    fs::remove_dir_all(&dom_b_objects).expect("remove dom-b/objects");
    symlink(&dom_a_objects, &dom_b_objects).expect("symlink dom-b/objects -> dom-a/objects");

    // Replace signed payload's fan-out dir in dom-a with a symlink to an outside copy.
    let signed_hex = DIGEST.strip_prefix("blake3:").expect("blake3 prefix");
    let outside_fan = hosted_dir("outside_signed_fan");
    fs::create_dir_all(&outside_fan).expect("create outside_fan");
    fs::write(outside_fan.join(signed_hex), &signed_bytes).expect("write outside signed payload");
    let signed_fan = dom_a_objects.join(&signed_hex[..2]);
    fs::remove_dir_all(&signed_fan).expect("remove signed fan");
    symlink(&outside_fan, &signed_fan).expect("symlink signed fan -> outside_fan");

    // Dedup put first (while `b` is still unquarantined) so `read_object_bounded` runs.
    assert!(
        matches!(
            d.put("dom-b", ObjectKind::Blob, payload, &[], "tx-b3", "bob"),
            Err(DepotError::IoError(_))
        ),
        "dedup put must refuse symlinked domains/dom-b/objects"
    );
    assert!(
        matches!(d.seal("dom-b", &b.digest), Err(DepotError::IoError(_))),
        "seal must refuse symlinked domains/dom-b/objects"
    );
    // Transient IoError (symlink) must NOT falsely quarantine healthy objects in memory,
    // and inject_payload_tamper must refuse symlinked store dirs without modifying dom-a's file.
    assert!(
        d.has_object("dom-b", &b.digest),
        "IoError on seal must not permanently quarantine object in memory"
    );
    assert!(
        matches!(
            d.inject_payload_tamper("dom-b", &b.digest, 0, 0xFF),
            Err(DepotError::IoError(_))
        ),
        "inject_payload_tamper must refuse symlinked domains/dom-b/objects"
    );
    let a_handle = d
        .seal("dom-a", &a.digest)
        .expect("dom-a object must remain untouched after refused dom-b tamper");
    assert_eq!(d.read_sealed(&a_handle).expect("read dom-a"), payload);
    // Separate unquarantined object `b2` verifies `read_sealed` hits `check_object_dirs`.
    assert!(
        matches!(d.read_sealed(&handle_b2), Err(DepotError::IoError(_))),
        "read_sealed must refuse symlinked domains/dom-b/objects"
    );
    assert!(
        matches!(d.open_signed(&SCOPE, "app"), Err(DepotError::IoError(_))),
        "open_signed must refuse symlinked fan-out directory"
    );
    assert!(
        d.has_object("dom-a", &offer.digest),
        "IoError on open_signed must not falsely quarantine healthy manifest"
    );
    assert!(
        matches!(Depot::read_hosted(&dir), Err(DepotError::IoError(_))),
        "read_hosted replay must refuse symlinked store directories"
    );
    assert!(
        matches!(Depot::open_hosted(&dir), Err(DepotError::IoError(_))),
        "open_hosted replay must refuse symlinked store directories"
    );
    let _ = a;
}

#[cfg(unix)]
#[test]
fn hosted_sweep_refuses_symlinked_object_dir_without_deleting_outside_file() {
    use std::os::unix::fs::symlink;

    let dir = hosted_dir("symlink_dir_sweep");
    let outside = hosted_dir("outside_victim_dir");
    fs::create_dir_all(&outside).expect("create outside dir");
    let mut d = Depot::open_hosted(&dir).expect("open hosted");
    let payload = b"orphan-to-sweep-via-symlink-dir";
    let put = d
        .put("dom-a", ObjectKind::Blob, payload, &[], "tx-1", "alice")
        .expect("put");
    d.cancel_publish(&put.pub_id).expect("cancel");

    let hex = put.digest.strip_prefix("blake3:").expect("blake3 prefix");
    let fan_dir = dir
        .join("domains")
        .join("dom-a")
        .join("objects")
        .join(&hex[..2]);
    let victim = outside.join(hex);
    fs::write(&victim, b"precious-outside-file").expect("write victim");
    fs::remove_dir_all(&fan_dir).expect("remove fan dir");
    symlink(&outside, &fan_dir).expect("symlink fan dir -> outside");

    let sweep_res = d.sweep();
    assert!(
        victim.exists(),
        "sweep followed symlinked fan-out directory and deleted file outside the store"
    );
    assert!(
        matches!(sweep_res, Err(DepotError::IoError(_))),
        "sweep must refuse symlinked fan-out directory, got {sweep_res:?}"
    );
}

#[cfg(unix)]
#[test]
fn hosted_sweep_refuses_non_regular_object_and_keeps_missing_object_ok() {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    // 1. Symlinked object file must be refused and left untouched.
    let dir = hosted_dir("symlink_leaf_sweep");
    let outside = hosted_dir("outside_leaf_target");
    fs::create_dir_all(&outside).expect("create outside");
    let target = outside.join("target");
    fs::write(&target, b"keep-me").expect("write target");

    let mut d = Depot::open_hosted(&dir).expect("open hosted");
    let payload = b"orphan-symlink-leaf";
    let put = d
        .put("dom-a", ObjectKind::Blob, payload, &[], "tx-1", "alice")
        .expect("put");
    d.cancel_publish(&put.pub_id).expect("cancel");
    let hex = put.digest.strip_prefix("blake3:").expect("blake3 prefix");
    let obj_path = dir
        .join("domains")
        .join("dom-a")
        .join("objects")
        .join(&hex[..2])
        .join(hex);
    fs::remove_file(&obj_path).expect("remove obj file");
    symlink(&target, &obj_path).expect("symlink obj -> outside target");

    assert!(
        matches!(d.sweep(), Err(DepotError::IoError(_))),
        "sweep must refuse symlinked object file"
    );
    assert!(
        fs::symlink_metadata(&obj_path)
            .expect("symlink metadata")
            .file_type()
            .is_symlink(),
        "refused symlink object must not be removed"
    );

    // 2. FIFO object file must also be refused and left untouched.
    fs::remove_file(&obj_path).expect("remove test symlink");
    let status = Command::new("mkfifo")
        .arg(&obj_path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");
    assert!(
        matches!(d.sweep(), Err(DepotError::IoError(_))),
        "sweep must refuse FIFO object file"
    );
    assert!(
        fs::symlink_metadata(&obj_path).is_ok(),
        "refused FIFO object must not be removed"
    );

    // 3. An object that is already gone keeps today's behaviour (Ok + reclaimed).
    fs::remove_file(&obj_path).expect("remove test fifo");
    let sw = d.sweep().expect("sweep already-missing object");
    assert!(sw.reclaimed.iter().any(|(_, h)| h == &put.digest));

    // 4. Stray crashed-write `*.tmp.*` regular files are cleaned up on sweep under StoreLock,
    // while symlinked `*.tmp.*` files are refused and left untouched.
    let fan_dir = obj_path.parent().expect("fan dir");
    let stray_tmp = fan_dir.join("abcdef.tmp.99999.1");
    fs::write(&stray_tmp, b"partial-crashed-write").expect("plant stray tmp");
    assert!(stray_tmp.exists());
    let _ = d.sweep().expect("sweep cleans stray regular tmp");
    assert!(
        !stray_tmp.exists(),
        "stray regular tmp file must be cleaned"
    );

    let sym_tmp = fan_dir.join("abcdef.tmp.99999.2");
    symlink(&target, &sym_tmp).expect("plant symlink tmp");
    assert!(
        matches!(d.sweep(), Err(DepotError::IoError(_))),
        "symlinked tmp file in fan dir must be refused"
    );
    assert!(
        fs::symlink_metadata(&sym_tmp)
            .expect("symlink tmp intact")
            .file_type()
            .is_symlink()
    );
    assert!(target.exists());
}

#[cfg(unix)]
#[test]
fn hosted_write_object_refuses_fifo_and_allows_regular_file_replace() {
    use std::process::Command;

    let dir = hosted_dir("fifo_object_put");
    let mut d = Depot::open_hosted(&dir).expect("open hosted");
    let payload = b"payload-whose-slot-is-a-fifo";
    let digest = blake3_hex(payload);
    let hex = digest.strip_prefix("blake3:").expect("blake3 prefix");
    let fan_dir = dir
        .join("domains")
        .join("dom-a")
        .join("objects")
        .join(&hex[..2]);
    fs::create_dir_all(&fan_dir).expect("create fan dir");
    let obj_path = fan_dir.join(hex);
    let status = Command::new("mkfifo")
        .arg(&obj_path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");

    let res = d.put("dom-a", ObjectKind::Blob, payload, &[], "tx-fifo", "alice");
    assert!(
        matches!(res, Err(DepotError::IoError(_))),
        "put must refuse FIFO at object path, got {res:?}"
    );
    assert!(
        !fs::symlink_metadata(&obj_path)
            .expect("fifo metadata")
            .file_type()
            .is_file(),
        "refused FIFO must stay untouched"
    );

    // Replacing an existing regular file at the object path stays allowed.
    fs::remove_file(&obj_path).expect("remove test fifo");
    fs::write(&obj_path, b"stale-regular-bytes").expect("seed regular file");
    let ok = d
        .put("dom-a", ObjectKind::Blob, payload, &[], "tx-reg", "alice")
        .expect("replacing existing regular object file must succeed");
    let handle = d.seal("dom-a", &ok.digest).expect("seal replaced object");
    assert_eq!(d.read_sealed(&handle).expect("read replaced"), payload);
}

#[cfg(unix)]
#[test]
fn hosted_store_lock_refuses_symlinked_or_non_directory_root_after_open() {
    use std::os::unix::fs::symlink;

    let dir = hosted_dir("symlink_root_after_open");
    let moved = hosted_dir("symlink_root_moved");
    let outside = hosted_dir("symlink_root_outside");
    fs::create_dir_all(&outside).expect("create outside");

    let mut d = Depot::open_hosted(&dir).expect("open hosted");
    let seed = d
        .put("dom-a", ObjectKind::Blob, b"seed", &[], "tx-0", "alice")
        .expect("seed put");
    d.cancel_publish(&seed.pub_id).expect("seed cancel");

    // 1. Replace root_dir with a symlink to an outside directory.
    fs::rename(&dir, &moved).expect("move store dir aside");
    symlink(&outside, &dir).expect("replace store dir with symlink to outside");

    assert!(
        matches!(
            d.put(
                "dom-a",
                ObjectKind::Blob,
                b"escaped-via-root-symlink",
                &[],
                "tx-escape",
                "alice",
            ),
            Err(DepotError::IoError(_))
        ),
        "put must refuse symlinked store root_dir after open"
    );
    assert!(
        matches!(d.seal("dom-a", &seed.digest), Err(DepotError::IoError(_))),
        "seal must refuse symlinked store root_dir after open"
    );
    assert!(
        matches!(d.sweep(), Err(DepotError::IoError(_))),
        "sweep must refuse symlinked store root_dir after open"
    );
    assert!(
        matches!(d.behind_journals(), Err(DepotError::IoError(_))),
        "behind_journals must refuse symlinked store root_dir after open"
    );
    assert_eq!(
        fs::read_dir(&outside).expect("read outside").count(),
        0,
        "outside target directory must stay untouched"
    );

    // 2. Replace root_dir with a regular file.
    fs::remove_file(&dir).expect("remove root symlink");
    fs::write(&dir, b"not-a-directory").expect("write regular file at root_dir");
    assert!(
        matches!(
            d.put("dom-a", ObjectKind::Blob, b"nope", &[], "tx-file", "alice"),
            Err(DepotError::IoError(_))
        ),
        "put must refuse regular file at store root_dir after open"
    );
    assert!(
        matches!(d.behind_journals(), Err(DepotError::IoError(_))),
        "behind_journals must refuse regular file at store root_dir after open"
    );

    // 3. Trailing slash on a symlinked root_dir must also be refused on open.
    fs::remove_file(&dir).expect("remove regular file");
    symlink(&outside, &dir).expect("recreate root symlink");
    let with_slash = PathBuf::from(format!("{}/", dir.display()));
    assert!(
        matches!(Depot::open_hosted(&with_slash), Err(DepotError::IoError(_))),
        "open_hosted must refuse symlinked root_dir even with trailing slash"
    );
    assert!(
        matches!(Depot::read_hosted(&with_slash), Err(DepotError::IoError(_))),
        "read_hosted must refuse symlinked root_dir even with trailing slash"
    );
}

#[test]
fn hosted_open_with_duration_max_waits_without_overflow_panic() {
    use std::thread;
    use std::time::Duration;

    let dir = hosted_dir("duration_max");
    let _ = Depot::open_hosted_with_timeout(&dir, Duration::MAX)
        .expect("open_hosted_with_timeout(Duration::MAX) must succeed uncontended");

    // Hold the lock briefly so the retry loop exercises the no-deadline branch.
    let held = fs::File::open(&dir).expect("open store dir");
    held.lock().expect("lock store dir");
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        held.unlock().expect("unlock store dir");
    });
    let _ = Depot::open_hosted_with_timeout(&dir, Duration::MAX)
        .expect("open_hosted_with_timeout(Duration::MAX) must wait without panicking");
    releaser.join().expect("join releaser");
}

#[cfg(unix)]
#[test]
fn hosted_open_syncs_parent_of_created_root_and_skips_sync_when_existing() {
    use std::os::unix::fs::PermissionsExt;

    let parent = hosted_dir("open_parent_sync");
    fs::create_dir_all(&parent).expect("create parent");

    // Pre-create one existing store while parent is readable/writable.
    let existing = parent.join("existing");
    let _ = Depot::open_hosted(&existing).expect("create existing store");

    // Mode 0o300 (wx only): non-root can mkdir inside `parent`, but File::open(&parent)
    // for fsync fails with PermissionDenied.
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o300)).expect("chmod parent 0o300");
    let non_root_blocked = fs::File::open(&parent).is_err();

    let single_res = Depot::open_hosted(&parent.join("new_single"));
    let nested_res = Depot::open_hosted(&parent.join("a").join("b").join("new_nested"));
    let existing_res = Depot::open_hosted(&existing);

    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("restore parent 0o700");

    assert!(
        existing_res.is_ok(),
        "reopening an already-existing root must not sync or fail on its parent: {existing_res:?}"
    );
    if non_root_blocked {
        assert!(
            matches!(single_res, Err(DepotError::IoError(_))),
            "creating root_dir must sync its parent and fail when parent fsync fails: {single_res:?}"
        );
        assert!(
            matches!(nested_res, Err(DepotError::IoError(_))),
            "creating nested root_dir must sync parent of every created folder: {nested_res:?}"
        );
    }

    // Non-UTF-8 CLI argument to `depotd` must exit 2 instead of panicking in `env::args()`.
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::process::Command;

        let out = Command::new(env!("CARGO_BIN_EXE_depotd"))
            .arg(OsStr::from_bytes(b"scenario-\xff"))
            .output()
            .expect("launch depotd with non-utf8 arg");
        assert_eq!(
            out.status.code(),
            Some(2),
            "non-UTF-8 arg to depotd must exit 2, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn hosted_journals_enforce_writer_reader_symmetry_and_preserve_valid_logs() {
    use depotd::VerifiedDepotJournals;

    let frame = |body: &str| -> String { format!("{}|{body}\n", blake3_hex(body.as_bytes())) };

    // 1. Existing valid journals produced across crash-before-transfer, dedup puts,
    //    out-of-put-order independent root publications, cancellations, and removals
    //    must stay readable by `read_hosted`, `open_hosted`, and `VerifiedDepotJournals`.
    {
        let dir = hosted_dir("journal_valid_complex");
        let mut d = Depot::open_hosted(&dir).expect("open fresh hosted depot");
        let child = d
            .put("dom-a", ObjectKind::Blob, b"child", &[], "tx1", "alice")
            .expect("put child");
        let parent1 = d
            .put(
                "dom-a",
                ObjectKind::Manifest,
                b"parent",
                std::slice::from_ref(&child.digest),
                "tx2",
                "alice",
            )
            .expect("put parent gen1");
        // Crash between durable ADD_ROOT and WAL TRANSFER on parent gen1.
        d.publish_root(
            "r-parent-1",
            &parent1.pub_id,
            &parent1.digest,
            parent1.generation,
            true,
        )
        .expect("publish parent1 with dropped transfer");
        drop(d);

        // Reopen (writes COLLECTOR_GEN=2), dedup put parent gen2, publish gen2,
        // plus two independent blobs published in reverse put order, and an older
        // cancelled offer after a newer dedup put.
        let mut d = Depot::open_hosted(&dir).expect("reopen after dropped transfer");
        let cg = d.collector_gen();
        d.reopen_depot_pins(cg, &[]).expect("reopen pins");
        let parent2 = d
            .put(
                "dom-a",
                ObjectKind::Manifest,
                b"parent",
                std::slice::from_ref(&child.digest),
                "tx3",
                "alice",
            )
            .expect("dedup put parent gen2");
        d.publish_root(
            "r-parent-2",
            &parent2.pub_id,
            &parent2.digest,
            parent2.generation,
            false,
        )
        .expect("publish parent2");
        let a = d
            .put("dom-a", ObjectKind::Blob, b"alpha", &[], "tx4", "alice")
            .expect("put alpha");
        let b = d
            .put("dom-a", ObjectKind::Blob, b"beta", &[], "tx5", "alice")
            .expect("put beta");
        d.publish_root("r-beta", &b.pub_id, &b.digest, b.generation, false)
            .expect("publish beta first");
        d.publish_root("r-alpha", &a.pub_id, &a.digest, a.generation, false)
            .expect("publish alpha second");
        let stale_offer = d
            .put("dom-a", ObjectKind::Blob, b"gamma", &[], "tx6", "alice")
            .expect("put gamma gen1");
        let _newer_offer = d
            .put("dom-a", ObjectKind::Blob, b"gamma", &[], "tx7", "alice")
            .expect("put gamma gen2");
        d.cancel_publish(&stale_offer.pub_id)
            .expect("cancel older provisional offer after dedup put");
        d.remove_root("dom-a", "r-alpha").expect("remove r-alpha");
        drop(d);

        let wal_bytes = fs::read(dir.join("pin_wal.log")).expect("read pin_wal.log");
        let roots_bytes = fs::read(dir.join("roots.log")).expect("read roots.log");
        VerifiedDepotJournals::replay_bytes(Some(&wal_bytes), Some(&roots_bytes))
            .expect("valid combined journals must replay cleanly");
        VerifiedDepotJournals::replay_bytes(None, Some(&roots_bytes))
            .expect("valid roots.log alone must replay cleanly");
        Depot::read_hosted(&dir).expect("read_hosted must accept valid existing journals");
        Depot::open_hosted(&dir).expect("open_hosted must accept valid existing journals");
        fs::remove_dir_all(dir).expect("cleanup valid dir");
    }

    let d1 = blake3_hex(b"obj-one");
    let d2 = blake3_hex(b"obj-two");
    let d3 = blake3_hex(b"obj-three");
    let c1 = blake3_hex(b"child-one");
    let c2 = blake3_hex(b"child-two");

    // 2. `COLLECTOR_GEN = u64::MAX - 1` on disk must be refused before `open_hosted`
    //    can append `COLLECTOR_GEN = u64::MAX` and lock out `read_hosted`.
    {
        let dir = hosted_dir("journal_cg_max_minus_1");
        fs::create_dir_all(&dir).expect("mkdir");
        let wal = format!(
            "{}{}",
            frame(&format!(
                "PUT\tpub_1\ttx1\talice\tdom-a\t{d1}\tBlob\t1\t2\t"
            )),
            frame("COLLECTOR_GEN\t18446744073709551614")
        );
        let wal_path = dir.join("pin_wal.log");
        fs::write(&wal_path, wal.as_bytes()).expect("write pin_wal");
        assert_eq!(
            Depot::open_hosted(&dir).expect_err("skipped COLLECTOR_GEN near u64::MAX must fail"),
            DepotError::InvalidManifest
        );
        assert_eq!(
            fs::read(wal_path).expect("read pin_wal after refusal"),
            wal.as_bytes(),
            "refused open_hosted must not append COLLECTOR_GEN=u64::MAX"
        );
        fs::remove_dir_all(dir).expect("cleanup cg dir");
    }

    // 3. Journals that live writers can never produce must be refused by `open_hosted`,
    //    `read_hosted`, and `VerifiedDepotJournals::replay_bytes`.
    let combined_bad_cases = [
        (
            "reversed_generation_add_root",
            format!(
                "{}{}{}{}",
                frame(&format!(
                    "PUT\tpub_1\ttx1\talice\tdom-a\t{d1}\tBlob\t1\t2\t"
                )),
                frame("TRANSFER\tpub_1"),
                frame(&format!(
                    "PUT\tpub_2\ttx2\talice\tdom-a\t{d1}\tBlob\t2\t3\t"
                )),
                frame("TRANSFER\tpub_2"),
            ),
            format!(
                "{}{}",
                frame(&format!("ADD_ROOT\tdom-a\tr2\t{d1}\t2\talice\t{d1}")),
                frame(&format!("ADD_ROOT\tdom-a\tr1\t{d1}\t1\talice\t{d1}")),
            ),
        ),
        (
            "transfer_stale_offer_after_newer_dedup_put",
            format!(
                "{}{}{}",
                frame(&format!(
                    "PUT\tpub_1\ttx1\talice\tdom-a\t{d1}\tBlob\t1\t2\t"
                )),
                frame(&format!(
                    "PUT\tpub_2\ttx2\talice\tdom-a\t{d1}\tBlob\t2\t3\t"
                )),
                frame("TRANSFER\tpub_1"),
            ),
            frame(&format!("ADD_ROOT\tdom-a\tr1\t{d1}\t1\talice\t{d1}")),
        ),
        (
            "transfer_root_order_mismatch",
            format!(
                "{}{}{}{}",
                frame(&format!(
                    "PUT\tpub_1\ttx1\talice\tdom-a\t{d1}\tBlob\t1\t2\t"
                )),
                frame("TRANSFER\tpub_1"),
                frame(&format!(
                    "PUT\tpub_2\ttx2\talice\tdom-a\t{d2}\tBlob\t1\t3\t"
                )),
                frame("TRANSFER\tpub_2"),
            ),
            format!(
                "{}{}",
                frame(&format!("ADD_ROOT\tdom-a\tr2\t{d2}\t1\talice\t{d2}")),
                frame(&format!("ADD_ROOT\tdom-a\tr1\t{d1}\t1\talice\t{d1}")),
            ),
        ),
        (
            "non_canonical_collector_gen_plus",
            frame("COLLECTOR_GEN\t+2"),
            String::new(),
        ),
        (
            "non_canonical_collector_gen_leading_zero",
            frame("COLLECTOR_GEN\t0002"),
            String::new(),
        ),
        (
            "non_canonical_put_generation_plus",
            frame(&format!(
                "PUT\tpub_1\ttx1\talice\tdom-a\t{d1}\tBlob\t+1\t2\t"
            )),
            String::new(),
        ),
        (
            "non_canonical_put_gc_epoch_leading_zero",
            frame(&format!(
                "PUT\tpub_1\ttx1\talice\tdom-a\t{d1}\tBlob\t1\t0002\t"
            )),
            String::new(),
        ),
        (
            "non_canonical_add_root_generation_plus",
            frame(&format!(
                "PUT\tpub_1\ttx1\talice\tdom-a\t{d1}\tBlob\t1\t2\t"
            )),
            frame(&format!("ADD_ROOT\tdom-a\tr1\t{d1}\t+1\talice\t{d1}")),
        ),
        (
            "skipped_collector_gen",
            frame("COLLECTOR_GEN\t500"),
            String::new(),
        ),
        (
            "skipped_pub_seq",
            frame(&format!(
                "PUT\tpub_7\ttx1\talice\tdom-a\t{d1}\tBlob\t1\t2\t"
            )),
            String::new(),
        ),
        (
            "skipped_generation",
            frame(&format!(
                "PUT\tpub_1\ttx1\talice\tdom-a\t{d1}\tBlob\t42\t2\t"
            )),
            String::new(),
        ),
        (
            "skipped_gc_epoch",
            frame(&format!(
                "PUT\tpub_1\ttx1\talice\tdom-a\t{d1}\tBlob\t1\t999\t"
            )),
            String::new(),
        ),
    ];

    for (idx, (label, wal, roots)) in combined_bad_cases.into_iter().enumerate() {
        let dir = hosted_dir(&format!("journal_bad_{idx}"));
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("pin_wal.log"), wal.as_bytes()).expect("write pin_wal");
        if !roots.is_empty() {
            fs::write(dir.join("roots.log"), roots.as_bytes()).expect("write roots");
        }
        assert_eq!(
            Depot::read_hosted(&dir).expect_err(label),
            DepotError::InvalidManifest,
            "{label}: read_hosted must reject"
        );
        assert_eq!(
            Depot::open_hosted(&dir).expect_err(label),
            DepotError::InvalidManifest,
            "{label}: open_hosted must reject"
        );
        assert_eq!(
            VerifiedDepotJournals::replay_bytes(
                Some(wal.as_bytes()),
                (!roots.is_empty()).then_some(roots.as_bytes()),
            )
            .expect_err(label),
            DepotError::InvalidManifest,
            "{label}: replay_bytes must reject"
        );
        fs::remove_dir_all(dir).expect("cleanup bad dir");
    }

    // 4. `roots.log`-only replay (`wal == None`) must reject duplicate `(domain, digest, gen)`,
    //    reversed generation order, non-canonical integers, conflicting closures across
    //    generations, and multi-node cycles, while accepting valid DAGs.
    let roots_only_bad = [
        (
            "duplicate_add_root_same_gen",
            format!(
                "{}{}",
                frame(&format!("ADD_ROOT\tdom-a\tr1\t{d1}\t1\talice\t{d1}")),
                frame(&format!("ADD_ROOT\tdom-a\tr2\t{d1}\t1\talice\t{d1}")),
            ),
        ),
        (
            "reversed_gen_roots_only",
            format!(
                "{}{}",
                frame(&format!("ADD_ROOT\tdom-a\tr2\t{d1}\t2\talice\t{d1}")),
                frame(&format!("ADD_ROOT\tdom-a\tr1\t{d1}\t1\talice\t{d1}")),
            ),
        ),
        (
            "non_canonical_gen_roots_only",
            frame(&format!("ADD_ROOT\tdom-a\tr1\t{d1}\t01\talice\t{d1}")),
        ),
        (
            "conflicting_closure_across_generations",
            format!(
                "{}{}",
                frame(&format!("ADD_ROOT\tdom-a\tr1\t{d1}\t1\talice\t{d1},{c1}")),
                frame(&format!("ADD_ROOT\tdom-a\tr2\t{d1}\t2\talice\t{d1},{c2}")),
            ),
        ),
        (
            "two_node_mutual_cycle",
            format!(
                "{}{}",
                frame(&format!("ADD_ROOT\tdom-a\tr1\t{d1}\t1\talice\t{d1},{d2}")),
                frame(&format!("ADD_ROOT\tdom-a\tr2\t{d2}\t1\talice\t{d2},{d1}")),
            ),
        ),
        (
            "three_node_cycle",
            format!(
                "{}{}{}",
                frame(&format!("ADD_ROOT\tdom-a\tr1\t{d1}\t1\talice\t{d1},{d2}")),
                frame(&format!("ADD_ROOT\tdom-a\tr2\t{d2}\t1\talice\t{d2},{d3}")),
                frame(&format!("ADD_ROOT\tdom-a\tr3\t{d3}\t1\talice\t{d3},{d1}")),
            ),
        ),
    ];

    for (label, roots) in roots_only_bad {
        assert_eq!(
            VerifiedDepotJournals::replay_bytes(None, Some(roots.as_bytes())).expect_err(label),
            DepotError::InvalidManifest,
            "{label}: roots-only replay must reject"
        );
    }

    // Valid diamond DAG in `roots.log` alone (even published parent-first) must be accepted.
    let valid_diamond = format!(
        "{}{}{}{}",
        frame(&format!(
            "ADD_ROOT\tdom-a\tr-top\t{d1}\t2\talice\t{d1},{d2},{d3}"
        )),
        frame(&format!(
            "ADD_ROOT\tdom-a\tr-left\t{d2}\t1\talice\t{d2},{c1}"
        )),
        frame(&format!(
            "ADD_ROOT\tdom-a\tr-right\t{d3}\t1\talice\t{d3},{c1}"
        )),
        frame(&format!("ADD_ROOT\tdom-a\tr-leaf\t{c1}\t1\talice\t{c1}")),
    );
    VerifiedDepotJournals::replay_bytes(None, Some(valid_diamond.as_bytes()))
        .expect("valid diamond DAG in roots-only replay must succeed");
}

#[test]
fn read_hosted_on_nonexistent_dir_returns_not_found_and_detects_later_creation() {
    // Mint a valid SealedHandle from an independent store so `read_sealed` can be exercised.
    let seed_dir = hosted_dir("read_missing_seed");
    let mut seed = Depot::open_hosted(&seed_dir).expect("open seed store");
    let put = seed
        .put(
            "dom-a",
            ObjectKind::Blob,
            b"seed-bytes",
            &[],
            "tx1",
            "alice",
        )
        .expect("seed put");
    let handle = seed.seal("dom-a", &put.digest).expect("seed seal");
    drop(seed);
    fs::remove_dir_all(seed_dir).expect("cleanup seed");

    // 1. Open a nonexistent directory with `read_hosted`: every read must return
    //    `DepotError::NotFound`, never `IoError`, without creating the directory.
    let missing = hosted_dir("read_missing_absent");
    assert!(!missing.exists());
    let mut reader = Depot::read_hosted(&missing).expect("read_hosted on absent dir");
    assert!(
        !reader
            .behind_journals()
            .expect("behind_journals on absent dir")
    );
    assert!(
        matches!(
            reader.open_signed(&SCOPE, "r1"),
            Err(DepotError::NotFound(_))
        ),
        "open_signed on nonexistent dir must return NotFound"
    );
    assert!(
        matches!(reader.seal("dom-a", DIGEST), Err(DepotError::NotFound(_))),
        "seal on nonexistent dir must return NotFound"
    );
    assert!(
        matches!(reader.read_sealed(&handle), Err(DepotError::NotFound(_))),
        "read_sealed on nonexistent dir must return NotFound"
    );
    assert!(
        matches!(reader.open_oci("oci", "img1"), Err(DepotError::NotFound(_))),
        "open_oci on nonexistent dir must return NotFound"
    );
    assert!(
        matches!(
            reader.register_kernel_pin("map-1", "dom-a", DIGEST),
            Err(DepotError::NotFound(_))
        ),
        "register_kernel_pin on nonexistent dir must return NotFound"
    );
    assert!(
        !missing.exists(),
        "read-only queries must never create a nonexistent depot directory"
    );

    // 2. If another writer later creates `missing` and writes to its journals,
    //    the stale read-only handle must observe `behind_journals() == true` and
    //    fail closed with `IoError`, never serving stale `NotFound`.
    let mut writer = Depot::open_hosted(&missing).expect("writer creates store");
    writer
        .put("dom-a", ObjectKind::Blob, b"created", &[], "tx1", "alice")
        .expect("writer put");
    drop(writer);
    assert!(
        reader
            .behind_journals()
            .expect("behind_journals after concurrent creation")
    );
    assert!(
        matches!(reader.seal("dom-a", DIGEST), Err(DepotError::IoError(_))),
        "seal after concurrent journal creation must fail closed with IoError"
    );
    assert!(
        matches!(
            reader.open_signed(&SCOPE, "r1"),
            Err(DepotError::IoError(_))
        ),
        "open_signed after concurrent journal creation must fail closed with IoError"
    );
    assert!(
        matches!(reader.open_oci("oci", "img1"), Err(DepotError::IoError(_))),
        "open_oci after concurrent journal creation must fail closed with IoError"
    );
    fs::remove_dir_all(missing).expect("cleanup created missing dir");

    // 3. A read-only handle that already observed non-empty journals (`known_bytes > 0`)
    //    must still fail closed with `IoError` if the store directory is later deleted.
    let populated = hosted_dir("read_missing_deleted_populated");
    let mut w = Depot::open_hosted(&populated).expect("create populated");
    w.put("dom-a", ObjectKind::Blob, b"kept", &[], "tx1", "alice")
        .expect("put kept");
    drop(w);
    let mut pop_reader = Depot::read_hosted(&populated).expect("read populated");
    fs::remove_dir_all(populated).expect("delete populated dir");
    assert!(
        matches!(
            pop_reader.seal("dom-a", DIGEST),
            Err(DepotError::IoError(_))
        ),
        "deleting a populated store after read_hosted must fail with IoError"
    );

    // 4. A dangling symlink placed at an initially nonexistent directory must fail
    //    closed with `IoError` rather than being treated as absent.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let sym_missing = hosted_dir("read_missing_dangling_sym");
        let mut sym_reader = Depot::read_hosted(&sym_missing).expect("read_hosted absent sym");
        symlink(hosted_dir("read_missing_nowhere"), &sym_missing).expect("create dangling symlink");
        assert!(
            matches!(
                sym_reader.seal("dom-a", DIGEST),
                Err(DepotError::IoError(_))
            ),
            "dangling symlink at nonexistent depot root must fail closed with IoError"
        );
        fs::remove_file(sym_missing).expect("cleanup dangling symlink");
    }
}
