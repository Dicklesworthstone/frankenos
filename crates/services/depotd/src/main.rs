//! `depotd` CLI harness for `STA.05 G1` (`fos-n9d38` / `fos-zot`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use depotd::oci::{Content, Layer, MAX_ARCHIVE_BYTES};
use depotd::{Depot, DepotError, KernelPin, ObjectKind, PinState, PublisherScope, blake3_hex};
use fos_kernel_crypto::sha256::sha256;
use std::env;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

// Public scenario vector only. No service trust configuration is derived
// from this key. Python cryptography Ed25519 seed bytes(range(32)), "abc".
const FIXTURE_SCOPE: PublisherScope<'static> = PublisherScope {
    domain: "dom-a",
    kind: ObjectKind::SealedExecutable,
    public_key: [
        3, 161, 7, 191, 243, 206, 16, 190, 29, 112, 221, 24, 231, 75, 192, 153, 103, 228, 214, 48,
        155, 165, 13, 95, 29, 220, 134, 100, 18, 85, 49, 184,
    ],
};
const FIXTURE_DIGEST: &str =
    "blake3:6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";
const FIXTURE_SIG: [u8; 64] = [
    83, 133, 10, 247, 250, 54, 0, 93, 16, 114, 8, 26, 209, 130, 26, 3, 48, 97, 118, 18, 204, 196,
    128, 188, 124, 52, 217, 27, 221, 38, 134, 248, 1, 227, 231, 101, 107, 179, 153, 87, 226, 50,
    103, 149, 55, 149, 206, 119, 199, 114, 175, 165, 28, 255, 156, 59, 88, 253, 56, 83, 166, 35,
    12, 11,
];

fn signed_scenario(mut d: Depot, name: &str) -> Result<String, DepotError> {
    let emb = d.embedding().as_str();
    let scope = &FIXTURE_SCOPE;
    let mut bytes = *b"abc";
    bytes[1] ^= 1;
    let refused = matches!(
        d.promote_signed(scope, FIXTURE_DIGEST, &FIXTURE_SIG, &bytes, "bad", "test"),
        Err(DepotError::DigestMismatch { .. })
    );
    let mut d = d.restart()?;
    let empty = d.live_object_count(scope.domain) == 0
        && matches!(d.open_signed(scope, "app"), Err(DepotError::NotFound(_)));
    bytes[1] ^= 1;
    let offer = d.promote_signed(
        scope,
        FIXTURE_DIGEST,
        &FIXTURE_SIG,
        &bytes,
        "tx-app",
        "test",
    )?;
    d.publish_root("app", &offer.pub_id, &offer.digest, offer.generation, true)?;
    let mut d = d.restart()?;
    let transferred = matches!(
        d.provisional_pin_state(&offer.pub_id),
        Some(PinState::Transferred)
    );
    d.reopen_depot_pins(d.collector_gen(), &[])?;
    d.sweep()?;
    let source = d.open_signed(scope, "app")?;
    let observed = blake3_hex(source.as_bytes());
    let manifest = offer.digest;
    let generation = offer.generation;
    let live = d.live_object_count(scope.domain);
    if name == "immutable-handoff" {
        // Both a writable import buffer and writable backing storage outlive
        // the handoff. Changing either must leave the consumer's copy intact.
        bytes[0] ^= 1;
        d.inject_payload_tamper(scope.domain, FIXTURE_DIGEST, 0, 1)?;
        let refused = matches!(
            d.open_signed(scope, "app"),
            Err(DepotError::DigestMismatch { .. })
        );
        let fenced = matches!(
            d.restart()?.open_signed(scope, "app"),
            Err(DepotError::ManifestUnreachable(_))
        );
        let reread = blake3_hex(source.as_bytes());
        let alias_changed = bytes != *source.as_bytes();
        let kind = source.kind().as_str();
        return Ok(format!(
            r#"{{"status":"passed","scenario":"{name}","unit":"fos-247","embedding":"{emb}","kind":"{kind}","before":"{observed}","alias_changed":{alias_changed},"reopen_refused":{refused},"restart_refused":{fenced},"reread":"{reread}"}}"#
        ));
    }
    Ok(format!(
        r#"{{"status":"passed","scenario":"{name}","unit":"fos-7iv","embedding":"{emb}","tamper_refused":{refused},"empty_after_refusal":{empty},"tx":"tx-app","cut":"root-before-transfer","manifest":"{manifest}","generation":{generation},"transferred":{transferred},"live":{live},"reread":"{observed}"}}"#
    ))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut encoded = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

// The independent Python driver supplies two real USTAR streams on stdin,
// each preceded by the expected SHA-256 and a big-endian 32-bit length.
fn oci_scenario(mut d: Depot) -> Result<String, DepotError> {
    let mut input = Vec::new();
    std::io::stdin()
        .take((MAX_ARCHIVE_BYTES + 73) as u64)
        .read_to_end(&mut input)
        .map_err(|e| DepotError::IoError(e.to_string()))?;
    let mut cursor = input.as_slice();
    let mut layers = Vec::new();
    for _ in 0..2 {
        let (hash, rest) = cursor
            .split_first_chunk::<32>()
            .ok_or(DepotError::InvalidManifest)?;
        let (size, rest) = rest
            .split_first_chunk::<4>()
            .ok_or(DepotError::InvalidManifest)?;
        let (archive, rest) = rest
            .split_at_checked(u32::from_be_bytes(*size) as usize)
            .ok_or(DepotError::InvalidManifest)?;
        layers.push(Layer {
            sha256: *hash,
            archive,
        });
        cursor = rest;
    }
    if !cursor.is_empty() {
        return Err(DepotError::InvalidManifest);
    }
    let expected = layers[1].sha256;
    layers[1].sha256[0] ^= 1;
    let refused = matches!(
        d.import_oci_layers("dom-a", &layers, "bad", "test"),
        Err(DepotError::InvalidLayer("layer SHA-256"))
    ) && d.live_object_count("dom-a") == 0;
    layers[1].sha256 = expected;
    let offer = d.import_oci_layers("dom-a", &layers, "tx-image", "test")?;
    let hidden = matches!(d.open_oci("dom-a", "image"), Err(DepotError::NotFound(_)));
    d.publish_root(
        "image",
        &offer.pub_id,
        &offer.digest,
        offer.generation,
        true,
    )?;
    let mut d = d.restart()?;
    d.reopen_depot_pins(d.collector_gen(), &[])?;
    d.sweep()?;
    let private = matches!(d.open_oci("dom-b", "image"), Err(DepotError::NotFound(_)));
    let image = d.open_oci("dom-a", "image")?;
    let aliases = layers
        .iter()
        .all(|layer| image.aliases.get(&layer.sha256) == Some(&blake3_hex(layer.archive)));
    let mut entries = Vec::new();
    for (path, e) in image.entries {
        let (kind, digest) = match e.content {
            Content::Directory => ("dir", String::new()),
            Content::File(data) => ("file", hex(&sha256(&data))),
            Content::Symlink(target) => ("symlink", hex(&sha256(target.as_bytes()))),
        };
        entries.push(format!(
            r#"["{}","{}",{},{},{},{},"{}"]"#,
            hex(path.as_bytes()),
            kind,
            e.mode,
            e.uid,
            e.gid,
            e.mtime,
            digest
        ));
    }
    let tree = entries.join(",");
    let emb = d.embedding().as_str();
    Ok(format!(
        r#"{{"status":"passed","scenario":"oci-layers","unit":"fos-3dj","embedding":"{emb}","bad_digest_refused":{refused},"hidden_until_commit":{hidden},"private":{private},"aliases":{aliases},"entries":[{tree}]}}"#
    ))
}

fn run_scenario(name: &str, hosted_dir: Option<&PathBuf>) -> Result<String, String> {
    let make_depot = |sub: &str| -> Result<Depot, String> {
        match hosted_dir {
            None => Ok(Depot::new_simulated()),
            Some(base) => Depot::open_hosted(&base.join(sub)).map_err(|e| e.to_string()),
        }
    };
    let emb = if hosted_dir.is_some() {
        "Hosted"
    } else {
        "Simulated"
    };

    match name {
        // `fos-fxx`: Change a payload byte after its digest is recorded; refuse sealing & leave manifest unreachable.
        "tamper-at-seal" => {
            let mut d = make_depot("fxx")?;
            let payload = b"immutable-executable-payload-bytes-0123456789abcdef";
            let p_rec = d
                .put("dom-a", ObjectKind::Blob, payload, &[], "tx-1", "pkg-owner")
                .map_err(|e| e.to_string())?;
            let m_rec = d
                .put(
                    "dom-a",
                    ObjectKind::Manifest,
                    b"manifest-v1",
                    std::slice::from_ref(&p_rec.digest),
                    "tx-1",
                    "pkg-owner",
                )
                .map_err(|e| e.to_string())?;
            // Clean seal succeeds before tampering
            let _ = d
                .seal("dom-a", &m_rec.digest)
                .map_err(|e| format!("clean seal failed: {e}"))?;
            // Mutate 1 payload byte after digest recording!
            d.inject_payload_tamper("dom-a", &p_rec.digest, 5, 0x01)
                .map_err(|e| e.to_string())?;
            let seal_err = d
                .seal("dom-a", &m_rec.digest)
                .expect_err("tampered manifest must fail seal");
            let pub_err = d
                .publish_root(
                    "pkg-a",
                    &m_rec.pub_id,
                    &m_rec.digest,
                    m_rec.generation,
                    false,
                )
                .expect_err("tampered manifest must stay unreachable");
            let mismatch_ok = matches!(seal_err, DepotError::DigestMismatch { .. });
            let unreachable_ok = matches!(
                pub_err,
                DepotError::ManifestUnreachable(_) | DepotError::DigestMismatch { .. }
            );
            Ok(format!(
                "{{\"status\":\"passed\",\"scenario\":\"tamper-at-seal\",\"unit\":\"fos-fxx\",\"embedding\":\"{emb}\",\"seal_rejected_mismatch\":{mismatch_ok},\"manifest_unreachable\":{unreachable_ok}}}"
            ))
        }

        // `fos-ls4`: Release last pin after cancelled install -> reclaim orphan while preserving independently rooted neighbor.
        "cancel-reclaim-preserve-neighbor" => {
            let mut d = make_depot("ls4")?;
            let keep = d
                .put(
                    "dom-a",
                    ObjectKind::Blob,
                    b"independently-rooted-neighbor-bytes",
                    &[],
                    "tx-keep",
                    "owner-keep",
                )
                .map_err(|e| e.to_string())?;
            let _ = d
                .publish_root(
                    "root-keep",
                    &keep.pub_id,
                    &keep.digest,
                    keep.generation,
                    false,
                )
                .map_err(|e| e.to_string())?;

            let orphan = d
                .put(
                    "dom-a",
                    ObjectKind::Blob,
                    b"cancelled-install-orphan-bytes",
                    &[],
                    "tx-cancel",
                    "owner-cancel",
                )
                .map_err(|e| e.to_string())?;
            // Cancel install before root commit; subsequent publish MUST fail!
            d.cancel_publish(&orphan.pub_id)
                .map_err(|e| e.to_string())?;
            let late_commit_refused = d
                .publish_root(
                    "root-orphan",
                    &orphan.pub_id,
                    &orphan.digest,
                    orphan.generation,
                    false,
                )
                .is_err();
            let sweep = d.sweep().map_err(|e| e.to_string())?;
            let orphan_reclaimed = !d.has_object("dom-a", &orphan.digest)
                && sweep.reclaimed.iter().any(|(_, h)| h == &orphan.digest);
            let keep_handle = d.seal("dom-a", &keep.digest).map_err(|e| e.to_string())?;
            let keep_bytes = d.read_sealed(&keep_handle).map_err(|e| e.to_string())?;
            let neighbor_intact = keep_bytes == b"independently-rooted-neighbor-bytes";
            Ok(format!(
                "{{\"status\":\"passed\",\"scenario\":\"cancel-reclaim-preserve-neighbor\",\"unit\":\"fos-ls4\",\"embedding\":\"{emb}\",\"late_commit_refused\":{late_commit_refused},\"orphan_reclaimed\":{orphan_reclaimed},\"neighbor_intact\":{neighbor_intact}}}"
            ))
        }

        // `fos-o51`: Restart Depot with live kernel pin absent from ordinary roots; fence sweep until ReopenDepotPins, preserve & refault bytes, then reclaim after release.
        "restart-live-kernel-pin" => {
            let mut d = make_depot("o51")?;
            let payload = b"mapped-sealed-executable-pages-exact-content-verify";
            let put = d
                .put(
                    "dom-a",
                    ObjectKind::SealedExecutable,
                    payload,
                    &[],
                    "tx-exec",
                    "pkg-owner",
                )
                .map_err(|e| e.to_string())?;
            let _ = d
                .publish_root("pkg-exec", &put.pub_id, &put.digest, put.generation, false)
                .map_err(|e| e.to_string())?;
            let sealed = d.seal("dom-a", &put.digest).map_err(|e| e.to_string())?;
            d.register_kernel_pin("vmo-map-1", "dom-a", &put.digest)
                .map_err(|e| e.to_string())?;
            // Remove package root while live sealed kernel mapping stays active!
            d.remove_root("dom-a", "pkg-exec")
                .map_err(|e| e.to_string())?;

            // Restart Depot (drops volatile kernel pins, fences sweep!)
            let mut d2 = d.restart().map_err(|e| e.to_string())?;
            let fenced_before_reopen = matches!(d2.sweep(), Err(DepotError::SweepFenced(_)));
            // Complete ReopenDepotPins with live kernel pin census
            let live_gen = d2.collector_gen();
            let _ = d2
                .reopen_depot_pins(
                    live_gen,
                    &[KernelPin {
                        mapping_id: "vmo-map-1".into(),
                        domain: "dom-a".into(),
                        digest: put.digest.clone(),
                    }],
                )
                .map_err(|e| e.to_string())?;
            let sw1 = d2.sweep().map_err(|e| e.to_string())?;
            let preserved_under_kernel_pin =
                d2.has_object("dom-a", &put.digest) && sw1.reclaimed.is_empty();
            let refaulted = d2.read_sealed(&sealed).map_err(|e| e.to_string())?;
            let refault_exact = refaulted == payload;

            // Release kernel pin and verify eventual reclamation!
            d2.release_kernel_pin("vmo-map-1");
            let sw2 = d2.sweep().map_err(|e| e.to_string())?;
            let reclaimed_after_release = !d2.has_object("dom-a", &put.digest)
                && sw2.reclaimed.iter().any(|(_, h)| h == &put.digest);
            Ok(format!(
                "{{\"status\":\"passed\",\"scenario\":\"restart-live-kernel-pin\",\"unit\":\"fos-o51\",\"embedding\":\"{emb}\",\"fenced_before_reopen\":{fenced_before_reopen},\"preserved_under_kernel_pin\":{preserved_under_kernel_pin},\"refault_exact\":{refault_exact},\"reclaimed_after_release\":{reclaimed_after_release}}}"
            ))
        }

        // `fos-s6s`: Crash on both sides of provisional pin transfer (before root commit & after root commit before WAL drop).
        "crash-both-sides-provisional-transfer" => {
            // Side A: crash after WAL sync BEFORE owner root decision!
            let mut d_a = make_depot("s6s_before")?;
            let p_a = d_a
                .put(
                    "dom-a",
                    ObjectKind::Blob,
                    b"side-a-before-commit",
                    &[],
                    "tx-a",
                    "owner-a",
                )
                .map_err(|e| e.to_string())?;
            let mut r_a = d_a.restart().map_err(|e| e.to_string())?;
            let cg_a = r_a.collector_gen();
            r_a.reopen_depot_pins(cg_a, &[])
                .map_err(|e| e.to_string())?;
            let sw_a = r_a.sweep().map_err(|e| e.to_string())?;
            let side_a_preserved_unresolved = r_a.has_object("dom-a", &p_a.digest)
                && r_a.provisional_pin_state(&p_a.pub_id) == Some(PinState::Provisional)
                && sw_a.reclaimed.is_empty();
            // Owner subsequently aborts -> reclaimed cleanly!
            r_a.cancel_publish(&p_a.pub_id).map_err(|e| e.to_string())?;
            let _ = r_a.sweep().map_err(|e| e.to_string())?;
            let side_a_reclaimed_after_abort = !r_a.has_object("dom-a", &p_a.digest);

            // Side B: crash AFTER durable root commit BEFORE WAL TRANSFER drop!
            let mut d_b = make_depot("s6s_after")?;
            let p_b = d_b
                .put(
                    "dom-a",
                    ObjectKind::Blob,
                    b"side-b-after-commit",
                    &[],
                    "tx-b",
                    "owner-b",
                )
                .map_err(|e| e.to_string())?;
            let _ = d_b
                .publish_root("root-b", &p_b.pub_id, &p_b.digest, p_b.generation, true)
                .map_err(|e| e.to_string())?;
            let mut r_b = d_b.restart().map_err(|e| e.to_string())?;
            let cg_b = r_b.collector_gen();
            r_b.reopen_depot_pins(cg_b, &[])
                .map_err(|e| e.to_string())?;
            let side_b_reconciled_transferred =
                r_b.provisional_pin_state(&p_b.pub_id) == Some(PinState::Transferred);
            let sw_b = r_b.sweep().map_err(|e| e.to_string())?;
            let side_b_preserved_rooted =
                r_b.has_object("dom-a", &p_b.digest) && sw_b.reclaimed.is_empty();

            Ok(format!(
                "{{\"status\":\"passed\",\"scenario\":\"crash-both-sides-provisional-transfer\",\"unit\":\"fos-s6s\",\"embedding\":\"{emb}\",\"side_a_preserved_unresolved\":{side_a_preserved_unresolved},\"side_a_reclaimed_after_abort\":{side_a_reclaimed_after_abort},\"side_b_reconciled_transferred\":{side_b_reconciled_transferred},\"side_b_preserved_rooted\":{side_b_preserved_rooted}}}"
            ))
        }

        // `fos-uuz`: Pause sweep after marking, recreate digest under new owner, restart, ensure stale sweep cannot reclaim new generation.
        "race-mark-dedup-sweep-restart" => {
            let mut d = make_depot("uuz")?;
            let payload = b"raced-dedup-recreated-digest-bytes";
            let old = d
                .put(
                    "dom-a",
                    ObjectKind::Blob,
                    payload,
                    &[],
                    "tx-old",
                    "owner-old",
                )
                .map_err(|e| e.to_string())?;
            d.cancel_publish(&old.pub_id).map_err(|e| e.to_string())?;
            // Pause sweep right after marking `old.digest` as unreachable candidate!
            let stale_mark = d.begin_mark().map_err(|e| e.to_string())?;
            let candidate_marked = stale_mark
                .candidates
                .iter()
                .any(|(_, h, _)| h == &old.digest);
            // Recreate the exact same digest under a new owner (dedup hit refreshes gc_epoch + bumps gen!)
            let recreated = d
                .put(
                    "dom-a",
                    ObjectKind::Blob,
                    payload,
                    &[],
                    "tx-new",
                    "owner-new",
                )
                .map_err(|e| e.to_string())?;
            let dedup_bumped_gen = recreated.dedup_hit
                && recreated.generation > old.generation
                && recreated.gc_epoch > stale_mark.mark_epoch;
            // Same-process stale mark MUST preserve at barrier!
            let barrier_sw = d.finish_sweep(&stale_mark).map_err(|e| e.to_string())?;
            let preserved_in_place = d.has_object("dom-a", &recreated.digest)
                && barrier_sw
                    .preserved_by_barrier
                    .iter()
                    .any(|(_, h)| h == &recreated.digest);

            // Restart and attempt stale sweep -> MUST fail with StaleCollectorGeneration!
            let mut restarted = d.restart().map_err(|e| e.to_string())?;
            let cg = restarted.collector_gen();
            restarted
                .reopen_depot_pins(cg, &[])
                .map_err(|e| e.to_string())?;
            let stale_gen_rejected = matches!(
                restarted.finish_sweep(&stale_mark),
                Err(DepotError::StaleCollectorGeneration { .. })
            );
            let fresh_sw = restarted.sweep().map_err(|e| e.to_string())?;
            let new_gen_preserved_after_restart =
                restarted.has_object("dom-a", &recreated.digest) && fresh_sw.reclaimed.is_empty();

            Ok(format!(
                "{{\"status\":\"passed\",\"scenario\":\"race-mark-dedup-sweep-restart\",\"unit\":\"fos-uuz\",\"embedding\":\"{emb}\",\"candidate_marked\":{candidate_marked},\"dedup_bumped_gen\":{dedup_bumped_gen},\"preserved_in_place\":{preserved_in_place},\"stale_gen_rejected\":{stale_gen_rejected},\"new_gen_preserved_after_restart\":{new_gen_preserved_after_restart}}}"
            ))
        }

        // Domain isolation negative control (§21.1, §22.11): zero cross-domain existence oracle!
        "domain-isolation" => {
            let mut d = make_depot("dom")?;
            let payload = b"private-domain-a-bytes";
            let a = d
                .put("dom-a", ObjectKind::Blob, payload, &[], "tx-a", "owner-a")
                .map_err(|e| e.to_string())?;
            let bogus = "blake3:0000000000000000000000000000000000000000000000000000000000000000";
            let cross_err = d.seal("dom-b", &a.digest);
            let absent_err = d.seal("dom-b", bogus);
            let cross_indistinguishable = matches!(cross_err, Err(DepotError::NotFound(_)))
                && matches!(absent_err, Err(DepotError::NotFound(_)));
            // Importing same bytes in dom-b is NOT a dedup hit against dom-a!
            let b = d
                .put("dom-b", ObjectKind::Blob, payload, &[], "tx-b", "owner-b")
                .map_err(|e| e.to_string())?;
            let no_cross_dedup = !b.dedup_hit;
            Ok(format!(
                "{{\"status\":\"passed\",\"scenario\":\"domain-isolation\",\"unit\":\"fos-fxx\",\"embedding\":\"{emb}\",\"cross_domain_indistinguishable_not_found\":{cross_indistinguishable},\"no_cross_domain_dedup\":{no_cross_dedup}}}"
            ))
        }

        "signed-quarantine" | "immutable-handoff" => {
            signed_scenario(make_depot(name)?, name).map_err(|e| e.to_string())
        }
        "oci-layers" => oci_scenario(make_depot(name)?).map_err(|e| e.to_string()),
        other => Err(format!("unknown scenario `{other}`")),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fmt::Write for String is infallible"
                )]
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn main() -> ExitCode {
    let mut args = Vec::new();
    for raw in env::args_os().skip(1) {
        let Ok(s) = raw.into_string() else {
            eprintln!("error: non-UTF-8 command-line argument");
            return ExitCode::from(2);
        };
        args.push(s);
    }
    if args.is_empty() {
        eprintln!("usage: depotd scenario <name> [--hosted-dir <path>]");
        return ExitCode::from(2);
    }
    if args[0] != "scenario" || args.len() < 2 {
        eprintln!("usage: depotd scenario <name> [--hosted-dir <path>]");
        return ExitCode::from(2);
    }
    let name = &args[1];
    let mut hosted_dir: Option<PathBuf> = None;
    let mut i = 2usize;
    while i < args.len() {
        if args[i] == "--hosted-dir" {
            i += 1;
            let Some(p) = args.get(i).filter(|p| !p.is_empty()) else {
                eprintln!("error: --hosted-dir requires a non-empty path");
                return ExitCode::from(2);
            };
            if hosted_dir.is_some() {
                eprintln!("error: duplicate --hosted-dir argument");
                return ExitCode::from(2);
            }
            hosted_dir = Some(PathBuf::from(p));
        } else {
            eprintln!("error: unknown argument `{}`", args[i]);
            return ExitCode::from(2);
        }
        i += 1;
    }
    match run_scenario(name, hosted_dir.as_ref()) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            println!(
                "{{\"status\":\"failed\",\"message\":\"{}\"}}",
                json_escape(&msg)
            );
            ExitCode::from(1)
        }
    }
}
