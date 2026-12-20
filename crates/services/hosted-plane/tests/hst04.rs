//! `HST.04 G1` (`fos-lfrzt`: `fos-u8ad`, `fos-koil`, `fos-074o`):
//! Read-only archive/transcript import with stable deduplicated identities, §23.7
//! compatibility aliases, and 14-day shadow comparison withholding credit on missing intervals.
#![forbid(unsafe_code)]

use hosted_plane::json::JsonValue;
use hosted_plane::migration::{
    HST04_PROTECTED_SECRET, ShadowInterval, ShadowVerdict, evaluate_shadow_window,
    import_archive_read_only, resolve_compat_alias, run_hst04_integrated,
};
use hosted_plane::witness::ProfileJail;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
    let pid = std::process::id();
    let dir = PathBuf::from(format!("/tmp/fos-h4-{pid}-{n}-{tag}"));
    let _ = fs::create_dir_all(&dir);
    dir
}

struct CleanupDir(PathBuf);
impl Drop for CleanupDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn fos_u8ad_replay_readonly_archive_twice_preserves_bytes_and_avoids_duplicates() {
    let dir = CleanupDir(temp_dir("u8ad"));
    let jail = ProfileJail::open(&dir.0).expect("jail");
    let archive = jail.resolve_rel("archive.jsonl").expect("archive path");
    let raw = format!(
        concat!(
            "{{\"kind\":\"session\",\"legacy_session_id\":\"s-1\",\"legacy_tool\":\"register_agent\",\"principal\":\"p1\",\"alias\":\"alpha\"}}\n",
            "{{\"kind\":\"mail\",\"legacy_id\":\"m-1\",\"sender\":\"p1\",\"recipient\":\"p2\",\"subject\":\"hi\",\"body\":\"{}\"}}\n"
        ),
        HST04_PROTECTED_SECRET
    );
    fs::write(&archive, raw.as_bytes()).expect("write fixture");

    let first = import_archive_read_only(&jail, &archive).expect("pass 1");
    assert!(first.source_bytes_preserved);
    assert_eq!(first.imported_new, 2);
    assert_eq!(first.deduplicated, 0);
    assert_eq!(first.stable_ids.len(), 2);

    // Replay the exact same read-only archive a second time -> ZERO duplicate imports!
    let second = import_archive_read_only(&jail, &archive).expect("pass 2");
    assert!(second.source_bytes_preserved);
    assert_eq!(second.source_digest_before, first.source_digest_before);
    assert_eq!(second.source_digest_after, first.source_digest_before);
    assert_eq!(second.imported_new, 0);
    assert_eq!(second.deduplicated, 2);
    assert_eq!(second.stable_ids, first.stable_ids);
    assert_eq!(second.atlas_cut_digest, first.atlas_cut_digest);
    assert_eq!(second.atlas_applied_seq, first.atlas_applied_seq);

    // Source bytes on disk untouched bit-for-bit.
    assert_eq!(fs::read_to_string(&archive).expect("read"), raw);

    // §23.7 compatibility aliases resolve cleanly.
    assert_eq!(resolve_compat_alias("macro_start_session"), Some("session.start"));
    assert_eq!(resolve_compat_alias("send_message"), Some("mail.send"));
    assert_eq!(resolve_compat_alias("file_reservation_paths"), Some("lease.acquire"));
    assert_eq!(resolve_compat_alias("force_release_file_reservation"), Some("lease.revoke"));
    assert_eq!(resolve_compat_alias("acquire_build_slot"), Some("slot.acquire"));
    assert_eq!(resolve_compat_alias("unknown_legacy_tool"), None);

    // Regression: malformed trailing line or empty/NUL identity field MUST fail atomically
    // before appending ANY record to witness.log (zero partial imports).
    let atomic_dir = CleanupDir(temp_dir("u8ad-atomic"));
    let atomic_jail = ProfileJail::open(&atomic_dir.0).expect("atomic jail");
    let bad_archive = atomic_jail.resolve_rel("bad_archive.jsonl").expect("bad path");
    fs::write(
        &bad_archive,
        concat!(
            "{\"kind\":\"mail\",\"legacy_id\":\"m-ok\",\"sender\":\"p1\",\"recipient\":\"p2\",\"subject\":\"ok\",\"body\":\"ok\"}\n",
            "{\"kind\":\"session\",\"legacy_session_id\":\"s-bad\",\"legacy_tool\":\"unknown_tool\",\"principal\":\"p1\",\"alias\":\"a\"}\n"
        ),
    )
    .expect("write bad archive");
    assert!(import_archive_read_only(&atomic_jail, &bad_archive).is_err());
    assert!(
        hosted_plane::witness::HostedWitness::verify_and_read_all(&atomic_jail, "witness.log")
            .expect("verify witness")
            .is_empty(),
        "malformed line 2 must not leave line 1 committed in witness.log"
    );

    let nul_archive = atomic_jail.resolve_rel("nul_archive.jsonl").expect("nul path");
    fs::write(
        &nul_archive,
        "{\"kind\":\"mail\",\"legacy_id\":\"m-nul\",\"sender\":\"p1\\u0000x\",\"recipient\":\"p2\",\"subject\":\"s\",\"body\":\"b\"}\n",
    )
    .expect("write nul archive");
    assert!(import_archive_read_only(&atomic_jail, &nul_archive).is_err());
}

#[test]
fn fos_koil_omitting_one_interval_from_two_week_shadow_run_withholds_credit() {
    let full: Vec<ShadowInterval> = (1..=14)
        .map(|day| ShadowInterval {
            day,
            checked_ops: 30,
            agreed_ops: 30,
            divergent_ops: 0,
            legacy_service_mutated: false,
        })
        .collect();
    let ok_rep = evaluate_shadow_window(&full);
    assert!(ok_rep.agreement_credit_granted);
    assert_eq!(ok_rep.verdict, ShadowVerdict::AgreementVerified);
    assert!(ok_rep.missing_intervals.is_empty());

    // Omit day 7 -> MUST report missing interval [7] and withhold agreement credit!
    let missing_7: Vec<ShadowInterval> = full.iter().filter(|iv| iv.day != 7).cloned().collect();
    let gap = evaluate_shadow_window(&missing_7);
    assert!(!gap.agreement_credit_granted);
    assert_eq!(gap.verdict, ShadowVerdict::IncompleteWindow);
    assert_eq!(gap.missing_intervals, vec![7]);
    assert_eq!(gap.observed_days, 13);

    // Divergence on day 10 -> MUST withhold credit!
    let mut div = full.clone();
    div[9].agreed_ops = 29;
    div[9].divergent_ops = 1;
    let div_rep = evaluate_shadow_window(&div);
    assert!(!div_rep.agreement_credit_granted);
    assert_eq!(div_rep.verdict, ShadowVerdict::DivergenceDetected);
    assert_eq!(div_rep.divergent_intervals, vec![10]);

    // Legacy service mutation on day 2 -> MUST withhold credit!
    let mut mutd = full.clone();
    mutd[1].legacy_service_mutated = true;
    let mut_rep = evaluate_shadow_window(&mutd);
    assert!(!mut_rep.agreement_credit_granted);
    assert_eq!(mut_rep.verdict, ShadowVerdict::LegacyServiceMutated);
    assert_eq!(mut_rep.mutated_intervals, vec![2]);

    // Regression: legacy service mutation on a duplicate interval MUST NOT be masked by duplicate handling!
    let mut dup_mut = full;
    dup_mut.push(ShadowInterval {
        day: 3,
        checked_ops: 30,
        agreed_ops: 30,
        divergent_ops: 0,
        legacy_service_mutated: true,
    });
    let dup_mut_rep = evaluate_shadow_window(&dup_mut);
    assert!(!dup_mut_rep.agreement_credit_granted);
    assert_eq!(dup_mut_rep.verdict, ShadowVerdict::LegacyServiceMutated);
    assert_eq!(dup_mut_rep.mutated_intervals, vec![3]);
    assert_eq!(dup_mut_rep.duplicate_intervals, vec![3]);
}

#[test]
fn fos_074o_integrated_two_attempts_and_python_e2e_harness() {
    let d1 = CleanupDir(temp_dir("074o-1"));
    let d2 = CleanupDir(temp_dir("074o-2"));
    let r1 = run_hst04_integrated(&d1.0, "run-h4", 1).expect("attempt 1");
    let r2 = run_hst04_integrated(&d2.0, "run-h4", 2).expect("attempt 2");
    assert_eq!(r1.get("all_passed").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(r2.get("all_passed").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(r1.get("fixture_digest"), r2.get("fixture_digest"));

    let bin = std::env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_hosted-plane").to_string());
    let repo_root = std::env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .ancestors()
                .nth(3)
                .expect("repo root")
                .to_path_buf()
        });
    let script = repo_root.join("scripts/test_hst04_e2e.py");
    let out = Command::new("python3")
        .arg("-B")
        .arg(&script)
        .arg("--bin")
        .arg(bin)
        .output()
        .expect("run scripts/test_hst04_e2e.py");
    assert!(
        out.status.success(),
        "test_hst04_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
