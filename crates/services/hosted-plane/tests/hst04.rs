//! `HST.04 G1` (`fos-lfrzt`: `fos-u8ad`, `fos-koil`, `fos-074o`):
//! Read-only real mail archive import with stable deduplicated identities, §23.7
//! compatibility aliases, and 14-day shadow comparison withholding credit on missing intervals.
#![forbid(unsafe_code)]

use hosted_plane::atlas::HostedAtlas;
use hosted_plane::json::{JsonValue, parse_json};
use hosted_plane::migration::{
    ARCHIVE_IMPORTER_PRINCIPAL, HST04_PROTECTED_SECRET, ImportOptions, MAIL_ARCHIVE_KIND,
    import_mail_archive, imported_mail_stable_id, resolve_compat_alias, run_hst04_integrated,
};
use hosted_plane::shadow::{DAYS, Day, Verdict, judge};
use hosted_plane::witness::{HostedWitness, ProfileJail};
use std::fs;
use std::path::{Path, PathBuf};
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

struct RealLetter<'a> {
    slug: &'a str,
    rel_name: &'a str,
    id: i64,
    from: &'a str,
    to: &'a [&'a str],
    subject: &'a str,
    created: &'a str,
    body: &'a str,
}

fn write_real_letter(archive: &Path, letter: &RealLetter<'_>) -> PathBuf {
    let dir = archive
        .join("projects")
        .join(letter.slug)
        .join("messages")
        .join("2026")
        .join("12");
    fs::create_dir_all(&dir).expect("create month dir");
    let to_json = JsonValue::Array(letter.to.iter().map(|s| JsonValue::str_val(*s)).collect());
    let header = JsonValue::obj(vec![
        ("id", JsonValue::Int(letter.id)),
        ("from", JsonValue::str_val(letter.from)),
        ("to", to_json),
        ("cc", JsonValue::Array(Vec::new())),
        ("bcc", JsonValue::Array(Vec::new())),
        ("subject", JsonValue::str_val(letter.subject)),
        ("created", JsonValue::str_val(letter.created)),
        ("thread_id", JsonValue::str_val("t-hst04")),
        ("topic", JsonValue::Null),
        ("project", JsonValue::str_val(format!("/srv/{}", letter.slug))),
        ("project_slug", JsonValue::str_val(letter.slug)),
        ("importance", JsonValue::str_val("normal")),
        ("ack_required", JsonValue::Bool(true)),
        ("attachments", JsonValue::Array(Vec::new())),
    ]);
    let raw = format!(
        "---json\n{}\n---\n{}",
        header.to_canonical_string(),
        letter.body
    );
    let path = dir.join(letter.rel_name);
    fs::write(&path, raw.as_bytes()).expect("write letter");
    path
}

#[test]
fn fos_u8ad_replay_readonly_archive_twice_preserves_bytes_and_avoids_duplicates() {
    let dir = CleanupDir(temp_dir("u8ad"));
    let archive = dir.0.join("archive");
    let profile = dir.0.join("plane");
    let body = format!("body with {HST04_PROTECTED_SECRET}\n");
    let letter = write_real_letter(
        &archive,
        &RealLetter {
            slug: "demo",
            rel_name: "2026-12-22T04-16-18Z__hi__1.md",
            id: 1,
            from: "p1",
            to: &["p2", "p3"],
            subject: "hi",
            created: "2026-12-22T04:16:18.268327Z",
            body: &body,
        },
    );
    let raw_before = fs::read(&letter).expect("read before");

    // CLI `--dry-run` returns the exact same report and writes nothing.
    let bin = std::env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_hosted-plane").to_string());
    let dry_out = Command::new(&bin)
        .args([
            "import-archive",
            "--profile",
            profile.to_str().unwrap(),
            "--archive",
            archive.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .expect("run import-archive --dry-run");
    assert!(
        dry_out.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    assert!(
        !profile.exists(),
        "--dry-run must not create profile directory or empty log"
    );
    let dry_report = parse_json(String::from_utf8_lossy(&dry_out.stdout).trim()).expect("dry json");

    // Real CLI run imports the archive.
    let pass1_out = Command::new(&bin)
        .args([
            "import-archive",
            "--profile",
            profile.to_str().unwrap(),
            "--archive",
            archive.to_str().unwrap(),
        ])
        .output()
        .expect("run import-archive pass 1");
    assert!(
        pass1_out.status.success(),
        "pass 1 failed: {}",
        String::from_utf8_lossy(&pass1_out.stderr)
    );
    let first = parse_json(String::from_utf8_lossy(&pass1_out.stdout).trim()).expect("pass1 json");
    assert_eq!(dry_report, first);
    assert_eq!(first.get("files_seen").and_then(JsonValue::as_u64), Some(1));
    assert_eq!(first.get("letters").and_then(JsonValue::as_u64), Some(1));
    assert_eq!(first.get("recipients").and_then(JsonValue::as_u64), Some(2));
    assert_eq!(first.get("new").and_then(JsonValue::as_u64), Some(2));
    assert_eq!(first.get("already_there").and_then(JsonValue::as_u64), Some(0));

    let jail = ProfileJail::open(&profile).expect("existing profile");
    let log_bytes_1 = fs::read(jail.resolve_rel("witness.log").unwrap()).expect("read log 1");
    let atlas_1 = HostedAtlas::rebuild_from_records(
        &HostedWitness::verify_and_read_all(&jail, "witness.log").expect("verify 1"),
    )
    .expect("atlas 1");
    let id_p2 = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "demo", 1, "p2");
    let id_p3 = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "demo", 1, "p3");
    assert_ne!(id_p2, id_p3);
    assert_eq!(atlas_1.mail[&id_p2].sender, ARCHIVE_IMPORTER_PRINCIPAL);
    assert_eq!(atlas_1.mail[&id_p2].event_seq, None);
    assert_eq!(
        atlas_1.mail[&id_p2].imported.as_ref().unwrap().claimed_sender,
        "p1"
    );

    // Replay the exact same read-only archive a second time -> ZERO duplicates and byte-identical log!
    let second = import_mail_archive(&profile, &archive, &ImportOptions::default()).expect("pass 2");
    assert_eq!(second.get("new").and_then(JsonValue::as_u64), Some(0));
    assert_eq!(second.get("already_there").and_then(JsonValue::as_u64), Some(2));
    let log_bytes_2 = fs::read(jail.resolve_rel("witness.log").unwrap()).expect("read log 2");
    assert_eq!(log_bytes_1, log_bytes_2, "second run must not touch witness.log");
    let atlas_2 = HostedAtlas::rebuild_from_records(
        &HostedWitness::verify_and_read_all(&jail, "witness.log").expect("verify 2"),
    )
    .expect("atlas 2");
    assert_eq!(atlas_2.cut_digest(), atlas_1.cut_digest());
    assert_eq!(atlas_2.applied_seq, atlas_1.applied_seq);

    // Source bytes on disk untouched bit-for-bit, and protected secret never entered log or report.
    assert_eq!(fs::read(&letter).expect("read after"), raw_before);
    assert!(!String::from_utf8_lossy(&log_bytes_1).contains(HST04_PROTECTED_SECRET));
    assert!(!first.to_canonical_string().contains(HST04_PROTECTED_SECRET));

    // §23.7 compatibility aliases resolve cleanly.
    assert_eq!(resolve_compat_alias("macro_start_session"), Some("session.start"));
    assert_eq!(resolve_compat_alias("send_message"), Some("mail.send"));
    assert_eq!(resolve_compat_alias("file_reservation_paths"), Some("lease.acquire"));
    assert_eq!(resolve_compat_alias("force_release_file_reservation"), Some("lease.revoke"));
    assert_eq!(resolve_compat_alias("acquire_build_slot"), Some("slot.acquire"));
    assert_eq!(resolve_compat_alias("unknown_legacy_tool"), None);

    // Regression: malformed archive file or NUL identity field fails atomically
    // before appending ANY record to witness.log (zero partial imports).
    let atomic_dir = CleanupDir(temp_dir("u8ad-atomic"));
    let bad_archive = atomic_dir.0.join("bad-archive");
    let atomic_profile = atomic_dir.0.join("plane");
    write_real_letter(
        &bad_archive,
        &RealLetter {
            slug: "demo",
            rel_name: "2026-12-22T04-16-18Z__ok__1.md",
            id: 1,
            from: "p1",
            to: &["p2"],
            subject: "ok",
            created: "2026-12-22T04:16:18.000000Z",
            body: "ok\n",
        },
    );
    let bad_path = bad_archive.join("projects/demo/messages/2026/12/2026-12-22T04-17-00Z__bad__2.md");
    fs::write(
        &bad_path,
        "---json\n{\"from\":\"p1\",\"to\":[\"p2\"]}\n---\nmissing required fields\n",
    )
    .expect("write bad letter");
    assert!(import_mail_archive(&atomic_profile, &bad_archive, &ImportOptions::default()).is_err());
    assert!(
        !atomic_profile.exists(),
        "malformed file 2 must not leave file 1 committed in witness.log"
    );

    let nul_dir = CleanupDir(temp_dir("u8ad-nul"));
    let nul_archive = nul_dir.0.join("nul-archive");
    let nul_profile = nul_dir.0.join("plane");
    let nul_path = nul_archive.join("projects/demo/messages/2026/12/2026-12-22T04-17-00Z__nul__3.md");
    fs::create_dir_all(nul_path.parent().unwrap()).expect("mkdir");
    fs::write(
        &nul_path,
        "---json\n{\"id\":3,\"from\":\"p1\\u0000x\",\"to\":[\"p2\"],\"cc\":[],\"bcc\":[],\"subject\":\"s\",\"created\":\"2026-12-22T04:17:00.000000Z\",\"thread_id\":null,\"topic\":null,\"project\":\"/srv/demo\",\"project_slug\":\"demo\",\"importance\":\"normal\",\"ack_required\":false,\"attachments\":[]}\n---\nb\n",
    )
    .expect("write nul letter");
    assert!(import_mail_archive(&nul_profile, &nul_archive, &ImportOptions::default()).is_err());
    assert!(!nul_profile.exists());
}

#[test]
fn fos_koil_omitting_one_interval_from_two_week_shadow_run_withholds_credit() {
    let day = |compared| Day {
        compared,
        ..Day::default()
    };
    let full = [day(300); DAYS];
    let found = judge(&full);
    assert_eq!(found.verdict, Verdict::Agreement);
    assert_eq!((found.operations, found.days_counted), (4200, DAYS));

    // Without day 7, whatever the reason, the two weeks are not over.
    for missing in [
        day(0),
        Day {
            gap_ms: 1,
            ..day(300)
        },
    ] {
        let mut days = full.to_vec();
        days[6] = missing;
        let found = judge(&days);
        assert_eq!(found.verdict, Verdict::NotYet);
        assert_eq!(found.days_left_out, vec![7]);
        assert_eq!((found.operations, found.days_counted), (3900, DAYS - 1));
        // One more day repairs it.
        days.push(day(300));
        assert_eq!(judge(&days).verdict, Verdict::Agreement);
    }

    // A disagreement needs more operations, also on a day that does not count.
    let mut days = full.to_vec();
    days[9].disagreed = 1;
    assert_eq!(judge(&days).verdict, Verdict::NotYet);
    days.extend([day(300); 12]);
    assert_eq!(judge(&days).verdict, Verdict::Agreement);
    let mut days = full.to_vec();
    days.push(Day {
        disagreed: 1,
        gap_ms: 1,
        ..day(1)
    });
    let found = judge(&days);
    assert_eq!((found.verdict, found.disagreed), (Verdict::NotYet, 1));

    // Enough operations in too few days, enough days with too few operations.
    assert_eq!(judge(&[day(100_000); 13]).verdict, Verdict::NotYet);
    assert_eq!(judge(&[day(2); 20]).verdict, Verdict::NotYet);
    assert_eq!(judge(&[day(0); DAYS]).verdict, Verdict::DidNotRun);
    assert_eq!(judge(&[]).verdict, Verdict::DidNotRun);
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
