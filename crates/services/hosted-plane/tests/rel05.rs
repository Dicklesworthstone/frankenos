//! `REL.05 G2` integration tests (`fos-v8ia7`: `fos-3yqs`, `fos-bmkt`, `fos-znsu`).
#![forbid(unsafe_code)]

use hosted_plane::doctor::run_rel05_integrated;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_3yqs_fos_bmkt_zero_write_diagnosis_and_missing_prerequisite_detection() {
    let dir = hosted_plane::witness::short_test_dir("rel05");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile");
    let report = run_rel05_integrated(&dir, "unit-rel05", 1).expect("rel05 integrated");
    assert_eq!(report.get("fos_3yqs").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("fos_bmkt").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        report.get("healthy_writes").and_then(|v| v.as_i64()),
        Some(0)
    );
    assert_eq!(
        report.get("damaged_writes").and_then(|v| v.as_i64()),
        Some(0)
    );
    assert_eq!(
        report.get("all_passed").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Regression: directory symlink loop inside profile MUST NOT recurse infinitely or escape,
    // invalid UTF-8 in witness.log MUST fail closed, and misplaced Depot fan-out objects MUST fail!
    use hosted_plane::doctor::{CheckStatus, diagnose_profile_readonly};
    let loop_dir = dir.join("healthy");
    std::os::unix::fs::symlink(".", loop_dir.join("symlink_loop")).expect("create loop symlink");
    let rep_loop = diagnose_profile_readonly(&loop_dir, false).expect("symlink-safe diagnose");
    assert_eq!(rep_loop.overall_status, CheckStatus::Passed);
    assert_eq!(rep_loop.observed_writes, 0);
    assert!(rep_loop.tree_unchanged);

    // Misplaced fan-out object under wrong 2-char bucket MUST be flagged corrupt!
    let body = b"fan-out-mismatch-payload";
    let digest = depotd::blake3_hex(body);
    let hex = digest.strip_prefix("blake3:").unwrap_or(&digest);
    let bad_bucket = if hex.starts_with("zz") { "aa" } else { "zz" };
    let bad_dir = loop_dir.join(format!("depot/domains/test/objects/{bad_bucket}"));
    fs::create_dir_all(&bad_dir).expect("create bad fan dir");
    fs::write(bad_dir.join(hex), body).expect("write misplaced object");
    let rep_fan = diagnose_profile_readonly(&loop_dir, false).expect("diagnose misplaced fan-out");
    assert_eq!(rep_fan.overall_status, CheckStatus::Failed);
    assert!(
        rep_fan
            .findings
            .iter()
            .any(|f| { f.check_id == "depot_object_integrity" && f.status == CheckStatus::Failed })
    );

    // Invalid UTF-8 bytes in witness.log MUST fail witness_chain_integrity cleanly!
    let utf8_dir = dir.join("bad_utf8");
    fs::create_dir_all(&utf8_dir).expect("create bad_utf8 dir");
    fs::write(utf8_dir.join("witness.log"), [0xff, 0xfe, b'\n']).expect("write bad utf8");
    let rep_utf8 = diagnose_profile_readonly(&utf8_dir, false).expect("diagnose bad utf8");
    assert_eq!(rep_utf8.overall_status, CheckStatus::Failed);
    assert!(rep_utf8.findings.iter().any(|f| {
        f.check_id == "witness_chain_integrity" && f.detail.contains("invalid UTF-8")
    }));

    // Unterminated trailing witness record (no final '\n') and injected blank lines MUST fail
    // witness_chain_integrity in lockstep with HostedWitness::verify_and_read_all()!
    let healthy_witness =
        fs::read_to_string(loop_dir.join("witness.log")).expect("read healthy witness");
    let unterminated_dir = dir.join("unterminated_witness");
    fs::create_dir_all(&unterminated_dir).expect("create unterminated_witness dir");
    fs::write(
        unterminated_dir.join("witness.log"),
        healthy_witness.trim_end_matches('\n'),
    )
    .expect("write unterminated witness");
    let rep_unterm =
        diagnose_profile_readonly(&unterminated_dir, false).expect("diagnose unterminated");
    assert_eq!(rep_unterm.overall_status, CheckStatus::Failed);
    assert!(rep_unterm.findings.iter().any(|f| {
        f.check_id == "witness_chain_integrity"
            && f.status == CheckStatus::Failed
            && f.detail.contains("unterminated")
    }));

    let blank_dir = dir.join("blank_line_witness");
    fs::create_dir_all(&blank_dir).expect("create blank_line_witness dir");
    fs::write(
        blank_dir.join("witness.log"),
        format!("\n{healthy_witness}"),
    )
    .expect("write blank-line witness");
    let rep_blank = diagnose_profile_readonly(&blank_dir, false).expect("diagnose blank line");
    assert_eq!(rep_blank.overall_status, CheckStatus::Failed);
    assert!(rep_blank.findings.iter().any(|f| {
        f.check_id == "witness_chain_integrity"
            && f.status == CheckStatus::Failed
            && f.detail.contains("blank line")
    }));

    // Non-2-char fan-out bucket (e.g. 1-char prefix) MUST be flagged corrupt!
    let short_fan_dir = dir.join("short_fan");
    fs::create_dir_all(&short_fan_dir).expect("create short_fan dir");
    fs::write(short_fan_dir.join("witness.log"), &healthy_witness).expect("copy witness");
    let short_bucket = &hex[..1];
    let short_obj_dir = short_fan_dir.join(format!("depot/domains/test/objects/{short_bucket}"));
    fs::create_dir_all(&short_obj_dir).expect("create 1-char fan dir");
    fs::write(short_obj_dir.join(hex), body).expect("write short-fan object");
    let rep_short_fan =
        diagnose_profile_readonly(&short_fan_dir, false).expect("diagnose short fan");
    assert!(
        rep_short_fan
            .findings
            .iter()
            .any(|f| { f.check_id == "depot_object_integrity" && f.status == CheckStatus::Failed })
    );

    // Regression: a symlink planted inside depot/objects MUST fail depot_object_integrity
    // (never silently skipped!) while performing zero writes and leaving the tree unchanged.
    let sym_depot_dir = dir.join("sym_depot");
    fs::create_dir_all(sym_depot_dir.join("depot/objects")).expect("create sym depot dir");
    fs::write(sym_depot_dir.join("witness.log"), &healthy_witness).expect("copy witness");
    std::os::unix::fs::symlink(
        "/etc/hosts",
        sym_depot_dir.join("depot/objects/blake3:deadbeef"),
    )
    .expect("plant depot symlink");
    let rep_sym_depot =
        diagnose_profile_readonly(&sym_depot_dir, false).expect("diagnose sym depot");
    assert_eq!(rep_sym_depot.observed_writes, 0);
    assert!(rep_sym_depot.tree_unchanged);
    assert!(
        rep_sym_depot
            .findings
            .iter()
            .any(|f| { f.check_id == "depot_object_integrity" && f.status == CheckStatus::Failed })
    );

    // Batch N32:
    // (a) Symlink `witness.log` and symlink `atlas.view` MUST report explicit symlink refusal
    //     (not "missing"), non-canonical / CRLF witness lines MUST fail `witness_chain_integrity`,
    //     and tampered `atlas.view` payload fields with matching top-level cut/head/seq MUST fail
    //     `atlas_witness_agreement`!
    let sym_w_dir = dir.join("sym_witness");
    fs::create_dir_all(&sym_w_dir).expect("create sym_witness dir");
    std::os::unix::fs::symlink("/etc/hosts", sym_w_dir.join("witness.log")).expect("sym witness");
    let rep_sym_w = diagnose_profile_readonly(&sym_w_dir, false).expect("diag sym witness");
    assert!(rep_sym_w.findings.iter().any(|f| {
        f.check_id == "witness_chain_integrity"
            && f.status == CheckStatus::Failed
            && f.detail.contains("symlink")
    }));

    let cr_w_dir = dir.join("crlf_witness");
    fs::create_dir_all(&cr_w_dir).expect("create crlf_witness dir");
    let crlf_witness = healthy_witness.replace('\n', "\r\n");
    fs::write(cr_w_dir.join("witness.log"), crlf_witness.as_bytes()).expect("write crlf witness");
    let rep_crlf = diagnose_profile_readonly(&cr_w_dir, false).expect("diag crlf witness");
    assert!(
        rep_crlf.findings.iter().any(|f| {
            f.check_id == "witness_chain_integrity" && f.status == CheckStatus::Failed
        })
    );

    let view_tamper_dir = dir.join("view_tamper");
    fs::create_dir_all(&view_tamper_dir).expect("create view_tamper dir");
    fs::write(view_tamper_dir.join("witness.log"), &healthy_witness).expect("copy witness");
    let jail_vt = hosted_plane::witness::ProfileJail::open(&view_tamper_dir).expect("jail vt");
    let atlas_vt = hosted_plane::atlas::HostedAtlas::rebuild_from_witness(
        &jail_vt,
        "witness.log",
        "atlas.view",
    )
    .expect("rebuild atlas.view");
    let mut view_doc = atlas_vt.to_query_json();
    if let hosted_plane::json::JsonValue::Object(ref mut m) = view_doc {
        m.insert(
            "sessions".into(),
            hosted_plane::json::JsonValue::Array(vec![hosted_plane::json::JsonValue::str_val(
                "forged-session",
            )]),
        );
    }
    fs::write(
        view_tamper_dir.join("atlas.view"),
        format!("{}\n", view_doc.to_canonical_string()),
    )
    .expect("write tampered atlas.view");
    let rep_vt = diagnose_profile_readonly(&view_tamper_dir, false).expect("diag view tamper");
    assert!(
        rep_vt.findings.iter().any(|f| {
            f.check_id == "atlas_witness_agreement" && f.status == CheckStatus::Failed
        })
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_znsu_python_e2e_harness_passes() {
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
        .arg(repo_root.join("scripts/test_rel05_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_rel05_e2e.py");
    assert!(
        out.status.success(),
        "test_rel05_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Catches `handle_plane_doctor` counting a service as ready from cached `state == "ready"`
/// after its OS process has already died, and verifies `plane.doctor` stays strictly read-only
/// (zero writes, service socket left untouched on disk).
#[test]
fn fos_rel05_plane_doctor_verifies_live_and_dead_service_processes() {
    use hosted_plane::bus::FosUnixClient;
    use hosted_plane::json::{JsonValue, parse_json};
    use hosted_plane::workflow::workspace_init;
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    struct Guard {
        dir: PathBuf,
        child: Option<std::process::Child>,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    let bin =
        env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_hosted-plane").to_string());
    let base = PathBuf::from(format!("/tmp/fos-r05-svc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let mut guard = Guard {
        dir: base.clone(),
        child: None,
    };
    let profile = base.join("p");
    let ws = base.join("w");
    fs::create_dir_all(&ws).expect("create workspace");
    fs::write(ws.join("hello.txt"), b"hello\n").expect("seed workspace");
    workspace_init(&profile, &ws, 200, 40, 40).expect("workspace_init");

    let mut srv = Command::new(&bin)
        .args(["workspace-serve", "--timeout-secs", "30", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&ws)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn workspace-serve");
    let stdout = srv.stdout.take().expect("stdout");
    guard.child = Some(srv);
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read ready line");
    let ready = parse_json(line.trim()).expect("parse ready json");
    let nerve_sock = ready
        .get("nerve_sock")
        .and_then(JsonValue::as_str)
        .expect("nerve_sock");
    let mut cli = FosUnixClient::new(PathBuf::from(nerve_sock));

    // 1. Healthy plane with 0 services -> passed, 0/0 ready, honest detail on what was not checked.
    let doc0 = cli
        .call("op", true, "doc-0", "plane.doctor", JsonValue::obj(vec![]))
        .expect("doctor 0");
    let d0 = doc0.get("data").expect("doc0 data");
    assert_eq!(
        d0.get("overall_status").and_then(JsonValue::as_str),
        Some("passed")
    );
    assert_eq!(
        d0.get("services_total").and_then(JsonValue::as_i64),
        Some(0)
    );
    assert_eq!(
        d0.get("services_ready").and_then(JsonValue::as_i64),
        Some(0)
    );
    assert_eq!(
        d0.get("observed_writes").and_then(JsonValue::as_i64),
        Some(0)
    );
    assert_eq!(
        d0.get("tree_unchanged").and_then(JsonValue::as_bool),
        Some(true)
    );

    // 2. Start a real supervised service worker -> live `plane.doctor` verifies 1/1 ready.
    let start = cli
        .call(
            "op",
            true,
            "svc-start-1",
            "service.start",
            JsonValue::obj(vec![("name", JsonValue::str_val("alpha"))]),
        )
        .expect("service.start");
    assert_eq!(
        start.get("ok").and_then(JsonValue::as_bool),
        Some(true),
        "{start:?}"
    );
    let sdata = start.get("data").expect("service data");
    let worker_pid = sdata.get("pid").and_then(JsonValue::as_i64).expect("pid");
    let region_id = sdata
        .get("region_id")
        .and_then(JsonValue::as_i64)
        .expect("region_id");
    let svc_sock = profile.join(format!("s{region_id}.sock"));
    assert!(svc_sock.exists(), "service socket exists while worker runs");

    let doc_alive = cli
        .call(
            "op",
            true,
            "doc-alive",
            "plane.doctor",
            JsonValue::obj(vec![]),
        )
        .expect("doctor alive");
    let da = doc_alive.get("data").expect("doc_alive data");
    assert_eq!(
        da.get("overall_status").and_then(JsonValue::as_str),
        Some("passed")
    );
    assert_eq!(
        da.get("services_total").and_then(JsonValue::as_i64),
        Some(1)
    );
    assert_eq!(
        da.get("services_ready").and_then(JsonValue::as_i64),
        Some(1)
    );
    assert_eq!(
        da.get("observed_writes").and_then(JsonValue::as_i64),
        Some(0)
    );
    assert_eq!(
        da.get("tree_unchanged").and_then(JsonValue::as_bool),
        Some(true)
    );

    // 3. Kill the worker OS process externally without notifying the plane.
    let kill_status = Command::new("kill")
        .args(["-9", &worker_pid.to_string()])
        .status()
        .expect("kill -9 worker");
    assert!(kill_status.success(), "kill -9 worker succeeded");
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let ps = Command::new("ps")
            .args(["-o", "stat=", "-p", &worker_pid.to_string()])
            .output()
            .expect("ps worker");
        let stat = String::from_utf8_lossy(&ps.stdout);
        let trimmed = stat.trim();
        if trimmed.is_empty() || trimmed.starts_with('Z') {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "worker pid {worker_pid} did not terminate after SIGKILL (stat={trimmed})"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // 4. `plane.doctor` MUST detect the exited process (services_ready == 0, failed finding)
    //    AND stay strictly read-only (zero writes, tree unchanged, service socket NOT unlinked).
    let doc_dead = cli
        .call(
            "op",
            true,
            "doc-dead",
            "plane.doctor",
            JsonValue::obj(vec![]),
        )
        .expect("doctor dead");
    let dd = doc_dead.get("data").expect("doc_dead data");
    assert_eq!(
        dd.get("services_total").and_then(JsonValue::as_i64),
        Some(1)
    );
    assert_eq!(
        dd.get("services_ready").and_then(JsonValue::as_i64),
        Some(0),
        "plane.doctor must not count an exited worker as ready"
    );
    assert_eq!(
        dd.get("overall_status").and_then(JsonValue::as_str),
        Some("failed")
    );
    assert_eq!(
        dd.get("observed_writes").and_then(JsonValue::as_i64),
        Some(0)
    );
    assert_eq!(
        dd.get("tree_unchanged").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert!(
        svc_sock.exists(),
        "read-only plane.doctor must not unlink the dead service socket on disk"
    );
    let findings = match dd.get("findings") {
        Some(JsonValue::Array(items)) => items,
        other => panic!("expected findings array, got {other:?}"),
    };
    let liveness = findings
        .iter()
        .find(|f| f.get("check_id").and_then(JsonValue::as_str) == Some("service_process_liveness"))
        .expect("service_process_liveness finding");
    assert_eq!(
        liveness.get("status").and_then(JsonValue::as_str),
        Some("failed")
    );
    assert!(
        liveness
            .get("detail")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| s.contains("alpha")),
        "finding must name the exited service"
    );

    // 5. Read-only `try_wait()` in `plane.doctor` must not lose the exit status for
    //    subsequent supervision: `service.list` still reaps `alpha` into `crashed`.
    let listed = cli
        .call(
            "op",
            true,
            "svc-list-1",
            "service.list",
            JsonValue::obj(vec![]),
        )
        .expect("service.list");
    let svcs = match listed.get("data").and_then(|d| d.get("services")) {
        Some(JsonValue::Array(items)) => items,
        other => panic!("expected services array, got {other:?}"),
    };
    let alpha = svcs
        .iter()
        .find(|s| s.get("name").and_then(JsonValue::as_str) == Some("alpha"))
        .expect("alpha entry");
    assert_eq!(
        alpha.get("state").and_then(JsonValue::as_str),
        Some("crashed")
    );

    drop(reader);
    drop(guard);
}

/// Catches `ReadOnlyObserver::list_dir_*` swallowing `safe_join` symlink refusal errors
/// and letting `depot_object_integrity` report `Passed` when `depot/objects` is a symlink.
#[test]
fn fos_rel05_symlinked_depot_objects_dir_must_not_pass() {
    use hosted_plane::atlas::HostedAtlas;
    use hosted_plane::doctor::{CheckStatus, diagnose_profile_readonly};
    use hosted_plane::json::JsonValue;
    use hosted_plane::witness::{HostedWitness, ProfileJail, WitnessKind};
    use std::os::unix::fs::symlink;

    let root = PathBuf::from(format!("/tmp/fos-r05-sym-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let profile = root.join("profile");
    let outside = root.join("outside");
    fs::create_dir_all(&outside).expect("outside");
    fs::write(outside.join("0000dead"), b"CORRUPT").expect("corrupt");

    let jail = ProfileJail::open(&profile).expect("jail");
    let mut w = HostedWitness::open(&jail, "witness.log").expect("witness");
    let rec = w
        .append(
            "op-1",
            "system/init",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![("method", JsonValue::str_val("profile.init"))]),
        )
        .expect("append");
    let records = HostedWitness::verify_and_read_all(&jail, "witness.log").expect("read");
    let atlas = HostedAtlas::rebuild_from_records(&records).expect("atlas");
    fs::create_dir_all(profile.join("atlas")).expect("atlas dir");
    fs::write(
        profile.join("atlas/projection.json"),
        JsonValue::obj(vec![
            ("witness_head", JsonValue::str_val(&rec.record_hash)),
            ("record_count", JsonValue::Int(records.len() as i64)),
            ("applied_seq", JsonValue::Int(atlas.applied_seq as i64)),
            ("cut_digest", JsonValue::str_val(atlas.cut_digest())),
        ])
        .to_canonical_string(),
    )
    .expect("write projection");

    fs::create_dir_all(profile.join("depot")).expect("depot dir");
    symlink(&outside, profile.join("depot/objects")).expect("symlink depot/objects");

    let rep = diagnose_profile_readonly(&profile, false).expect("diagnose");
    let depot = rep
        .findings
        .iter()
        .find(|f| f.check_id == "depot_object_integrity")
        .expect("depot finding");
    assert_eq!(
        depot.status,
        CheckStatus::Failed,
        "symlinked depot/objects must fail: {depot:?}"
    );
    assert_eq!(rep.overall_status, CheckStatus::Failed);

    // Symlinked `depot/domains`, `depot/domains/hosted_mvp/objects`, and `depot` must also fail.
    fs::remove_file(profile.join("depot/objects")).expect("rm objects symlink");
    symlink(&outside, profile.join("depot/domains")).expect("symlink depot/domains");
    let rep_dom = diagnose_profile_readonly(&profile, false).expect("diagnose domains symlink");
    assert_eq!(rep_dom.overall_status, CheckStatus::Failed);
    assert!(
        rep_dom
            .findings
            .iter()
            .any(|f| { f.check_id == "depot_object_integrity" && f.status == CheckStatus::Failed })
    );

    fs::remove_file(profile.join("depot/domains")).expect("rm domains symlink");
    fs::create_dir_all(profile.join("depot/domains/hosted_mvp")).expect("domain dir");
    symlink(&outside, profile.join("depot/domains/hosted_mvp/objects"))
        .expect("symlink domain objects");
    let rep_dom_obj =
        diagnose_profile_readonly(&profile, false).expect("diagnose domain objects symlink");
    assert_eq!(rep_dom_obj.overall_status, CheckStatus::Failed);
    assert!(
        rep_dom_obj
            .findings
            .iter()
            .any(|f| { f.check_id == "depot_object_integrity" && f.status == CheckStatus::Failed })
    );

    fs::remove_dir_all(profile.join("depot")).expect("rm depot dir");
    symlink(&outside, profile.join("depot")).expect("symlink depot");
    let rep_depot = diagnose_profile_readonly(&profile, false).expect("diagnose depot symlink");
    assert_eq!(rep_depot.overall_status, CheckStatus::Failed);
    assert!(
        rep_depot
            .findings
            .iter()
            .any(|f| { f.check_id == "depot_object_integrity" && f.status == CheckStatus::Failed })
    );
    let _ = fs::remove_dir_all(&root);
}

/// Catches `handle_plane_doctor` skipping `svc.state == "crashed"` (`if svc.state != "ready" { continue; }`)
/// so a killed service disappears from `plane.doctor` after `service.list` or `crash.list` reaps it.
/// Verifies both orders (doctor first vs `service.list` first) report the same failed finding
/// naming the service and its crash record ID once reaped, while a stopped service stays `"passed"`.
#[test]
fn fos_rel05_plane_doctor_reports_crashed_service_regardless_of_reap_order() {
    use hosted_plane::bus::FosUnixClient;
    use hosted_plane::json::{JsonValue, parse_json};
    use hosted_plane::workflow::workspace_init;
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    struct Guard {
        dir: PathBuf,
        child: Option<std::process::Child>,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    let bin =
        env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_hosted-plane").to_string());

    let run_order = |tag: &str, doctor_first: bool| -> JsonValue {
        let base = PathBuf::from(format!("/tmp/fos-r05-crash-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let mut guard = Guard {
            dir: base.clone(),
            child: None,
        };
        let profile = base.join("p");
        let ws = base.join("w");
        fs::create_dir_all(&ws).expect("create workspace");
        fs::write(ws.join("hello.txt"), b"hello\n").expect("seed workspace");
        workspace_init(&profile, &ws, 200, 40, 40).expect("workspace_init");

        let mut srv = Command::new(&bin)
            .args(["workspace-serve", "--timeout-secs", "30", "--profile"])
            .arg(&profile)
            .arg("--workspace")
            .arg(&ws)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn workspace-serve");
        let stdout = srv.stdout.take().expect("stdout");
        guard.child = Some(srv);
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read ready line");
        let ready = parse_json(line.trim()).expect("parse ready json");
        let nerve_sock = ready
            .get("nerve_sock")
            .and_then(JsonValue::as_str)
            .expect("nerve_sock");
        let mut cli = FosUnixClient::new(PathBuf::from(nerve_sock));

        let liveness_of = |doc: &JsonValue| -> JsonValue {
            let findings = doc
                .get("data")
                .and_then(|d| d.get("findings"))
                .and_then(JsonValue::as_array)
                .expect("findings array");
            findings
                .iter()
                .find(|f| {
                    f.get("check_id").and_then(JsonValue::as_str)
                        == Some("service_process_liveness")
                })
                .expect("service_process_liveness finding")
                .clone()
        };

        // Stopped service control: explicitly stopping a service must stay "passed".
        let st_stop = cli
            .call(
                "op",
                true,
                "start-stopped",
                "service.start",
                JsonValue::obj(vec![("name", JsonValue::str_val("helper"))]),
            )
            .expect("start helper");
        assert_eq!(st_stop.get("ok").and_then(JsonValue::as_bool), Some(true));
        let stopped = cli
            .call(
                "op",
                true,
                "stop-helper",
                "service.stop",
                JsonValue::obj(vec![("name", JsonValue::str_val("helper"))]),
            )
            .expect("stop helper");
        assert_eq!(stopped.get("ok").and_then(JsonValue::as_bool), Some(true));
        let doc_stopped = cli
            .call(
                "op",
                true,
                "doc-stopped",
                "plane.doctor",
                JsonValue::obj(vec![]),
            )
            .expect("doctor stopped");
        let ds = doc_stopped.get("data").expect("doc_stopped data");
        assert_eq!(
            ds.get("overall_status").and_then(JsonValue::as_str),
            Some("passed"),
            "explicitly stopped service must stay passed: {ds:?}"
        );
        let stopped_liv = liveness_of(&doc_stopped);
        assert_eq!(
            stopped_liv.get("status").and_then(JsonValue::as_str),
            Some("did-not-run")
        );
        assert_eq!(
            stopped_liv.get("severity").and_then(JsonValue::as_str),
            Some("info")
        );

        // Start `example` and kill its OS process from outside.
        let started = cli
            .call(
                "op",
                true,
                "start-example",
                "service.start",
                JsonValue::obj(vec![("name", JsonValue::str_val("example"))]),
            )
            .expect("start example");
        assert_eq!(started.get("ok").and_then(JsonValue::as_bool), Some(true));
        let pid = started
            .get("data")
            .and_then(|d| d.get("pid"))
            .and_then(JsonValue::as_i64)
            .expect("example pid");
        let kill_status = Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .expect("kill -9 example");
        assert!(kill_status.success());
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let ps = Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .expect("ps example");
            let stat = String::from_utf8_lossy(&ps.stdout);
            let trimmed = stat.trim();
            if trimmed.is_empty() || trimmed.starts_with('Z') {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "example pid {pid} did not terminate after SIGKILL (stat={trimmed})"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        if doctor_first {
            let doc_pre = cli
                .call(
                    "op",
                    true,
                    "doc-pre",
                    "plane.doctor",
                    JsonValue::obj(vec![]),
                )
                .expect("doctor pre-reap");
            let dp = doc_pre.get("data").expect("doc_pre data");
            assert_eq!(
                dp.get("overall_status").and_then(JsonValue::as_str),
                Some("failed")
            );
            assert_eq!(
                dp.get("services_ready").and_then(JsonValue::as_i64),
                Some(0)
            );
            assert_eq!(
                dp.get("observed_writes").and_then(JsonValue::as_i64),
                Some(0)
            );
            assert_eq!(
                dp.get("tree_unchanged").and_then(JsonValue::as_bool),
                Some(true)
            );
            let liv_pre = liveness_of(&doc_pre);
            assert_eq!(
                liv_pre.get("status").and_then(JsonValue::as_str),
                Some("failed")
            );
            assert!(
                liv_pre
                    .get("detail")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|s| s.contains("example")),
                "pre-reap finding must name example: {liv_pre:?}"
            );
        }

        // Reap via `service.list` -> state becomes `crashed` and crash record is stored.
        let listed = cli
            .call(
                "op",
                true,
                "svc-list",
                "service.list",
                JsonValue::obj(vec![]),
            )
            .expect("service.list");
        let svcs = listed
            .get("data")
            .and_then(|d| d.get("services"))
            .and_then(JsonValue::as_array)
            .expect("services array");
        let ex = svcs
            .iter()
            .find(|s| s.get("name").and_then(JsonValue::as_str) == Some("example"))
            .expect("example in service.list");
        assert_eq!(ex.get("state").and_then(JsonValue::as_str), Some("crashed"));

        let crashes = cli
            .call(
                "op",
                true,
                "crash-list",
                "crash.list",
                JsonValue::obj(vec![]),
            )
            .expect("crash.list");
        let crash_id = crashes
            .get("data")
            .and_then(|d| d.get("crashes"))
            .and_then(JsonValue::as_array)
            .expect("crashes array")
            .iter()
            .find(|c| c.get("component").and_then(JsonValue::as_str) == Some("service.example"))
            .and_then(|c| c.get("crash_id"))
            .and_then(JsonValue::as_str)
            .expect("crash_id for service.example")
            .to_string();

        let doc_post = cli
            .call(
                "op",
                true,
                "doc-post",
                "plane.doctor",
                JsonValue::obj(vec![]),
            )
            .expect("doctor post-reap");
        let dp = doc_post.get("data").expect("doc_post data");
        assert_eq!(
            dp.get("overall_status").and_then(JsonValue::as_str),
            Some("failed"),
            "{tag}: crashed service must fail plane.doctor even after service.list reaped it: {dp:?}"
        );
        assert_eq!(
            dp.get("services_ready").and_then(JsonValue::as_i64),
            Some(0)
        );
        assert_eq!(
            dp.get("services_total").and_then(JsonValue::as_i64),
            Some(2)
        );
        assert_eq!(
            dp.get("observed_writes").and_then(JsonValue::as_i64),
            Some(0)
        );
        assert_eq!(
            dp.get("tree_unchanged").and_then(JsonValue::as_bool),
            Some(true)
        );
        let liv_post = liveness_of(&doc_post);
        assert_eq!(
            liv_post.get("status").and_then(JsonValue::as_str),
            Some("failed"),
            "{tag}: service_process_liveness must be failed: {liv_post:?}"
        );
        let detail = liv_post
            .get("detail")
            .and_then(JsonValue::as_str)
            .expect("detail string");
        assert!(
            detail.contains("example") && detail.contains(&crash_id),
            "{tag}: finding detail must name crashed service `example` and crash_id `{crash_id}`: {detail}"
        );

        drop(reader);
        drop(guard);
        liv_post
    };

    let order_doctor_first = run_order("docfirst", true);
    let order_list_first = run_order("listfirst", false);
    assert_eq!(
        order_doctor_first, order_list_first,
        "plane.doctor finding for a reaped crash must not depend on who asked first"
    );
}
