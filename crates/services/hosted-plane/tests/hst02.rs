//! `HST.02 G1` (`fos-zckc7`: `fos-b327`, `fos-m58s`, `fos-p7br`, `fos-go0s`, `fos-7gco`):
//! Real `Hosted` Unix-domain-socket, isolated Witness/Depot/Atlas rebuild, lost-ack
//! deduplication, post-intent recovery, and seeded negative-control tests.
#![forbid(unsafe_code)]

use hosted_plane::atlas::HostedAtlas;
use hosted_plane::bus::{FosUnixClient, HostedServer, McpUnixClient};
use hosted_plane::json::JsonValue;
use hosted_plane::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind};
use hosted_plane::{PROTECTED_SENTINEL, run_hst02_integrated, run_hst02_negative_control};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

fn temp_profile_dir(tag: &str) -> PathBuf {
    let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
    let pid = std::process::id();
    // Keep path short so Unix-domain socket `sun_path` stays well under 104 bytes on macOS & Linux.
    let dir = PathBuf::from(format!("/tmp/fos-h2-{pid}-{n}-{tag}"));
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
fn fos_b327_isolated_witness_depot_and_empty_atlas_rebuild() {
    let dir = CleanupDir(temp_profile_dir("b327"));
    let jail = ProfileJail::open(&dir.0).expect("open isolated jail");

    // 1. Live host paths and parent escapes fail closed before any open.
    assert!(matches!(
        ProfileJail::open(Path::new("/var/run/frankenos")),
        Err(PlaneError::LivePathForbidden(_))
    ));
    assert!(matches!(
        ProfileJail::open(Path::new("/dev/frankenos-test")),
        Err(PlaneError::LivePathForbidden(_))
    ));
    assert!(matches!(
        ProfileJail::open(Path::new("/boot/frankenos-test")),
        Err(PlaneError::LivePathForbidden(_))
    ));
    // Ancestor symlink pointing to `/etc` MUST fail closed BEFORE `create_dir_all` / `chmod`!
    let etc_link = dir.0.join("etc-ancestor-link");
    std::os::unix::fs::symlink("/etc", &etc_link).expect("create ancestor symlink");
    assert!(matches!(
        ProfileJail::open(&etc_link.join("frankenos-should-never-create")),
        Err(PlaneError::LivePathForbidden(_))
    ));
    let _ = fs::remove_file(&etc_link);
    assert!(matches!(
        jail.resolve_rel("../escape.log"),
        Err(PlaneError::LivePathForbidden(_))
    ));
    assert!(matches!(
        jail.validate_candidate_path(Path::new("/etc/hosts")),
        Err(PlaneError::LivePathForbidden(_))
    ));
    // Regression: a dangling symlink inside the profile root pointing outside MUST be refused!
    let dangling = jail.root().join("dangling-escape");
    std::os::unix::fs::symlink("/etc/frankenos-nonexistent-escape", &dangling)
        .expect("create dangling symlink");
    assert!(matches!(
        jail.validate_candidate_path(&dangling),
        Err(PlaneError::LivePathForbidden(_))
    ));
    let _ = fs::remove_file(&dangling);

    // 2. Populate isolated Witness + real hosted Depot over Unix sockets.
    let server = HostedServer::start(jail.clone()).expect("start hosted server");
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let reg = fos
        .call(
            "agent-alpha",
            true,
            "op-b327-1",
            "session.register",
            JsonValue::obj(vec![("alias", JsonValue::str_val("alpha"))]),
        )
        .expect("register");
    assert_eq!(reg.get("ok").and_then(JsonValue::as_bool), Some(true));

    let dep = fos
        .call(
            "agent-alpha",
            true,
            "op-b327-2",
            "depot.publish",
            JsonValue::obj(vec![
                ("domain", JsonValue::str_val("hosted_test")),
                ("root_name", JsonValue::str_val("root-1")),
                ("content", JsonValue::str_val("sealed-hosted-bytes")),
            ]),
        )
        .expect("depot publish");
    assert_eq!(dep.get("ok").and_then(JsonValue::as_bool), Some(true));

    let live_q = fos
        .call(
            "agent-alpha",
            true,
            "op-b327-q",
            "atlas.query",
            JsonValue::obj(vec![]),
        )
        .expect("atlas query");
    let live_cut = live_q
        .get("data")
        .and_then(|d| d.get("cut_digest"))
        .and_then(JsonValue::as_str)
        .expect("live cut_digest")
        .to_string();
    let live_seq = live_q
        .get("data")
        .and_then(|d| d.get("applied_seq"))
        .and_then(JsonValue::as_u64)
        .expect("live applied_seq");
    assert_eq!(live_seq, 2);

    // 3. Start with an EMPTY Atlas view and populated isolated Witness log -> recover exact cut!
    let clean = server.shutdown().expect("clean shutdown");
    assert!(clean, "Unix sockets must be removed on shutdown");
    HostedAtlas::reset_view_file(&jail, "atlas.view").expect("empty atlas view");
    assert_eq!(
        fs::metadata(jail.resolve_rel("atlas.view").expect("atlas path"))
            .expect("meta")
            .len(),
        0
    );
    let rebuilt = HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view")
        .expect("rebuild from isolated witness");
    assert_eq!(rebuilt.applied_seq, live_seq);
    assert_eq!(rebuilt.cut_digest, live_cut);
    assert_eq!(rebuilt.depot_roots.len(), 1);

    // 4. Negative control: tampering a single byte in witness.log MUST fail closed!
    let wpath = jail.resolve_rel("witness.log").expect("witness path");
    let raw = fs::read_to_string(&wpath).expect("read witness");
    let bad = raw.replacen("root-1", "root-9", 1);
    let mut f = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&wpath)
        .expect("open witness for tamper");
    f.write_all(bad.as_bytes()).expect("write tampered");
    f.sync_all().expect("sync tampered");
    assert!(matches!(
        HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view"),
        Err(PlaneError::ChainTampered(_))
    ));
}

#[test]
fn fos_m58s_mismatched_request_id_rejected_on_both_unix_clients() {
    let dir = CleanupDir(temp_profile_dir("m58s"));
    let jail = ProfileJail::open(&dir.0).expect("jail");
    let server = HostedServer::start(jail).expect("server");
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut mcp = McpUnixClient::new(server.mcp_socket().to_path_buf());

    // Register sibling pending call on fos client; spoof sibling ID on active call!
    fos.pending_mut()
        .register("fos-pending-B", "atlas.query")
        .expect("register B");
    server
        .state()
        .lock()
        .expect("lock")
        .faults_mut()
        .mismatch_next_fos_req_id = Some("fos-pending-B".into());
    let fos_err = fos.call_with_id(
        "fos-pending-A",
        "alpha",
        true,
        "op-1",
        "atlas.query",
        JsonValue::obj(vec![]),
    );
    assert!(matches!(
        fos_err,
        Err(PlaneError::MismatchedRequestId { ref expected, ref observed })
            if expected == "fos-pending-A" && observed == "fos-pending-B"
    ));
    // Crucial: sibling pending call B MUST remain unsatisfied!
    assert!(fos.pending().is_pending("fos-pending-B"));
    assert!(!fos.pending().is_pending("fos-pending-A"));

    // Repeat on MCP Unix-socket client!
    mcp.pending_mut()
        .register("mcp-pending-B", "atlas.query")
        .expect("register mcp B");
    server
        .state()
        .lock()
        .expect("lock")
        .faults_mut()
        .mismatch_next_mcp_req_id = Some("mcp-pending-B".into());
    let mcp_err = mcp.call_tool_with_id(
        "mcp-pending-A",
        "alpha",
        true,
        "op-2",
        "atlas.query",
        JsonValue::obj(vec![]),
    );
    assert!(matches!(
        mcp_err,
        Err(PlaneError::MismatchedRequestId { ref expected, ref observed })
            if expected == "mcp-pending-A" && observed == "mcp-pending-B"
    ));
    assert!(mcp.pending().is_pending("mcp-pending-B"));
    assert!(!mcp.pending().is_pending("mcp-pending-A"));

    assert!(server.shutdown().expect("shutdown"));
}

#[test]
fn fos_p7br_lost_mail_ack_lease_conflict_honest_posture_and_redaction() {
    let dir = CleanupDir(temp_profile_dir("p7br"));
    let jail = ProfileJail::open(&dir.0).expect("jail");
    let server = HostedServer::start(jail).expect("server");
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut mcp = McpUnixClient::new(server.mcp_socket().to_path_buf());

    // Participating tool -> COOPERATIVE_GATE, kernel_fencing = false.
    let reg_a = fos
        .call(
            "agent-alpha",
            true,
            "op-reg-a",
            "session.register",
            JsonValue::obj(vec![("alias", JsonValue::str_val("alpha"))]),
        )
        .expect("reg a");
    assert_eq!(
        reg_a
            .get("meta")
            .and_then(|m| m.get("posture"))
            .and_then(JsonValue::as_str),
        Some("COOPERATIVE_GATE")
    );
    assert_eq!(
        reg_a
            .get("meta")
            .and_then(|m| m.get("kernel_fencing"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );

    // Non-participating tool -> OBSERVE_ONLY, kernel_fencing = false.
    let reg_b = mcp
        .call_tool(
            "agent-beta",
            false,
            "op-reg-b",
            "session.register",
            JsonValue::obj(vec![("alias", JsonValue::str_val("beta"))]),
        )
        .expect("reg b");
    let reg_b_env = reg_b
        .get("result")
        .and_then(|r| r.get("envelope"))
        .expect("env");
    assert_eq!(
        reg_b_env
            .get("meta")
            .and_then(|m| m.get("posture"))
            .and_then(JsonValue::as_str),
        Some("OBSERVE_ONLY")
    );

    // Negative control: claiming KERNEL_ENFORCED posture MUST fail closed!
    let bad_posture = fos
        .call(
            "agent-alpha",
            true,
            "op-bad-posture",
            "session.register",
            JsonValue::obj(vec![(
                "claim_posture",
                JsonValue::str_val("KERNEL_ENFORCED"),
            )]),
        )
        .expect("posture reply");
    assert_eq!(
        bad_posture
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("UNSUPPORTED_POSTURE_CLAIM")
    );

    // Acquire advisory lease for alpha.
    let lease = fos
        .call(
            "agent-alpha",
            true,
            "op-lease-1",
            "lease.acquire",
            JsonValue::obj(vec![("path", JsonValue::str_val("crates/sched/src/lib.rs"))]),
        )
        .expect("lease");
    assert_eq!(lease.get("ok").and_then(JsonValue::as_bool), Some(true));

    // Drop next mail acknowledgement while beta contends for the same lease!
    server
        .state()
        .lock()
        .expect("lock")
        .faults_mut()
        .drop_next_mail_ack = true;
    let dropped = fos.call(
        "agent-alpha",
        true,
        "op-mail-1",
        "mail.send",
        JsonValue::obj(vec![
            ("recipient", JsonValue::str_val("agent-beta")),
            ("idempotency_key", JsonValue::str_val("idem-42")),
            ("subject", JsonValue::str_val("coord")),
            ("body", JsonValue::str_val(PROTECTED_SENTINEL)),
        ]),
    );
    assert!(matches!(dropped, Err(PlaneError::TransportInterrupted(_))));

    // Contend from beta via MCP -> explicit LEASE_CONFLICT!
    let conflict = mcp
        .call_tool(
            "agent-beta",
            false,
            "op-lease-conflict",
            "lease.acquire",
            JsonValue::obj(vec![("path", JsonValue::str_val("crates/sched/src/lib.rs"))]),
        )
        .expect("conflict reply");
    let conflict_env = conflict
        .get("result")
        .and_then(|r| r.get("envelope"))
        .expect("conflict env");
    assert_eq!(
        conflict_env
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("LEASE_CONFLICT")
    );

    // Retry mail with same identity + idempotency key -> ONE delivered message, replayed=true!
    let retry = fos
        .call(
            "agent-alpha",
            true,
            "op-mail-1-retry",
            "mail.send",
            JsonValue::obj(vec![
                ("recipient", JsonValue::str_val("agent-beta")),
                ("idempotency_key", JsonValue::str_val("idem-42")),
                ("subject", JsonValue::str_val("coord")),
                ("body", JsonValue::str_val(PROTECTED_SENTINEL)),
            ]),
        )
        .expect("retry mail");
    assert_eq!(
        retry
            .get("data")
            .and_then(|d| d.get("delivered_count"))
            .and_then(JsonValue::as_u64),
        Some(1)
    );
    assert_eq!(
        retry
            .get("data")
            .and_then(|d| d.get("replayed"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    // Replay session and ensure PROTECTED_SENTINEL never leaks!
    let replay = mcp
        .call_tool(
            "agent-alpha",
            true,
            "op-replay-1",
            "session.replay",
            JsonValue::obj(vec![("principal", JsonValue::str_val("agent-alpha"))]),
        )
        .expect("replay");
    assert!(!replay.to_canonical_string().contains(PROTECTED_SENTINEL));

    assert!(server.shutdown().expect("shutdown"));
}

#[test]
fn fos_go0s_interrupt_after_durable_intent_and_after_commit_reconcile_without_repeat() {
    let dir = CleanupDir(temp_profile_dir("go0s"));
    let jail = ProfileJail::open(&dir.0).expect("jail");
    let server = HostedServer::start(jail.clone()).expect("server");
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut mcp = McpUnixClient::new(server.mcp_socket().to_path_buf());

    // Case A: interrupt AFTER durable Witness OpIntent, BEFORE commit/reply.
    server
        .state()
        .lock()
        .expect("lock")
        .faults_mut()
        .interrupt_after_intent_op = Some("op-cut-intent".into());
    let cut_a = fos.call(
        "agent-alpha",
        true,
        "op-cut-intent",
        "lease.acquire",
        JsonValue::obj(vec![("path", JsonValue::str_val("src/uncertain.rs"))]),
    );
    assert!(matches!(cut_a, Err(PlaneError::TransportInterrupted(_))));

    // Re-issuing same op_id MUST refuse blind repeat!
    let repeat_a = fos
        .call(
            "agent-alpha",
            true,
            "op-cut-intent",
            "lease.acquire",
            JsonValue::obj(vec![("path", JsonValue::str_val("src/uncertain.rs"))]),
        )
        .expect("refusal reply");
    assert_eq!(
        repeat_a
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("UNRESOLVED_OP_REQUIRES_RECONCILE")
    );

    // Reconcile by operation_id surfaces UnresolvedAfterDurableIntent with execution_count=0!
    let rec_a = mcp
        .call_tool(
            "agent-alpha",
            true,
            "op-reconcile-a",
            "op.reconcile",
            JsonValue::obj(vec![("op_id", JsonValue::str_val("op-cut-intent"))]),
        )
        .expect("reconcile A");
    let rec_a_data = rec_a
        .get("result")
        .and_then(|r| r.get("envelope"))
        .and_then(|e| e.get("data"))
        .expect("data A");
    assert_eq!(
        rec_a_data.get("status").and_then(JsonValue::as_str),
        Some("UnresolvedAfterDurableIntent")
    );
    assert_eq!(
        rec_a_data.get("execution_count").and_then(JsonValue::as_u64),
        Some(0)
    );
    assert_eq!(
        rec_a_data.get("effect_repeated").and_then(JsonValue::as_bool),
        Some(false)
    );

    // Case B: interrupt AFTER durable commit, BEFORE reply.
    server
        .state()
        .lock()
        .expect("lock")
        .faults_mut()
        .interrupt_after_commit_op = Some("op-cut-commit".into());
    let cut_b = fos.call(
        "agent-alpha",
        true,
        "op-cut-commit",
        "lease.acquire",
        JsonValue::obj(vec![("path", JsonValue::str_val("src/committed.rs"))]),
    );
    assert!(matches!(cut_b, Err(PlaneError::TransportInterrupted(_))));

    // Reconcile by op_id returns Committed receipt with execution_count=1 and effect_repeated=false!
    let rec_b = mcp
        .call_tool(
            "agent-alpha",
            true,
            "op-reconcile-b",
            "op.reconcile",
            JsonValue::obj(vec![("op_id", JsonValue::str_val("op-cut-commit"))]),
        )
        .expect("reconcile B");
    let rec_b_data = rec_b
        .get("result")
        .and_then(|r| r.get("envelope"))
        .and_then(|e| e.get("data"))
        .expect("data B");
    assert_eq!(
        rec_b_data.get("status").and_then(JsonValue::as_str),
        Some("Committed")
    );
    assert_eq!(
        rec_b_data.get("execution_count").and_then(JsonValue::as_u64),
        Some(1)
    );
    assert_eq!(
        rec_b_data.get("effect_repeated").and_then(JsonValue::as_bool),
        Some(false)
    );

    // Retrying with the same op_id also replays cleanly with execution_count=1 (never 2)!
    let replay_b = fos
        .call(
            "agent-alpha",
            true,
            "op-cut-commit",
            "lease.acquire",
            JsonValue::obj(vec![("path", JsonValue::str_val("src/committed.rs"))]),
        )
        .expect("replay B");
    assert_eq!(
        replay_b
            .get("data")
            .and_then(|d| d.get("replayed"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        replay_b
            .get("data")
            .and_then(|d| d.get("execution_count"))
            .and_then(JsonValue::as_u64),
        Some(1)
    );

    // Regression: another principal or different method reusing `op-cut-commit` MUST fail closed
    // with `OP_ID_CONFLICT` instead of replaying `agent-alpha`'s committed receipt!
    let cross_principal = fos
        .call(
            "agent-beta",
            true,
            "op-cut-commit",
            "lease.acquire",
            JsonValue::obj(vec![("path", JsonValue::str_val("src/committed.rs"))]),
        )
        .expect("cross principal conflict");
    assert_eq!(
        cross_principal
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("OP_ID_CONFLICT")
    );
    let cross_method = fos
        .call(
            "agent-alpha",
            true,
            "op-cut-commit",
            "mail.send",
            JsonValue::obj(vec![
                ("recipient", JsonValue::str_val("agent-beta")),
                ("idempotency_key", JsonValue::str_val("idem-x")),
            ]),
        )
        .expect("cross method conflict");
    assert_eq!(
        cross_method
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("OP_ID_CONFLICT")
    );

    // Verify durable Witness on disk contains OpIntent for op-cut-intent without OpCommit!
    assert!(server.shutdown().expect("shutdown"));
    let records = HostedWitness::verify_and_read_all(&jail, "witness.log").expect("witness");
    assert!(
        records
            .iter()
            .any(|r| r.op_id == "op-cut-intent" && r.kind == WitnessKind::OpIntent)
    );
    assert!(
        !records
            .iter()
            .any(|r| r.op_id == "op-cut-intent" && r.kind == WitnessKind::OpCommit)
    );
}

#[test]
fn fos_7gco_integrated_two_clean_attempts_and_negative_controls() {
    let dir1 = CleanupDir(temp_profile_dir("7gco-1"));
    let dir2 = CleanupDir(temp_profile_dir("7gco-2"));
    let r1 = run_hst02_integrated(&dir1.0, "run-test", 1).expect("attempt 1");
    let r2 = run_hst02_integrated(&dir2.0, "run-test", 2).expect("attempt 2");
    assert_eq!(r1.get("all_passed").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(r2.get("all_passed").and_then(JsonValue::as_bool), Some(true));
    // Determinism across clean fixtures: identical cut_digest & fixture_digest!
    assert_eq!(r1.get("cut_digest"), r2.get("cut_digest"));
    assert_eq!(r1.get("fixture_digest"), r2.get("fixture_digest"));

    for fault in [
        "live-path",
        "tamper-witness",
        "posture-escalation",
        "mismatched-reqid",
        "foreign-replay",
    ] {
        let ndir = CleanupDir(temp_profile_dir(fault));
        let neg = run_hst02_negative_control(&ndir.0, fault).expect("neg control");
        assert_eq!(
            neg.get("detected").and_then(JsonValue::as_bool),
            Some(true),
            "negative control `{fault}` must be detected fail-closed"
        );
    }
}

#[test]
fn fos_7gco_python_e2e_harness_passes() {
    let bin = std::env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_hosted-plane").to_string());
    let repo_root = std::env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .ancestors()
                .nth(3)
                .expect("repo root 3 levels up from crates/services/hosted-plane")
                .to_path_buf()
        });
    let script = repo_root.join("scripts/test_hst02_e2e.py");
    let output = Command::new("python3")
        .arg("-B")
        .arg(&script)
        .arg("--bin")
        .arg(bin)
        .output()
        .expect("invoke scripts/test_hst02_e2e.py");
    assert!(
        output.status.success(),
        "test_hst02_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
