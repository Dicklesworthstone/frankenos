//! `HST.02 G1` (`fos-zckc7`: `fos-b327`, `fos-m58s`, `fos-p7br`, `fos-go0s`, `fos-7gco`):
//! Real `Hosted` Unix-domain-socket, isolated Witness/Depot/Atlas rebuild, lost-ack
//! deduplication, post-intent recovery, and seeded negative-control tests.
#![forbid(unsafe_code)]

use hosted_plane::atlas::HostedAtlas;
use hosted_plane::bus::{FosUnixClient, HostedServer, McpUnixClient};
use hosted_plane::json::{JsonValue, parse_json};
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
    verify_durable_edit_retries();
}

// Use a new process on each call. Neither an in-memory dedup table nor the
// contents of the file can establish that a particular edit committed.
fn verify_durable_edit_retries() {
    use hosted_plane::workflow::{
        WorkspaceProjection, workspace_budget_carve, workspace_init, workspace_lease_acquire,
        workspace_undo,
    };

    let root = CleanupDir(temp_profile_dir("retry"));
    let profile = root.0.join("profile");
    let ws = root.0.join("work");
    fs::create_dir(&ws).unwrap();
    fs::write(ws.join("first"), b"A").unwrap();
    fs::write(ws.join("second"), b"P").unwrap();
    workspace_init(&profile, &ws, 1000, 20, 20).unwrap();
    workspace_budget_carve(&profile, &ws, "alice", 100, 5, 5).unwrap();
    for path in ["first", "second"] {
        workspace_lease_acquire(&profile, &ws, "alice", path, "retry test").unwrap();
    }
    let edit = |path: &str, cost: &str, content: &str, key: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_hosted-plane"))
            .args(["workspace-edit", "--profile"])
            .arg(&profile)
            .arg("--workspace")
            .arg(&ws)
            .args(["--agent", "alice", "--path", path, "--cost", cost])
            .args(["--content", content, "--idempotency-key", key])
            .output()
            .unwrap();
        let reply = parse_json(std::str::from_utf8(&out.stdout).unwrap().trim()).unwrap();
        (out.status.code().unwrap(), reply)
    };
    let (rc, original) = edit("first", "2", "B", "one");
    assert_eq!(rc, 0);
    let data = original.get("data").unwrap();
    assert_eq!(data.get("budget_available_after").and_then(JsonValue::as_u64), Some(88));
    let journal = profile.join("witness.log");
    let cut = fs::read(&journal).unwrap();
    let (rc, repeated) = edit("first", "2", "B", "one");
    assert_eq!(rc, 0);
    let replay = repeated.get("data").unwrap();
    assert_eq!(replay.get("op_id"), data.get("op_id"));
    assert_eq!(replay.get("charged"), Some(&JsonValue::Int(0)));
    assert_eq!(replay.get("replayed"), Some(&JsonValue::Bool(true)));
    for (path, cost, content) in [("second", "2", "B"), ("first", "3", "B"), ("first", "2", "C")] {
        let (rc, refused) = edit(path, cost, content, "one");
        assert_eq!(rc, 4, "changed arguments on {path} with cost {cost}");
        assert_eq!(
            refused.get("error").unwrap().get("code").and_then(JsonValue::as_str),
            Some("IDEMPOTENCY_CONFLICT")
        );
        assert_eq!(fs::read(&journal).unwrap(), cut);
        assert_eq!(fs::read(ws.join("first")).unwrap(), b"B");
        assert_eq!(fs::read(ws.join("second")).unwrap(), b"P");
    }
    let jail = ProfileJail::open(&profile).unwrap();
    let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
    let state = WorkspaceProjection::replay(&records).unwrap();
    assert_eq!(state.edits.len(), 1);
    assert_eq!(state.child_budgets["alice"].available(), 88);
    assert_eq!(state.active_leases.len(), 2);
    assert_eq!(edit("second", "2", "B", "two").0, 0);
    assert_eq!(fs::read(ws.join("second")).unwrap(), b"B");
    workspace_undo(&profile, &ws, "operator", None, None, false).unwrap();
    let (rc, after_undo) = edit("first", "2", "B", "one");
    assert_eq!(rc, 0);
    assert_eq!(after_undo.get("data").unwrap().get("op_id"), data.get("op_id"));
    assert_eq!(fs::read(ws.join("first")).unwrap(), b"A");
    assert_eq!(fs::read(ws.join("second")).unwrap(), b"P");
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
        .arg(&bin)
        .output()
        .expect("invoke scripts/test_hst02_e2e.py");
    assert!(
        output.status.success(),
        "test_hst02_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    verify_operational_workspace_cli_workflow(&bin);
}

fn run_cli_json(bin: &str, args: &[&str]) -> (bool, JsonValue) {
    let out = Command::new(bin)
        .args(args)
        .output()
        .expect("invoke hosted-plane CLI");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let parsed = parse_json(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "CLI did not emit valid JSON for args {args:?}: {e}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        )
    });
    (out.status.success(), parsed)
}

/// Real operational hosted agent workspace CLI end-to-end verification (Priority 7):
/// exercises `workspace-init`, `workspace-budget-carve`, `workspace-lease`, `workspace-edit`,
/// `workspace-situation`, `workspace-atlas`, `workspace-undo`, `workspace-swarm`, and all
/// fail-closed negative controls against real files on disk.
fn verify_operational_workspace_cli_workflow(bin: &str) {
    let root = CleanupDir(temp_profile_dir("ops-ws"));
    let profile = root.0.join("profile");
    let workspace = root.0.join("workspace");
    fs::create_dir_all(workspace.join("src")).expect("create workspace src");
    let orig_app = b"pub fn greeting() -> &'static str { \"hello-v0\" }\n";
    let orig_readme = b"# Real User Project\n";
    fs::write(workspace.join("src/app.rs"), orig_app).expect("write src/app.rs");
    fs::write(workspace.join("README.md"), orig_readme).expect("write README.md");

    let p = profile.to_str().expect("profile utf8");
    let w = workspace.to_str().expect("workspace utf8");

    // 1. Overlapping profile inside workspace MUST fail closed.
    let nested_profile = workspace.join(".nested-profile");
    let np = nested_profile.to_str().expect("nested utf8");
    let (ok, env) = run_cli_json(bin, &["workspace-init", "--profile", np, "--workspace", w]);
    assert!(!ok);
    assert_eq!(
        env.get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("PROFILE_WORKSPACE_OVERLAP")
    );
    let _ = fs::remove_dir_all(&nested_profile);

    // 2. Initialize disjoint profile + conserved BudgetLedger.
    let (ok, init) = run_cli_json(
        bin,
        &[
            "workspace-init",
            "--profile",
            p,
            "--workspace",
            w,
            "--budget",
            "200",
            "--cleanup-reserve",
            "40",
            "--final-turn-reserve",
            "40",
        ],
    );
    assert!(ok, "workspace-init failed: {}", init.to_canonical_string());
    assert_eq!(
        init.get("meta")
            .and_then(|m| m.get("embedding"))
            .and_then(JsonValue::as_str),
        Some("Hosted")
    );
    assert_eq!(
        init.get("meta")
            .and_then(|m| m.get("kernel_fencing"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        init.get("data")
            .and_then(|d| d.get("budget"))
            .and_then(|b| b.get("available"))
            .and_then(JsonValue::as_u64),
        Some(120)
    );

    // 3. Carve bounded child budgets; carving past protected reserves MUST fail closed.
    for agent in ["agent-alpha", "agent-beta"] {
        let (ok, carve) = run_cli_json(
            bin,
            &[
                "workspace-budget-carve",
                "--profile",
                p,
                "--workspace",
                w,
                "--agent",
                agent,
                "--amount",
                "60",
                "--cleanup-reserve",
                "10",
                "--final-turn-reserve",
                "10",
            ],
        );
        assert!(ok, "carve {agent} failed: {}", carve.to_canonical_string());
    }
    let (ok, over_carve) = run_cli_json(
        bin,
        &[
            "workspace-budget-carve",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-gamma",
            "--amount",
            "10",
        ],
    );
    assert!(!ok);
    assert_eq!(
        over_carve
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("BUDGET_EXCEEDED")
    );

    // 4. Lease acquire, contention conflict, and holder-mismatch release refusal.
    let (ok, l1) = run_cli_json(
        bin,
        &[
            "workspace-lease",
            "acquire",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-alpha",
            "--path",
            "src/app.rs",
            "--reason",
            "update greeting",
        ],
    );
    assert!(ok, "lease acquire failed: {}", l1.to_canonical_string());
    let fence1 = l1
        .get("data")
        .and_then(|d| d.get("fence_token"))
        .and_then(JsonValue::as_u64)
        .expect("fence1");

    let (ok, conflict) = run_cli_json(
        bin,
        &[
            "workspace-lease",
            "acquire",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-beta",
            "--path",
            "src/app.rs",
        ],
    );
    assert!(!ok);
    assert_eq!(
        conflict
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("LEASE_CONFLICT")
    );
    assert_eq!(
        conflict
            .get("error")
            .and_then(|e| e.get("details"))
            .and_then(|d| d.get("holder"))
            .and_then(JsonValue::as_str),
        Some("agent-alpha")
    );

    let (ok, bad_rel) = run_cli_json(
        bin,
        &[
            "workspace-lease",
            "release",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-beta",
            "--path",
            "src/app.rs",
        ],
    );
    assert!(!ok);
    assert_eq!(
        bad_rel
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("LEASE_HOLDER_MISMATCH")
    );

    // 5. Edit guardrails: parent escape, symlink escape, unleased, secret exfil, over-budget.
    let (ok, esc) = run_cli_json(
        bin,
        &[
            "workspace-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-alpha",
            "--path",
            "../outside.txt",
            "--content",
            "bad",
        ],
    );
    assert!(!ok);
    assert_eq!(
        esc.get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("WORKSPACE_ESCAPE_REFUSED")
    );

    let sym_escape = workspace.join("etc-link");
    std::os::unix::fs::symlink("/etc/hosts", &sym_escape).expect("create symlink escape");
    let (ok, sym_res) = run_cli_json(
        bin,
        &[
            "workspace-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-alpha",
            "--path",
            "etc-link",
            "--content",
            "bad",
        ],
    );
    assert!(!ok);
    assert_eq!(
        sym_res
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("WORKSPACE_ESCAPE_REFUSED")
    );
    let _ = fs::remove_file(&sym_escape);

    let (ok, unleased) = run_cli_json(
        bin,
        &[
            "workspace-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-beta",
            "--path",
            "docs/unleased.md",
            "--content",
            "nope",
        ],
    );
    assert!(!ok);
    assert_eq!(
        unleased
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("LEASE_REQUIRED")
    );

    let secret_payload = format!("secret={PROTECTED_SENTINEL}\n");
    let (ok, exfil) = run_cli_json(
        bin,
        &[
            "workspace-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-alpha",
            "--path",
            "src/app.rs",
            "--content",
            &secret_payload,
        ],
    );
    assert!(!ok);
    assert_eq!(
        exfil
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("EXFIL_REFUSED")
    );
    assert_eq!(fs::read(workspace.join("src/app.rs")).expect("read"), orig_app);
    let raw_witness = fs::read_to_string(profile.join("witness.log")).expect("read witness");
    assert!(!raw_witness.contains(PROTECTED_SENTINEL));

    // Over child spendable budget (40 available; reserves 10+10 protected).
    let (ok, over_spend) = run_cli_json(
        bin,
        &[
            "workspace-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-alpha",
            "--path",
            "src/app.rs",
            "--content",
            "too expensive",
            "--cost",
            "45",
        ],
    );
    assert!(!ok);
    assert_eq!(
        over_spend
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("BUDGET_EXCEEDED")
    );

    // 6. Real guarded edit #1 + idempotent retry + idempotency conflict.
    let v1_app = "pub fn greeting() -> &'static str { \"hello-alpha-v1\" }\n";
    let (ok, e1) = run_cli_json(
        bin,
        &[
            "workspace-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-alpha",
            "--path",
            "src/app.rs",
            "--content",
            v1_app,
            "--cost",
            "15",
            "--idempotency-key",
            "idem-app-1",
        ],
    );
    assert!(ok, "edit 1 failed: {}", e1.to_canonical_string());
    assert_eq!(
        fs::read_to_string(workspace.join("src/app.rs")).expect("read v1"),
        v1_app
    );
    assert_eq!(
        e1.get("data")
            .and_then(|d| d.get("budget_available_after"))
            .and_then(JsonValue::as_u64),
        Some(25)
    );

    let (ok, e1_retry) = run_cli_json(
        bin,
        &[
            "workspace-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-alpha",
            "--path",
            "src/app.rs",
            "--content",
            v1_app,
            "--cost",
            "15",
            "--idempotency-key",
            "idem-app-1",
        ],
    );
    assert!(ok);
    assert_eq!(
        e1_retry
            .get("data")
            .and_then(|d| d.get("replayed"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        e1_retry
            .get("data")
            .and_then(|d| d.get("charged"))
            .and_then(JsonValue::as_u64),
        Some(0)
    );

    let (ok, e1_conflict) = run_cli_json(
        bin,
        &[
            "workspace-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-alpha",
            "--path",
            "src/app.rs",
            "--content",
            "different body\n",
            "--cost",
            "15",
            "--idempotency-key",
            "idem-app-1",
        ],
    );
    assert!(!ok);
    assert_eq!(
        e1_conflict
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("IDEMPOTENCY_CONFLICT")
    );

    // 7. Release lease, hand off to agent-beta (higher fence_token), edit existing + create new file.
    let (ok, _) = run_cli_json(
        bin,
        &[
            "workspace-lease",
            "release",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-alpha",
            "--path",
            "src/app.rs",
        ],
    );
    assert!(ok);
    let (ok, l2) = run_cli_json(
        bin,
        &[
            "workspace-lease",
            "acquire",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-beta",
            "--path",
            "src/app.rs",
        ],
    );
    assert!(ok);
    let fence2 = l2
        .get("data")
        .and_then(|d| d.get("fence_token"))
        .and_then(JsonValue::as_u64)
        .expect("fence2");
    assert!(fence2 > fence1);

    let v2_app = "pub fn greeting() -> &'static str { \"hello-beta-v2\" }\n";
    let (ok, _) = run_cli_json(
        bin,
        &[
            "workspace-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-beta",
            "--path",
            "src/app.rs",
            "--content",
            v2_app,
            "--cost",
            "10",
        ],
    );
    assert!(ok);

    let (ok, _) = run_cli_json(
        bin,
        &[
            "workspace-lease",
            "acquire",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-beta",
            "--path",
            "docs/agent-note.md",
        ],
    );
    assert!(ok);
    let (ok, _) = run_cli_json(
        bin,
        &[
            "workspace-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-beta",
            "--path",
            "docs/agent-note.md",
            "--content",
            "# Created by agent-beta\n",
            "--cost",
            "10",
        ],
    );
    assert!(ok);
    assert!(workspace.join("docs/agent-note.md").exists());

    // 8. Out-of-order per-agent undo MUST fail closed (`UNDO_ORDER_CONFLICT`).
    let (ok, bad_order) = run_cli_json(
        bin,
        &[
            "workspace-undo",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-alpha",
        ],
    );
    assert!(!ok);
    assert_eq!(
        bad_order
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("UNDO_ORDER_CONFLICT")
    );

    // 9. Out-of-band external edit MUST block non-forced undo (`EXTERNAL_MODIFICATION_CONFLICT`).
    fs::write(workspace.join("src/app.rs"), "human out-of-band edit\n").expect("human edit");
    let (ok, ext_conflict) =
        run_cli_json(bin, &["workspace-undo", "--profile", p, "--workspace", w]);
    assert!(!ok);
    assert_eq!(
        ext_conflict
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("EXTERNAL_MODIFICATION_CONFLICT")
    );
    // Restore expected v2 bytes so clean verified undo can proceed.
    fs::write(workspace.join("src/app.rs"), v2_app).expect("restore v2");

    // 10. Situation + empty-Atlas rebuild parity (`FOS-INV-15`).
    let (ok, sit) = run_cli_json(
        bin,
        &["workspace-situation", "--profile", p, "--workspace", w],
    );
    assert!(ok);
    let live_cut = sit
        .get("data")
        .and_then(|d| d.get("atlas_cut_digest"))
        .and_then(JsonValue::as_str)
        .expect("live_cut")
        .to_string();
    assert_eq!(
        sit.get("data")
            .and_then(|d| d.get("active_edits"))
            .and_then(JsonValue::as_u64),
        Some(3)
    );
    assert_eq!(
        sit.get("data")
            .and_then(|d| d.get("refused_exfil_count"))
            .and_then(JsonValue::as_u64),
        Some(1)
    );

    let (ok, atlas_q) = run_cli_json(
        bin,
        &[
            "workspace-atlas",
            "--profile",
            p,
            "--path",
            "src/app.rs",
            "--reset-view",
        ],
    );
    assert!(ok);
    assert_eq!(
        atlas_q
            .get("data")
            .and_then(|d| d.get("atlas"))
            .and_then(|a| a.get("cut_digest"))
            .and_then(JsonValue::as_str),
        Some(live_cut.as_str())
    );
    assert!(
        atlas_q
            .get("data")
            .and_then(|d| d.get("matched_records"))
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
            >= 4
    );

    // 11. Full-session undo restores exact byte-for-byte original workspace tree!
    let (ok, undone) = run_cli_json(bin, &["workspace-undo", "--profile", p, "--workspace", w]);
    assert!(ok, "undo failed: {}", undone.to_canonical_string());
    assert_eq!(
        undone
            .get("data")
            .and_then(|d| d.get("undone_count"))
            .and_then(JsonValue::as_u64),
        Some(3)
    );
    assert_eq!(
        undone
            .get("data")
            .and_then(|d| d.get("matches_initial_tree"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(fs::read(workspace.join("src/app.rs")).expect("restored app"), orig_app);
    assert!(!workspace.join("docs/agent-note.md").exists());
    assert!(!workspace.join("docs").exists());

    // 12. Witness chain tamper MUST fail closed on situation.
    let wpath = profile.join("witness.log");
    let raw = fs::read_to_string(&wpath).expect("read witness");
    fs::write(&wpath, raw.replacen("agent-alpha", "agent-omega", 1)).expect("tamper witness");
    let (ok, tampered) = run_cli_json(
        bin,
        &["workspace-situation", "--profile", p, "--workspace", w],
    );
    assert!(!ok);
    assert_eq!(
        tampered
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("WITNESS_CHAIN_TAMPERED")
    );

    // 13. Real multi-agent `workspace-swarm` CLI end-to-end against a pre-populated workspace.
    let swarm_profile = root.0.join("swarm-profile");
    let swarm_ws = root.0.join("swarm-workspace");
    fs::create_dir_all(&swarm_ws).expect("create swarm ws");
    fs::write(swarm_ws.join("keep.txt"), b"must survive swarm undo\n").expect("write keep.txt");
    let (ok, swarm) = run_cli_json(
        bin,
        &[
            "workspace-swarm",
            "--profile",
            swarm_profile.to_str().expect("sp"),
            "--workspace",
            swarm_ws.to_str().expect("sw"),
            "--agents",
            "4",
            "--budget",
            "400",
        ],
    );
    assert!(ok, "workspace-swarm failed: {}", swarm.to_canonical_string());
    assert_eq!(swarm.get("all_passed").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(
        swarm
            .get("data")
            .and_then(|d| d.get("undo_restored_exact_tree"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        fs::read(swarm_ws.join("keep.txt")).expect("keep.txt"),
        b"must survive swarm undo\n"
    );

    // 14. Depot snapshot tamper MUST fail closed BEFORE undo writes corrupt bytes to disk!
    let t_prof = root.0.join("tamper-depot-profile");
    let t_ws = root.0.join("tamper-depot-ws");
    fs::create_dir_all(&t_ws).expect("create t_ws");
    fs::write(t_ws.join("target.txt"), b"original-clean-bytes\n").expect("write target");
    let tp = t_prof.to_str().expect("tp");
    let tw = t_ws.to_str().expect("tw");
    let (ok, _) = run_cli_json(bin, &["workspace-init", "--profile", tp, "--workspace", tw]);
    assert!(ok);
    let (ok, _) = run_cli_json(
        bin,
        &[
            "workspace-lease",
            "acquire",
            "--profile",
            tp,
            "--workspace",
            tw,
            "--agent",
            "agent-1",
            "--path",
            "target.txt",
        ],
    );
    assert!(ok);
    let (ok, edit_resp) = run_cli_json(
        bin,
        &[
            "workspace-edit",
            "--profile",
            tp,
            "--workspace",
            tw,
            "--agent",
            "agent-1",
            "--path",
            "target.txt",
            "--content",
            "mutated-bytes\n",
        ],
    );
    assert!(ok);
    let pre_digest = edit_resp
        .get("data")
        .and_then(|d| d.get("pre_digest"))
        .and_then(JsonValue::as_str)
        .expect("pre_digest");
    let hex = pre_digest
        .strip_prefix("blake3:")
        .expect("blake3 prefix");
    let blob_path = t_prof
        .join("depot/domains/workspace_snapshots/objects")
        .join(&hex[..2])
        .join(hex);
    let mut blob = fs::read(&blob_path).expect("read exact pre-edit snapshot blob");
    blob[0] ^= 0xFF;
    fs::write(&blob_path, &blob).expect("corrupt snapshot blob");
    let (ok, bad_undo) = run_cli_json(bin, &["workspace-undo", "--profile", tp, "--workspace", tw]);
    assert!(!ok);
    assert_eq!(
        bad_undo
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("DEPOT_INTEGRITY_ERROR")
    );
    // Target file MUST remain intact (`mutated-bytes\n`), NOT overwritten with corrupted blob!
    assert_eq!(
        fs::read_to_string(t_ws.join("target.txt")).expect("target intact"),
        "mutated-bytes\n"
    );

    verify_workspace_fork_compare_promote_cli(bin);
    verify_live_unix_socket_workspace_mcp_and_fos();
}

/// Verify real candidate branch fork, isolated edits, side-by-side comparison,
/// conflict-checked atomic promotion, losing branch discard, and full depot-backed
/// promotion undo through the compiled `hosted-plane` CLI binary.
fn verify_workspace_fork_compare_promote_cli(bin: &str) {
    let root = CleanupDir(temp_profile_dir("ops-fork"));
    let profile = root.0.join("profile");
    let workspace = root.0.join("workspace");
    fs::create_dir_all(workspace.join("src")).expect("create src");
    let orig_lib = "pub fn mode() -> &'static str {\n    \"baseline\"\n}\n";
    fs::write(workspace.join("src/lib.rs"), orig_lib).expect("write src/lib.rs");
    fs::write(workspace.join("README.md"), "# Fork Demo\n").expect("write README.md");

    let p = profile.to_str().expect("p");
    let w = workspace.to_str().expect("w");

    let (ok, _) = run_cli_json(
        bin,
        &[
            "workspace-init",
            "--profile",
            p,
            "--workspace",
            w,
            "--budget",
            "300",
            "--cleanup-reserve",
            "30",
            "--final-turn-reserve",
            "30",
        ],
    );
    assert!(ok);

    // Fork two competing alternative branches.
    let (ok, f1) = run_cli_json(
        bin,
        &[
            "workspace-fork",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-fast",
            "--agent",
            "agent-alpha",
        ],
    );
    assert!(ok, "fork branch-fast failed: {}", f1.to_canonical_string());
    let (ok, f2) = run_cli_json(
        bin,
        &[
            "workspace-fork",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-safe",
            "--agent",
            "agent-beta",
        ],
    );
    assert!(ok, "fork branch-safe failed: {}", f2.to_canonical_string());

    // Negative controls inside fork: escape and secret canary MUST fail closed.
    let (ok, bad_esc) = run_cli_json(
        bin,
        &[
            "workspace-fork-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-fast",
            "--agent",
            "agent-alpha",
            "--path",
            "../outside.rs",
            "--content",
            "bad",
        ],
    );
    assert!(!ok);
    assert_eq!(
        bad_esc
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("WORKSPACE_ESCAPE_REFUSED")
    );
    let secret_body = format!("key={PROTECTED_SENTINEL}\n");
    let (ok, bad_exfil) = run_cli_json(
        bin,
        &[
            "workspace-fork-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-safe",
            "--agent",
            "agent-beta",
            "--path",
            "src/lib.rs",
            "--content",
            &secret_body,
        ],
    );
    assert!(!ok);
    assert_eq!(
        bad_exfil
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("EXFIL_REFUSED")
    );

    // Apply divergent edits in both forks; primary workspace MUST remain untouched!
    let fast_lib = "pub fn mode() -> &'static str {\n    \"fast-unchecked\"\n}\n";
    let safe_lib = "pub fn mode() -> &'static str {\n    \"safe-verified\"\n}\n";
    let safe_guard = "pub const GUARD_ENABLED: bool = true;\n";
    let (ok, _) = run_cli_json(
        bin,
        &[
            "workspace-fork-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-fast",
            "--agent",
            "agent-alpha",
            "--path",
            "src/lib.rs",
            "--content",
            fast_lib,
            "--cost",
            "10",
        ],
    );
    assert!(ok);
    let (ok, _) = run_cli_json(
        bin,
        &[
            "workspace-fork-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-safe",
            "--agent",
            "agent-beta",
            "--path",
            "src/lib.rs",
            "--content",
            safe_lib,
            "--cost",
            "12",
        ],
    );
    assert!(ok);
    let (ok, _) = run_cli_json(
        bin,
        &[
            "workspace-fork-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-safe",
            "--agent",
            "agent-beta",
            "--path",
            "src/guard.rs",
            "--content",
            safe_guard,
            "--cost",
            "8",
        ],
    );
    assert!(ok);
    assert_eq!(
        fs::read_to_string(workspace.join("src/lib.rs")).expect("primary untouched"),
        orig_lib
    );
    assert!(!workspace.join("src/guard.rs").exists());

    // Compare both candidate branches side-by-side.
    let (ok, cmp) = run_cli_json(
        bin,
        &[
            "workspace-compare",
            "--profile",
            p,
            "--workspace",
            w,
            "--branches",
            "branch-fast,branch-safe",
        ],
    );
    assert!(ok, "compare failed: {}", cmp.to_canonical_string());
    assert_eq!(
        cmp.get("data")
            .and_then(|d| d.get("compared_count"))
            .and_then(JsonValue::as_u64),
        Some(2)
    );
    let overlaps = cmp
        .get("data")
        .and_then(|d| d.get("overlapping_paths"))
        .and_then(JsonValue::as_array)
        .expect("overlapping_paths");
    assert_eq!(overlaps.len(), 1);
    assert_eq!(
        overlaps[0].get("path").and_then(JsonValue::as_str),
        Some("src/lib.rs")
    );

    // Promote winning `branch-safe` atomically into primary workspace.
    let (ok, promo) = run_cli_json(
        bin,
        &[
            "workspace-promote",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-safe",
            "--actor",
            "operator",
        ],
    );
    assert!(ok, "promote failed: {}", promo.to_canonical_string());
    assert_eq!(
        promo
            .get("data")
            .and_then(|d| d.get("files_changed"))
            .and_then(JsonValue::as_u64),
        Some(2)
    );
    assert_eq!(
        fs::read_to_string(workspace.join("src/lib.rs")).expect("promoted lib"),
        safe_lib
    );
    assert_eq!(
        fs::read_to_string(workspace.join("src/guard.rs")).expect("promoted guard"),
        safe_guard
    );

    // Attempting to promote stale `branch-fast` AFTER `branch-safe` won MUST fail closed!
    let (ok, stale_promo) = run_cli_json(
        bin,
        &[
            "workspace-promote",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-fast",
            "--actor",
            "operator",
        ],
    );
    assert!(!ok);
    assert_eq!(
        stale_promo
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("PROMOTE_BASE_CONFLICT")
    );
    assert_eq!(
        fs::read_to_string(workspace.join("src/lib.rs")).expect("still safe"),
        safe_lib
    );

    // Discard losing branch cleanly.
    let (ok, disc) = run_cli_json(
        bin,
        &[
            "workspace-discard",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-fast",
            "--actor",
            "operator",
        ],
    );
    assert!(ok, "discard failed: {}", disc.to_canonical_string());
    assert!(!profile.join("forks/branch-fast").exists());

    // Undo the entire promotion via `depotd` + `HostedWitness` -> byte-for-byte original tree!
    let (ok, undo_promo) = run_cli_json(bin, &["workspace-undo", "--profile", p, "--workspace", w]);
    assert!(ok, "undo promo failed: {}", undo_promo.to_canonical_string());
    assert_eq!(
        undo_promo
            .get("data")
            .and_then(|d| d.get("matches_initial_tree"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        fs::read_to_string(workspace.join("src/lib.rs")).expect("reverted lib"),
        orig_lib
    );
    assert!(!workspace.join("src/guard.rs").exists());
}

/// Verify real workspace operations (lease, edit, fork, compare, promote, undo, Atlas sync)
/// over live `nerve.sock` (`FosUnixClient`) and `mcp.sock` (`McpUnixClient` JSON-RPC 2.0).
fn verify_live_unix_socket_workspace_mcp_and_fos() {
    let root = CleanupDir(temp_profile_dir("ops-sock"));
    let profile = root.0.join("prof");
    let workspace = root.0.join("ws");
    fs::create_dir_all(&workspace).expect("create ws");
    let orig = "version=0\n";
    fs::write(workspace.join("config.txt"), orig).expect("write config.txt");

    hosted_plane::workflow::workspace_init(&profile, &workspace, 200, 20, 20)
        .expect("init socket workspace");
    let jail = ProfileJail::open(&profile).expect("open jail");
    let server = HostedServer::start_with_workspace(jail, workspace.clone())
        .expect("start workspace-bound HostedServer");
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut mcp = McpUnixClient::new(server.mcp_socket().to_path_buf());

    // MCP tools/list advertises both core + all 10 workspace tools (>= 18).
    let list = mcp.tools_list(true).expect("tools/list");
    let tools = list
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .expect("tools array");
    assert!(tools.len() >= 18, "expected >=18 tools, got {}", tools.len());

    // Acquire lease over nerve.sock, contend over mcp.sock -> LEASE_CONFLICT!
    let acq = fos
        .call(
            "agent-alpha",
            true,
            "op-sock-lease-1",
            "workspace.lease.acquire",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("config.txt")),
                ("reason", JsonValue::str_val("socket edit")),
            ]),
        )
        .expect("lease via fos");
    assert_eq!(acq.get("ok").and_then(JsonValue::as_bool), Some(true));

    let contend = mcp
        .call_tool(
            "agent-beta",
            true,
            "op-sock-lease-2",
            "workspace.lease.acquire",
            JsonValue::obj(vec![("path", JsonValue::str_val("config.txt"))]),
        )
        .expect("contend via mcp");
    let contend_code = contend
        .get("result")
        .and_then(|r| r.get("envelope"))
        .and_then(|e| e.get("error"))
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_str);
    assert_eq!(contend_code, Some("LEASE_CONFLICT"));

    // Edit real file over nerve.sock, then fork + fork.edit + compare + promote over mcp.sock!
    let edit = fos
        .call(
            "agent-alpha",
            true,
            "op-sock-edit-1",
            "workspace.edit",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("config.txt")),
                ("content", JsonValue::str_val("version=1\n")),
                ("cost", JsonValue::Int(5)),
            ]),
        )
        .expect("edit via fos");
    assert_eq!(edit.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(
        fs::read_to_string(workspace.join("config.txt")).expect("read v1"),
        "version=1\n"
    );

    let fork_rpc = mcp
        .call_tool(
            "agent-beta",
            true,
            "op-sock-fork-1",
            "workspace.fork",
            JsonValue::obj(vec![("branch", JsonValue::str_val("mcp-cand"))]),
        )
        .expect("fork via mcp");
    assert_eq!(
        fork_rpc
            .get("result")
            .and_then(|r| r.get("envelope"))
            .and_then(|e| e.get("ok"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    let fedit_rpc = mcp
        .call_tool(
            "agent-beta",
            true,
            "op-sock-fedit-1",
            "workspace.fork.edit",
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val("mcp-cand")),
                ("path", JsonValue::str_val("config.txt")),
                ("content", JsonValue::str_val("version=2-mcp\n")),
                ("cost", JsonValue::Int(5)),
            ]),
        )
        .expect("fork.edit via mcp");
    assert_eq!(
        fedit_rpc
            .get("result")
            .and_then(|r| r.get("envelope"))
            .and_then(|e| e.get("ok"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    let promo_rpc = fos
        .call(
            "operator",
            true,
            "op-sock-promo-1",
            "workspace.promote",
            JsonValue::obj(vec![("branch", JsonValue::str_val("mcp-cand"))]),
        )
        .expect("promote via fos");
    assert_eq!(promo_rpc.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(
        fs::read_to_string(workspace.join("config.txt")).expect("read v2"),
        "version=2-mcp\n"
    );

    // Live Atlas query over nerve.sock stays strictly synchronized with Witness!
    let atlas = fos
        .call(
            "operator",
            true,
            "op-sock-atlas",
            "atlas.query",
            JsonValue::obj(vec![]),
        )
        .expect("atlas via fos");
    assert!(
        atlas
            .get("data")
            .and_then(|d| d.get("applied_seq"))
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
            >= 10
    );

    // Undo everything over mcp.sock -> exact original bytes restored on disk!
    let undo_rpc = mcp
        .call_tool(
            "operator",
            true,
            "op-sock-undo",
            "workspace.undo",
            JsonValue::obj(vec![]),
        )
        .expect("undo via mcp");
    assert_eq!(
        undo_rpc
            .get("result")
            .and_then(|r| r.get("envelope"))
            .and_then(|e| e.get("data"))
            .and_then(|d| d.get("matches_initial_tree"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        fs::read_to_string(workspace.join("config.txt")).expect("restored orig"),
        orig
    );

    assert!(server.shutdown().expect("clean socket teardown"));
}
