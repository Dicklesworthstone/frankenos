//! `HST.02 G1` (`fos-zckc7`: `fos-b327`, `fos-m58s`, `fos-p7br`, `fos-go0s`, `fos-7gco`):
//! Real `Hosted` Unix-domain-socket, isolated Witness/Depot/Atlas rebuild, lost-ack
//! deduplication, post-intent recovery, and seeded negative-control tests.
#![forbid(unsafe_code)]

use hosted_plane::atlas::HostedAtlas;
use hosted_plane::bus::{FosUnixClient, HostedServer, McpUnixClient};
use hosted_plane::json::{JsonValue, parse_json};
use hosted_plane::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind};
use hosted_plane::{PROTECTED_SENTINEL, run_hst02_integrated, run_hst02_negative_control};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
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

fn hosted_plane_bin() -> String {
    std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_hosted-plane").to_string())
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
    // Regression: a dangling symlink or live file symlink inside the profile root pointing
    // outside MUST be refused even with trailing `/` or `/.`, and absolute NUL paths fail closed!
    let dangling = jail.root().join("dangling-escape");
    std::os::unix::fs::symlink("/etc/frankenos-nonexistent-escape", &dangling)
        .expect("create dangling symlink");
    assert!(matches!(
        jail.validate_candidate_path(&dangling),
        Err(PlaneError::LivePathForbidden(_))
    ));
    let dangling_slash = PathBuf::from(format!("{}/", dangling.display()));
    assert!(matches!(
        jail.validate_candidate_path(&dangling_slash),
        Err(PlaneError::LivePathForbidden(_))
    ));
    assert!(matches!(
        jail.validate_candidate_path(&dangling.join(".")),
        Err(PlaneError::LivePathForbidden(_))
    ));
    let _ = fs::remove_file(&dangling);
    let hosts_link = jail.root().join("hosts-escape");
    std::os::unix::fs::symlink("/etc/hosts", &hosts_link).expect("create hosts symlink");
    let hosts_slash = PathBuf::from(format!("{}/", hosts_link.display()));
    assert!(matches!(
        jail.validate_candidate_path(&hosts_slash),
        Err(PlaneError::LivePathForbidden(_))
    ));
    assert!(matches!(
        jail.validate_candidate_path(&hosts_link.join(".")),
        Err(PlaneError::LivePathForbidden(_))
    ));
    let _ = fs::remove_file(&hosts_link);
    assert!(matches!(
        jail.validate_candidate_path(Path::new(&format!("{}/foo\0bar", jail.root().display()))),
        Err(PlaneError::LivePathForbidden(_))
    ));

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
    assert_eq!(rebuilt.cut_digest(), live_cut);
    assert_eq!(rebuilt.depot_roots.len(), 1);

    // 4. A last line without its newline was never acknowledged. A rebuild ignores
    // it and leaves the log as it is (`fos-zckc7.8`).
    let wpath = jail.resolve_rel("witness.log").expect("witness path");
    let raw = fs::read_to_string(&wpath).expect("read witness");
    let unterminated = raw.trim_end_matches('\n');
    fs::write(&wpath, unterminated).expect("write unterminated witness");
    let shorter = HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view")
        .expect("rebuild without the unfinished line");
    assert_eq!(shorter.applied_seq, live_seq - 1);
    assert_eq!(
        fs::read_to_string(&wpath).expect("read again"),
        unterminated
    );
    // Negative controls: single-byte tamper MUST fail closed!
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
    // Extra unauthenticated top-level key and CRLF tampering MUST also fail closed!
    let extra_field = raw.replacen("}\n", ",\"injected\":\"evil\"}\n", 1);
    fs::write(&wpath, extra_field).expect("write extra-key witness");
    assert!(matches!(
        HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view"),
        Err(PlaneError::ChainTampered(_))
    ));
    let crlf_tamper = raw.replacen('\n', "\r\n", 1);
    fs::write(&wpath, crlf_tamper).expect("write crlf witness");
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
    let mut mcp = McpUnixClient::new(&server);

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

    // Regression: truncated non-newline Nerve frame on `nerve.sock` MUST fail closed without
    // executing or advancing `handled_requests`.
    {
        use std::io::{Read, Write};
        use std::net::Shutdown;
        use std::os::unix::net::UnixStream;
        let handled_before = server.handled_requests();
        let mut raw = UnixStream::connect(server.nerve_socket()).expect("raw nerve connect");
        raw.write_all(
            br#"{"request_id":"trunc-1","principal":"alpha","tool_participating":true,"op_id":"op-trunc","method":"session.register","args":{"session_id":"s-trunc","alias":"a","zone_id":"z"}}"#,
        )
        .expect("write truncated frame");
        let _ = raw.shutdown(Shutdown::Write);
        let mut buf = Vec::new();
        let _ = raw.read_to_end(&mut buf);
        assert!(
            buf.is_empty(),
            "truncated frame should be closed without reply, got: {:?}",
            String::from_utf8_lossy(&buf)
        );
        // Follow up with a complete valid call so the server thread has definitely finished
        // processing the prior connection before we inspect state.
        let ok = fos
            .call(
                "alpha",
                true,
                "op-after-trunc",
                "atlas.query",
                JsonValue::obj(vec![]),
            )
            .expect("valid follow-up call");
        assert_eq!(ok.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(server.handled_requests(), handled_before + 1);
        let sessions = ok
            .get("data")
            .and_then(|d| d.get("sessions"))
            .and_then(JsonValue::as_array)
            .expect("sessions array");
        assert!(
            !sessions
                .iter()
                .any(|s| s.get("session_id").and_then(JsonValue::as_str) == Some("s-trunc")),
            "truncated session.register frame must not execute"
        );
    }

    assert!(server.shutdown().expect("shutdown"));
}

#[test]
fn fos_p7br_lost_mail_ack_lease_conflict_honest_posture_and_redaction() {
    let dir = CleanupDir(temp_profile_dir("p7br"));
    let jail = ProfileJail::open(&dir.0).expect("jail");
    let server = HostedServer::start(jail).expect("server");
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut mcp = McpUnixClient::new(&server);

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
            JsonValue::obj(vec![(
                "path",
                JsonValue::str_val("crates/sched/src/lib.rs"),
            )]),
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
            JsonValue::obj(vec![(
                "path",
                JsonValue::str_val("crates/sched/src/lib.rs"),
            )]),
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
    let mut mcp = McpUnixClient::new(&server);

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
        rec_a_data
            .get("execution_count")
            .and_then(JsonValue::as_u64),
        Some(0)
    );
    assert_eq!(
        rec_a_data
            .get("effect_repeated")
            .and_then(JsonValue::as_bool),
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
        rec_b_data
            .get("execution_count")
            .and_then(JsonValue::as_u64),
        Some(1)
    );
    assert_eq!(
        rec_b_data
            .get("effect_repeated")
            .and_then(JsonValue::as_bool),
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
    verify_durable_swarm_retries();
}

fn verify_durable_swarm_retries() {
    use hosted_plane::workflow::{workspace_budget_carve, workspace_init};

    let root = CleanupDir(temp_profile_dir("swarm-retry"));
    let profile = root.0.join("profile");
    let ws = root.0.join("ws");
    fs::create_dir_all(ws.join("swarm/demo")).unwrap();
    fs::write(ws.join("swarm/blocked"), b"not a directory").unwrap();
    let shared = ws.join("swarm/demo/shared.txt");
    fs::write(&shared, b"original").unwrap();
    workspace_init(&profile, &ws, 100, 10, 10).unwrap();
    // A pre-receipt client could have left a child grant without a run ID record.
    workspace_budget_carve(&profile, &ws, "old-agent-1", 10, 1, 1).unwrap();
    let launch = |path: &Path| {
        HostedServer::start_with_workspace(ProfileJail::open(path).unwrap(), ws.clone()).unwrap()
    };
    let server = launch(&profile);
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let run = "workspace.swarm.run";
    let status = "workspace.swarm.status";
    let key = JsonValue::obj(vec![("run_id", JsonValue::str_val("demo"))]);
    let args = JsonValue::obj(vec![
        ("run_id", JsonValue::str_val("demo")),
        ("agents", JsonValue::Int(2)),
        ("undo", JsonValue::Bool(true)),
    ]);
    let code = |reply: &JsonValue| reply.get("error").unwrap().get("code").unwrap().clone();
    let journal = profile.join("witness.log");
    let before = fs::read(&journal).unwrap();
    let receipt = fos.call("alice", true, "first", run, args.clone()).unwrap();
    assert_eq!(
        receipt.get("ok"),
        Some(&JsonValue::Bool(true)),
        "{receipt:?}"
    );
    assert_eq!(fs::read(&shared).unwrap(), b"original");
    assert!(!ws.join("swarm/demo/agent-1.txt").exists());
    let bytes = fs::read(&journal).unwrap();
    assert!(bytes.starts_with(&before));
    let data = receipt.get("data").unwrap();
    let mut mcp = McpUnixClient::new(&server);
    let lookup = mcp
        .call_tool("alice", true, "lost", status, key.clone())
        .unwrap();
    let reply = lookup.get("result").unwrap().get("envelope").unwrap();
    assert_eq!(reply.get("ok"), Some(&JsonValue::Bool(true)), "{reply:?}");
    let saved = reply.get("data").unwrap();
    assert_eq!(saved.get("op_id"), data.get("op_id"));
    assert_eq!(saved.get("replayed"), Some(&JsonValue::Bool(true)));
    assert_eq!(data.get("replayed"), Some(&JsonValue::Bool(false)));
    let tools = mcp.tools_list(true).unwrap();
    assert!(
        tools
            .get("result")
            .unwrap()
            .get("tools")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t.get("name").and_then(JsonValue::as_str) == Some(status))
    );
    fs::write(&shared, b"later change").unwrap();
    let replay = fos.call("alice", true, "retry", run, args.clone()).unwrap();
    assert_eq!(replay.get("data"), Some(saved));
    let denied = fos.call("bob", true, "other", status, key.clone()).unwrap();
    assert_eq!(code(&denied), JsonValue::str_val("OUTCOME_UNKNOWN"));
    assert!(
        !denied
            .to_canonical_string()
            .contains(data.get("op_id").unwrap().as_str().unwrap())
    );
    let probe = fos
        .call(
            "bob",
            true,
            "probe",
            "op.reconcile",
            JsonValue::obj(vec![("op_id", data.get("op_id").unwrap().clone())]),
        )
        .unwrap();
    assert_eq!(
        probe.get("data").unwrap().get("status"),
        Some(&JsonValue::str_val("NotFound"))
    );
    let reconcile = JsonValue::obj(vec![("op_id", data.get("op_id").unwrap().clone())]);
    let recovered = fos
        .call("alice", true, "mine", "op.reconcile", reconcile.clone())
        .unwrap();
    assert_eq!(recovered.get("data").unwrap().get("receipt"), Some(saved));
    // Filtering Atlas for an agent does not make that agent the caller.
    for who in ["bob", "alice"] {
        let view = fos
            .call(
                who,
                true,
                "view",
                "workspace.atlas",
                JsonValue::obj(vec![("agent", JsonValue::str_val("alice"))]),
            )
            .unwrap();
        let records = view
            .get("data")
            .unwrap()
            .get("records")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(
            records.iter().any(|r| r.get("op_id") == data.get("op_id")),
            who == "alice"
        );
    }
    for (who, method, request, expected) in [
        ("bob", run, args.clone(), "IDEMPOTENCY_CONFLICT"),
        ("alice", run, key.clone(), "IDEMPOTENCY_CONFLICT"),
        ("alice", status, args.clone(), "INVALID_ARGUMENT"),
        (
            "alice",
            run,
            parse_json(r#"{"run_id":"old"}"#).unwrap(),
            "OUTCOME_UNKNOWN",
        ),
        (
            "alice",
            run,
            parse_json(r#"{"run_id":"short","agents":8}"#).unwrap(),
            "BUDGET_EXCEEDED",
        ),
        (
            "alice",
            run,
            parse_json(r#"{"run_id":"bad","agents":-1}"#).unwrap(),
            "INVALID_ARGUMENT",
        ),
        (
            "alice",
            run,
            parse_json(r#"{"run_id":"bad","undo":1}"#).unwrap(),
            "INVALID_ARGUMENT",
        ),
        (
            "alice",
            run,
            parse_json(r#"{"run_id":"bad","extra":1}"#).unwrap(),
            "INVALID_ARGUMENT",
        ),
        (
            "alice",
            run,
            parse_json(r#"{"run_id":"blocked","agents":2}"#).unwrap(),
            "LEASE_CONFLICT",
        ),
    ] {
        let reply = fos.call(who, true, "refuse", method, request).unwrap();
        assert_eq!(code(&reply), JsonValue::str_val(expected), "{reply:?}");
    }
    assert!(server.shutdown().unwrap());
    assert_eq!(fs::read(&journal).unwrap(), bytes);
    assert_eq!(
        fs::read(ws.join("swarm/blocked")).unwrap(),
        b"not a directory"
    );

    // Replay real durable prefixes, including a charged edit and a completed
    // undo without a final receipt. No Atlas file or Depot accompanies them.
    let records =
        HostedWitness::verify_and_read_all(&ProfileJail::open(&profile).unwrap(), "witness.log")
            .unwrap();
    let first = data.get("before_witness_seq").unwrap().as_u64().unwrap() as usize;
    let edit = records
        .iter()
        .find(|r| {
            r.kind == WitnessKind::OpCommit
                && r.payload.get("method").and_then(JsonValue::as_str) == Some("workspace.edit")
        })
        .unwrap();
    assert_eq!(records[first].kind, WitnessKind::OpIntent);
    assert_eq!(records[first].op_id, records.last().unwrap().op_id);
    for count in [
        first + 1,
        edit.seq as usize,
        records.len() - 1,
        records.len(),
    ] {
        let cold = root.0.join(format!("cold-{count}"));
        fs::create_dir(&cold).unwrap();
        let prefix: Vec<u8> = bytes
            .split_inclusive(|b| *b == b'\n')
            .take(count)
            .flatten()
            .copied()
            .collect();
        fs::write(cold.join("witness.log"), &prefix).unwrap();
        let server = launch(&cold);
        let mut client = FosUnixClient::new(server.nerve_socket().to_path_buf());
        for (method, request) in [(status, key.clone()), (run, args.clone())] {
            let reply = client
                .call("alice", true, "recover", method, request)
                .unwrap();
            if count == records.len() {
                assert_eq!(reply.get("data"), Some(saved));
            } else {
                assert_eq!(code(&reply), JsonValue::str_val("OUTCOME_UNKNOWN"));
                let error = reply.get("error").unwrap();
                let evidence = error.get("evidence").unwrap();
                assert_eq!(
                    evidence.get("intent_seq"),
                    Some(&JsonValue::Int(first as i64 + 1))
                );
                assert_eq!(
                    evidence.get("witness_head_seq"),
                    Some(&JsonValue::Int(count as i64))
                );
                assert_eq!(error.get("retryable"), Some(&JsonValue::Bool(false)));
            }
        }
        assert!(server.shutdown().unwrap());
        assert_eq!(fs::read(cold.join("witness.log")).unwrap(), prefix);
        assert_eq!(fs::read(&shared).unwrap(), b"later change");
        if count == records.len() - 1 {
            // A valid hash chain with the wrong handoff is still not proof.
            let mut log =
                HostedWitness::open(&ProfileJail::open(&cold).unwrap(), "witness.log").unwrap();
            let mut payload = records.last().unwrap().payload.clone();
            let JsonValue::Object(fields) = &mut payload else {
                panic!()
            };
            let Some(JsonValue::Object(receipt)) = fields.get_mut("receipt") else {
                panic!()
            };
            receipt.insert("fence_token_2".into(), JsonValue::Int(999));
            log.append(
                &records[first].op_id,
                "alice",
                WitnessKind::OpCommit,
                payload,
            )
            .unwrap();
            let altered = fs::read(cold.join("witness.log")).unwrap();
            let server = launch(&cold);
            let mut client = FosUnixClient::new(server.nerve_socket().to_path_buf());
            for (method, request) in [(status, &key), (run, &args), ("op.reconcile", &reconcile)] {
                let reply = client
                    .call("alice", true, "bad", method, request.clone())
                    .unwrap();
                assert_eq!(code(&reply), JsonValue::str_val("OUTCOME_UNKNOWN"));
            }
            assert!(server.shutdown().unwrap());
            assert_eq!(fs::read(cold.join("witness.log")).unwrap(), altered);
            assert_eq!(fs::read(&shared).unwrap(), b"later change");

            // A tampered inner carve amount, edit principal, or undo target that
            // still passes projection replay with a hash-valid final receipt must
            // fail closed as OUTCOME_UNKNOWN.
            for (label, mutate) in [
                (
                    "carve-amount",
                    Box::new(|rec: &mut hosted_plane::witness::WitnessRecord| {
                        if rec.kind == WitnessKind::OpCommit
                            && rec.payload.get("method").and_then(JsonValue::as_str)
                                == Some("budget.carve")
                            && let JsonValue::Object(fields) = &mut rec.payload
                            && let Some(JsonValue::Object(receipt)) = fields.get_mut("receipt")
                            && receipt.get("child").and_then(JsonValue::as_str)
                                == Some("demo-agent-1")
                        {
                            receipt.insert("amount".into(), JsonValue::Int(12));
                        }
                    })
                        as Box<dyn Fn(&mut hosted_plane::witness::WitnessRecord)>,
                ),
                (
                    "edit-principal",
                    Box::new(|rec: &mut hosted_plane::witness::WitnessRecord| {
                        if matches!(rec.kind, WitnessKind::OpIntent | WitnessKind::OpCommit)
                            && rec.payload.get("method").and_then(JsonValue::as_str)
                                == Some("workspace.edit")
                            && rec.principal == "demo-agent-1"
                        {
                            rec.principal = "demo-agent-2".into();
                        }
                    }),
                ),
                (
                    "undo-target",
                    Box::new(|rec: &mut hosted_plane::witness::WitnessRecord| {
                        if rec.kind == WitnessKind::OpCommit
                            && rec.payload.get("method").and_then(JsonValue::as_str)
                                == Some("workspace.undo")
                            && let JsonValue::Object(fields) = &mut rec.payload
                            && let Some(JsonValue::Object(receipt)) = fields.get_mut("receipt")
                        {
                            receipt.insert(
                                "undone_edit_op_id".into(),
                                JsonValue::str_val("op-wrong-edit"),
                            );
                        }
                    }),
                ),
            ] {
                let bad_dir = root.0.join(format!("tamper-{label}"));
                let bad_jail = ProfileJail::open(&bad_dir).unwrap();
                let mut bad_log = HostedWitness::open(&bad_jail, "witness.log").unwrap();
                for orig in &records {
                    let mut rec = orig.clone();
                    mutate(&mut rec);
                    bad_log
                        .append(&rec.op_id, &rec.principal, rec.kind, rec.payload)
                        .unwrap();
                }
                let bad_bytes = fs::read(bad_dir.join("witness.log")).unwrap();
                let srv = launch(&bad_dir);
                let mut cli = FosUnixClient::new(srv.nerve_socket().to_path_buf());
                for (method, request) in
                    [(status, &key), (run, &args), ("op.reconcile", &reconcile)]
                {
                    let reply = cli
                        .call("alice", true, label, method, request.clone())
                        .unwrap();
                    assert_eq!(
                        code(&reply),
                        JsonValue::str_val("OUTCOME_UNKNOWN"),
                        "tamper {label} via {method}: {reply:?}"
                    );
                }
                assert!(srv.shutdown().unwrap());
                assert_eq!(fs::read(bad_dir.join("witness.log")).unwrap(), bad_bytes);
            }
        }
    }

    // Blocked ws/swarm (file) and symlinked ws/swarm or ws/swarm/<id> must fail before intent.
    let anc_profile = root.0.join("anc-prof");
    let anc_ws = root.0.join("anc-ws");
    fs::create_dir(&anc_ws).unwrap();
    fs::write(anc_ws.join("swarm"), b"file-blocks-swarm-dir").unwrap();
    workspace_init(&anc_profile, &anc_ws, 100, 10, 10).unwrap();
    let anc_before = fs::read(anc_profile.join("witness.log")).unwrap();
    let anc_srv = HostedServer::start_with_workspace(
        ProfileJail::open(&anc_profile).unwrap(),
        anc_ws.clone(),
    )
    .unwrap();
    let mut anc_cli = FosUnixClient::new(anc_srv.nerve_socket().to_path_buf());
    let blocked_root = anc_cli
        .call(
            "alice",
            true,
            "anc-file",
            run,
            parse_json(r#"{"run_id":"f1","agents":2}"#).unwrap(),
        )
        .unwrap();
    assert_eq!(code(&blocked_root), JsonValue::str_val("LEASE_CONFLICT"));
    assert_eq!(
        fs::read(anc_profile.join("witness.log")).unwrap(),
        anc_before
    );
    assert!(anc_srv.shutdown().unwrap());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = root.0.join("outside-dir");
        fs::create_dir(&outside).unwrap();
        let sym_profile = root.0.join("sym-prof");
        let sym_ws = root.0.join("sym-ws");
        fs::create_dir_all(sym_ws.join("swarm")).unwrap();
        symlink(&outside, sym_ws.join("swarm/linked")).unwrap();
        workspace_init(&sym_profile, &sym_ws, 100, 10, 10).unwrap();
        let sym_before = fs::read(sym_profile.join("witness.log")).unwrap();
        let sym_srv = HostedServer::start_with_workspace(
            ProfileJail::open(&sym_profile).unwrap(),
            sym_ws.clone(),
        )
        .unwrap();
        let mut sym_cli = FosUnixClient::new(sym_srv.nerve_socket().to_path_buf());
        let sym_refused = sym_cli
            .call(
                "alice",
                true,
                "anc-sym",
                run,
                parse_json(r#"{"run_id":"linked","agents":2}"#).unwrap(),
            )
            .unwrap();
        assert_eq!(
            code(&sym_refused),
            JsonValue::str_val("WORKSPACE_ESCAPE_REFUSED")
        );
        assert_eq!(
            fs::read(sym_profile.join("witness.log")).unwrap(),
            sym_before
        );
        assert!(sym_srv.shutdown().unwrap());
    }
}

// Use a new process on each call. Neither an in-memory dedup table nor the
// contents of the file can establish that a particular edit committed.
fn verify_durable_edit_retries() {
    use hosted_plane::workflow::{
        WorkspaceProfile, WorkspaceProjection, workspace_budget_carve, workspace_edit,
        workspace_edit_status, workspace_init, workspace_lease_acquire, workspace_lease_release,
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
        workspace_lease_acquire(&profile, &ws, "alice", path, "retry test", None).unwrap();
    }
    let edit = |path: &str, cost: &str, content: &str, key: &str| {
        let out = Command::new(hosted_plane_bin())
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
    assert_eq!(
        data.get("budget_available_after")
            .and_then(JsonValue::as_u64),
        Some(88)
    );
    let journal = profile.join("witness.log");
    let cut = fs::read(&journal).unwrap();
    let status = |dir: &Path, key: &str| {
        let out = Command::new(hosted_plane_bin())
            .args(["workspace-edit-status", "--profile"])
            .arg(dir)
            .arg("--workspace")
            .arg(&ws)
            .args(["--agent", "alice", "--idempotency-key", key])
            .output()
            .unwrap();
        let reply = parse_json(std::str::from_utf8(&out.stdout).unwrap().trim()).unwrap();
        (out.status.code().unwrap(), reply)
    };
    // Recover by key without giving the new process the original operation ID.
    let (rc, recovered) = status(&profile, "one");
    assert_eq!(rc, 0);
    assert_eq!(
        recovered.get("data").unwrap().get("op_id"),
        data.get("op_id")
    );
    assert_eq!(status(&profile, "missing").0, 11);
    let (rc, repeated) = edit("./first", "2", "B", "one");
    assert_eq!(rc, 0);
    let replay = repeated.get("data").unwrap();
    assert_eq!(replay.get("op_id"), data.get("op_id"));
    assert_eq!(replay.get("charged"), Some(&JsonValue::Int(0)));
    assert_eq!(replay.get("replayed"), Some(&JsonValue::Bool(true)));
    for (path, cost, content) in [
        ("second", "2", "B"),
        ("first", "3", "B"),
        ("first", "2", "C"),
    ] {
        let (rc, refused) = edit(path, cost, content, "one");
        assert_eq!(rc, 4, "changed arguments on {path} with cost {cost}");
        assert_eq!(
            refused
                .get("error")
                .unwrap()
                .get("code")
                .and_then(JsonValue::as_str),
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
    assert_eq!(state.child_budgets["alice"].spent(), 2);
    assert_eq!(state.child_budgets["alice"].unsettled_exposure_total(), 0);
    assert_eq!(state.active_leases.all().count(), 2);
    let atlas = HostedAtlas::rebuild_from_records(&records).unwrap();
    let op = &atlas.operations[data.get("op_id").unwrap().as_str().unwrap()];
    assert_eq!(op.commit_seq, data.get("witness_seq").unwrap().as_u64());
    assert_eq!(op.execution_count, 1);
    assert_eq!(
        op.receipt.as_ref().unwrap().get("cost"),
        Some(&JsonValue::Int(2))
    );
    let missing = root.0.join("missing");
    assert_eq!(status(&missing, "one").0, 11);
    assert!(!missing.exists());
    // A nonexistent live host path or dangling symlink must fail closed with
    // LIVE_PATH_FORBIDDEN rather than OUTCOME_UNKNOWN.
    let live_err = workspace_edit_status(
        Path::new("/etc/frankenos-nonexistent-profile"),
        &ws,
        "alice",
        "one",
    )
    .unwrap_err();
    assert_eq!(live_err.code, "LIVE_PATH_FORBIDDEN");
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dangling = root.0.join("dangling-profile");
        symlink("/etc/frankenos-nonexistent-profile", &dangling).unwrap();
        let sym_err = workspace_edit_status(&dangling, &ws, "alice", "one").unwrap_err();
        assert_eq!(sym_err.code, "LIVE_PATH_FORBIDDEN");
    }

    // Generic op.reconcile must enforce caller scope and active-lease disclosure
    // for workspace.edit just like workspace.edit.status.
    let edit_op_id = data.get("op_id").unwrap().clone();
    let rec_args = JsonValue::obj(vec![("op_id", edit_op_id.clone())]);
    {
        let srv =
            HostedServer::start_with_workspace(ProfileJail::open(&profile).unwrap(), ws.clone())
                .unwrap();
        let mut cli = FosUnixClient::new(srv.nerve_socket().to_path_buf());
        let bob_probe = cli
            .call("bob", true, "rec-bob", "op.reconcile", rec_args.clone())
            .unwrap();
        assert_eq!(
            bob_probe.get("data").and_then(|d| d.get("status")),
            Some(&JsonValue::str_val("NotFound"))
        );
        let alice_ok = cli
            .call("alice", true, "rec-alice", "op.reconcile", rec_args.clone())
            .unwrap();
        assert_eq!(
            alice_ok.get("data").and_then(|d| d.get("status")),
            Some(&JsonValue::str_val("Committed"))
        );
        assert_eq!(
            alice_ok
                .get("data")
                .and_then(|d| d.get("receipt"))
                .and_then(|r| r.get("path")),
            Some(&JsonValue::str_val("first"))
        );
        assert!(srv.shutdown().unwrap());
    }

    // Reject flag-like values passed to hosted-plane workspace-edit metadata options.
    let flag_val_rc = Command::new(hosted_plane_bin())
        .args(["workspace-edit", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&ws)
        .args([
            "--agent",
            "alice",
            "--path",
            "first",
            "--content",
            "B",
            "--idempotency-key",
            "--cost",
        ])
        .output()
        .unwrap()
        .status
        .code();
    assert_eq!(flag_val_rc, Some(2));
    assert_eq!(fs::read(&journal).unwrap(), cut);

    // Replay the actual durable prefix through the last intent in a fresh
    // profile. The target already contains B, which cannot prove commitment.
    let partial = root.0.join("partial");
    let partial_jail = ProfileJail::open(&partial).unwrap();
    let mut witness = HostedWitness::open(&partial_jail, "witness.log").unwrap();
    let (commit, prefix) = records.split_last().unwrap();
    assert_eq!(commit.kind, WitnessKind::OpCommit);
    assert_eq!(prefix.last().unwrap().kind, WitnessKind::OpIntent);
    for rec in prefix {
        let replayed = witness
            .append(&rec.op_id, &rec.principal, rec.kind, rec.payload.clone())
            .unwrap();
        assert_eq!(&replayed, rec);
    }
    let partial_cut = fs::read(partial.join("witness.log")).unwrap();
    let (rc, unknown) = status(&partial, "one");
    assert_eq!(rc, 11);
    let error = unknown.get("error").unwrap();
    assert_eq!(error.get("retryable"), Some(&JsonValue::Bool(false)));
    assert_eq!(
        error.get("wrote").and_then(JsonValue::as_str),
        Some("unknown")
    );
    let evidence = error.get("evidence").unwrap();
    assert_eq!(evidence.get("op_id"), data.get("op_id"));
    assert!(!partial.join("atlas.view").exists());
    assert!(!partial.join("depot").exists());
    let pending = WorkspaceProjection::replay(prefix).unwrap();
    assert_eq!(pending.child_budgets["alice"].available(), 88);
    assert_eq!(pending.child_budgets["alice"].spent(), 0);
    assert_eq!(pending.child_budgets["alice"].unsettled_exposure_total(), 2);
    let retry = workspace_edit(
        WorkspaceProfile::offline(&partial),
        &ws,
        "alice",
        "first",
        b"B",
        2,
        Some("one"),
    );
    assert_eq!(retry.unwrap_err().code, "OUTCOME_UNKNOWN");
    assert_eq!(fs::read(partial.join("witness.log")).unwrap(), partial_cut);

    // Hold the same exclusion primitive as a live writer. A new process
    // must not enter the read/modify/append sequence on stale state.
    let held = fs::File::open(&profile).unwrap();
    held.try_lock().unwrap();
    let (rc, busy) = edit("second", "2", "B", "two");
    assert_ne!(rc, 0);
    assert_eq!(
        busy.get("error")
            .unwrap()
            .get("code")
            .and_then(JsonValue::as_str),
        Some("WORKSPACE_BUSY")
    );
    assert_eq!(fs::read(&journal).unwrap(), cut);
    assert_eq!(fs::read(ws.join("second")).unwrap(), b"P");
    drop(held);
    assert_eq!(edit("second", "2", "B", "two").0, 0);
    assert_eq!(fs::read(ws.join("second")).unwrap(), b"B");

    // Re-encode both real edits with the pre-v1 receipt layout and the old
    // cross-path key collision. Avoid attributing either operation to a retry.
    let legacy = root.0.join("legacy");
    let legacy_jail = ProfileJail::open(&legacy).unwrap();
    let mut old = HostedWitness::open(&legacy_jail, "witness.log").unwrap();
    for rec in HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap() {
        let mut payload = rec.payload;
        if let JsonValue::Object(fields) = &mut payload {
            fields.remove("edit_key_v1");
            if let Some(JsonValue::Object(receipt)) = fields.get_mut("receipt")
                && receipt.remove("edit_key_v1").is_some()
            {
                receipt.insert("idempotency_key".into(), JsonValue::str_val("one"));
            }
        }
        old.append(&rec.op_id, &rec.principal, rec.kind, payload)
            .unwrap();
        if rec.seq == op.commit_seq.unwrap() {
            assert_eq!(status(&legacy, "one").0, 0);
        }
    }
    assert_eq!(status(&legacy, "one").0, 11);
    let historical = WorkspaceProjection::replay(old.records()).unwrap();
    assert_eq!(historical.edits.len(), 2);
    assert_eq!(historical.child_budgets["alice"].spent(), 4);
    assert_eq!(historical.child_budgets["alice"].available(), 86);

    // Discard the entire reply, including the operation ID. Recover by key
    // and repeat with an explicit default cost from another process.
    let lost_reply = || {
        let mut cmd = Command::new(hosted_plane_bin());
        cmd.args(["workspace-edit", "--profile"])
            .arg(&profile)
            .arg("--workspace")
            .arg(&ws)
            .args(["--agent", "alice", "--path", "second", "--content", "C"])
            .args(["--idempotency-key", "lost"])
            .stdout(std::process::Stdio::null());
        cmd
    };
    let before = fs::read(&journal).unwrap();
    for args in [
        ["--path", "first"],
        ["--cost", "-1"],
        ["--idempotency-key", "other"],
    ] {
        assert_eq!(
            lost_reply().args(args).output().unwrap().status.code(),
            Some(2)
        );
        assert_eq!(fs::read(&journal).unwrap(), before);
    }
    assert!(lost_reply().status().unwrap().success());
    let post_commit = fs::read(&journal).unwrap();
    let (rc, found) = status(&profile, "lost");
    assert_eq!(rc, 0);
    let recovered = found.get("data").unwrap();
    assert_eq!(
        recovered.get("budget_available_after"),
        Some(&JsonValue::Int(85))
    );
    let (rc, exact) = edit("second", "1", "C", "lost");
    assert_eq!(rc, 0);
    assert_eq!(exact.get("data"), Some(recovered));
    assert_eq!(fs::read(&journal).unwrap(), post_commit);
    assert_eq!(fs::read(ws.join("second")).unwrap(), b"C");
    // alice keeps both leases for the retry below, so this takes force (`fos-zckc7.12`).
    let leased = workspace_undo(&profile, &ws, "operator", None, None, false).unwrap_err();
    assert_eq!(leased.code, "LEASE_CONFLICT");
    assert_eq!(fs::read(&journal).unwrap(), post_commit);
    assert_eq!(fs::read(ws.join("second")).unwrap(), b"C");
    let undone = workspace_undo(&profile, &ws, "operator", None, None, true).unwrap();
    let overridden = undone.get("data").unwrap().get("overridden_leases");
    assert_eq!(overridden.unwrap().as_array().unwrap().len(), 2);
    let (rc, after_undo) = edit("first", "2", "B", "one");
    assert_eq!(rc, 0);
    assert_eq!(
        after_undo.get("data").unwrap().get("op_id"),
        data.get("op_id")
    );
    assert_eq!(fs::read(ws.join("first")).unwrap(), b"A");
    assert_eq!(fs::read(ws.join("second")).unwrap(), b"P");
    workspace_lease_release(&profile, &ws, "alice", "first").unwrap();
    let withheld = workspace_edit_status(&profile, &ws, "alice", "one").unwrap_err();
    assert_eq!(withheld.code, "LEASE_REQUIRED");
    assert_eq!(withheld.details, JsonValue::Null);
    // Once alice releases her lease, op.reconcile must also withhold the receipt.
    {
        let srv =
            HostedServer::start_with_workspace(ProfileJail::open(&profile).unwrap(), ws.clone())
                .unwrap();
        let mut cli = FosUnixClient::new(srv.nerve_socket().to_path_buf());
        let alice_withheld = cli
            .call(
                "alice",
                true,
                "rec-after-rel",
                "op.reconcile",
                rec_args.clone(),
            )
            .unwrap();
        assert_eq!(
            alice_withheld
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("LEASE_REQUIRED")
        );
        assert!(!alice_withheld.to_canonical_string().contains("post_digest"));
        assert!(srv.shutdown().unwrap());
    }
    workspace_lease_acquire(&profile, &ws, "bob", "first", "new owner", None).unwrap();
    // Even after bob holds the lease on `first`, op.reconcile must not expose alice's edit.
    {
        let srv =
            HostedServer::start_with_workspace(ProfileJail::open(&profile).unwrap(), ws.clone())
                .unwrap();
        let mut cli = FosUnixClient::new(srv.nerve_socket().to_path_buf());
        let bob_after_acq = cli
            .call("bob", true, "rec-bob-acq", "op.reconcile", rec_args)
            .unwrap();
        assert_eq!(
            bob_after_acq.get("data").and_then(|d| d.get("status")),
            Some(&JsonValue::str_val("NotFound"))
        );

        // Fail-closed bus regressions: config.views symlink escape, invalid vault role,
        // non-bool approval vote, negative capsule expected_capture_seq, negative budget carve.
        #[cfg(unix)]
        {
            let outside_etc = CleanupDir(temp_profile_dir("cfg-etc-out"));
            let escape_zone = ws.join("zones").join("escape");
            fs::create_dir_all(&escape_zone).unwrap();
            std::os::unix::fs::symlink(&outside_etc.0, escape_zone.join("etc")).unwrap();
            let cfg_esc = cli
                .call(
                    "operator",
                    true,
                    "cfg-views-symlink",
                    "config.views",
                    JsonValue::obj(vec![("zone", JsonValue::str_val("escape"))]),
                )
                .unwrap();
            assert_eq!(
                cfg_esc
                    .get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(JsonValue::as_str),
                Some("WORKSPACE_ESCAPE_REFUSED")
            );
            assert!(!outside_etc.0.join("resolv.conf").exists());
            let _ = fs::remove_dir_all(ws.join("zones"));
        }
        let bad_role = cli
            .call(
                "operator",
                true,
                "sec-bad-role",
                "secret.add",
                JsonValue::obj(vec![
                    ("secret_id", JsonValue::str_val("s1")),
                    ("value", JsonValue::str_val("v1")),
                    ("role", JsonValue::str_val("bogus")),
                ]),
            )
            .unwrap();
        assert_eq!(
            bad_role
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("INVALID_ARGUMENT")
        );
        let bad_vote = cli
            .call(
                "reviewer",
                true,
                "appr-bad-bool",
                "approval.vote",
                JsonValue::obj(vec![
                    ("operation_id", JsonValue::str_val("op-x")),
                    ("signed_challenge_digest", JsonValue::str_val("d")),
                    ("presented_compensation_summary", JsonValue::str_val("c")),
                    ("presence_nonce", JsonValue::str_val("n")),
                    ("approved", JsonValue::str_val("false")),
                ]),
            )
            .unwrap();
        assert_eq!(
            bad_vote
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("INVALID_ARGUMENT")
        );
        let bad_cap = cli
            .call(
                "alice",
                true,
                "cap-neg-seq",
                "capsule.assemble",
                JsonValue::obj(vec![("expected_capture_seq", JsonValue::Int(-1))]),
            )
            .unwrap();
        assert_eq!(
            bad_cap
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("INVALID_ARGUMENT")
        );
        let bad_carve = cli
            .call(
                "operator",
                true,
                "carve-neg",
                "workspace.budget.carve",
                JsonValue::obj(vec![
                    ("agent", JsonValue::str_val("carol")),
                    ("amount", JsonValue::Int(-5)),
                ]),
            )
            .unwrap();
        assert_eq!(
            bad_carve
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("INVALID_ARGUMENT")
        );

        assert!(srv.shutdown().unwrap());
    }
    workspace_edit(
        WorkspaceProfile::offline(&profile),
        &ws,
        "bob",
        "first",
        b"C",
        1,
        Some("one"),
    )
    .unwrap();
    assert_eq!(fs::read(ws.join("first")).unwrap(), b"C");
    let (rc, refused) = edit("first", "2", "B", "one");
    assert_eq!((rc, verdict(&refused)), (5, "LEASE_REQUIRED"));
    assert_eq!(fs::read(ws.join("first")).unwrap(), b"C");
    verify_zckc7_1_epoch_session_dry_run_and_compaction();
    verify_bus_hardening_n34();
}

fn verify_bus_hardening_n34() {
    use hosted_plane::atlas::HostedAtlas;
    use hosted_plane::witness::HostedWitness;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let root = CleanupDir(temp_profile_dir("bus-n34"));
    let profile = root.0.join("profile");
    let ws = root.0.join("workspace");
    fs::create_dir_all(&profile).unwrap();
    fs::create_dir_all(&ws).unwrap();

    // H8: HostedServer::start refuses to unlink a pre-existing regular file at nerve.sock.
    fs::write(profile.join("nerve.sock"), b"do-not-unlink").unwrap();
    let jail_blocked = ProfileJail::open(&profile).unwrap();
    assert!(
        HostedServer::start_with_workspace(jail_blocked, ws.clone()).is_err(),
        "start must refuse to unlink non-socket nerve.sock"
    );
    assert_eq!(
        fs::read(profile.join("nerve.sock")).unwrap(),
        b"do-not-unlink"
    );
    fs::remove_file(profile.join("nerve.sock")).unwrap();

    let jail = ProfileJail::open(&profile).unwrap();
    let srv = HostedServer::start_with_workspace(jail.clone(), ws.clone()).unwrap();
    let mut cli = FosUnixClient::new(srv.nerve_socket().to_path_buf());
    let err_code = |v: &JsonValue| {
        v.get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str)
            .map(String::from)
    };

    // H1: Malformed frames missing request_id / principal / method fail closed with INVALID_ARGUMENT.
    {
        let mut s = UnixStream::connect(srv.nerve_socket()).unwrap();
        s.write_all(b"{\"method\":\"atlas.query\",\"args\":{}}\n")
            .unwrap();
        let mut line = String::new();
        BufReader::new(s).read_line(&mut line).unwrap();
        let rep = hosted_plane::json::parse_json(line.trim()).unwrap();
        assert_eq!(err_code(&rep).as_deref(), Some("INVALID_ARGUMENT"));
    }

    // H8: Idle slowloris peer on nerve.sock must NOT block another client's RPC.
    let _slowloris = UnixStream::connect(srv.nerve_socket()).unwrap();
    let lease_ok = cli
        .call(
            "alice",
            true,
            "op-n34-lease",
            "lease.acquire",
            JsonValue::obj(vec![("path", JsonValue::str_val("src/lib.rs"))]),
        )
        .unwrap();
    assert_eq!(lease_ok.get("ok").and_then(JsonValue::as_bool), Some(true));

    // H1: Conflicting op_id across methods/principals (including approval.vote / service.stop)
    // must fail closed with OP_ID_CONFLICT WITHOUT corrupting witness.log!
    let conflict_vote = cli
        .call(
            "bob",
            true,
            "op-n34-lease",
            "approval.vote",
            JsonValue::obj(vec![
                ("operation_id", JsonValue::str_val("op-x")),
                ("signed_challenge_digest", JsonValue::str_val("d")),
                ("presented_compensation_summary", JsonValue::str_val("c")),
                ("presence_nonce", JsonValue::str_val("n")),
            ]),
        )
        .unwrap();
    assert_eq!(err_code(&conflict_vote).as_deref(), Some("OP_ID_CONFLICT"));

    // H6: op.reconcile hides alice's lease.acquire from foreign principal bob.
    let foreign_rec = cli
        .call(
            "bob",
            true,
            "op-n34-rec-bob",
            "op.reconcile",
            JsonValue::obj(vec![("op_id", JsonValue::str_val("op-n34-lease"))]),
        )
        .unwrap();
    assert_eq!(
        foreign_rec
            .get("data")
            .and_then(|d| d.get("status"))
            .and_then(JsonValue::as_str),
        Some("NotFound")
    );

    // H6: mail.send rejects idempotency_key reuse with changed body/recipient.
    let mail1 = cli
        .call(
            "alice",
            true,
            "op-n34-mail-1",
            "mail.send",
            JsonValue::obj(vec![
                ("recipient", JsonValue::str_val("bob")),
                ("idempotency_key", JsonValue::str_val("idem-n34")),
                ("subject", JsonValue::str_val("s1")),
                ("body", JsonValue::str_val("body-1")),
            ]),
        )
        .unwrap();
    assert_eq!(mail1.get("ok").and_then(JsonValue::as_bool), Some(true));
    let mail_conflict = cli
        .call(
            "alice",
            true,
            "op-n34-mail-2",
            "mail.send",
            JsonValue::obj(vec![
                ("recipient", JsonValue::str_val("bob")),
                ("idempotency_key", JsonValue::str_val("idem-n34")),
                ("subject", JsonValue::str_val("s1")),
                ("body", JsonValue::str_val("DIFFERENT-BODY")),
            ]),
        )
        .unwrap();
    assert_eq!(err_code(&mail_conflict).as_deref(), Some("IDEM_CONFLICT"));

    // H2: session.replay refuses client-supplied cleared=true for both own and foreign principals.
    let bad_replay = cli
        .call(
            "bob",
            true,
            "op-n34-replay",
            "session.replay",
            JsonValue::obj(vec![
                ("principal", JsonValue::str_val("alice")),
                ("cleared", JsonValue::Bool(true)),
            ]),
        )
        .unwrap();
    assert_eq!(err_code(&bad_replay).as_deref(), Some("PERMISSION_DENIED"));

    // H3: approval.challenge / approval.vote / audit.record reject spoofed principals & client clocks.
    let bad_proposer = cli
        .call(
            "mallory",
            true,
            "op-n34-appr-1",
            "approval.challenge",
            JsonValue::obj(vec![
                ("operation_id", JsonValue::str_val("ap-1")),
                ("proposer_id", JsonValue::str_val("alice")),
                ("effect_method", JsonValue::str_val("config.rollback")),
                ("effect_args", JsonValue::str_val("{\"target_revision\":0}")),
                ("compensation_summary", JsonValue::str_val("comp")),
                ("presence_nonce", JsonValue::str_val("nonce")),
            ]),
        )
        .unwrap();
    assert_eq!(
        err_code(&bad_proposer).as_deref(),
        Some("PERMISSION_DENIED")
    );
    let bad_clock = cli
        .call(
            "alice",
            true,
            "op-n34-appr-2",
            "approval.challenge",
            JsonValue::obj(vec![
                ("operation_id", JsonValue::str_val("ap-2")),
                ("effect_method", JsonValue::str_val("config.rollback")),
                ("effect_args", JsonValue::str_val("{\"target_revision\":0}")),
                ("compensation_summary", JsonValue::str_val("comp")),
                ("presence_nonce", JsonValue::str_val("nonce")),
                ("issued_at_ms", JsonValue::Int(12345)),
            ]),
        )
        .unwrap();
    assert_eq!(err_code(&bad_clock).as_deref(), Some("INVALID_ARGUMENT"));
    let bad_reviewer = cli
        .call(
            "mallory",
            true,
            "op-n34-vote-1",
            "approval.vote",
            JsonValue::obj(vec![
                ("operation_id", JsonValue::str_val("ap-1")),
                ("reviewer_id", JsonValue::str_val("bob")),
                ("signed_challenge_digest", JsonValue::str_val("d")),
                ("presented_compensation_summary", JsonValue::str_val("comp")),
                ("presence_nonce", JsonValue::str_val("nonce")),
            ]),
        )
        .unwrap();
    assert_eq!(
        err_code(&bad_reviewer).as_deref(),
        Some("PERMISSION_DENIED")
    );
    let bad_audit = cli
        .call(
            "mallory",
            true,
            "op-n34-audit-1",
            "audit.record",
            JsonValue::obj(vec![
                ("principal", JsonValue::str_val("alice")),
                ("handle_id", JsonValue::str_val("h1")),
                ("subtree", JsonValue::str_val("/ws")),
                ("kind", JsonValue::str_val("read_subtree")),
            ]),
        )
        .unwrap();
    assert_eq!(err_code(&bad_audit).as_deref(), Some("PERMISSION_DENIED"));

    // H5 & H9: oci.import rejects `+`-prefixed hex, host absolute paths, profile-jail paths
    // (without existence oracle), and non-regular directory paths.
    let bad_hex = cli
        .call(
            "operator",
            true,
            "op-n34-oci-hex",
            "oci.import",
            JsonValue::obj(vec![
                ("image", JsonValue::str_val("bad:hex")),
                (
                    "layers",
                    JsonValue::Array(vec![JsonValue::obj(vec![
                        ("path", JsonValue::str_val("layers/a.tar")),
                        (
                            "sha256",
                            JsonValue::str_val(
                                "+a00000000000000000000000000000000000000000000000000000000000000",
                            ),
                        ),
                    ])]),
                ),
            ]),
        )
        .unwrap();
    assert_eq!(err_code(&bad_hex).as_deref(), Some("INVALID_ARGUMENT"));

    let zero_sha = "0".repeat(64);
    for probe_path in [
        "/etc/hosts".to_string(),
        profile.join("witness.log").to_string_lossy().to_string(),
        profile.join("does-not-exist").to_string_lossy().to_string(),
    ] {
        let rep = cli
            .call(
                "operator",
                true,
                &format!("op-n34-oci-probe-{}", probe_path.len()),
                "oci.import",
                JsonValue::obj(vec![
                    ("image", JsonValue::str_val("bad:path")),
                    (
                        "layers",
                        JsonValue::Array(vec![JsonValue::obj(vec![
                            ("path", JsonValue::str_val(&probe_path)),
                            ("sha256", JsonValue::str_val(&zero_sha)),
                        ])]),
                    ),
                ]),
            )
            .unwrap();
        assert_eq!(
            err_code(&rep).as_deref(),
            Some("PERMISSION_DENIED"),
            "oci.import must uniformly refuse {probe_path}"
        );
    }

    fs::create_dir_all(ws.join("not_a_file")).unwrap();
    let dir_layer = cli
        .call(
            "operator",
            true,
            "op-n34-oci-dir",
            "oci.import",
            JsonValue::obj(vec![
                ("image", JsonValue::str_val("bad:dir")),
                (
                    "layers",
                    JsonValue::Array(vec![JsonValue::obj(vec![
                        ("path", JsonValue::str_val("not_a_file")),
                        ("sha256", JsonValue::str_val(&zero_sha)),
                    ])]),
                ),
            ]),
        )
        .unwrap();
    assert_eq!(err_code(&dir_layer).as_deref(), Some("INVALID_LAYER"));

    // H4: crash.unlock-vault with an arbitrary key cannot unlock unharvested private_secret crash.view
    // without authenticated operator SecretsVault unlock.
    let ul = cli
        .call(
            "operator",
            true,
            "op-n34-crash-ul",
            "crash.unlock-vault",
            JsonValue::obj(vec![("vault_key", JsonValue::str_val("bogus-key"))]),
        )
        .unwrap();
    assert_eq!(ul.get("ok").and_then(JsonValue::as_bool), Some(true));
    let priv_denied = cli
        .call(
            "operator",
            true,
            "op-n34-crash-priv",
            "crash.view",
            JsonValue::obj(vec![
                ("crash_id", JsonValue::str_val("nonexistent")),
                ("clearance", JsonValue::str_val("private_secret")),
            ]),
        )
        .unwrap();
    assert_eq!(err_code(&priv_denied).as_deref(), Some("VAULT_LOCKED"));

    drop(_slowloris);
    assert!(srv.shutdown().unwrap());

    // Confirm Witness + Atlas replay cleanly with ZERO corruption after all conflict probes!
    let witness = HostedWitness::open(&jail, "witness.log").unwrap();
    assert!(!witness.records().is_empty());
    let atlas = HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view").unwrap();
    assert!(atlas.applied_seq >= 2);
}

fn verify_zckc7_1_epoch_session_dry_run_and_compaction() {
    use depotd::blake3_hex;
    use hosted_plane::workflow::{
        EditKeyScope, WorkspaceProfile, WorkspaceProjection, edit_args_digest,
        edit_key_commitment_scoped, workspace_budget_carve, workspace_edit_scoped,
        workspace_edit_status_scoped, workspace_epoch_advance, workspace_idem_compact,
        workspace_init, workspace_lease_acquire, workspace_lease_release,
    };

    let root = CleanupDir(temp_profile_dir("zckc71-scope"));
    let profile = root.0.join("profile");
    let ws = root.0.join("workspace");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("first"), b"A").unwrap();
    fs::write(ws.join("second"), b"P").unwrap();

    workspace_init(&profile, &ws, 100, 5, 5).unwrap();
    workspace_budget_carve(&profile, &ws, "alice", 90, 5, 5).unwrap();
    workspace_lease_acquire(&profile, &ws, "alice", "first", "scope test", None).unwrap();
    workspace_lease_acquire(&profile, &ws, "alice", "second", "scope test", None).unwrap();

    let journal = profile.join("witness.log");
    let witness_before_dry = fs::read(&journal).unwrap();

    // 1. Dry-run preview performs ZERO Witness writes, ZERO disk writes, ZERO budget charges,
    //    and does NOT consume the live idempotency key.
    let dry = workspace_edit_scoped(
        WorkspaceProfile::offline(&profile),
        &ws,
        "alice",
        "first",
        b"DRY_BYTES",
        2,
        Some("k-scoped"),
        EditKeyScope {
            session: Some("sess-a"),
            epoch: 0,
            dry_run: true,
        },
    )
    .unwrap();
    assert_eq!(
        dry.get("data").and_then(|d| d.get("dry_run")),
        Some(&JsonValue::Bool(true))
    );
    assert_eq!(
        dry.get("data").and_then(|d| d.get("charged")),
        Some(&JsonValue::Int(0))
    );
    assert_eq!(fs::read(&journal).unwrap(), witness_before_dry);
    assert_eq!(fs::read(ws.join("first")).unwrap(), b"A");

    // 2. Live write with the same key in `sess-a`, epoch 0 succeeds as a fresh commit.
    let live_a = workspace_edit_scoped(
        WorkspaceProfile::offline(&profile),
        &ws,
        "alice",
        "first",
        b"B_SESS_A",
        2,
        Some("k-scoped"),
        EditKeyScope {
            session: Some("sess-a"),
            epoch: 0,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(
        live_a.get("data").and_then(|d| d.get("replayed")),
        Some(&JsonValue::Bool(false))
    );
    assert_eq!(
        live_a.get("data").and_then(|d| d.get("charged")),
        Some(&JsonValue::Int(2))
    );
    assert_eq!(
        live_a.get("data").and_then(|d| d.get("session")),
        Some(&JsonValue::str_val("sess-a"))
    );
    assert_eq!(fs::read(ws.join("first")).unwrap(), b"B_SESS_A");

    // 3. Session isolation: `sess-b` cannot observe `sess-a`'s key and can commit independently.
    let cross_sess_status =
        workspace_edit_status_scoped(&profile, &ws, "alice", "k-scoped", Some("sess-b"), 0)
            .unwrap_err();
    assert_eq!(cross_sess_status.code, "OUTCOME_UNKNOWN");

    let live_b = workspace_edit_scoped(
        WorkspaceProfile::offline(&profile),
        &ws,
        "alice",
        "second",
        b"B_SESS_B",
        2,
        Some("k-scoped"),
        EditKeyScope {
            session: Some("sess-b"),
            epoch: 0,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(
        live_b.get("data").and_then(|d| d.get("replayed")),
        Some(&JsonValue::Bool(false))
    );
    assert_ne!(
        live_a.get("data").and_then(|d| d.get("op_id")),
        live_b.get("data").and_then(|d| d.get("op_id"))
    );
    assert_eq!(fs::read(ws.join("second")).unwrap(), b"B_SESS_B");

    // 4. Same-session exact replay returns original op_id with 0 charge; mismatch conflicts.
    let replay_a = workspace_edit_scoped(
        WorkspaceProfile::offline(&profile),
        &ws,
        "alice",
        "first",
        b"B_SESS_A",
        2,
        Some("k-scoped"),
        EditKeyScope {
            session: Some("sess-a"),
            epoch: 0,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(
        replay_a.get("data").and_then(|d| d.get("replayed")),
        Some(&JsonValue::Bool(true))
    );
    assert_eq!(
        replay_a.get("data").and_then(|d| d.get("charged")),
        Some(&JsonValue::Int(0))
    );
    assert_eq!(
        replay_a.get("data").and_then(|d| d.get("op_id")),
        live_a.get("data").and_then(|d| d.get("op_id"))
    );
    let conflict_a = workspace_edit_scoped(
        WorkspaceProfile::offline(&profile),
        &ws,
        "alice",
        "first",
        b"B_SESS_A",
        3,
        Some("k-scoped"),
        EditKeyScope {
            session: Some("sess-a"),
            epoch: 0,
            dry_run: false,
        },
    )
    .unwrap_err();
    assert_eq!(conflict_a.code, "IDEMPOTENCY_CONFLICT");

    // 5. Append an unresolved OpIntent in (sess-a, epoch 0, key "k-unres") to model a crash
    //    between OpIntent and OpCommit (reserving 3 units of budget exposure).
    let jail = ProfileJail::open(&profile).unwrap();
    let canonical_ws = fs::canonicalize(&ws).unwrap();
    let ws_id = canonical_ws.to_string_lossy().into_owned();
    let unres_post = blake3_hex(b"UNRESOLVED_CRASH_BYTES");
    let unres_commit = edit_key_commitment_scoped(
        &ws_id,
        "alice",
        EditKeyScope {
            session: Some("sess-a"),
            epoch: 0,
            dry_run: false,
        },
        "k-unres",
    );
    let unres_args = edit_args_digest(&ws_id, "first", &unres_post, 3);
    {
        let mut witness = HostedWitness::open(&jail, "witness.log").unwrap();
        let proj_now = WorkspaceProjection::replay(witness.records()).unwrap();
        let lease = proj_now.active_leases.on("first").unwrap().clone();
        witness
            .append(
                "op-edit-unresolved-epoch0",
                "alice",
                WitnessKind::OpIntent,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("workspace.edit")),
                    ("edit_key_v1", JsonValue::str_val(&unres_commit)),
                    ("edit_args_digest", JsonValue::str_val(&unres_args)),
                    ("session", JsonValue::str_val("sess-a")),
                    ("path", JsonValue::str_val("first")),
                    ("cost", JsonValue::Int(3)),
                    ("pre_existed", JsonValue::Bool(true)),
                    ("pre_digest", JsonValue::Null),
                    ("post_digest", JsonValue::str_val(&unres_post)),
                    ("lease_id", JsonValue::str_val(&lease.lease_id)),
                    ("fence_token", JsonValue::Int(lease.fence_token as i64)),
                ]),
            )
            .unwrap();
    }

    // 6. Advance authenticated idempotency epoch 0 -> 1; non-monotone advance fails closed.
    let adv = workspace_epoch_advance(&profile, &ws, "operator", 1).unwrap();
    assert_eq!(
        adv.get("data").and_then(|d| d.get("idempotency_epoch")),
        Some(&JsonValue::Int(1))
    );
    assert_eq!(
        workspace_epoch_advance(&profile, &ws, "operator", 1)
            .unwrap_err()
            .code,
        "STALE_EPOCH"
    );

    // Stale-epoch new write -> STALE_EPOCH (CLI exit 5); future epoch -> INVALID_INPUT.
    let stale_out = Command::new(hosted_plane_bin())
        .args(["workspace-edit", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&ws)
        .args([
            "--agent",
            "alice",
            "--path",
            "first",
            "--content",
            "STALE",
            "--cost",
            "1",
            "--idempotency-key",
            "k-stale-new",
            "--session",
            "sess-a",
            "--epoch",
            "0",
        ])
        .output()
        .unwrap();
    assert_eq!(stale_out.status.code(), Some(5));
    assert_eq!(
        parse_json(&String::from_utf8(stale_out.stdout).unwrap())
            .unwrap()
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("STALE_EPOCH")
    );
    assert_eq!(fs::read(ws.join("first")).unwrap(), b"B_SESS_A");

    let future_err = workspace_edit_scoped(
        WorkspaceProfile::offline(&profile),
        &ws,
        "alice",
        "first",
        b"FUTURE",
        1,
        Some("k-future"),
        EditKeyScope {
            session: Some("sess-a"),
            epoch: 2,
            dry_run: false,
        },
    )
    .unwrap_err();
    assert_eq!(future_err.code, "INVALID_INPUT");

    // Stale-epoch retry of the UNRESOLVED intent still surfaces OUTCOME_UNKNOWN with op_id
    // while alice holds the lease, and withholds op_id (LEASE_REQUIRED) once lease is released!
    let unres_stale = workspace_edit_scoped(
        WorkspaceProfile::offline(&profile),
        &ws,
        "alice",
        "first",
        b"UNRESOLVED_CRASH_BYTES",
        3,
        Some("k-unres"),
        EditKeyScope {
            session: Some("sess-a"),
            epoch: 0,
            dry_run: false,
        },
    )
    .unwrap_err();
    assert_eq!(unres_stale.code, "OUTCOME_UNKNOWN");
    assert_eq!(
        unres_stale.details.get("op_id").and_then(JsonValue::as_str),
        Some("op-edit-unresolved-epoch0")
    );

    workspace_lease_release(&profile, &ws, "alice", "first").unwrap();
    let withheld_unres = workspace_edit_scoped(
        WorkspaceProfile::offline(&profile),
        &ws,
        "alice",
        "first",
        b"UNRESOLVED_CRASH_BYTES",
        3,
        Some("k-unres"),
        EditKeyScope {
            session: Some("sess-a"),
            epoch: 0,
            dry_run: false,
        },
    )
    .unwrap_err();
    assert_eq!(withheld_unres.code, "LEASE_REQUIRED");
    assert!(
        !withheld_unres
            .to_envelope()
            .to_canonical_string()
            .contains("op-edit-unresolved-epoch0")
    );
    workspace_lease_acquire(&profile, &ws, "alice", "first", "reacquire", None).unwrap();

    // 7. Fresh epoch-1 write using same raw key `k-scoped` commits cleanly.
    let live_e1 = workspace_edit_scoped(
        WorkspaceProfile::offline(&profile),
        &ws,
        "alice",
        "first",
        b"B_EPOCH_1",
        2,
        Some("k-scoped"),
        EditKeyScope {
            session: Some("sess-a"),
            epoch: 1,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(
        live_e1.get("data").and_then(|d| d.get("idempotency_epoch")),
        Some(&JsonValue::Int(1))
    );
    assert_eq!(
        live_e1.get("data").and_then(|d| d.get("charged")),
        Some(&JsonValue::Int(2))
    );
    let head_before_compact = live_e1
        .get("data")
        .and_then(|d| d.get("witness_seq"))
        .and_then(JsonValue::as_u64)
        .unwrap();

    // 8. Durable compaction evicts committed keys <= head_before_compact while PINNING the
    //    unresolved intent across compaction and cold restart!
    let compacted = workspace_idem_compact(&profile, &ws, "operator", head_before_compact).unwrap();
    assert_eq!(
        compacted.get("data").and_then(|d| d.get("compacted_keys")),
        Some(&JsonValue::Int(3))
    );
    assert_eq!(
        compacted
            .get("data")
            .and_then(|d| d.get("retained_unresolved")),
        Some(&JsonValue::Int(1))
    );

    // Compacted committed key status -> OUTCOME_UNKNOWN; live retry -> OUTCOME_UNKNOWN (NO double-exec!).
    assert_eq!(
        workspace_edit_status_scoped(&profile, &ws, "alice", "k-scoped", Some("sess-a"), 1)
            .unwrap_err()
            .code,
        "OUTCOME_UNKNOWN"
    );
    let witness_after_compact = fs::read(&journal).unwrap();
    assert_eq!(
        workspace_edit_scoped(
            WorkspaceProfile::offline(&profile),
            &ws,
            "alice",
            "first",
            b"B_EPOCH_1",
            2,
            Some("k-scoped"),
            EditKeyScope {
                session: Some("sess-a"),
                epoch: 1,
                dry_run: false,
            },
        )
        .unwrap_err()
        .code,
        "OUTCOME_UNKNOWN"
    );
    assert_eq!(fs::read(&journal).unwrap(), witness_after_compact);

    // Unresolved intent is STILL pinned after compaction + cold Witness replay, and its 3-unit
    // reserved exposure is STILL protected (spent=6 + reserved=3 => available=71 of 80 spendable)!
    let pinned_status =
        workspace_edit_status_scoped(&profile, &ws, "alice", "k-unres", Some("sess-a"), 0)
            .unwrap_err();
    assert_eq!(pinned_status.code, "OUTCOME_UNKNOWN");
    assert_eq!(
        pinned_status
            .details
            .get("op_id")
            .and_then(JsonValue::as_str),
        Some("op-edit-unresolved-epoch0")
    );
    let replayed_records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
    let replayed = WorkspaceProjection::replay(&replayed_records).unwrap();
    assert_eq!(replayed.idempotency_epoch, 1);
    assert_eq!(replayed.compacted_through_seq, head_before_compact);
    assert_eq!(replayed.compacted_edit_keys.len(), 3);
    assert_eq!(replayed.child_budgets["alice"].spent(), 6);
    assert_eq!(replayed.child_budgets["alice"].available(), 71);

    // 9. Negative control: tampered `edit_args_digest` fails closed with WITNESS_CHAIN_TAMPERED.
    let mut tampered = replayed_records.clone();
    for rec in &mut tampered {
        if rec.kind == WitnessKind::OpCommit
            && let JsonValue::Object(fields) = &mut rec.payload
            && let Some(JsonValue::Object(receipt)) = fields.get_mut("receipt")
            && receipt.contains_key("edit_args_digest")
        {
            receipt.insert(
                "edit_args_digest".into(),
                JsonValue::str_val("0".repeat(64)),
            );
            break;
        }
    }
    assert_eq!(
        WorkspaceProjection::replay(&tampered).unwrap_err().code,
        "WITNESS_CHAIN_TAMPERED"
    );

    // 10. Real Unix socket checks for dry-run, epoch advance, stale epoch, and compaction.
    let srv = HostedServer::start_with_workspace(ProfileJail::open(&profile).unwrap(), ws.clone())
        .unwrap();
    let mut fos = FosUnixClient::new(srv.nerve_socket().to_path_buf());
    let sock_adv = fos
        .call(
            "operator",
            true,
            "op-sock-ep2",
            "workspace.epoch.advance",
            JsonValue::obj(vec![("epoch", JsonValue::Int(2))]),
        )
        .unwrap();
    assert_eq!(sock_adv.get("ok"), Some(&JsonValue::Bool(true)));
    let sock_dry = fos
        .call(
            "alice",
            true,
            "op-sock-dry",
            "workspace.edit",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("second")),
                ("content", JsonValue::str_val("DRY_SOCKET")),
                ("cost", JsonValue::Int(2)),
                ("idempotency_key", JsonValue::str_val("k-sock-e2")),
                ("session", JsonValue::str_val("sess-live")),
                ("epoch", JsonValue::Int(2)),
                ("dry_run", JsonValue::Bool(true)),
            ]),
        )
        .unwrap();
    assert_eq!(
        sock_dry.get("data").and_then(|d| d.get("dry_run")),
        Some(&JsonValue::Bool(true))
    );
    let sock_stale = fos
        .call(
            "alice",
            true,
            "op-sock-stale",
            "workspace.edit",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("second")),
                ("content", JsonValue::str_val("STALE_SOCK")),
                ("cost", JsonValue::Int(1)),
                ("idempotency_key", JsonValue::str_val("k-sock-stale")),
                ("session", JsonValue::str_val("sess-live")),
                ("epoch", JsonValue::Int(1)),
            ]),
        )
        .unwrap();
    assert_eq!(
        sock_stale
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("STALE_EPOCH")
    );
    assert!(srv.shutdown().unwrap());
}

#[test]
fn fos_7gco_integrated_two_clean_attempts_and_negative_controls() {
    let dir1 = CleanupDir(temp_profile_dir("7gco-1"));
    let dir2 = CleanupDir(temp_profile_dir("7gco-2"));
    let r1 = run_hst02_integrated(&dir1.0, "run-test", 1).expect("attempt 1");
    let r2 = run_hst02_integrated(&dir2.0, "run-test", 2).expect("attempt 2");
    assert_eq!(
        r1.get("all_passed").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        r2.get("all_passed").and_then(JsonValue::as_bool),
        Some(true)
    );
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
    verify_fos_plane_e2e_harness(&bin, &repo_root);
}

/// Cross-surface live E2E verification for `fos-zckc7.2`: drives `scripts/test_fos_plane_e2e.py`
/// in unit (seeded mutant), direct-only, missing-shell (exit 2 three-state), and full multi-binary
/// (`hosted-plane` + `fos-sh` + `nervec`) modes against the exact compiled binaries.
fn verify_fos_plane_e2e_harness(plane_bin: &str, repo_root: &std::path::Path) {
    let script = repo_root.join("scripts/test_fos_plane_e2e.py");

    // 1. Standalone seeded-mutant & missing-shell exit-code unit controls.
    let unit_out = Command::new("python3")
        .arg("-IB")
        .arg(&script)
        .arg("--unit")
        .output()
        .expect("run test_fos_plane_e2e.py --unit");
    let unit_stdout = String::from_utf8_lossy(&unit_out.stdout);
    let unit_stderr = String::from_utf8_lossy(&unit_out.stderr);
    assert!(
        unit_out.status.success(),
        "test_fos_plane_e2e.py --unit failed ({:?}):\nstdout:\n{unit_stdout}\nstderr:\n{unit_stderr}",
        unit_out.status.code()
    );
    let unit_doc = parse_json(unit_stdout.trim()).expect("parse --unit JSON");
    assert_eq!(
        unit_doc.get("status").and_then(JsonValue::as_str),
        Some("passed")
    );
    assert_eq!(unit_doc.get("passed").and_then(JsonValue::as_i64), Some(7));
    assert_eq!(unit_doc.get("failed").and_then(JsonValue::as_i64), Some(0));

    // Build sibling std-only tools (`fos-sh` and `nervec`) into a temp target dir unless
    // prebuilt host binaries are supplied via `FOS_SH_BIN` / `FOS_NERVEC_BIN`, so the full
    // cross-surface and missing-shell runs exercise real external OS binaries.
    let build_root = CleanupDir(temp_profile_dir("zckc72-bins"));
    let target_dir = build_root.0.join("target");
    let resolve_sibling = |env_key: &str, manifest_rel: &str, bin_name: &str| -> PathBuf {
        if let Ok(path) = std::env::var(env_key)
            && !path.is_empty()
        {
            return PathBuf::from(path);
        }
        let status = Command::new("cargo")
            .args([
                "build",
                "-j",
                "1",
                "--locked",
                "--offline",
                "--manifest-path",
                repo_root
                    .join(manifest_rel)
                    .to_str()
                    .expect("manifest utf8"),
                "--bin",
                bin_name,
                "--target-dir",
                target_dir.to_str().expect("target dir utf8"),
            ])
            .status()
            .unwrap_or_else(|e| panic!("build {bin_name}: {e}"));
        assert!(status.success(), "cargo build {bin_name} failed: {status}");
        target_dir.join("debug").join(bin_name)
    };
    let fos_sh_bin = resolve_sibling("FOS_SH_BIN", "crates/tools/fos-sh/Cargo.toml", "fos-sh");
    let nervec_bin = resolve_sibling("FOS_NERVEC_BIN", "crates/tools/nervec/Cargo.toml", "nervec");

    // 2. Direct-only mode (no shell required): direct + live_socket + nervec_fos + mcp pass, cli did-not-run.
    let direct_out = Command::new("python3")
        .arg("-IB")
        .arg(&script)
        .args(["--hosted-plane", plane_bin, "--nervec"])
        .arg(&nervec_bin)
        .arg("--direct-only")
        .output()
        .expect("run test_fos_plane_e2e.py --direct-only");
    let direct_stdout = String::from_utf8_lossy(&direct_out.stdout);
    let direct_stderr = String::from_utf8_lossy(&direct_out.stderr);
    assert!(
        direct_out.status.success(),
        "test_fos_plane_e2e.py --direct-only failed ({:?}):\nstdout:\n{direct_stdout}\nstderr:\n{direct_stderr}",
        direct_out.status.code()
    );
    let direct_doc = parse_json(direct_stdout.trim()).expect("parse --direct-only JSON");
    assert_eq!(
        direct_doc.get("status").and_then(JsonValue::as_str),
        Some("passed")
    );
    let direct_surfaces = direct_doc.get("surfaces").expect("direct surfaces");
    for key in ["direct", "live_socket", "nervec_fos", "mcp"] {
        assert_eq!(
            direct_surfaces
                .get(key)
                .and_then(|s| s.get("status"))
                .and_then(JsonValue::as_str),
            Some("passed"),
            "direct-only surface `{key}` did not pass: {direct_stdout}"
        );
    }
    assert_eq!(
        direct_surfaces
            .get("cli")
            .and_then(|s| s.get("status"))
            .and_then(JsonValue::as_str),
        Some("did-not-run")
    );

    // 3. Missing-shell three-state control: runs direct + live_socket + nervec_fos + mcp, exits 2!
    let missing_sh = build_root.0.join("nonexistent-fos-sh");
    let miss_out = Command::new("python3")
        .arg("-IB")
        .arg(&script)
        .args(["--hosted-plane", plane_bin, "--nervec"])
        .arg(&nervec_bin)
        .arg("--fos-sh")
        .arg(&missing_sh)
        .output()
        .expect("run test_fos_plane_e2e.py missing-shell control");
    let miss_stdout = String::from_utf8_lossy(&miss_out.stdout);
    let miss_stderr = String::from_utf8_lossy(&miss_out.stderr);
    assert_eq!(
        miss_out.status.code(),
        Some(2),
        "missing-shell control must exit 2:\nstdout:\n{miss_stdout}\nstderr:\n{miss_stderr}"
    );
    let miss_doc = parse_json(miss_stdout.trim()).expect("parse missing-shell JSON");
    assert_eq!(
        miss_doc.get("status").and_then(JsonValue::as_str),
        Some("did-not-run")
    );
    assert_eq!(
        miss_doc
            .get("errors")
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(0),
        "missing-shell control had unexpected errors: {miss_stdout}"
    );
    let miss_surfaces = miss_doc.get("surfaces").expect("missing-shell surfaces");
    for key in ["direct", "live_socket", "nervec_fos", "mcp"] {
        assert_eq!(
            miss_surfaces
                .get(key)
                .and_then(|s| s.get("status"))
                .and_then(JsonValue::as_str),
            Some("passed"),
            "missing-shell control surface `{key}` did not pass: {miss_stdout}"
        );
    }
    assert_eq!(
        miss_surfaces
            .get("cli")
            .and_then(|s| s.get("status"))
            .and_then(JsonValue::as_str),
        Some("did-not-run")
    );

    // 4. Full multi-surface E2E (`hosted-plane` + `fos-sh` + `nervec`): ALL surfaces pass & agree!
    let full_out = Command::new("python3")
        .arg("-IB")
        .arg(&script)
        .args(["--hosted-plane", plane_bin, "--fos-sh"])
        .arg(&fos_sh_bin)
        .arg("--nervec")
        .arg(&nervec_bin)
        .output()
        .expect("run test_fos_plane_e2e.py full");
    let full_stdout = String::from_utf8_lossy(&full_out.stdout);
    let full_stderr = String::from_utf8_lossy(&full_out.stderr);
    assert!(
        full_out.status.success(),
        "test_fos_plane_e2e.py full failed ({:?}):\nstdout:\n{full_stdout}\nstderr:\n{full_stderr}",
        full_out.status.code()
    );
    let full_doc = parse_json(full_stdout.trim()).expect("parse full E2E JSON");
    assert_eq!(
        full_doc.get("status").and_then(JsonValue::as_str),
        Some("passed")
    );
    assert_eq!(
        full_doc
            .get("errors")
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(0),
        "full E2E reported errors: {full_stdout}"
    );
    let full_surfaces = full_doc.get("surfaces").expect("full surfaces");
    for key in ["direct", "live_socket", "cli", "nervec_fos", "mcp"] {
        assert_eq!(
            full_surfaces
                .get(key)
                .and_then(|s| s.get("status"))
                .and_then(JsonValue::as_str),
            Some("passed"),
            "full E2E surface `{key}` did not pass: {full_stdout}"
        );
    }
    let cross = full_doc
        .get("results")
        .and_then(|r| r.get("edit_retry"))
        .and_then(|e| e.get("cross_surface_agreed"))
        .expect("cross_surface_agreed in full E2E");
    let expected_op = cross
        .get("cli")
        .and_then(|s| s.get("op_id"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .expect("non-empty cli op_id");
    let expected_seq = cross
        .get("cli")
        .and_then(|s| s.get("witness_seq"))
        .and_then(JsonValue::as_i64)
        .filter(|&n| n > 0)
        .expect("positive cli witness_seq");
    for key in ["direct", "live_socket", "nervec_fos"] {
        assert_eq!(
            cross
                .get(key)
                .and_then(|s| s.get("op_id"))
                .and_then(JsonValue::as_str),
            Some(expected_op),
            "cross-surface `{key}` op_id diverged from cli: {full_stdout}"
        );
        assert_eq!(
            cross
                .get(key)
                .and_then(|s| s.get("witness_seq"))
                .and_then(JsonValue::as_i64),
            Some(expected_seq),
            "cross-surface `{key}` witness_seq diverged from cli: {full_stdout}"
        );
    }
    assert_eq!(
        full_surfaces
            .get("mcp")
            .and_then(|m| m.get("fos_mcp_serve"))
            .and_then(JsonValue::as_str),
        Some("passed"),
        "full E2E did not verify fos mcp serve: {full_stdout}"
    );
    assert_eq!(
        full_surfaces
            .get("mcp")
            .and_then(|m| m.get("stdio_recovery_frames"))
            .and_then(JsonValue::as_i64),
        Some(5),
        "full E2E did not verify MCP stdio malformed-frame recovery: {full_stdout}"
    );
    // 5. Run live `fos-sh --plane-self-test --hosted-plane <plane>` exercising T1..T53 including `fos mcp serve`.
    let pst = Command::new(&fos_sh_bin)
        .args(["--plane-self-test", "--hosted-plane", plane_bin])
        .output()
        .expect("run fos-sh --plane-self-test");
    let pst_stdout = String::from_utf8_lossy(&pst.stdout);
    let pst_stderr = String::from_utf8_lossy(&pst.stderr);
    assert!(
        pst.status.success(),
        "fos-sh --plane-self-test failed (rc={:?}):\nstdout:\n{pst_stdout}\nstderr:\n{pst_stderr}",
        pst.status.code()
    );
    let pst_doc = parse_json(pst_stdout.trim()).expect("parse plane-self-test JSON");
    assert_eq!(
        pst_doc.get("all_passed").and_then(JsonValue::as_bool),
        Some(true),
        "plane-self-test report: {pst_stdout}"
    );
    assert_eq!(
        pst_doc.get("cases").and_then(JsonValue::as_i64),
        Some(53),
        "plane-self-test case count: {pst_stdout}"
    );
    assert_eq!(
        pst_doc
            .get("mcp_serve_verified")
            .and_then(JsonValue::as_bool),
        Some(true),
        "plane-self-test missing mcp_serve_verified: {pst_stdout}"
    );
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
            .and_then(|e| e.get("evidence"))
            .and_then(|e| e.get("holder"))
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

    let secret_payload = format!("AWS_SECRET_ACCESS_KEY={PROTECTED_SENTINEL}\n");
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
    assert_eq!(
        fs::read(workspace.join("src/app.rs")).expect("read"),
        orig_app
    );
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

    // 11. Full-session undo restores exact byte-for-byte original workspace tree, once
    // agent-beta has released its files (`fos-zckc7.12`).
    let (ok, leased) = run_cli_json(bin, &["workspace-undo", "--profile", p, "--workspace", w]);
    assert!(!ok, "undo under a lease: {}", leased.to_canonical_string());
    for path in ["src/app.rs", "docs/agent-note.md"] {
        let release = [
            "workspace-lease",
            "release",
            "--profile",
            p,
            "--workspace",
            w,
        ];
        let of = ["--agent", "agent-beta", "--path", path];
        let (ok, _) = run_cli_json(bin, &[&release[..], &of].concat());
        assert!(ok, "release {path}");
    }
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
    assert_eq!(
        fs::read(workspace.join("src/app.rs")).expect("restored app"),
        orig_app
    );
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
    assert!(
        ok,
        "workspace-swarm failed: {}",
        swarm.to_canonical_string()
    );
    for check in [
        "over_carve_refused",
        "lease_conflict_detected",
        "fence_handoff_monotonic",
        "escape_refused",
        "unleased_refused",
        "exfil_refused",
        "zero_secret_leak",
        "idempotency_replayed",
        "atlas_rebuild_parity",
        "undo_executed",
    ] {
        let passed = swarm.get("data").and_then(|d| d.get(check));
        assert_eq!(passed, Some(&JsonValue::Bool(true)), "{check}");
    }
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
    let hex = pre_digest.strip_prefix("blake3:").expect("blake3 prefix");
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

    // Negative controls inside fork: escape, existing directory target, regular-file ancestor,
    // oversized cost, and secret canary MUST fail closed before mutating Witness or disk.
    let (ok, bad_dir) = run_cli_json(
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
            "src",
            "--content",
            "not-a-dir",
        ],
    );
    assert!(!ok);
    assert_eq!(
        bad_dir
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("WORKSPACE_ESCAPE_REFUSED")
    );
    let (ok, bad_file_anc) = run_cli_json(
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
            "README.md/sub.txt",
            "--content",
            "under-file",
        ],
    );
    assert!(!ok);
    assert_eq!(
        bad_file_anc
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("WORKSPACE_ESCAPE_REFUSED")
    );

    // Regression: workspace-edit --dry-run and live edit on directory / regular-file ancestor
    // MUST fail closed with WORKSPACE_ESCAPE_REFUSED before burning budget or writing OpIntent;
    // malformed reserve flags and non-socket service-worker --sock MUST also fail closed.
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
            "agent-alpha",
            "--path",
            "README.md/sub.txt",
        ],
    );
    assert!(ok);
    let (ok, dry_file_anc) = run_cli_json(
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
            "README.md/sub.txt",
            "--content",
            "under-file",
            "--dry-run",
        ],
    );
    assert!(!ok);
    assert_eq!(
        dry_file_anc
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("WORKSPACE_ESCAPE_REFUSED")
    );
    let (ok, live_file_anc) = run_cli_json(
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
            "README.md/sub.txt",
            "--content",
            "under-file",
        ],
    );
    assert!(!ok);
    assert_eq!(
        live_file_anc
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("WORKSPACE_ESCAPE_REFUSED")
    );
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
            "README.md/sub.txt",
        ],
    );
    assert!(ok);
    let bad_carve_out = Command::new(bin)
        .args([
            "workspace-budget-carve",
            "--profile",
            p,
            "--workspace",
            w,
            "--agent",
            "agent-bad-res",
            "--amount",
            "10",
            "--cleanup-reserve",
            "not-a-number",
        ])
        .output()
        .expect("run bad workspace-budget-carve");
    assert_eq!(bad_carve_out.status.code(), Some(2));
    let victim_file = root.0.join("not-a-socket.txt");
    fs::write(&victim_file, b"keep-me").expect("write victim file");
    // Its input has ended, so the worker has no server either. When it noticed that
    // first, it removed the file: in 24 of 40 runs (`fos-zckc7.14`).
    for _ in 0..25 {
        let bad_sock_out = Command::new(bin)
            .env("FOS_SERVICE_TOKEN", "tok-1")
            .args([
                "service-worker",
                "--name",
                "test-svc",
                "--sock",
                victim_file.to_str().expect("victim"),
                "--region",
                "1",
                "--gen",
                "1",
            ])
            .output()
            .expect("run service-worker against regular file");
        assert_eq!(bad_sock_out.status.code(), Some(1), "{bad_sock_out:?}");
        assert_eq!(
            fs::read(&victim_file).expect("victim file preserved"),
            b"keep-me"
        );
    }
    let (ok, bad_cost) = run_cli_json(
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
            "overflow-cost",
            "--cost",
            "9223372036854775808",
        ],
    );
    assert!(!ok);
    assert_eq!(
        bad_cost
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("INVALID_INPUT")
    );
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
    let secret_body = format!("-----BEGIN PRIVATE KEY-----\n{PROTECTED_SENTINEL}\n");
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
        hosted_plane::reply::text_in(&overlaps[0], "path"),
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
    assert!(
        ok,
        "undo promo failed: {}",
        undo_promo.to_canonical_string()
    );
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

    // Promote a file->dir replacement (`README.md` file -> `README.md/index.md`) and verify
    // `workspace-undo` symmetrically restores the original `README.md` file byte-for-byte.
    let (ok, f_trans) = run_cli_json(
        bin,
        &[
            "workspace-fork",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-file-to-dir",
            "--agent",
            "agent-gamma",
        ],
    );
    assert!(
        ok,
        "fork transition branch failed: {}",
        f_trans.to_canonical_string()
    );
    let fork_readme = profile.join("forks/branch-file-to-dir/README.md");
    fs::remove_file(&fork_readme).expect("remove fork README.md");
    fs::create_dir_all(&fork_readme).expect("create fork README.md dir");
    let (ok, f_edit) = run_cli_json(
        bin,
        &[
            "workspace-fork-edit",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-file-to-dir",
            "--agent",
            "agent-gamma",
            "--path",
            "README.md/index.md",
            "--content",
            "# Directory Index\n",
            "--cost",
            "2",
        ],
    );
    assert!(
        ok,
        "fork edit README.md/index.md failed: {}",
        f_edit.to_canonical_string()
    );
    let (ok, promo_trans) = run_cli_json(
        bin,
        &[
            "workspace-promote",
            "--profile",
            p,
            "--workspace",
            w,
            "--branch",
            "branch-file-to-dir",
            "--actor",
            "operator",
        ],
    );
    assert!(
        ok,
        "file->dir promote failed: {}",
        promo_trans.to_canonical_string()
    );
    assert_eq!(
        fs::read_to_string(workspace.join("README.md/index.md")).expect("promoted nested index"),
        "# Directory Index\n"
    );
    let (ok, undo_trans) = run_cli_json(bin, &["workspace-undo", "--profile", p, "--workspace", w]);
    assert!(
        ok,
        "undo file->dir promote failed: {}",
        undo_trans.to_canonical_string()
    );
    assert_eq!(
        undo_trans
            .get("data")
            .and_then(|d| d.get("matches_initial_tree"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        fs::read_to_string(workspace.join("README.md")).expect("restored README.md file"),
        "# Fork Demo\n"
    );
}

#[test]
fn workspace_checks_live_broker_material_before_publication() {
    use hosted_plane::workflow::{WorkspaceProfile, workspace_edit, workspace_init};
    use std::io::Read;

    let root = CleanupDir(temp_profile_dir("custody"));
    let profile = root.0.join("prof");
    let ws = root.0.join("ws");
    fs::create_dir(&ws).unwrap();
    let target = ws.join("config");
    fs::write(&target, "initial").unwrap();
    workspace_init(&profile, &ws, 200, 20, 20).unwrap();
    let start = || {
        HostedServer::start_with_workspace(ProfileJail::open(&profile).unwrap(), ws.clone())
            .unwrap()
    };
    let server = start();
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut random = [0u8; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut random)
        .unwrap();
    let old = format!(
        "{:032x}",
        u128::from_le_bytes(random[..16].try_into().unwrap())
    );
    let new = format!(
        "{:032x}",
        u128::from_le_bytes(random[16..].try_into().unwrap())
    );
    let lookalike = format!(
        "{}{}",
        &new[..31],
        if new.ends_with('0') { '1' } else { '0' }
    );
    let hex = new.as_bytes().iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write;
        write!(out, "{byte:02X}").unwrap();
        out
    });
    let clean = |s: &str| !s.contains(&old) && !s.contains(&new) && !s.contains(&hex);
    let mut seq = 0;
    let mut call = |method: &str, args: &[(&str, &str)], expected: Option<&str>| {
        seq += 1;
        let args = JsonValue::obj(
            args.iter()
                .map(|&(k, v)| (k, JsonValue::str_val(v)))
                .collect(),
        );
        let actor = if method.starts_with("secret.") {
            "operator"
        } else {
            "alice"
        };
        let reply = fos
            .call(actor, true, &format!("guard-{seq}"), method, args)
            .unwrap();
        assert!(clean(&reply.to_canonical_string()));
        assert_eq!(
            reply.get("ok").and_then(JsonValue::as_bool),
            Some(expected.is_none()),
            "{method} at {seq}"
        );
        assert_eq!(
            reply
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            expected,
            "{method} at {seq}"
        );
        reply
    };
    call("workspace.lease.acquire", &[("path", "config")], None);
    call(
        "secret.unlock",
        &[("passphrase", "frankenos-operator-unlock")],
        None,
    );
    call("secret.add", &[("secret_id", "key"), ("value", &old)], None);
    call(
        "secret.issue-ref",
        &[
            ("secret_id", "key"),
            ("ref_id", "ref"),
            ("client_id", "alice"),
            ("allowed_destination", "https://api.example"),
            ("bound_session_id", "session"),
        ],
        None,
    );
    let edit = |value: &str| {
        JsonValue::obj(vec![
            ("path", JsonValue::str_val("config")),
            ("content", JsonValue::str_val(value)),
        ])
    };
    let denied = Some("EXFIL_REFUSED");
    let fields = |content: &str| format!("entry={content}");
    call(
        "workspace.edit",
        &[
            ("path", "config"),
            ("content", &fields(&old)),
            ("idempotency_key", "once"),
        ],
        denied,
    );
    call(
        "secret.rotate",
        &[("secret_id", "key"), ("value", &new)],
        None,
    );
    call("workspace.fork", &[("branch", "test")], None);
    call(
        "workspace.fork.edit",
        &[
            ("branch", "test"),
            ("path", "config"),
            ("content", &fields(&new)),
        ],
        denied,
    );
    let fork = profile.join("forks/test/config");
    assert_eq!(fs::read(&fork).unwrap(), b"initial");
    // Promotion scans disk even if the branch was changed outside the broker.
    fs::write(&fork, [b"\xff".as_slice(), new.as_bytes()].concat()).unwrap();
    call("workspace.promote", &[("branch", "test")], denied);
    call("secret.revoke", &[("secret_id", "key")], None);
    for protected in [&old, &new, &hex] {
        call(
            "workspace.edit",
            &[("path", "config"), ("content", &fields(protected))],
            denied,
        );
    }
    assert_eq!(fs::read(&target).unwrap(), b"initial");
    let offline = workspace_edit(
        WorkspaceProfile::offline(&profile),
        &ws,
        "alice",
        "config",
        b"offline",
        1,
        None,
    );
    assert_eq!(offline.unwrap_err().code, "CUSTODY_UNAVAILABLE");
    let accepted = call(
        "workspace.edit",
        &[
            ("path", "config"),
            ("content", &fields(&lookalike)),
            ("idempotency_key", "once"),
        ],
        None,
    );
    assert_eq!(
        accepted.get("data").unwrap().get("charged"),
        Some(&JsonValue::Int(1))
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), fields(&lookalike));
    for log in ["witness.log", "secrets-witness.log"] {
        assert!(clean(&fs::read_to_string(profile.join(log)).unwrap()));
    }
    assert!(server.shutdown().unwrap());
    let restarted = start();
    let mut cold = FosUnixClient::new(restarted.nerve_socket().to_path_buf());
    let reply = cold
        .call("alice", true, "cold", "workspace.edit", edit("cold"))
        .unwrap();
    assert_eq!(
        reply
            .get("error")
            .unwrap()
            .get("code")
            .and_then(JsonValue::as_str),
        Some("CUSTODY_UNAVAILABLE")
    );
    assert_eq!(fs::read_to_string(target).unwrap(), fields(&lookalike));
    assert!(restarted.shutdown().unwrap());
}

// Exercise the same public stream a stock MCP client sees, without the
// profile owner's in-process authority or client-side request builder.
fn verify_scoped_mcp(server: &HostedServer) {
    fn connect(server: &HostedServer) -> BufReader<UnixStream> {
        let stream = UnixStream::connect(server.mcp_socket()).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        BufReader::new(stream)
    }
    fn rpc(peer: &mut BufReader<UnixStream>, line: &str) -> JsonValue {
        writeln!(peer.get_mut(), "{line}").unwrap();
        let mut response = String::new();
        assert_ne!(peer.read_line(&mut response).unwrap(), 0, "{line}");
        parse_json(response.trim_end()).unwrap()
    }
    fn error(reply: &JsonValue) -> i64 {
        reply
            .get("error")
            .unwrap()
            .get("code")
            .unwrap()
            .as_i64()
            .unwrap()
    }
    const INIT: &str = r#"{"jsonrpc":"2.0","id":7,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"owner","version":"1"},"capabilities":{}}}"#;
    const READY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    const LIST: &str = r#"{"jsonrpc":"2.0","id":"7","method":"tools/list"}"#;
    const CALL: &str = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"fos_workspace_situation","arguments":{"workspace":"bound"}}}"#;
    let mut first = connect(server);
    let init = rpc(&mut first, INIT);
    assert_eq!(init.get("id"), Some(&JsonValue::Int(7)), "{init:?}");
    let result = init.get("result").unwrap();
    assert_eq!(
        result.get("protocolVersion").unwrap().as_str(),
        Some("2024-11-05")
    );
    assert!(result.get("capabilities").unwrap().get("tools").is_some());
    assert_eq!(error(&rpc(&mut first, LIST)), -32600);
    writeln!(first.get_mut(), "{READY}").unwrap();
    let list = rpc(&mut first, LIST);
    assert_eq!(list.get("id").unwrap().as_str(), Some("7"));
    let tools = list
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(
        tools[0].get("name").unwrap().as_str(),
        Some("fos_workspace_situation")
    );
    let schema = tools[0].get("inputSchema").unwrap();
    assert_eq!(
        schema.get("additionalProperties"),
        Some(&JsonValue::Bool(false))
    );
    assert_eq!(
        schema.get("required").unwrap().as_array().unwrap(),
        &[JsonValue::str_val("workspace")]
    );
    let mut second = connect(server);
    assert_eq!(error(&rpc(&mut second, CALL)), -32600);
    assert_eq!(error(&rpc(&mut first, INIT)), -32600);
    for invalid in ["null", "true", "{}", "[]"] {
        let reply = rpc(&mut first, &CALL.replace(":9,", &format!(":{invalid},")));
        assert_eq!(error(&reply), -32600);
        assert_eq!(reply.get("id"), Some(&JsonValue::Null));
    }
    let duplicate = CALL.replace("\"id\":9", "\"id\":9,\"id\":10");
    assert_eq!(error(&rpc(&mut first, &duplicate)), -32700);
    let ping = r#"{"jsonrpc":"2.0","id":11,"method":"ping"}"#;
    assert_eq!(rpc(&mut first, ping).get("id"), Some(&JsonValue::Int(11)));
    let mixed = r#"{"jsonrpc":"2.0","id":12,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#;
    assert_eq!(error(&rpc(&mut first, mixed)), -32600);
    assert_eq!(
        error(&rpc(&mut first, &mixed.replace("\"2026-07-28\"", "7"))),
        -32602
    );
    assert_eq!(
        error(&rpc(
            &mut first,
            &CALL.replace("\"name\":", "\"principal\":\"admin\",\"name\":")
        )),
        -32602
    );
    assert_eq!(
        error(&rpc(&mut first, &CALL.replace("\"bound\"", "\"/etc\""))),
        -32602
    );
    for hidden in ["workspace.edit", "fos_workspace_edit", "identity.enroll"] {
        let denied = rpc(&mut first, &CALL.replace("fos_workspace_situation", hidden));
        let result = denied.get("result").unwrap();
        assert_eq!(result.get("isError"), Some(&JsonValue::Bool(true)));
        let env = result.get("structuredContent").unwrap();
        assert_eq!(
            env.get("error").unwrap().get("code").unwrap().as_str(),
            Some("PERMISSION_DENIED")
        );
    }
    let reply = rpc(&mut first, CALL);
    let result = reply.get("result").unwrap();
    assert_eq!(
        result.get("isError"),
        Some(&JsonValue::Bool(false)),
        "{reply:?}"
    );
    let env = result.get("structuredContent").unwrap();
    assert_eq!(
        env.get("meta").unwrap().get("posture").unwrap().as_str(),
        Some("OBSERVE_ONLY")
    );
    let data = env.get("data").unwrap();
    assert_eq!(data.get("budget_total").unwrap().as_str(), Some("200"));
    assert_eq!(data.get("active_lease_count").unwrap().as_str(), Some("0"));
    assert!(!reply.to_canonical_string().contains("workspace_root"));
    assert!(!reply.to_canonical_string().contains("child_budgets"));
    drop(first);
    drop(second);

    // Exercise the live `hosted-plane mcp-stdio` adapter directly on the same
    // profile: malformed JSON (-32700), malformed notifications without stream
    // desync (-32600), and invalid IDs (-32600) must all return typed protocol
    // errors while keeping subsequent valid requests aligned; an injected
    // mismatched response ID must still fail closed.
    let profile_dir = server.mcp_socket().parent().unwrap();
    let stdio_script = [
        INIT,
        READY,
        "{not-json",
        r#"{"jsonrpc":"1.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized","extra":1}"#,
        r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":42,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":43,"method":"tools/call","params":{"name":"fos_workspace_situation","arguments":{"workspace":"bound","fields":"budget_total"}}}"#,
    ]
    .join("\n")
        + "\n";
    let bin = hosted_plane_bin();
    let mut stdio_child = std::process::Command::new(&bin)
        .args(["mcp-stdio", "--profile"])
        .arg(profile_dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn hosted-plane mcp-stdio");
    stdio_child
        .stdin
        .take()
        .unwrap()
        .write_all(stdio_script.as_bytes())
        .unwrap();
    let stdio_out = stdio_child.wait_with_output().unwrap();
    assert!(
        stdio_out.status.success(),
        "mcp-stdio recovery script failed: status={:?} stderr={}",
        stdio_out.status.code(),
        String::from_utf8_lossy(&stdio_out.stderr)
    );
    let stdio_replies: Vec<JsonValue> = String::from_utf8_lossy(&stdio_out.stdout)
        .lines()
        .map(|l| parse_json(l).expect("valid JSON-RPC reply line"))
        .collect();
    assert_eq!(
        stdio_replies.len(),
        7,
        "expected 7 replies (1 notification silent): {stdio_replies:?}"
    );
    assert_eq!(stdio_replies[0].get("id"), Some(&JsonValue::Int(7)));
    assert_eq!(stdio_replies[1].get("id"), Some(&JsonValue::Null));
    assert_eq!(error(&stdio_replies[1]), -32700);
    assert_eq!(stdio_replies[2].get("id"), Some(&JsonValue::Null));
    assert_eq!(error(&stdio_replies[2]), -32600);
    assert_eq!(stdio_replies[3].get("id"), Some(&JsonValue::Null));
    assert_eq!(error(&stdio_replies[3]), -32600);
    assert_eq!(stdio_replies[4].get("id"), Some(&JsonValue::Null));
    assert_eq!(error(&stdio_replies[4]), -32600);
    assert_eq!(stdio_replies[5].get("id"), Some(&JsonValue::Int(42)));
    assert!(stdio_replies[5].get("result").is_some());
    assert_eq!(stdio_replies[6].get("id"), Some(&JsonValue::Int(43)));
    assert_eq!(
        stdio_replies[6]
            .get("result")
            .unwrap()
            .get("structuredContent")
            .unwrap()
            .get("data")
            .unwrap()
            .get("budget_total")
            .unwrap()
            .as_str(),
        Some("200")
    );

    // Negative control: injected mismatched response ID on a valid request MUST
    // still fail closed inside `serve_stdio`.
    server
        .state()
        .lock()
        .unwrap()
        .faults_mut()
        .mismatch_next_mcp_req_id = Some("forged-stdio-id".into());
    let mismatch_wire =
        format!("{INIT}\n{READY}\n{{\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"tools/list\"}}\n");
    let mut bad_child = std::process::Command::new(&bin)
        .args(["mcp-stdio", "--profile"])
        .arg(profile_dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn hosted-plane mcp-stdio mismatch control");
    bad_child
        .stdin
        .take()
        .unwrap()
        .write_all(mismatch_wire.as_bytes())
        .unwrap();
    let bad_out = bad_child.wait_with_output().unwrap();
    assert!(
        !bad_out.status.success(),
        "mcp-stdio must fail closed on mismatched response id"
    );
    assert!(
        String::from_utf8_lossy(&bad_out.stderr).contains("MCP channel interrupted"),
        "expected MCP channel interrupted error in stderr, got: {}",
        String::from_utf8_lossy(&bad_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&bad_out.stdout).lines().count(),
        1,
        "mismatched tools/list reply must not be forwarded to stdout: {}",
        String::from_utf8_lossy(&bad_out.stdout)
    );
    // Clear fault if not consumed (should have been consumed).
    assert!(
        server
            .state()
            .lock()
            .unwrap()
            .faults_mut()
            .mismatch_next_mcp_req_id
            .is_none()
    );

    let empty = CleanupDir(temp_profile_dir("no-grant"));
    let restricted = HostedServer::start(ProfileJail::open(&empty.0).unwrap()).unwrap();
    let mut peer = connect(&restricted);
    rpc(&mut peer, INIT);
    writeln!(peer.get_mut(), "{READY}").unwrap();
    let list = rpc(&mut peer, LIST);
    assert!(
        list.get("result")
            .unwrap()
            .get("tools")
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );
    let denied = rpc(&mut peer, CALL);
    assert_eq!(
        denied.get("result").unwrap().get("isError"),
        Some(&JsonValue::Bool(true))
    );
    // Shutdown must revoke the session and wake the reader even when its
    // next frame never completes. No partial request can earn a reply.
    write!(peer.get_mut(), "{{\"jsonrpc\":").unwrap();
    assert!(restricted.shutdown().unwrap());
    let mut trailing = String::new();
    match peer.read_line(&mut trailing) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("expected closed MCP session, got {other:?}"),
    }
    assert!(trailing.is_empty());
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
    verify_scoped_mcp(&server);
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut mcp = McpUnixClient::new(&server);

    // MCP tools/list advertises both core + all 10 workspace tools (>= 18).
    let list = mcp.tools_list(true).expect("tools/list");
    assert_eq!(
        list.get("result")
            .unwrap()
            .get("meta")
            .unwrap()
            .get("posture")
            .unwrap()
            .as_str(),
        Some("COOPERATIVE_GATE")
    );
    let tools = list
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .expect("tools array");
    assert!(
        tools.len() >= 18,
        "expected >=18 tools, got {}",
        tools.len()
    );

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
                ("idempotency_key", JsonValue::str_val("socket-retry")),
            ]),
        )
        .expect("edit via fos");
    assert_eq!(edit.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(
        fs::read_to_string(workspace.join("config.txt")).expect("read v1"),
        "version=1\n"
    );

    // A fresh transport request ID and a switch from Nerve to MCP must not
    // start a second edit or change what the key means.
    let before = fs::read(profile.join("witness.log")).unwrap();
    let lookup = mcp
        .call_tool(
            "agent-alpha",
            true,
            "lookup",
            "workspace.edit.status",
            JsonValue::obj(vec![(
                "idempotency_key",
                JsonValue::str_val("socket-retry"),
            )]),
        )
        .unwrap();
    let found = lookup
        .get("result")
        .unwrap()
        .get("envelope")
        .unwrap()
        .get("data")
        .unwrap();
    assert_eq!(found.get("op_id"), edit.get("data").unwrap().get("op_id"));
    assert_eq!(found.get("charged"), Some(&JsonValue::Int(0)));
    for (method, invalid) in [
        (
            "workspace.edit.status",
            ("content", JsonValue::str_val("never")),
        ),
        ("workspace.edit", ("cost", JsonValue::Int(-1))),
        ("workspace.edit", ("idempotency_key", JsonValue::Int(3))),
    ] {
        let mut fields = vec![("idempotency_key", JsonValue::str_val("socket-retry"))];
        if method == "workspace.edit" {
            fields.extend([
                ("path", JsonValue::str_val("config.txt")),
                ("content", JsonValue::str_val("never")),
            ]);
        }
        fields.push(invalid);
        let bad = fos
            .call(
                "agent-alpha",
                true,
                "malformed",
                method,
                JsonValue::obj(fields),
            )
            .unwrap();
        assert_eq!(
            bad.get("error")
                .unwrap()
                .get("code")
                .and_then(JsonValue::as_str),
            Some("INVALID_ARGUMENT")
        );
        assert_eq!(fs::read(profile.join("witness.log")).unwrap(), before);
    }
    for (request, cost) in [("op-mcp-retry", 5), ("op-mcp-conflict", 6)] {
        let response = mcp
            .call_tool(
                "agent-alpha",
                true,
                request,
                "workspace.edit",
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val("config.txt")),
                    ("content", JsonValue::str_val("version=1\n")),
                    ("cost", JsonValue::Int(cost)),
                    ("idempotency_key", JsonValue::str_val("socket-retry")),
                ]),
            )
            .expect("retry over MCP");
        let env = response.get("result").unwrap().get("envelope").unwrap();
        if cost == 5 {
            let data = env.get("data").unwrap();
            assert_eq!(data.get("op_id"), edit.get("data").unwrap().get("op_id"));
            assert_eq!(data.get("charged"), Some(&JsonValue::Int(0)));
            assert_eq!(data.get("replayed"), Some(&JsonValue::Bool(true)));
        } else {
            assert_eq!(
                env.get("error")
                    .unwrap()
                    .get("code")
                    .and_then(JsonValue::as_str),
                Some("IDEMPOTENCY_CONFLICT")
            );
        }
        assert_eq!(fs::read(profile.join("witness.log")).unwrap(), before);
    }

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

    // agent-alpha holds the file and has to give it back first (`fos-zckc7.12`).
    let (branch, held) = ([("branch", "mcp-cand")], [("path", "config.txt")]);
    for (who, op, method, args, expected) in [
        (
            "operator",
            "early",
            "workspace.promote",
            &branch,
            "LEASE_CONFLICT",
        ),
        (
            "agent-alpha",
            "give",
            "workspace.lease.release",
            &held,
            "ok",
        ),
        (
            "operator",
            "op-sock-promo-1",
            "workspace.promote",
            &branch,
            "ok",
        ),
    ] {
        let now = fs::read_to_string(workspace.join("config.txt")).unwrap();
        assert_eq!(now, "version=1\n", "{op}");
        let reply = fos.call(who, true, op, method, text_args(args)).unwrap();
        assert_eq!(verdict(&reply), expected, "{op}");
    }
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

/// One initialized profile and workspace, used by a server and by commands in
/// other processes (`fos-zckc7.10`).
struct Shared {
    root: CleanupDir,
    profile: PathBuf,
    ws: PathBuf,
}

impl Shared {
    fn new(tag: &str) -> Self {
        let root = CleanupDir(temp_profile_dir(tag));
        let profile = root.0.join("prof");
        let ws = root.0.join("ws");
        fs::create_dir(&ws).unwrap();
        for name in ["a", "b", "c"] {
            fs::write(ws.join(name), "initial").unwrap();
        }
        hosted_plane::workflow::workspace_init(&profile, &ws, 1000, 10, 10).unwrap();
        Self { root, profile, ws }
    }

    fn jail(&self) -> ProfileJail {
        ProfileJail::open(&self.profile).unwrap()
    }

    fn serve(&self) -> HostedServer {
        HostedServer::start_with_workspace(self.jail(), self.ws.clone())
            .expect("the server starts on this profile")
    }

    /// Run one command in its own process.
    fn cli(&self, command: &[&str], flags: &[&str]) -> JsonValue {
        let bound = [
            "--profile",
            self.profile.to_str().unwrap(),
            "--workspace",
            self.ws.to_str().unwrap(),
        ];
        run_cli_json(&hosted_plane_bin(), &[command, &bound[..], flags].concat()).1
    }

    /// Every file of the profile and the workspace.
    fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut found = BTreeMap::new();
        let mut dirs = vec![self.root.0.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.is_file() {
                    let bytes = fs::read(&path).unwrap();
                    found.insert(path, bytes);
                }
            }
        }
        found
    }

    /// Fails when the log has a gap, a repeated number or a broken link.
    fn records(&self) -> Vec<hosted_plane::witness::WitnessRecord> {
        HostedWitness::verify_and_read_all(&self.jail(), "witness.log").expect("one unbroken log")
    }
}

/// `ok`, or the code of the refusal.
fn verdict(reply: &JsonValue) -> &str {
    if reply.get("ok").and_then(JsonValue::as_bool) == Some(true) {
        return "ok";
    }
    reply
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_str)
        .expect("a refusal carries a code")
}

fn text_args(fields: &[(&str, &str)]) -> JsonValue {
    JsonValue::obj(
        fields
            .iter()
            .map(|&(k, v)| (k, JsonValue::str_val(v)))
            .collect(),
    )
}

/// The reported case. Every step said yes, the log then held 1 to 9 followed by
/// 6, 7, 8, and no server could open the profile again.
#[test]
fn fos_zckc7_10_one_shot_beside_a_server_keeps_one_log() {
    let shared = Shared::new("turns");
    let server = shared.serve();
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut lease = |op: &str, path: &str| {
        let args = text_args(&[("path", path)]);
        fos.call("alice", true, op, "lease.acquire", args).unwrap()
    };
    assert_eq!(verdict(&lease("srv-1", "a")), "ok");
    let flags = ["--agent", "bob", "--path", "b"];
    let other = shared.cli(&["workspace-lease", "acquire"], &flags);
    assert_eq!(verdict(&other), "ok");
    assert_eq!(verdict(&lease("srv-2", "c")), "ok");

    let records = shared.records();
    for (holder, path) in [("alice", "a"), ("bob", "b"), ("alice", "c")] {
        let granted = records.iter().filter(|r| {
            r.kind == WitnessKind::LeaseAcquire
                && r.principal == holder
                && r.payload.get("path").and_then(JsonValue::as_str) == Some(path)
        });
        assert_eq!(granted.count(), 1, "{holder} was told yes for {path}");
    }
    assert!(server.shutdown().unwrap());
    assert!(shared.serve().shutdown().unwrap());
    assert_eq!(shared.records().len(), records.len());
}

/// Every method the server offers, with the profile free and in use, and with a
/// log that grew, shrank or changed at its end since the last request.
#[test]
fn fos_zckc7_10_every_method_checks_the_lock_and_the_log() {
    use hosted_plane::workflow::{workspace_lease_acquire, workspace_lease_release};

    let shared = Shared::new("each");
    let server = shared.serve();
    let listed = McpUnixClient::new(&server).tools_list(true).unwrap();
    let methods: Vec<String> = listed
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .map(|tool| tool.get("name").unwrap().as_str().unwrap().to_owned())
        .collect();
    for known in ["op.reconcile", "workspace.edit", "workspace.situation"] {
        assert!(methods.iter().any(|m| m == known), "{known} is not listed");
    }
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut seq = 0;
    let mut ask = |method: &str| {
        seq += 1;
        let op = format!("each-{seq}");
        fos.call("operator", true, &op, method, text_args(&[]))
            .unwrap()
    };

    for (turn, method) in methods.iter().enumerate() {
        assert_ne!(verdict(&ask(method)), "WORKSPACE_BUSY", "{method}, free");
        // A library call has stores of its own, as a separate process has.
        if turn % 2 == 0 {
            workspace_lease_acquire(&shared.profile, &shared.ws, "bob", "b", "turn", None).unwrap();
        } else {
            workspace_lease_release(&shared.profile, &shared.ws, "bob", "b").unwrap();
        }
        assert_ne!(verdict(&ask(method)), "WORKSPACE_BUSY", "{method}, grown");
        let known = server.state().lock().unwrap().witness().records().len();
        assert_eq!(known, shared.records().len(), "{method} used an old log");
    }

    let before = shared.files();
    let held = fs::File::open(&shared.profile).unwrap();
    held.try_lock().unwrap();
    for method in &methods {
        let reply = ask(method);
        assert_eq!(verdict(&reply), "WORKSPACE_BUSY", "{method}, taken");
        let evidence = reply.get("error").and_then(|e| e.get("evidence")).unwrap();
        assert_eq!(evidence.get("dispatched"), Some(&JsonValue::Bool(false)));
    }
    held.unlock().unwrap();
    assert!(shared.files() == before, "a refused request left something");

    let log = shared.profile.join("witness.log");
    let whole = fs::read(&log).unwrap();
    let lines = &whole[..whole.len() - 1];
    let last = lines.iter().rposition(|&b| b == b'\n').unwrap() + 1;
    let mut changed = whole.clone();
    changed[(last + whole.len()) / 2] ^= 1;
    for (damage, bytes) in [("shorter", &whole[..last]), ("changed", &changed[..])] {
        fs::write(&log, bytes).unwrap();
        for method in &methods {
            let reply = ask(method);
            assert_eq!(
                verdict(&reply),
                "WITNESS_CHAIN_TAMPERED",
                "{method}, {damage}"
            );
        }
        assert!(fs::read(&log).unwrap() == bytes, "{damage} log was touched");
    }
    fs::write(&log, &whole).unwrap();
    assert_eq!(verdict(&ask("atlas.query")), "ok");
    assert!(server.shutdown().unwrap());
}

/// What a one-shot command did counts for the next request over the socket.
#[test]
fn fos_zckc7_10_requests_see_what_other_processes_wrote() {
    use depotd::{Depot, ObjectKind};

    let shared = Shared::new("seen");
    let server = shared.serve();
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut ask = |who: &str, op: &str, method: &str, fields: &[(&str, &str)]| {
        fos.call(who, true, op, method, text_args(fields)).unwrap()
    };
    assert_eq!(verdict(&ask("bob", "first", "atlas.query", &[])), "ok");

    let own = ["--agent", "bob", "--path", "a"];
    let lease = shared.cli(&["workspace-lease", "acquire"], &own);
    assert_eq!(verdict(&lease), "ok");
    let content = ["--content", "changed", "--idempotency-key", "once"];
    let edit = shared.cli(&["workspace-edit"], &[&own[..], &content].concat());
    assert_eq!(verdict(&edit), "ok");
    let op = edit.get("data").unwrap().get("op_id").unwrap();
    let op = op.as_str().unwrap();
    let written = shared.records().len();

    let settled = ask("bob", "look", "op.reconcile", &[("op_id", op)]);
    let settled = settled.get("data").unwrap();
    assert_eq!(settled.get("op_id").and_then(JsonValue::as_str), Some(op));
    assert_eq!(settled.get("execution_count"), Some(&JsonValue::Int(1)));
    // No caller can take a name that a command gave its operation.
    let reused = ask("bob", op, "session.register", &[]);
    assert_eq!(verdict(&reused), "INVALID_ARGUMENT");
    let same = [
        ("path", "a"),
        ("content", "changed"),
        ("idempotency_key", "once"),
    ];
    let again = ask("bob", "again", "workspace.edit", &same);
    let replayed = again.get("data").and_then(|d| d.get("replayed"));
    assert_eq!(replayed, Some(&JsonValue::Bool(true)));
    assert_eq!(shared.records().len(), written, "something ran again");
    let held = ask("alice", "late", "lease.acquire", &[("path", "a")]);
    assert_eq!(verdict(&held), "LEASE_CONFLICT");

    // An edit writes to Depot first. This one died before its record.
    {
        let mut depot = Depot::open_hosted(&shared.profile.join("depot")).unwrap();
        let put = depot
            .put(
                "workspace",
                ObjectKind::Blob,
                b"orphan",
                &[],
                "tx-orphan",
                "bob",
            )
            .unwrap();
        depot
            .publish_root("orphan", &put.pub_id, &put.digest, put.generation, false)
            .unwrap();
    }
    for name in ["one", "two"] {
        let fields = [("root_name", name), ("content", name)];
        assert_eq!(verdict(&ask("bob", name, "depot.publish", &fields)), "ok");
    }
    assert!(server.shutdown().unwrap());
    let next = shared.serve();
    let mut fos = FosUnixClient::new(next.nerve_socket().to_path_buf());
    let fields = text_args(&[("root_name", "three"), ("content", "three")]);
    let reply = fos.call("bob", true, "three", "depot.publish", fields);
    assert_eq!(verdict(&reply.unwrap()), "ok");
    assert!(next.shutdown().unwrap());
}

#[test]
fn fos_zckc7_10_one_server_serves_a_profile() {
    use std::time::{Duration, Instant};

    let shared = Shared::new("one");
    let answers = |server: &HostedServer| {
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let reply = fos.call("alice", true, "ask", "atlas.query", text_args(&[]));
        assert_eq!(verdict(&reply.unwrap()), "ok");
        assert!(UnixStream::connect(server.mcp_socket()).is_ok());
    };
    let is_refused = || {
        let second = HostedServer::start_with_workspace(shared.jail(), shared.ws.clone());
        assert!(matches!(second, Err(PlaneError::ServerRunning(_))));
    };

    let first = shared.serve();
    is_refused();
    let reply = shared.cli(&["workspace-serve"], &["--timeout-secs", "1"]);
    assert_eq!(verdict(&reply), "SERVER_RUNNING");
    answers(&first);
    assert!(first.shutdown().unwrap());

    // A killed server leaves its sockets and lock file behind.
    let mut process = Command::new(hosted_plane_bin())
        .args(["workspace-serve", "--timeout-secs", "30", "--profile"])
        .arg(&shared.profile)
        .arg("--workspace")
        .arg(&shared.ws)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(process.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    let ready = parse_json(ready.trim()).unwrap();
    assert_eq!(verdict(&ready), "ok");
    is_refused();
    process.kill().unwrap();
    process.wait().unwrap();
    assert!(shared.profile.join("nerve.sock").exists());
    let next = shared.serve();
    answers(&next);
    assert!(next.shutdown().unwrap());

    // A one-shot command is still writing when the server starts.
    let held = fs::File::open(&shared.profile).unwrap();
    held.try_lock().unwrap();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        let finished = Instant::now();
        held.unlock().unwrap();
        finished
    });
    let late = shared.serve();
    let started = Instant::now();
    assert!(started > writer.join().unwrap(), "the server did not wait");
    answers(&late);
    assert!(late.shutdown().unwrap());
}

/// One-shot commands take turns with every kind of work the server does.
#[test]
fn fos_zckc7_10_the_log_matches_every_reply() {
    let shared = Shared::new("mixed");
    let server = shared.serve();
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut ask = |op: &str, method: &str, args: JsonValue| {
        let reply = fos.call("alice", true, op, method, args).unwrap();
        (op.to_owned(), reply)
    };
    let mut from_commands = Vec::new();
    let mut from_requests = Vec::new();
    for round in ["r1", "r2", "r3"] {
        let mut run = |command: &[&str], flags: &[&str]| {
            let reply = shared.cli(command, flags);
            assert_eq!(verdict(&reply), "ok", "{command:?} {flags:?}: {reply:?}");
            let data = reply.get("data").unwrap();
            // An undo can write several records and names the last one.
            let seq = data.get("witness_seq").or(data.get("witness_head_seq"));
            from_commands.push(seq.unwrap().as_u64().unwrap());
        };
        let bob = ["--agent", "bob", "--path", "b"];
        let path = format!("{round}.txt");
        run(&["workspace-lease", "acquire"], &bob);
        from_requests.push((
            WitnessKind::LeaseAcquire,
            ask(
                &format!("{round}-lease"),
                "lease.acquire",
                text_args(&[("path", &path)]),
            ),
        ));
        run(
            &["workspace-edit"],
            &[&bob[..], &["--content", round]].concat(),
        );
        from_requests.push((
            WitnessKind::MailDeliver,
            ask(
                &format!("{round}-mail"),
                "mail.send",
                text_args(&[
                    ("recipient", "bob"),
                    ("idempotency_key", round),
                    ("subject", round),
                    ("body", round),
                ]),
            ),
        ));
        run(
            &["workspace-budget-carve"],
            &["--agent", round, "--amount", "20"],
        );
        from_requests.push((
            WitnessKind::SessionRegister,
            ask(
                &format!("{round}-session"),
                "session.register",
                text_args(&[("alias", round)]),
            ),
        ));
        run(
            &["workspace-undo"],
            &["--actor", "bob", "--agent", "bob", "--force"],
        );
        // Passwords never log in from a socket. The attempt itself is recorded.
        let login = text_args(&[("username", "alice")]);
        let (_, login) = ask(&format!("{round}-login"), "identity.password-login", login);
        assert!(!["ok", "WORKSPACE_BUSY"].contains(&verdict(&login)));
        run(&["workspace-fork"], &["--branch", round, "--agent", "bob"]);
        let swarm = JsonValue::obj(vec![
            ("run_id", JsonValue::str_val(round)),
            ("agents", JsonValue::Int(2)),
        ]);
        let (_, swarm) = ask(&format!("{round}-swarm"), "workspace.swarm.run", swarm);
        assert_eq!(verdict(&swarm), "ok", "{swarm:?}");
        let op = swarm.get("data").unwrap().get("op_id").unwrap();
        let op = op.as_str().unwrap().to_owned();
        from_requests.push((WitnessKind::OpIntent, (op, swarm)));
        run(&["workspace-lease", "release"], &bob);
    }

    let records = shared.records();
    for (at, seq) in from_commands.iter().enumerate() {
        assert!(!from_commands[..at].contains(seq), "{seq} was given twice");
        let record = &records[*seq as usize - 1];
        assert_ne!(record.principal, "alice", "{seq} belongs to the server");
    }
    for (kind, (op, reply)) in &from_requests {
        assert_eq!(verdict(reply), "ok", "{op}: {reply:?}");
        let kept = records.iter().filter(|r| r.kind == *kind && r.op_id == *op);
        assert_eq!(kept.count(), 1, "{op} was answered with yes");
    }
    assert!(server.shutdown().unwrap());
    assert!(shared.serve().shutdown().unwrap());

    // With a stored credential only the server can judge an edit.
    let shared = Shared::new("vault");
    let server = shared.serve();
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let value = format!("value-{}", std::process::id());
    let unlock = [("passphrase", "frankenos-operator-unlock")];
    let add = [("secret_id", "key"), ("value", &value[..])];
    for (method, fields) in [("secret.unlock", &unlock[..]), ("secret.add", &add[..])] {
        let reply = fos.call("operator", true, method, method, text_args(fields));
        assert_eq!(verdict(&reply.unwrap()), "ok", "{method}");
    }
    let bob = ["--agent", "bob", "--path", "b"];
    let lease = shared.cli(&["workspace-lease", "acquire"], &bob);
    assert_eq!(verdict(&lease), "ok");
    let text = [&bob[..], &["--content", "new"]].concat();
    let refused = shared.cli(&["workspace-edit"], &text);
    assert_eq!(verdict(&refused), "CUSTODY_UNAVAILABLE");
    assert_eq!(fs::read(shared.ws.join("b")).unwrap(), b"initial");
    let edit = text_args(&[("path", "b"), ("content", "new")]);
    let edit = fos.call("bob", true, "live", "workspace.edit", edit);
    assert_eq!(verdict(&edit.unwrap()), "ok");
    assert_eq!(fs::read(shared.ws.join("b")).unwrap(), b"new");
    shared.records();
    assert!(server.shutdown().unwrap());
    assert!(shared.serve().shutdown().unwrap());
}
