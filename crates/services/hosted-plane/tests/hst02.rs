//! `HST.02 G1` (`fos-zckc7`: `fos-b327`, `fos-m58s`, `fos-p7br`, `fos-go0s`, `fos-7gco`):
//! Real `Hosted` Unix-domain-socket, isolated Witness/Depot/Atlas rebuild, lost-ack
//! deduplication, post-intent recovery, and seeded negative-control tests.
#![forbid(unsafe_code)]

mod person;
#[path = "person/terminal.rs"]
mod terminal;

use hosted_plane::atlas::HostedAtlas;
use hosted_plane::bus::{FosUnixClient, HostedServer, McpUnixClient};
use hosted_plane::json::{JsonValue, parse_json};
use hosted_plane::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind};
use hosted_plane::workflow::{
    WorkflowError, WorkspaceProfile, workspace_budget_carve, workspace_edit, workspace_fork,
    workspace_lease_acquire, workspace_lease_release, workspace_undo,
};
use hosted_plane::{PROTECTED_SENTINEL, run_hst02_integrated, run_hst02_negative_control};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Opens the vault of every server of these tests that has one.
const PASSPHRASE: &str = "passphrase-of-the-tests";

fn temp_profile_dir(tag: &str) -> PathBuf {
    let dir = hosted_plane::witness::short_test_dir(tag);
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
    let alpha_session_id = reg
        .get("data")
        .and_then(|d| d.get("session_id"))
        .and_then(JsonValue::as_str)
        .expect("alpha session_id")
        .to_string();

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

    let person = terminal::Terminal::beside(server.operator_socket());
    let mut oper = FosUnixClient::new(person.door().to_path_buf());
    oper.introduce("op-b327").expect("introduce operator");

    let scoped_q = fos
        .call(
            "agent-alpha",
            true,
            "op-b327-qs",
            "atlas.query",
            JsonValue::obj(vec![]),
        )
        .expect("scoped atlas query");
    assert!(
        scoped_q
            .get("data")
            .and_then(|d| d.get("witness_head_hash"))
            .is_none(),
        "nerve.sock atlas.query must omit witness_head_hash: {scoped_q:?}"
    );
    let scoped_cut = scoped_q
        .get("data")
        .and_then(|d| d.get("cut_digest"))
        .and_then(JsonValue::as_str)
        .expect("scoped cut_digest")
        .to_string();
    let scoped_seq = scoped_q
        .get("data")
        .and_then(|d| d.get("applied_seq"))
        .and_then(JsonValue::as_u64)
        .expect("scoped applied_seq");

    let live_q = oper
        .call(
            "op-b327",
            true,
            "op-b327-q",
            "atlas.query",
            JsonValue::obj(vec![]),
        )
        .expect("operator atlas query");
    assert!(
        live_q
            .get("data")
            .and_then(|d| d.get("witness_head_hash"))
            .and_then(JsonValue::as_str)
            .is_some_and(|h| h.starts_with("blake3:")),
        "oper.sock atlas.query must include witness_head_hash: {live_q:?}"
    );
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
    // The two sessions, and the publication with its intent and its receipt.
    assert_eq!(live_seq, 5);
    assert_eq!(scoped_seq, 5);

    // 3. Start with an EMPTY Atlas view and populated isolated Witness log -> recover exact cut!
    let clean = server.shutdown().expect("clean shutdown");
    assert!(clean, "Unix sockets must be removed on shutdown");
    let view = jail.resolve_rel("atlas.view").expect("atlas path");
    let wpath = jail.resolve_rel("witness.log").expect("witness path");
    let raw = fs::read_to_string(&wpath).expect("read witness");
    let records = raw.split_inclusive('\n').count();
    assert_eq!(records as u64, live_seq);
    let saved = fs::read(&view).expect("view saved on shutdown");
    assert_eq!(HostedAtlas::saved_seq(&jail, "atlas.view"), Some(live_seq));
    fs::write(&view, b"").expect("empty atlas view");
    let empty_bytes = fs::metadata(&view).expect("meta").len();
    assert_eq!(empty_bytes, 0);
    let rebuilt = HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view")
        .expect("rebuild from isolated witness");
    let same_cut = rebuilt.cut_digest() == live_cut;
    let same_bytes = fs::read(&view).unwrap() == saved;
    let log_intact = fs::read_to_string(&wpath).unwrap() == raw;
    let run = std::env::var("FOS_G1_RUN").ok();
    if let Some(run) = &run {
        println!(
            "row=g1-observation {run} atlas-live {records} 0 {live_seq}-{empty_bytes}-{}-{}-{same_cut}-{same_bytes}-{log_intact}",
            rebuilt.applied_seq,
            rebuilt.depot_roots.len()
        );
    }
    assert_eq!(rebuilt.applied_seq, live_seq);
    assert_eq!(rebuilt.cut_digest(), live_cut);
    let mut alpha_caller = hosted_plane::session::Caller::default();
    alpha_caller.principal = "agent-alpha".into();
    alpha_caller.session = Some(alpha_session_id);
    let rebuilt_scoped = rebuilt.query_for(&alpha_caller);
    assert_eq!(
        rebuilt_scoped.get("cut_digest").and_then(JsonValue::as_str),
        Some(scoped_cut.as_str())
    );
    assert_eq!(
        rebuilt_scoped
            .get("applied_seq")
            .and_then(JsonValue::as_u64),
        Some(scoped_seq)
    );
    assert_eq!(rebuilt.depot_roots.len(), 1);
    assert!(same_bytes && log_intact);

    // 4. A last line without its newline was never acknowledged. A rebuild ignores
    // it and leaves the log as it is (`fos-zckc7.8`).
    let unterminated = raw.strip_suffix('\n').expect("terminated live log");
    fs::write(&wpath, unterminated).expect("write unterminated witness");
    let shorter = HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view")
        .expect("rebuild without the unfinished line");
    let retained = fs::read(&view).unwrap();
    let saved_seq = HostedAtlas::saved_seq(&jail, "atlas.view").expect("saved prefix");
    let tail_intact = fs::read_to_string(&wpath).unwrap() == unterminated;
    if let Some(run) = &run {
        let incomplete = unterminated.matches('\n').count() + 1;
        println!(
            "row=g1-observation {run} atlas-tail {records} {incomplete} {}-{saved_seq}-{tail_intact}",
            shorter.applied_seq
        );
    }
    assert_eq!(shorter.applied_seq, live_seq - 1);
    assert_eq!(saved_seq, shorter.applied_seq);
    assert_ne!(retained, saved);
    assert!(tail_intact);

    // Locate the first damaged line in the input, independently of the reader.
    // Include the terminator so that CRLF cannot compare equal to LF.
    let check_damage = |name: &str, damaged: &str| {
        let first = raw
            .split_inclusive('\n')
            .zip(damaged.split_inclusive('\n'))
            .position(|(a, b)| a != b)
            .expect("mutation must change a record")
            + 1;
        let refused = matches!(
            HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view"),
            Err(PlaneError::ChainTampered(_))
        );
        let log_intact = fs::read_to_string(&wpath).unwrap() == damaged;
        let kept = fs::read(&view).unwrap() == retained;
        if let Some(run) = &run {
            println!(
                "row=g1-observation {run} atlas-{name} {records} {first} {refused}-{log_intact}-{kept}"
            );
        }
        assert!(refused && log_intact && kept, "{name}");
    };
    // Negative controls: single-byte tamper MUST fail closed!
    let bad = raw.replacen("root-1", "root-9", 1);
    let mut f = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&wpath)
        .expect("open witness for tamper");
    f.write_all(bad.as_bytes()).expect("write tampered");
    f.sync_all().expect("sync tampered");
    check_damage("payload", &bad);
    // Extra unauthenticated top-level key and CRLF tampering MUST also fail closed!
    let extra_field = raw.replacen("}\n", ",\"injected\":\"evil\"}\n", 1);
    fs::write(&wpath, &extra_field).expect("write extra-key witness");
    check_damage("extra", &extra_field);
    let crlf_tamper = raw.replacen('\n', "\r\n", 1);
    fs::write(&wpath, &crlf_tamper).expect("write crlf witness");
    check_damage("crlf", &crlf_tamper);
}

#[test]
fn fos_m58s_mismatched_request_id_rejected_on_both_unix_clients() {
    let dir = CleanupDir(temp_profile_dir("m58s"));
    let jail = ProfileJail::open(&dir.0).expect("jail");
    let server = HostedServer::start(jail).expect("server");
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut mcp = McpUnixClient::new(&server);

    // Register sibling pending call on fos client; spoof sibling ID on active call!
    fos.introduce("alpha").expect("introduce");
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
        .and_then(|r| r.get("structuredContent"))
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
        .and_then(|r| r.get("structuredContent"))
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
            JsonValue::obj(vec![("name", JsonValue::str_val("agent-alpha"))]),
        )
        .expect("replay");
    assert!(!replay.to_canonical_string().contains(PROTECTED_SENTINEL));

    assert!(server.shutdown().expect("shutdown"));
}

#[test]
fn fos_3a9uy_unresolved_mail_keeps_its_key_across_restart_and_transports() {
    let dir = CleanupDir(temp_profile_dir("mail-cut"));
    let jail = ProfileJail::open(&dir.0).unwrap();
    let server = HostedServer::start(jail.clone()).unwrap();
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mail = |recipient, subject, body| {
        text_args(&[
            ("recipient", recipient),
            ("idempotency_key", "one-key"),
            ("subject", subject),
            ("body", body),
        ])
    };
    let original = mail("bob", "handoff", PROTECTED_SENTINEL);
    server
        .state()
        .lock()
        .unwrap()
        .faults_mut()
        .interrupt_after_intent_op = Some("mail-cut".into());
    let lost = fos.call("alice", true, "mail-cut", "mail.send", original.clone());
    assert!(matches!(lost, Err(PlaneError::TransportInterrupted(_))));
    assert!(server.shutdown().unwrap());
    let records = || HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
    let prefix = records();
    let intent = prefix.last().unwrap();
    assert_eq!(intent.kind, WitnessKind::OpIntent);
    assert_eq!(intent.op_id, "mail-cut");
    assert!(
        !intent
            .payload
            .to_canonical_string()
            .contains(PROTECTED_SENTINEL)
    );

    let server = HostedServer::start(jail.clone()).unwrap();
    let mut mcp = McpUnixClient::new(&server);
    let answer = mcp
        .call_tool("alice", false, "new-call", "mail.send", original.clone())
        .unwrap();
    let unknown = at(&answer, "result.structuredContent");
    assert_eq!(verdict(unknown), "UNRESOLVED_OP_REQUIRES_RECONCILE");
    assert_eq!(hosted_plane::reply::exit_code(unknown), 11);
    assert_eq!(at(unknown, "error.wrote").as_str(), Some("unknown"));
    assert_eq!(at(unknown, "error.retryable").as_bool(), Some(false));
    assert_eq!(
        at(unknown, "error.evidence.op_id").as_str(),
        Some("mail-cut")
    );
    assert_eq!(at(unknown, "meta.posture").as_str(), Some("OBSERVE_ONLY"));
    assert_eq!(at(unknown, "meta.kernel_fencing").as_bool(), Some(false));

    for (op, changed) in [
        ("recipient", mail("eve", "handoff", PROTECTED_SENTINEL)),
        ("subject", mail("bob", "other", PROTECTED_SENTINEL)),
        ("body", mail("bob", "handoff", "changed")),
    ] {
        let conflict = fos.call("alice", true, op, "mail.send", changed).unwrap();
        assert_eq!(verdict(&conflict), "IDEMPOTENCY_CONFLICT");
        assert_eq!(hosted_plane::reply::exit_code(&conflict), 4);
        let wire = conflict.to_canonical_string();
        for hidden in [
            "message_id",
            "one-key",
            "bob",
            "handoff",
            PROTECTED_SENTINEL,
        ] {
            assert!(!wire.contains(hidden), "conflict disclosed {hidden}");
        }
    }
    let status = fos
        .call(
            "alice",
            true,
            "probe",
            "op.reconcile",
            text_args(&[("op_id", "mail-cut")]),
        )
        .unwrap();
    assert_eq!(
        at(&status, "data.status").as_str(),
        Some("UnresolvedAfterDurableIntent")
    );
    assert_eq!(at(&status, "data.execution_count").as_u64(), Some(0));
    assert_eq!(records(), prefix);

    // A different principal has its own key space.
    let independent = fos
        .call("carol", true, "own-mail", "mail.send", original)
        .unwrap();
    assert_eq!(verdict(&independent), "ok");
    assert_eq!(at(&independent, "data.sender").as_str(), Some("carol"));
    assert!(server.shutdown().unwrap());
    let log = records();
    let events: Vec<_> = log
        .iter()
        .filter(|r| r.kind == WitnessKind::MailDeliver)
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].principal, "carol");
}

#[test]
fn fos_3a9uy_recipient_sequences_survive_a_lost_sender_ack_and_restart() {
    let dir = CleanupDir(temp_profile_dir("mail-seq"));
    let jail = ProfileJail::open(&dir.0).unwrap();
    let server = HostedServer::start(jail.clone()).unwrap();
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mail = |to, key| {
        text_args(&[
            ("recipient", to),
            ("idempotency_key", key),
            ("body", PROTECTED_SENTINEL),
        ])
    };
    let view = || {
        let log = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        HostedAtlas::rebuild_from_records(&log).unwrap()
    };
    server
        .state()
        .lock()
        .unwrap()
        .faults_mut()
        .drop_next_mail_ack = true;
    let lost = fos.call("alice", true, "one", "mail.send", mail("bob", "a"));
    assert!(matches!(lost, Err(PlaneError::TransportInterrupted(_))));
    assert!(server.shutdown().unwrap());
    let unacked = view();
    let first = unacked.mail.values().next().unwrap();
    assert_eq!(first.event_seq, Some(1));
    assert!(!first.acked);

    let server = HostedServer::start(jail.clone()).unwrap();
    for (op, to, key) in [("two", "carol", "b"), ("three", "bob", "c")] {
        let answer = fos
            .call("alice", true, op, "mail.send", mail(to, key))
            .unwrap();
        assert_eq!(verdict(&answer), "ok");
    }
    let mut mcp = McpUnixClient::new(&server);
    let retry = mcp
        .call_tool("alice", true, "retry", "mail.send", mail("bob", "a"))
        .unwrap();
    let receipt = at(&retry, "result.structuredContent.data");
    assert_eq!(
        at(receipt, "message_id").as_str(),
        Some(first.message_id.as_str())
    );
    assert_eq!(at(receipt, "replayed").as_bool(), Some(true));
    assert_eq!(at(receipt, "delivered_count").as_u64(), Some(1));
    assert!(server.shutdown().unwrap());
    let replayed = view();
    assert_eq!(replayed.mail.len(), 3);
    for (key, recipient, seq) in [("a", "bob", 1), ("b", "carol", 1), ("c", "bob", 2)] {
        let m = replayed
            .mail
            .values()
            .find(|m| m.idempotency_key == key)
            .unwrap();
        assert_eq!((&*m.recipient, m.event_seq), (recipient, Some(seq)));
        assert_eq!(m.delivered_count, 1);
        assert!(m.acked);
    }
}

#[test]
fn fos_3a9uy_rebuild_rejects_inconsistent_mail_at_the_first_bad_record() {
    let dir = CleanupDir(temp_profile_dir("mail-source"));
    let jail = ProfileJail::open(&dir.0).unwrap();
    let server = HostedServer::start(jail.clone()).unwrap();
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let args = text_args(&[
        ("recipient", "bob"),
        ("idempotency_key", "key"),
        ("subject", "handoff"),
        ("body", PROTECTED_SENTINEL),
    ]);
    let sent = fos
        .call("alice", true, "original", "mail.send", args)
        .unwrap();
    assert_eq!(verdict(&sent), "ok");
    assert!(server.shutdown().unwrap());
    let source = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
    let good = HostedAtlas::rebuild_from_records(&source).unwrap();
    assert_eq!(good.mail.len(), 1);
    let record = |kind| {
        source
            .iter()
            .find(|r| r.op_id == "original" && r.kind == kind)
            .unwrap()
    };
    let deliver = record(WitnessKind::MailDeliver);
    let commit = record(WitnessKind::OpCommit);
    let ack = record(WitnessKind::MailAck);
    let replace = |value: &JsonValue, key: &str, field: JsonValue| {
        let JsonValue::Object(mut fields) = value.clone() else {
            panic!("expected an object")
        };
        assert!(fields.insert(key.into(), field).is_some());
        JsonValue::Object(fields)
    };
    // Produce a valid hash chain for each bad transition. A checksum failure
    // would not exercise the admission or receipt checks.
    let reject = |before: u64, kind, who: &str, op: &str, payload: JsonValue| {
        let scratch = CleanupDir(temp_profile_dir("mail-control"));
        let jail = ProfileJail::open(&scratch.0).unwrap();
        let mut log = HostedWitness::open(&jail, "witness.log").unwrap();
        for rec in source.iter().take_while(|rec| rec.seq < before) {
            log.append(&rec.op_id, &rec.principal, rec.kind, rec.payload.clone())
                .unwrap();
        }
        let mut view = HostedAtlas::rebuild_from_records(log.records()).unwrap();
        let prefix = view.clone();
        let bad = log.append(op, who, kind, payload).unwrap();
        let verified = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        assert_eq!(verified.last(), Some(&bad));
        assert!(
            matches!(view.apply(&bad), Err(PlaneError::ChainTampered(_))),
            "{kind:?} {op}"
        );
        assert_eq!(view, prefix);
        assert!(matches!(
            HostedAtlas::rebuild_from_records(&verified),
            Err(PlaneError::ChainTampered(_))
        ));
    };
    for field in ["message_id", "recipient", "idempotency_key"] {
        let changed = replace(&deliver.payload, field, JsonValue::str_val("other"));
        reject(deliver.seq, deliver.kind, "alice", "original", changed);
    }
    reject(
        deliver.seq,
        deliver.kind,
        "eve",
        "original",
        deliver.payload.clone(),
    );
    reject(
        deliver.seq,
        deliver.kind,
        "alice",
        "stray",
        deliver.payload.clone(),
    );
    reject(
        ack.seq + 1,
        deliver.kind,
        "alice",
        "original",
        deliver.payload.clone(),
    );
    let receipt = at(&commit.payload, "receipt");
    for field in [
        "message_id",
        "recipient",
        "idempotency_key",
        "sender",
        "body_digest",
    ] {
        let changed = replace(receipt, field, JsonValue::str_val("other"));
        let payload = replace(&commit.payload, "receipt", changed);
        reject(commit.seq, commit.kind, "alice", "original", payload);
    }
    reject(ack.seq, ack.kind, "eve", "original", ack.payload.clone());
    reject(
        ack.seq,
        ack.kind,
        "alice",
        "original",
        text_args(&[("message_id", "unknown")]),
    );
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
        .and_then(|r| r.get("structuredContent"))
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
        .and_then(|r| r.get("structuredContent"))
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
    // `ReplayFields` declares it, so the client makes a number of the text again.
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

/// Who introduced themselves after this state of the log. It got nothing else.
fn only_sessions_since(profile: &Path, before: &[u8]) -> Vec<String> {
    let jail = ProfileJail::open(profile).unwrap();
    let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
    assert!(
        fs::read(profile.join("witness.log"))
            .unwrap()
            .starts_with(before)
    );
    let known = before.iter().filter(|b| **b == b'\n').count();
    let new = records[known..].iter().map(|r| {
        assert_eq!(r.kind, WitnessKind::SessionRegister, "{r:?}");
        r.principal.clone()
    });
    new.collect()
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
    let reply = lookup
        .get("result")
        .unwrap()
        .get("structuredContent")
        .unwrap();
    assert_eq!(reply.get("ok"), Some(&JsonValue::Bool(true)), "{reply:?}");
    let saved = reply.get("data").unwrap();
    assert_eq!(saved.get("op_id"), data.get("op_id"));
    assert_eq!(saved.get("replayed"), Some(&JsonValue::Bool(true)));
    assert_eq!(data.get("replayed"), Some(&JsonValue::Bool(false)));
    let tools = every_tool(&server);
    assert!(tools.iter().any(|(name, _)| name == status));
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
    // `reader` is who looked at the catalogue.
    assert_eq!(only_sessions_since(&profile, &bytes), ["reader", "bob"]);
    assert_eq!(
        fs::read(ws.join("swarm/blocked")).unwrap(),
        b"not a directory"
    );

    // Replay real durable prefixes, including a charged edit and a completed
    // undo without a final receipt. No Atlas file or Depot accompanies them.
    let mut records =
        HostedWitness::verify_and_read_all(&ProfileJail::open(&profile).unwrap(), "witness.log")
            .unwrap();
    // As the log was before the refused calls brought a session of their own.
    records.truncate(bytes.iter().filter(|b| **b == b'\n').count());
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
    let as_alice = |server: &HostedServer, op: &str, method: &str, request: JsonValue| {
        let reply = McpUnixClient::new(server).call_tool("alice", true, op, method, request);
        let reply = reply.unwrap();
        let envelope = reply.get("result").and_then(|r| r.get("structuredContent"));
        envelope.unwrap().clone()
    };
    // Her client knows her session by the path of the socket. So each copy of the
    // profile stands where the first one stood, and then makes room for the next.
    let keep = |name: &str| fs::rename(&profile, root.0.join(name)).unwrap();
    keep("first");
    for count in [
        first + 1,
        edit.seq as usize,
        records.len() - 1,
        records.len(),
    ] {
        let cold = &profile;
        fs::create_dir(cold).unwrap();
        let prefix: Vec<u8> = bytes
            .split_inclusive(|b| *b == b'\n')
            .take(count)
            .flatten()
            .copied()
            .collect();
        fs::write(cold.join("witness.log"), &prefix).unwrap();
        let server = launch(cold);
        for (method, request) in [(status, key.clone()), (run, args.clone())] {
            let reply = as_alice(&server, "recover", method, request);
            if count == records.len() {
                assert_eq!(reply.get("data"), Some(saved));
            } else {
                assert_eq!(code(&reply), JsonValue::str_val("OUTCOME_UNKNOWN"));
                let error = reply.get("error").unwrap();
                let evidence = error.get("evidence").unwrap();
                let text = |n: usize| JsonValue::str_val(n.to_string());
                assert_eq!(evidence.get("intent_seq"), Some(&text(first + 1)));
                assert_eq!(evidence.get("witness_head_seq"), Some(&text(count)));
                assert_eq!(error.get("retryable"), Some(&JsonValue::Bool(false)));
            }
        }
        assert!(server.shutdown().unwrap());
        assert_eq!(fs::read(cold.join("witness.log")).unwrap(), prefix);
        assert_eq!(fs::read(&shared).unwrap(), b"later change");
        if count == records.len() - 1 {
            // A valid hash chain with the wrong handoff is still not proof.
            let mut log =
                HostedWitness::open(&ProfileJail::open(cold).unwrap(), "witness.log").unwrap();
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
            let server = launch(cold);
            for (method, request) in [(status, &key), (run, &args), ("op.reconcile", &reconcile)] {
                let reply = as_alice(&server, "bad", method, request.clone());
                assert_eq!(code(&reply), JsonValue::str_val("OUTCOME_UNKNOWN"));
            }
            assert!(server.shutdown().unwrap());
            assert_eq!(fs::read(cold.join("witness.log")).unwrap(), altered);
            assert_eq!(fs::read(&shared).unwrap(), b"later change");
        }
        keep(&format!("cold-{count}"));
        if count == records.len() - 1 {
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
                let bad_dir = &profile;
                let bad_jail = ProfileJail::open(bad_dir).unwrap();
                let mut bad_log = HostedWitness::open(&bad_jail, "witness.log").unwrap();
                for orig in &records {
                    let mut rec = orig.clone();
                    mutate(&mut rec);
                    bad_log
                        .append(&rec.op_id, &rec.principal, rec.kind, rec.payload)
                        .unwrap();
                }
                let bad_bytes = fs::read(bad_dir.join("witness.log")).unwrap();
                let srv = launch(bad_dir);
                for (method, request) in
                    [(status, &key), (run, &args), ("op.reconcile", &reconcile)]
                {
                    let reply = as_alice(&srv, label, method, request.clone());
                    assert_eq!(
                        code(&reply),
                        JsonValue::str_val("OUTCOME_UNKNOWN"),
                        "tamper {label} via {method}: {reply:?}"
                    );
                }
                assert!(srv.shutdown().unwrap());
                assert_eq!(fs::read(bad_dir.join("witness.log")).unwrap(), bad_bytes);
                keep(&format!("tamper-{label}"));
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
    let blocked_args = parse_json(r#"{"run_id":"f1","agents":2}"#).unwrap();
    let blocked_root = as_alice(&anc_srv, "anc-file", run, blocked_args);
    assert_eq!(code(&blocked_root), JsonValue::str_val("LEASE_CONFLICT"));
    assert!(anc_srv.shutdown().unwrap());
    assert_eq!(only_sessions_since(&anc_profile, &anc_before), ["alice"]);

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
        let linked_args = parse_json(r#"{"run_id":"linked","agents":2}"#).unwrap();
        let sym_refused = as_alice(&sym_srv, "anc-sym", run, linked_args);
        assert_eq!(
            code(&sym_refused),
            JsonValue::str_val("WORKSPACE_ESCAPE_REFUSED")
        );
        assert!(sym_srv.shutdown().unwrap());
        assert_eq!(only_sessions_since(&sym_profile, &sym_before), ["alice"]);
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
    // Each call opens the profile anew, so nothing is known from the last one.
    let edit = |path: &str, cost, content: &str, key: &str| {
        let on = WorkspaceProfile::offline(&profile);
        workspace_edit(on, &ws, "alice", path, content.as_bytes(), cost, Some(key))
            .map(|reply| reply.get("data").unwrap().clone())
    };
    let data = edit("first", 2, "B", "one").unwrap();
    assert_eq!(
        data.get("budget_available_after")
            .and_then(JsonValue::as_u64),
        Some(88)
    );
    let journal = profile.join("witness.log");
    let cut = fs::read(&journal).unwrap();
    let status = |dir: &Path, key: &str| {
        workspace_edit_status(dir, &ws, "alice", key)
            .map(|reply| reply.get("data").unwrap().clone())
    };
    // Recover by key, without the id of the operation.
    let recovered = status(&profile, "one").unwrap();
    assert_eq!(recovered.get("op_id"), data.get("op_id"));
    let missing = status(&profile, "missing").unwrap_err();
    assert_eq!(missing.code, "OUTCOME_UNKNOWN");
    let replay = edit("./first", 2, "B", "one").unwrap();
    assert_eq!(replay.get("op_id"), data.get("op_id"));
    assert_eq!(replay.get("charged"), Some(&JsonValue::Int(0)));
    assert_eq!(replay.get("replayed"), Some(&JsonValue::Bool(true)));
    for (path, cost, content) in [("second", 2, "B"), ("first", 3, "B"), ("first", 2, "C")] {
        let refused = edit(path, cost, content, "one").unwrap_err();
        assert_eq!(refused.code, "IDEMPOTENCY_CONFLICT", "{path} for {cost}");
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
    assert_eq!(status(&missing, "one").unwrap_err().code, "OUTCOME_UNKNOWN");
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
    assert_eq!(only_sessions_since(&profile, &cut), ["bob", "alice"]);
    let cut = fs::read(&journal).unwrap();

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
    let unknown = status(&partial, "one").unwrap_err();
    assert_eq!(unknown.code, "OUTCOME_UNKNOWN");
    assert_eq!(unknown.details.get("op_id"), data.get("op_id"));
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

    // Hold the same exclusion primitive as a live writer. Nobody else may enter
    // the read/modify/append sequence on stale state.
    let held = fs::File::open(&profile).unwrap();
    held.try_lock().unwrap();
    let busy = edit("second", 2, "B", "two").unwrap_err();
    assert_eq!(busy.code, "WORKSPACE_BUSY");
    assert_eq!(fs::read(&journal).unwrap(), cut);
    assert_eq!(fs::read(ws.join("second")).unwrap(), b"P");
    drop(held);
    edit("second", 2, "B", "two").unwrap();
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
            assert!(status(&legacy, "one").is_ok());
        }
    }
    assert_eq!(status(&legacy, "one").unwrap_err().code, "OUTCOME_UNKNOWN");
    let historical = WorkspaceProjection::replay(old.records()).unwrap();
    assert_eq!(historical.edits.len(), 2);
    assert_eq!(historical.child_budgets["alice"].spent(), 4);
    assert_eq!(historical.child_budgets["alice"].available(), 86);

    // Discard the entire reply, including the operation ID. Recover by key
    // and repeat.
    let _ = edit("second", 1, "C", "lost");
    let post_commit = fs::read(&journal).unwrap();
    let recovered = status(&profile, "lost").unwrap();
    assert_eq!(
        recovered.get("budget_available_after"),
        Some(&JsonValue::Int(85))
    );
    assert_eq!(edit("second", 1, "C", "lost").unwrap(), recovered);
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
    let after_undo = edit("first", 2, "B", "one").unwrap();
    assert_eq!(after_undo.get("op_id"), data.get("op_id"));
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
        let bad_vote = FosUnixClient::new(srv.operator_socket().to_path_buf())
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
    let refused = edit("first", 2, "B", "one").unwrap_err();
    assert_eq!(refused.code, "LEASE_REQUIRED");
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
    let mut people = FosUnixClient::new(srv.operator_socket().to_path_buf());
    let conflict_vote = people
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
    assert_eq!(
        err_code(&mail_conflict).as_deref(),
        Some("IDEMPOTENCY_CONFLICT")
    );

    // H2: session.replay refuses the events of others, and nobody can claim to be cleared for them.
    for (op, key, value, code) in [
        (
            "op-n34-replay",
            "name",
            JsonValue::str_val("alice"),
            "PERMISSION_DENIED",
        ),
        (
            "op-n34-cleared",
            "cleared",
            JsonValue::Bool(true),
            "INVALID_ARGUMENT",
        ),
    ] {
        let claim = JsonValue::obj(vec![(key, value)]);
        let bad_replay = cli.call("bob", true, op, "session.replay", claim).unwrap();
        assert_eq!(err_code(&bad_replay).as_deref(), Some(code), "{key}");
    }

    // H3: approval.challenge / approval.vote / audit.record take no principal & no clock from the client.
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
                (
                    "effect_args",
                    JsonValue::str_val(r#"{"target_revision":"0"}"#),
                ),
                ("compensation_summary", JsonValue::str_val("comp")),
                ("presence_nonce", JsonValue::str_val("nonce")),
            ]),
        )
        .unwrap();
    assert_eq!(err_code(&bad_proposer).as_deref(), Some("INVALID_ARGUMENT"));
    let bad_clock = cli
        .call(
            "alice",
            true,
            "op-n34-appr-2",
            "approval.challenge",
            JsonValue::obj(vec![
                ("operation_id", JsonValue::str_val("ap-2")),
                ("effect_method", JsonValue::str_val("config.rollback")),
                (
                    "effect_args",
                    JsonValue::str_val(r#"{"target_revision":"0"}"#),
                ),
                ("compensation_summary", JsonValue::str_val("comp")),
                ("presence_nonce", JsonValue::str_val("nonce")),
                ("issued_at_ms", JsonValue::Int(12345)),
            ]),
        )
        .unwrap();
    assert_eq!(err_code(&bad_clock).as_deref(), Some("INVALID_ARGUMENT"));
    let bad_reviewer = people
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
    assert_eq!(err_code(&bad_reviewer).as_deref(), Some("INVALID_ARGUMENT"));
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
    assert_eq!(err_code(&bad_audit).as_deref(), Some("INVALID_ARGUMENT"));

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
    let mut approved = |op: &str, method: &str, args: JsonValue| {
        person::approved(&profile, op, method, args, |op, method, args| {
            cli.call("operator", true, op, method, args).unwrap()
        })
    };
    let ul = approved(
        "op-n34-crash-ul",
        "crash.unlock-vault",
        JsonValue::obj(vec![("vault_key", JsonValue::str_val("bogus-key"))]),
    );
    assert_eq!(ul.get("ok").and_then(JsonValue::as_bool), Some(true));
    let priv_denied = approved(
        "op-n34-crash-priv",
        "crash.view",
        JsonValue::obj(vec![
            ("crash_id", JsonValue::str_val("nonexistent")),
            ("clearance", JsonValue::str_val("private_secret")),
        ]),
    );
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
        dry.get("data")
            .and_then(|d| d.get("effect"))
            .and_then(|e| e.get("details"))
            .and_then(|d| d.get("charged")),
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

    // Stale-epoch new write -> STALE_EPOCH; future epoch -> INVALID_INPUT.
    let stale = workspace_edit_scoped(
        WorkspaceProfile::offline(&profile),
        &ws,
        "alice",
        "first",
        b"STALE",
        1,
        Some("k-stale-new"),
        EditKeyScope {
            session: Some("sess-a"),
            epoch: 0,
            dry_run: false,
        },
    );
    assert_eq!(stale.unwrap_err().code, "STALE_EPOCH");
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
    let sock_adv = person::approved(
        &profile,
        "op-sock-ep2",
        "workspace.epoch.advance",
        JsonValue::obj(vec![("epoch", JsonValue::Int(2))]),
        |op, method, args| fos.call("operator", true, op, method, args).unwrap(),
    );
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
                ("key_session", JsonValue::str_val("sess-live")),
                ("key_epoch", JsonValue::Int(2)),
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
                ("key_session", JsonValue::str_val("sess-live")),
                ("key_epoch", JsonValue::Int(1)),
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
    // Two clean runs write the same records. Only the secret, the end and the processes
    // of a session are new each time, and with them the chain (`fos-9is0m.1`).
    for digest in ["log_digest", "fixture_digest"] {
        let text = r1.get(digest).and_then(JsonValue::as_str);
        assert!(text.is_some_and(|d| d.starts_with("blake3:")), "{digest}");
        assert_eq!(r1.get(digest), r2.get(digest), "{digest}");
    }
    assert_ne!(r1.get("cut_digest"), r2.get("cut_digest"));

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

/// The program under test, and the root of the repository.
fn bin_and_repo() -> (String, PathBuf) {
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
    (bin, repo_root)
}

#[test]
fn fos_7gco_python_e2e_harness_passes() {
    let (bin, repo_root) = bin_and_repo();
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
}

/// Cross-surface live E2E verification for `fos-zckc7.2`: drives `scripts/test_fos_plane_e2e.py`
/// in unit (seeded mutant), without-shell, missing-shell (exit 2 three-state), and full multi-binary
/// (`hosted-plane` + `fos-sh` + `nervec`) modes against the exact compiled binaries, and beside it
/// the self-test of `fos-sh`. Both run to their end, so that neither hides what the other finds.
#[test]
fn fos_zckc7_2_plane_script_and_shell_self_test_pass() {
    let (bin, repo_root) = bin_and_repo();
    let (plane_bin, repo_root) = (bin.as_str(), repo_root.as_path());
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
    let (by_script, by_shell) = std::thread::scope(|both| {
        let by_script = both.spawn(|| {
            check_plane_script(
                plane_bin,
                &fos_sh_bin,
                &nervec_bin,
                repo_root,
                &build_root.0,
            );
        });
        let by_shell = both.spawn(|| check_shell_self_test(plane_bin, &fos_sh_bin, repo_root));
        (by_script.join(), by_shell.join())
    });
    assert!(
        by_script.is_ok() && by_shell.is_ok(),
        "the plane script passed: {}, the self-test of the shell passed: {}",
        by_script.is_ok(),
        by_shell.is_ok()
    );
}

fn check_plane_script(
    plane_bin: &str,
    fos_sh_bin: &std::path::Path,
    nervec_bin: &std::path::Path,
    repo_root: &std::path::Path,
    place: &std::path::Path,
) {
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

    // 2. Without the shell: live_socket + nervec_fos + mcp pass, cli did-not-run.
    let bare_out = Command::new("python3")
        .arg("-IB")
        .arg(&script)
        .args(["--hosted-plane", plane_bin, "--nervec"])
        .arg(nervec_bin)
        .arg("--without-shell")
        .output()
        .expect("run test_fos_plane_e2e.py --without-shell");
    let bare_stdout = String::from_utf8_lossy(&bare_out.stdout);
    let bare_stderr = String::from_utf8_lossy(&bare_out.stderr);
    assert!(
        bare_out.status.success(),
        "test_fos_plane_e2e.py --without-shell failed ({:?}):\nstdout:\n{bare_stdout}\nstderr:\n{bare_stderr}",
        bare_out.status.code()
    );
    let bare_doc = parse_json(bare_stdout.trim()).expect("parse --without-shell JSON");
    assert_eq!(
        bare_doc.get("status").and_then(JsonValue::as_str),
        Some("passed")
    );
    let bare_surfaces = bare_doc.get("surfaces").expect("surfaces");
    for key in ["live_socket", "nervec_fos", "mcp"] {
        assert_eq!(
            bare_surfaces
                .get(key)
                .and_then(|s| s.get("status"))
                .and_then(JsonValue::as_str),
            Some("passed"),
            "surface `{key}` did not pass: {bare_stdout}"
        );
    }
    assert_eq!(
        bare_surfaces
            .get("cli")
            .and_then(|s| s.get("status"))
            .and_then(JsonValue::as_str),
        Some("did-not-run")
    );

    // 3. Missing-shell three-state control: runs live_socket + nervec_fos + mcp, exits 2!
    let missing_sh = place.join("nonexistent-fos-sh");
    let miss_out = Command::new("python3")
        .arg("-IB")
        .arg(&script)
        .args(["--hosted-plane", plane_bin, "--nervec"])
        .arg(nervec_bin)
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
    for key in ["live_socket", "nervec_fos", "mcp"] {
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
        .arg(fos_sh_bin)
        .arg("--nervec")
        .arg(nervec_bin)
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
    for key in ["live_socket", "cli", "nervec_fos", "mcp"] {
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
    for key in ["live_socket", "nervec_fos"] {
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
}

/// Run live `fos-sh --plane-self-test --hosted-plane <plane>` exercising T1..T53 including `fos mcp serve`.
fn check_shell_self_test(
    plane_bin: &str,
    fos_sh_bin: &std::path::Path,
    repo_root: &std::path::Path,
) {
    let pst = Command::new(fos_sh_bin)
        .args(["--plane-self-test", "--hosted-plane", plane_bin, "--person"])
        .arg(format!(
            "python3 '{}' --approve",
            repo_root.join("scripts/test_hst02_e2e.py").display()
        ))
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

/// A server on a workspace, and requests to it in few words.
struct Served {
    profile: PathBuf,
    fos: FosUnixClient,
    server: HostedServer,
    asked: u32,
}

impl Served {
    fn new(profile: &Path, ws: &Path) -> Self {
        let server = HostedServer::serve_workspace(profile, ws, None).expect("a server");
        Self {
            profile: profile.to_owned(),
            fos: FosUnixClient::new(server.nerve_socket().to_path_buf()),
            server,
            asked: 0,
        }
    }

    /// The reply to `who`. If the request needs an approval, a person gives it.
    fn ask(&mut self, who: &str, method: &str, args: JsonValue) -> JsonValue {
        self.asked += 1;
        let op = format!("ask-{}", self.asked);
        let fos = &mut self.fos;
        let send = |op: &str, method: &str, args| fos.call(who, true, op, method, args).unwrap();
        person::approved(&self.profile, &op, method, args, send)
    }

    fn done(&mut self, who: &str, method: &str, args: JsonValue) -> JsonValue {
        let reply = self.ask(who, method, args);
        assert_eq!(verdict(&reply), "ok", "{who} {method}: {reply:?}");
        reply.get("data").unwrap().clone()
    }

    fn refused(&mut self, code: &str, who: &str, method: &str, args: JsonValue) -> JsonValue {
        let reply = self.ask(who, method, args);
        assert_eq!(verdict(&reply), code, "{who} {method}: {reply:?}");
        reply.get("error").unwrap().clone()
    }
}

/// The same arguments and a number.
fn with(mut args: JsonValue, name: &str, value: i64) -> JsonValue {
    if let JsonValue::Object(fields) = &mut args {
        fields.insert(name.into(), JsonValue::Int(value));
    }
    args
}

/// What is at this place, such as `budget.available`.
fn at<'a>(of: &'a JsonValue, place: &str) -> &'a JsonValue {
    place.split('.').fold(of, |of, key| {
        of.get(key)
            .unwrap_or_else(|| panic!("no {place} in {of:?}"))
    })
}

fn no_args() -> JsonValue {
    JsonValue::obj(vec![])
}

/// A session of work in one workspace: budgets, leases, edits, an undo of all, and
/// what a damaged log or Depot does to them.
#[test]
fn fos_7gco_operational_workspace_workflow() {
    let root = CleanupDir(temp_profile_dir("ops-ws"));
    let (profile, ws) = (root.0.join("profile"), root.0.join("workspace"));
    let (app, note) = ("src/app.rs", "docs/agent-note.md");
    let (alpha, beta) = ("agent-alpha", "agent-beta");
    fs::create_dir_all(ws.join("src")).unwrap();
    let original = "pub fn greeting() -> &'static str { \"hello-v0\" }\n";
    fs::write(ws.join(app), original).unwrap();
    fs::write(ws.join("README.md"), "# Real User Project\n").unwrap();
    let read = |path: &str| fs::read_to_string(ws.join(path)).unwrap();
    let on = |path: &str| text_args(&[("path", path)]);
    let edit = |path: &str, content: &str, cost| {
        with(
            text_args(&[("path", path), ("content", content)]),
            "cost",
            cost,
        )
    };

    // A profile inside its own workspace is refused.
    let nested = ws.join(".nested-profile");
    let overlap = hosted_plane::workflow::workspace_init(&nested, &ws, 1000, 100, 100);
    assert_eq!(overlap.unwrap_err().code, "PROFILE_WORKSPACE_OVERLAP");
    let _ = fs::remove_dir_all(&nested);

    let init = [
        "workspace-init",
        "--profile",
        profile.to_str().unwrap(),
        "--workspace",
        ws.to_str().unwrap(),
        "--budget",
        "200",
        "--cleanup-reserve",
        "40",
        "--final-turn-reserve",
        "40",
    ];
    let (ok, init) = run_cli_json(&hosted_plane_bin(), &init);
    assert!(ok, "{init:?}");
    assert_eq!(at(&init, "meta.embedding"), &JsonValue::str_val("Hosted"));
    assert_eq!(at(&init, "meta.kernel_fencing"), &JsonValue::Bool(false));
    assert_eq!(at(&init, "data.budget.available"), &JsonValue::Int(120));
    let mut plane = Served::new(&profile, &ws);

    // The reserves of a budget cannot be given away.
    let carve = |agent, amount, reserve| {
        let args = with(text_args(&[("agent", agent)]), "amount", amount);
        let args = with(args, "cleanup_reserve", reserve);
        with(args, "final_turn_reserve", reserve)
    };
    for agent in [alpha, beta] {
        plane.done(agent, "workspace.budget.carve", carve(agent, 60, 10));
    }
    let more = carve("agent-gamma", 10, 0);
    plane.refused(
        "BUDGET_EXCEEDED",
        "agent-gamma",
        "workspace.budget.carve",
        more,
    );

    // One holder for a path, and only the holder releases it.
    let why = text_args(&[("path", app), ("reason", "update greeting")]);
    let first = plane.done(alpha, "workspace.lease.acquire", why);
    let taken = plane.refused("LEASE_CONFLICT", beta, "workspace.lease.acquire", on(app));
    assert_eq!(at(&taken, "evidence.holder"), &JsonValue::str_val(alpha));
    plane.refused(
        "LEASE_HOLDER_MISMATCH",
        beta,
        "workspace.lease.release",
        on(app),
    );

    // Edits that must not happen: outside the workspace, without a lease, with a
    // secret, and for more than the budget of 40 has.
    std::os::unix::fs::symlink("/etc/hosts", ws.join("etc-link")).unwrap();
    let secret = format!("AWS_SECRET_ACCESS_KEY={PROTECTED_SENTINEL}\n");
    for (code, who, args) in [
        (
            "WORKSPACE_ESCAPE_REFUSED",
            alpha,
            edit("../outside.txt", "bad", 1),
        ),
        (
            "WORKSPACE_ESCAPE_REFUSED",
            alpha,
            edit("etc-link", "bad", 1),
        ),
        ("LEASE_REQUIRED", beta, edit("docs/unleased.md", "bad", 1)),
        ("EXFIL_REFUSED", alpha, edit(app, &secret, 1)),
        ("BUDGET_EXCEEDED", alpha, edit(app, "too expensive", 45)),
    ] {
        plane.refused(code, who, "workspace.edit", args);
    }
    fs::remove_file(ws.join("etc-link")).unwrap();
    assert_eq!(read(app), original);
    let log = fs::read_to_string(profile.join("witness.log")).unwrap();
    assert!(!log.contains(PROTECTED_SENTINEL));

    // A repeated edit is the same edit. Another one under its key is refused.
    let v1 = "pub fn greeting() -> &'static str { \"hello-alpha-v1\" }\n";
    let keyed = |content| {
        let args = [
            ("path", app),
            ("content", content),
            ("idempotency_key", "idem-app-1"),
        ];
        with(text_args(&args), "cost", 15)
    };
    let done = plane.done(alpha, "workspace.edit", keyed(v1));
    assert_eq!(read(app), v1);
    assert_eq!(at(&done, "budget_available_after"), &JsonValue::Int(25));
    let again = plane.done(alpha, "workspace.edit", keyed(v1));
    assert_eq!(at(&again, "replayed"), &JsonValue::Bool(true));
    assert_eq!(at(&again, "charged"), &JsonValue::Int(0));
    let other = keyed("different body\n");
    plane.refused("IDEMPOTENCY_CONFLICT", alpha, "workspace.edit", other);

    // The next holder has a higher fence. It edits this file and creates one.
    plane.done(alpha, "workspace.lease.release", on(app));
    let second = plane.done(beta, "workspace.lease.acquire", on(app));
    let fence = |lease: &JsonValue| at(lease, "fence_token").as_u64().unwrap();
    assert!(fence(&second) > fence(&first));
    let v2 = "pub fn greeting() -> &'static str { \"hello-beta-v2\" }\n";
    plane.done(beta, "workspace.edit", edit(app, v2, 10));
    plane.done(beta, "workspace.lease.acquire", on(note));
    let text = "# Created by agent-beta\n";
    plane.done(beta, "workspace.edit", edit(note, text, 10));
    assert_eq!(read(note), text);

    // An undo out of order is refused, and one of a file that somebody else changed.
    let of_alpha = text_args(&[("agent", alpha)]);
    plane.refused("UNDO_ORDER_CONFLICT", alpha, "workspace.undo", of_alpha);
    // Nobody is asked to approve one that a lease forbids. The holder itself does not undo what
    // somebody changed by hand after it, and then none of its files.
    fs::write(ws.join(app), "human out-of-band edit\n").unwrap();
    plane.refused("LEASE_CONFLICT", "operator", "workspace.undo", no_args());
    let of_beta = text_args(&[("agent", beta)]);
    plane.refused(
        "EXTERNAL_MODIFICATION_CONFLICT",
        beta,
        "workspace.undo",
        of_beta,
    );
    assert_eq!(read(app), "human out-of-band edit\n");
    assert_eq!(read(note), text);
    fs::write(ws.join(app), v2).unwrap();

    // The view that is built again from the log is the same (`FOS-INV-15`).
    let now = plane.done("operator", "workspace.situation", no_args());
    assert_eq!(at(&now, "active_edits"), &JsonValue::Int(3));
    assert_eq!(at(&now, "refused_exfil_count"), &JsonValue::Int(1));
    let listed = plane.done("operator", "workspace.atlas", on(app));
    assert_eq!(
        at(&listed, "atlas.cut_digest"),
        at(&now, "atlas_cut_digest")
    );
    assert!(at(&listed, "matched_records").as_u64().unwrap() >= 4);
    let anew = plane.done("operator", "atlas.rebuild", no_args());
    assert_eq!(at(&anew, "cut_digest"), at(&now, "atlas_cut_digest"));
    assert_eq!(at(&anew, "matched_live_cut"), &JsonValue::Bool(true));
    // Whole view against rebuilt whole view over oper.sock (`FOS-INV-15`, #59159).
    let person = terminal::Terminal::beside(plane.server.operator_socket());
    let mut oper = FosUnixClient::new(person.door().to_path_buf());
    let op_q = oper
        .call("op-wf", true, "op-wf-q", "atlas.query", no_args())
        .unwrap();
    assert_eq!(verdict(&op_q), "ok", "{op_q:?}");
    assert!(
        at(&op_q, "data.witness_head_hash")
            .as_str()
            .is_some_and(|h| h.starts_with("blake3:"))
    );
    let op_rebuild = oper
        .call(
            "op-wf",
            true,
            "op-wf-rb",
            "atlas.rebuild",
            JsonValue::obj(vec![("dry_run", JsonValue::Bool(true))]),
        )
        .unwrap();
    assert_eq!(verdict(&op_rebuild), "ok", "{op_rebuild:?}");
    assert_eq!(
        at(&op_rebuild, "data.cut_digest"),
        at(&op_q, "data.cut_digest")
    );
    assert_eq!(
        at(&op_rebuild, "data.matched_live_cut"),
        &JsonValue::Bool(true)
    );
    let jail = ProfileJail::open(&profile).unwrap();
    let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
    let rebuilt_whole = HostedAtlas::rebuild_from_records(&records).unwrap();
    assert_eq!(
        at(&op_q, "data.cut_digest").as_str(),
        Some(rebuilt_whole.cut_digest().as_str())
    );
    let op_scoped = plane.done("operator", "atlas.query", no_args());
    let mut nerve_caller = hosted_plane::session::Caller::default();
    nerve_caller.principal = "operator".into();
    nerve_caller.session = rebuilt_whole
        .sessions
        .values()
        .find(|s| s.principal == "operator")
        .map(|s| s.session_id.clone());
    assert_eq!(
        at(&op_scoped, "cut_digest").as_str(),
        rebuilt_whole
            .query_for(&nerve_caller)
            .get("cut_digest")
            .and_then(JsonValue::as_str)
    );

    // An undo of everything waits for the leases (`fos-zckc7.12`). It leaves the
    // tree as it was, byte for byte.
    plane.refused("LEASE_CONFLICT", "operator", "workspace.undo", no_args());
    for path in [app, note] {
        plane.done(beta, "workspace.lease.release", on(path));
    }
    let undone = plane.done("operator", "workspace.undo", no_args());
    assert_eq!(at(&undone, "undone_count"), &JsonValue::Int(3));
    assert_eq!(at(&undone, "matches_initial_tree"), &JsonValue::Bool(true));
    assert_eq!(read(app), original);
    assert_eq!(read("README.md"), "# Real User Project\n");
    assert!(!ws.join("docs").exists());

    // A snapshot in Depot that somebody changed is never written back.
    plane.done(beta, "workspace.lease.acquire", on(app));
    let done = plane.done(beta, "workspace.edit", edit(app, "mutated\n", 1));
    let digest = at(&done, "pre_digest").as_str().unwrap();
    let hex = digest.strip_prefix("blake3:").unwrap();
    let blob = profile
        .join("depot/domains/workspace_snapshots/objects")
        .join(&hex[..2])
        .join(hex);
    let mut bytes = fs::read(&blob).unwrap();
    bytes[0] ^= 0xFF;
    fs::write(&blob, &bytes).unwrap();
    plane.done(beta, "workspace.lease.release", on(app));
    plane.refused(
        "DEPOT_INTEGRITY_ERROR",
        "operator",
        "workspace.undo",
        no_args(),
    );
    assert_eq!(read(app), "mutated\n");

    // No server starts on a log that somebody changed.
    assert!(plane.server.shutdown().unwrap());
    let log = fs::read_to_string(profile.join("witness.log")).unwrap();
    let forged = log.replacen("agent-alpha", "agent-omega", 1);
    assert_ne!(log, forged);
    fs::write(profile.join("witness.log"), forged).unwrap();
    let refused = HostedServer::serve_workspace(&profile, &ws, None).err();
    assert_eq!(refused.unwrap().code, "WITNESS_CHAIN_TAMPERED");
}

/// Two branches of a workspace: edits in them, a comparison, the promotion of one,
/// the end of the other, and an undo of the promotion.
#[test]
fn fos_7gco_workspace_fork_compare_promote() {
    let root = CleanupDir(temp_profile_dir("ops-fork"));
    let (profile, ws) = (root.0.join("profile"), root.0.join("workspace"));
    let (alpha, beta) = ("agent-alpha", "agent-beta");
    let (fast, safe) = ("branch-fast", "branch-safe");
    let lib = "src/lib.rs";
    fs::create_dir_all(ws.join("src")).unwrap();
    let original = "pub fn mode() -> &'static str {\n    \"baseline\"\n}\n";
    fs::write(ws.join(lib), original).unwrap();
    fs::write(ws.join("README.md"), "# Fork Demo\n").unwrap();
    let read = |path: &str| fs::read_to_string(ws.join(path)).unwrap();
    hosted_plane::workflow::workspace_init(&profile, &ws, 300, 30, 30).unwrap();
    let mut plane = Served::new(&profile, &ws);
    let of = |branch: &str| text_args(&[("branch", branch)]);
    let edit = |branch: &str, path: &str, content: &str, cost| {
        let args = [("branch", branch), ("path", path), ("content", content)];
        with(text_args(&args), "cost", cost)
    };
    for (who, branch) in [(alpha, fast), (beta, safe)] {
        plane.done(who, "workspace.fork", of(branch));
    }

    // Edits that must not happen: on a directory, below a file, for a cost that no
    // log can hold, outside the branch, and with a secret.
    let secret = format!("-----BEGIN PRIVATE KEY-----\n{PROTECTED_SENTINEL}\n");
    for (code, who, args) in [
        ("WORKSPACE_ESCAPE_REFUSED", alpha, edit(fast, "src", "x", 1)),
        (
            "WORKSPACE_ESCAPE_REFUSED",
            alpha,
            edit(fast, "README.md/sub.txt", "x", 1),
        ),
        ("INVALID_ARGUMENT", alpha, edit(fast, lib, "x", -1)),
        (
            "WORKSPACE_ESCAPE_REFUSED",
            alpha,
            edit(fast, "../outside.rs", "x", 1),
        ),
        ("EXFIL_REFUSED", beta, edit(safe, lib, &secret, 1)),
    ] {
        plane.refused(code, who, "workspace.fork.edit", args);
    }
    // The same below a file of the workspace itself, also as a dry run.
    let below = text_args(&[("path", "README.md/sub.txt")]);
    plane.done(alpha, "workspace.lease.acquire", below.clone());
    for dry_run in [true, false] {
        let mut args = text_args(&[("path", "README.md/sub.txt"), ("content", "x")]);
        if let JsonValue::Object(fields) = &mut args {
            fields.insert("dry_run".into(), JsonValue::Bool(dry_run));
        }
        plane.refused("WORKSPACE_ESCAPE_REFUSED", alpha, "workspace.edit", args);
    }
    plane.done(alpha, "workspace.lease.release", below);
    let words = [("agent", "agent-bad-res"), ("cleanup_reserve", "ten")];
    let words = with(text_args(&words), "amount", 10);
    plane.refused(
        "INVALID_ARGUMENT",
        "operator",
        "workspace.budget.carve",
        words,
    );

    // The workspace does not see what happens in its branches.
    let fast_lib = "pub fn mode() -> &'static str {\n    \"fast-unchecked\"\n}\n";
    let safe_lib = "pub fn mode() -> &'static str {\n    \"safe-verified\"\n}\n";
    let guard = "pub const GUARD_ENABLED: bool = true;\n";
    for (who, args) in [
        (alpha, edit(fast, lib, fast_lib, 10)),
        (beta, edit(safe, lib, safe_lib, 12)),
        (beta, edit(safe, "src/guard.rs", guard, 8)),
    ] {
        plane.done(who, "workspace.fork.edit", args);
    }
    assert_eq!(read(lib), original);
    assert!(!ws.join("src/guard.rs").exists());

    let both = [fast, safe].map(JsonValue::str_val).to_vec();
    let both = JsonValue::obj(vec![("branches", JsonValue::Array(both))]);
    let compared = plane.done("operator", "workspace.compare", both);
    assert_eq!(at(&compared, "compared_count"), &JsonValue::Int(2));
    let shared = at(&compared, "overlapping_paths").as_array().unwrap();
    assert_eq!(shared.len(), 1);
    assert_eq!(hosted_plane::reply::text_in(&shared[0], "path"), Some(lib));

    // After one branch was promoted, the other has an old base.
    let promoted = plane.done("operator", "workspace.promote", of(safe));
    assert_eq!(at(&promoted, "files_changed"), &JsonValue::Int(2));
    assert_eq!(
        (read(lib), read("src/guard.rs")),
        (safe_lib.into(), guard.into())
    );
    plane.refused(
        "PROMOTE_BASE_CONFLICT",
        "operator",
        "workspace.promote",
        of(fast),
    );
    assert_eq!(read(lib), safe_lib);
    plane.done("operator", "workspace.discard", of(fast));
    assert!(!profile.join("forks").join(fast).exists());

    let undone = plane.done("operator", "workspace.undo", no_args());
    assert_eq!(at(&undone, "matches_initial_tree"), &JsonValue::Bool(true));
    assert_eq!(read(lib), original);
    assert!(!ws.join("src/guard.rs").exists());

    // A promotion can put a directory in the place of a file, and an undo of it
    // brings the file back.
    let turned = "branch-file-to-dir";
    plane.done("agent-gamma", "workspace.fork", of(turned));
    let readme = profile.join("forks").join(turned).join("README.md");
    fs::remove_file(&readme).unwrap();
    fs::create_dir_all(&readme).unwrap();
    let index = edit(turned, "README.md/index.md", "# Directory Index\n", 2);
    plane.done("agent-gamma", "workspace.fork.edit", index);
    plane.done("operator", "workspace.promote", of(turned));
    assert_eq!(read("README.md/index.md"), "# Directory Index\n");
    let undone = plane.done("operator", "workspace.undo", no_args());
    assert_eq!(at(&undone, "matches_initial_tree"), &JsonValue::Bool(true));
    assert_eq!(read("README.md"), "# Fork Demo\n");
    assert!(plane.server.shutdown().unwrap());
}

/// Somebody changes a file without the server, just after a promotion has read it.
/// The promotion does not overwrite it.
#[test]
fn fos_zckc7_4_a_promotion_keeps_what_others_changed() {
    let root = CleanupDir(temp_profile_dir("moved"));
    let (profile, ws) = (root.0.join("profile"), root.0.join("workspace"));
    fs::create_dir(&ws).unwrap();
    for name in ["a", "b"] {
        fs::write(ws.join(name), "old").unwrap();
    }
    hosted_plane::workflow::workspace_init(&profile, &ws, 300, 30, 30).unwrap();
    let mut plane = Served::new(&profile, &ws);
    let of = |branch: &str| text_args(&[("branch", branch)]);
    let store = Arc::new(Mutex::new(()));
    let mut state = plane.server.state().lock().unwrap();
    state.faults_mut().hold_files = Some(Arc::clone(&store));
    drop(state);
    for (branch, moved) in [("late", true), ("early", false)] {
        plane.done("ann", "workspace.fork", of(branch));
        let edit = [("branch", branch), ("path", "a"), ("content", branch)];
        plane.done("ann", "workspace.fork.edit", text_args(&edit));
        let (idle, still) = (Arc::strong_count(&store), store.lock().unwrap());
        let reply = thread::scope(|scope| {
            let promotion = scope.spawn(|| plane.ask("ann", "workspace.promote", of(branch)));
            while Arc::strong_count(&store) == idle && !promotion.is_finished() {
                thread::sleep(Duration::from_millis(5));
            }
            // It reads `a` first and waits then. If it has not read it yet, this
            // proves less, but it breaks nothing.
            thread::sleep(Duration::from_millis(300));
            if moved {
                fs::write(ws.join("a"), "from outside").unwrap();
            }
            drop(still);
            promotion.join().unwrap()
        });
        let (code, content) = if moved {
            ("PROMOTE_BASE_CONFLICT", "from outside")
        } else {
            ("ok", branch)
        };
        assert_eq!(verdict(&reply), code, "{reply:?}");
        assert_eq!(fs::read_to_string(ws.join("a")).unwrap(), content);
    }
    assert!(plane.server.shutdown().unwrap());
}

/// A worker of a service never removes a file that is not its socket. Its input has
/// ended, so it has no server either. When it noticed that first, it removed the
/// file: in 24 of 40 runs (`fos-zckc7.14`).
#[test]
fn fos_zckc7_14_service_worker_keeps_a_file() {
    let root = CleanupDir(temp_profile_dir("not-a-socket"));
    fs::create_dir_all(&root.0).unwrap();
    let file = root.0.join("not-a-socket.txt");
    fs::write(&file, b"keep-me").unwrap();
    for _ in 0..25 {
        let run = Command::new(hosted_plane_bin())
            .env("FOS_SERVICE_TOKEN", "tok-1")
            .args(["service-worker", "--name", "test-svc", "--sock"])
            .arg(&file)
            .args(["--region", "1", "--gen", "1"])
            .output()
            .unwrap();
        assert_eq!(run.status.code(), Some(4), "{run:?}");
        assert_eq!(fs::read(&file).unwrap(), b"keep-me");
    }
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
    let start = || HostedServer::serve_workspace(&profile, &ws, Some(PASSPHRASE)).unwrap();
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
        let value = |key: &str, text: &str| match key {
            "expected_version" => JsonValue::Int(text.parse().unwrap()),
            _ => JsonValue::str_val(text),
        };
        let args = JsonValue::obj(args.iter().map(|&(k, v)| (k, value(k, v))).collect());
        let actor = if method.starts_with("secret.") {
            "operator"
        } else {
            "alice"
        };
        let send = |op: &str, method: &str, args: JsonValue| {
            let reply = fos.call(actor, true, op, method, args).unwrap();
            assert!(clean(&reply.to_canonical_string()));
            reply
        };
        let reply = person::approved(&profile, &format!("guard-{seq}"), method, args, send);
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
    call("secret.unlock", &[("passphrase", PASSPHRASE)], None);
    call("secret.add", &[("secret_id", "key"), ("value", &old)], None);
    call(
        "secret.issue-ref",
        &[
            ("secret_id", "key"),
            ("ref_id", "ref"),
            ("client_id", "alice"),
            ("allowed_destination", "https://api.example"),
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
        &[
            ("secret_id", "key"),
            ("value", &new),
            ("expected_version", "1"),
        ],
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
    assert!(
        schema
            .get("required")
            .and_then(JsonValue::as_array)
            .is_some_and(<[JsonValue]>::is_empty),
        "{schema:?}"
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
    let bad_stdout = String::from_utf8_lossy(&bad_out.stdout);
    let bad_lines: Vec<JsonValue> = bad_stdout
        .lines()
        .map(|l| parse_json(l).expect("valid JSON-RPC line"))
        .collect();
    assert_eq!(
        bad_lines.len(),
        2,
        "expected initialize reply + one JSON-RPC error for id 77 (never the forged reply): {bad_stdout}"
    );
    assert_eq!(bad_lines[1].get("id"), Some(&JsonValue::Int(77)));
    assert!(bad_lines[1].get("error").is_some());
    assert!(
        !bad_stdout.contains("forged-stdio-id"),
        "mismatched tools/list reply must not be forwarded to stdout: {bad_stdout}"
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
#[test]
fn fos_7gco_live_unix_socket_workspace_mcp_and_fos() {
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

    // A session has the core methods as tools, and two more that lead to the rest.
    let list = mcp.tools_list(true).expect("tools/list");
    let tools = list
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .expect("tools array");
    let named = |name: &str| {
        let mut names = tools.iter().map(|tool| tool.get("name").unwrap().as_str());
        names.any(|listed| listed == Some(name))
    };
    assert!(named("fos_workspace_edit") && named("fos_catalogue_search"));
    assert!(!named("fos_config_commit") && !named("fos_approval_vote"));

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
        .and_then(|r| r.get("structuredContent"))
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
        .get("structuredContent")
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
        let env = response
            .get("result")
            .unwrap()
            .get("structuredContent")
            .unwrap();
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
            .and_then(|r| r.get("structuredContent"))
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
            .and_then(|r| r.get("structuredContent"))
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
        let send = |op: &str, method: &str, args: JsonValue| {
            fos.call(who, true, op, method, args).unwrap()
        };
        let reply = person::approved(&profile, op, method, text_args(args), send);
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
    let all = JsonValue::obj(vec![]);
    let send = |op: &str, method: &str, args: JsonValue| {
        let reply = mcp.call_tool("operator", true, op, method, args).unwrap();
        let envelope = reply.get("result").and_then(|r| r.get("structuredContent"));
        envelope.expect("a tool's result is an envelope").clone()
    };
    let undone = person::approved(&profile, "op-sock-undo", "workspace.undo", all, send);
    assert_eq!(
        undone
            .get("data")
            .and_then(|d| d.get("matches_initial_tree"))
            .and_then(JsonValue::as_bool),
        Some(true),
        "{undone:?}"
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
        HostedServer::serve_workspace(&self.profile, &self.ws, Some(PASSPHRASE))
            .expect("the server starts on this profile")
    }

    /// Bob takes a lease as another writer does, without the server.
    fn lease_beside(&self, path: &str) -> JsonValue {
        workspace_lease_acquire(&self.profile, &self.ws, "bob", path, "", None).expect("a lease")
    }

    /// Bob edits a file without the server.
    fn edit_beside(
        &self,
        path: &str,
        text: &str,
        key: Option<&str>,
    ) -> Result<JsonValue, WorkflowError> {
        let on = WorkspaceProfile::offline(&self.profile);
        workspace_edit(on, &self.ws, "bob", path, text.as_bytes(), 1, key)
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
fn fos_zckc7_10_another_writer_beside_a_server_keeps_one_log() {
    let shared = Shared::new("turns");
    let server = shared.serve();
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut lease = |op: &str, path: &str| {
        let args = text_args(&[("path", path)]);
        fos.call("alice", true, op, "lease.acquire", args).unwrap()
    };
    assert_eq!(verdict(&lease("srv-1", "a")), "ok");
    shared.lease_beside("b");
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

/// The least that a tool's schema lets a caller send.
fn least_args(schema: &JsonValue) -> JsonValue {
    let properties = schema.get("properties").unwrap();
    let required = schema.get("required").and_then(JsonValue::as_array);
    let fields = required.unwrap().iter().map(|name| {
        let name = name.as_str().unwrap();
        let of = |key| properties.get(name)?.get(key)?.as_str();
        let value = match of("type") {
            _ if of("pattern").is_some_and(|p| p.starts_with("^(0|")) => JsonValue::str_val("1"),
            Some("integer") => JsonValue::Int(1),
            Some("boolean") => JsonValue::Bool(true),
            Some("array") => JsonValue::Array(vec![]),
            Some("object") => JsonValue::obj(vec![]),
            _ => JsonValue::str_val("x"),
        };
        (name, value)
    });
    JsonValue::obj(fields.collect())
}

/// The methods in the catalogue of the gateway, with the schema of each.
fn every_tool(server: &HostedServer) -> Vec<(String, JsonValue)> {
    let mut mcp = McpUnixClient::new(server);
    let mut found = Vec::new();
    let mut offset = Some(0);
    while let Some(from) = offset {
        let page = JsonValue::obj(vec![("offset", JsonValue::Int(from))]);
        let op = format!("page-{from}");
        let page = mcp.call_tool("reader", true, &op, "fos_catalogue_search", page);
        let page = page.unwrap();
        let data = page
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .and_then(|env| env.get("data"))
            .unwrap_or_else(|| panic!("no page of the catalogue: {page:?}"));
        for tool in data.get("tools").unwrap().as_array().unwrap() {
            let own = tool.get("_meta").and_then(|meta| meta.get("fos/method"));
            let schema = tool.get("inputSchema").unwrap().clone();
            found.push((own.unwrap().as_str().unwrap().to_owned(), schema));
        }
        offset = data.get("next_offset").unwrap().as_i64();
    }
    found
}

/// The reply to a call can be lost after the call was carried out. The gateway
/// goes on, names the operation, and its harness can ask what became of it. It
/// also goes on when the server is away for a while.
#[test]
fn fos_zckc7_6_a_harness_learns_what_became_of_a_lost_call() {
    use hosted_plane::session::new_secret;

    fn line(id: &str, method: &str, params: &str) -> String {
        format!(r#"{{"jsonrpc":"2.0","id":"{id}","method":"{method}","params":{params}}}"#)
    }
    let shared = Shared::new("lost-tool");
    let server = shared.serve();
    let secret = new_secret().unwrap();
    let known = JsonValue::obj(vec![
        ("request_id", JsonValue::str_val("introduce")),
        ("surface", JsonValue::str_val("fos")),
        ("principal", JsonValue::str_val("ann")),
        ("tool_participating", JsonValue::Bool(true)),
        ("session", JsonValue::str_val(&secret)),
        ("method", JsonValue::str_val("session.register")),
    ]);
    let mut nerve = BufReader::new(UnixStream::connect(server.nerve_socket()).unwrap());
    writeln!(nerve.get_mut(), "{}", known.to_canonical_string()).unwrap();
    let mut reply = String::new();
    nerve.read_line(&mut reply).unwrap();
    assert_eq!(verdict(&parse_json(reply.trim_end()).unwrap()), "ok");

    let mut gateway = Command::new(hosted_plane_bin())
        .args(["mcp-stdio", "--profile"])
        .arg(&shared.profile)
        .env("FOS_MCP_PRINCIPAL", "ann")
        .env("FOS_MCP_SESSION", &secret)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut harness = gateway.stdin.take().unwrap();
    let mut replies = BufReader::new(gateway.stdout.take().unwrap());
    let mut ask = |line: &str| {
        writeln!(harness, "{line}").unwrap();
        let mut reply = String::new();
        replies.read_line(&mut reply).unwrap();
        assert!(!reply.contains(&secret), "a harness sees no secret");
        parse_json(reply.trim_end()).unwrap()
    };
    let message = |reply: &JsonValue| {
        let error = reply.get("error").unwrap_or_else(|| panic!("{reply:?}"));
        error.get("message").unwrap().as_str().unwrap().to_owned()
    };
    let envelope = |reply: &JsonValue| {
        let result = reply.get("result").unwrap_or_else(|| panic!("{reply:?}"));
        result.get("structuredContent").unwrap().clone()
    };

    let init = r#"{"protocolVersion":"2024-11-05","clientInfo":{"name":"t","version":"1"},"capabilities":{}}"#;
    assert!(ask(&line("1", "initialize", init)).get("result").is_some());
    // The first line gets no reply, the second one does.
    let ready = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let pinged = ask(&format!("{ready}\n{}", line("2", "ping", "{}")));
    assert!(pinged.get("result").is_some(), "{pinged:?}");

    // `nervec fos` gives this call the same name.
    let digest = fos_kernel_crypto::sha256::sha256(b"fos-operation-v1\nann\nlease.acquire\nonce");
    let digits: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let op = format!("nervec-fos-op-{}", &digits[..32]);
    let lease = r#"{"name":"fos_catalogue_invoke","arguments":{"name":"fos_lease_acquire","arguments":{"path":"a","idempotency_key":"once"}}}"#;
    let cut = Some(op.clone());
    server
        .state()
        .lock()
        .unwrap()
        .faults_mut()
        .interrupt_after_commit_op = cut;
    let lost = message(&ask(&line("3", "tools/call", lease)));
    assert!(
        lost.contains(&op) && lost.contains("fos_op_reconcile"),
        "{lost}"
    );
    let look = format!(r#"{{"name":"fos_op_reconcile","arguments":{{"op_id":"{op}"}}}}"#);
    let found = envelope(&ask(&line("4", "tools/call", &look)));
    let found = found.get("data").unwrap();
    assert_eq!(found.get("status").unwrap().as_str(), Some("Committed"));
    let again = envelope(&ask(&line("5", "tools/call", lease)));
    assert_eq!(verdict(&again), "ok");
    let done = shared.records();
    let done = done
        .iter()
        .filter(|r| r.kind == WitnessKind::OpCommit && r.op_id == op);
    assert_eq!(done.count(), 1, "the repetition did it again");

    assert!(server.shutdown().unwrap());
    let away = message(&ask(&line("6", "ping", "{}")));
    assert!(away.contains("was not sent"), "{away}");
    let server = shared.serve();
    assert!(ask(&line("7", "ping", "{}")).get("result").is_some());

    // Without a name there is no secret, and the other way round.
    let half = Command::new(hosted_plane_bin())
        .args(["mcp-stdio", "--profile"])
        .arg(&shared.profile)
        .env("FOS_MCP_PRINCIPAL", "ann")
        .env_remove("FOS_MCP_SESSION")
        .output()
        .unwrap();
    assert_eq!(half.status.code(), Some(2));
    drop(harness);
    assert!(gateway.wait().unwrap().success());
    assert!(server.shutdown().unwrap());
}

/// Every method the server offers, with the profile free and in use, and with a
/// log that grew, shrank or changed at its end since the last request.
#[test]
fn fos_zckc7_10_every_method_checks_the_lock_and_the_log() {
    use hosted_plane::workflow::{workspace_lease_acquire, workspace_lease_release};

    let shared = Shared::new("each");
    let server = shared.serve();
    let listed = every_tool(&server);
    let mut methods: Vec<(String, JsonValue)> = listed
        .into_iter()
        .map(|(name, schema)| match name.as_str() {
            // Without a name it ends the session that asks for all the others.
            "session.end" => (name, text_args(&[("name", "nobody")])),
            _ => (name, least_args(&schema)),
        })
        .collect();
    for known in [
        "op.reconcile",
        "session.end",
        "workspace.edit",
        "workspace.situation",
    ] {
        let mut names = methods.iter().map(|(name, _)| name);
        assert!(names.any(|name| name == known), "{known} is not listed");
    }
    // These have no tool: a person votes, and nobody may do the others.
    let vote = [
        "operation_id",
        "presence_nonce",
        "signed_challenge_digest",
        "presented_compensation_summary",
    ];
    let vote = vote.map(|name| (name, JsonValue::str_val("x")));
    methods.push(("approval.vote".into(), JsonValue::obj(vote.to_vec())));
    for name in ["config.import-view", "secret.export-raw"] {
        assert!(methods.iter().all(|(listed, _)| listed != name));
        methods.push((name.into(), JsonValue::obj(vec![])));
    }
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut people = FosUnixClient::new(server.operator_socket().to_path_buf());
    let mut seq = 0;
    let mut ask = |method: &str, args: &JsonValue| {
        seq += 1;
        let op = format!("each-{seq}");
        let client = if method == "approval.vote" {
            &mut people
        } else {
            &mut fos
        };
        client
            .call("operator", true, &op, method, args.clone())
            .unwrap()
    };

    for (turn, (method, args)) in methods.iter().enumerate() {
        let free = ask(method, args);
        assert_ne!(verdict(&free), "WORKSPACE_BUSY", "{method}, free");
        // A library call has stores of its own, as a separate process has.
        if turn % 2 == 0 {
            workspace_lease_acquire(&shared.profile, &shared.ws, "bob", "b", "turn", None).unwrap();
        } else {
            workspace_lease_release(&shared.profile, &shared.ws, "bob", "b").unwrap();
        }
        let grown = ask(method, args);
        assert_ne!(verdict(&grown), "WORKSPACE_BUSY", "{method}, grown");
        let known = server.state().lock().unwrap().witness().records().len();
        assert_eq!(known, shared.records().len(), "{method} used an old log");
    }

    let before = shared.files();
    let held = fs::File::open(&shared.profile).unwrap();
    held.try_lock().unwrap();
    for (method, args) in &methods {
        let reply = ask(method, args);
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
        for (method, args) in &methods {
            let reply = ask(method, args);
            assert_eq!(
                verdict(&reply),
                "WITNESS_CHAIN_TAMPERED",
                "{method}, {damage}"
            );
        }
        assert!(fs::read(&log).unwrap() == bytes, "{damage} log was touched");
    }
    fs::write(&log, &whole).unwrap();
    assert_eq!(verdict(&ask("atlas.query", &text_args(&[]))), "ok");
    assert!(server.shutdown().unwrap());
}

/// What another writer did counts for the next request over the socket.
#[test]
fn fos_zckc7_10_requests_see_what_others_wrote() {
    use depotd::{Depot, ObjectKind};

    let shared = Shared::new("seen");
    let server = shared.serve();
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut ask = |who: &str, op: &str, method: &str, fields: &[(&str, &str)]| {
        fos.call(who, true, op, method, text_args(fields)).unwrap()
    };
    assert_eq!(verdict(&ask("bob", "first", "atlas.query", &[])), "ok");

    shared.lease_beside("a");
    let edit = shared.edit_beside("a", "changed", Some("once")).unwrap();
    let op = edit.get("data").unwrap().get("op_id").unwrap();
    let op = op.as_str().unwrap();
    let written = shared.records().len();

    let settled = ask("bob", "look", "op.reconcile", &[("op_id", op)]);
    let settled = settled.get("data").unwrap();
    assert_eq!(settled.get("op_id").and_then(JsonValue::as_str), Some(op));
    assert_eq!(settled.get("execution_count"), Some(&JsonValue::Int(1)));
    // No caller can take a name that another writer gave its operation.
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
    use std::time::Instant;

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
    let (profile, ws) = (shared.profile.to_str(), shared.ws.to_str());
    let serve = ["workspace-serve", "--timeout-secs", "1", "--profile"];
    let bound = [profile.unwrap(), "--workspace", ws.unwrap()];
    let reply = run_cli_json(&hosted_plane_bin(), &[&serve[..], &bound].concat()).1;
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

/// Another writer takes turns with every kind of work the server does.
#[test]
fn fos_zckc7_10_the_log_matches_every_reply() {
    let shared = Shared::new("mixed");
    let server = shared.serve();
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut ask = |op: &str, method: &str, args: JsonValue| {
        // A name has one session, so each of these gets another name.
        let who = if method == "session.register" {
            op
        } else {
            "alice"
        };
        let reply = fos.call(who, true, op, method, args).unwrap();
        (op.to_owned(), reply)
    };
    let mut from_beside = Vec::new();
    let mut from_requests = Vec::new();
    for round in ["r1", "r2", "r3"] {
        let mut wrote = |reply: JsonValue| {
            let data = reply.get("data").unwrap();
            // An undo can write several records and names the last one.
            let seq = data.get("witness_seq").or(data.get("witness_head_seq"));
            from_beside.push(seq.unwrap().as_u64().unwrap());
        };
        let (profile, ws) = (&shared.profile, &shared.ws);
        let path = format!("{round}.txt");
        wrote(shared.lease_beside("b"));
        from_requests.push((
            WitnessKind::LeaseAcquire,
            ask(
                &format!("{round}-lease"),
                "lease.acquire",
                text_args(&[("path", &path)]),
            ),
        ));
        wrote(shared.edit_beside("b", round, None).unwrap());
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
        wrote(workspace_budget_carve(profile, ws, round, 20, 2, 1).unwrap());
        from_requests.push((
            WitnessKind::SessionRegister,
            ask(
                &format!("{round}-session"),
                "session.register",
                text_args(&[("alias", round)]),
            ),
        ));
        wrote(workspace_undo(profile, ws, "bob", Some("bob"), None, true).unwrap());
        // Passwords never log in from a socket. The attempt itself is recorded.
        let login = text_args(&[("username", "alice")]);
        let (_, login) = ask(&format!("{round}-login"), "identity.password-login", login);
        assert!(!["ok", "WORKSPACE_BUSY"].contains(&verdict(&login)));
        wrote(workspace_fork(profile, ws, round, "bob").unwrap());
        let swarm = JsonValue::obj(vec![
            ("run_id", JsonValue::str_val(round)),
            ("agents", JsonValue::Int(2)),
        ]);
        let (_, swarm) = ask(&format!("{round}-swarm"), "workspace.swarm.run", swarm);
        assert_eq!(verdict(&swarm), "ok", "{swarm:?}");
        let op = swarm.get("data").unwrap().get("op_id").unwrap();
        let op = op.as_str().unwrap().to_owned();
        from_requests.push((WitnessKind::OpIntent, (op, swarm)));
        wrote(workspace_lease_release(profile, ws, "bob", "b").unwrap());
    }

    let records = shared.records();
    for (at, seq) in from_beside.iter().enumerate() {
        assert!(!from_beside[..at].contains(seq), "{seq} was given twice");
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
    let unlock = [("passphrase", PASSPHRASE)];
    let add = [("secret_id", "key"), ("value", &value[..])];
    for (method, fields) in [("secret.unlock", &unlock[..]), ("secret.add", &add[..])] {
        let send = |op: &str, method: &str, args: JsonValue| {
            fos.call("operator", true, op, method, args).unwrap()
        };
        let reply = person::approved(&shared.profile, method, method, text_args(fields), send);
        assert_eq!(verdict(&reply), "ok", "{method}");
    }
    shared.lease_beside("b");
    let refused = shared.edit_beside("b", "new", None).unwrap_err();
    assert_eq!(refused.code, "CUSTODY_UNAVAILABLE");
    assert_eq!(fs::read(shared.ws.join("b")).unwrap(), b"initial");
    let edit = text_args(&[("path", "b"), ("content", "new")]);
    let edit = fos.call("bob", true, "live", "workspace.edit", edit);
    assert_eq!(verdict(&edit.unwrap()), "ok");
    assert_eq!(fs::read(shared.ws.join("b")).unwrap(), b"new");
    shared.records();
    assert!(server.shutdown().unwrap());
    assert!(shared.serve().shutdown().unwrap());
}

mod fos_zckc7_27_tests {
    use super::*;

    fn cut_witness_after_mail_intent(
        jail: &ProfileJail,
        op_id: &str,
    ) -> Vec<hosted_plane::witness::WitnessRecord> {
        let all = HostedWitness::verify_and_read_all(jail, "witness.log").unwrap();
        let intent = all
            .iter()
            .find(|r| r.op_id == op_id && r.kind == WitnessKind::MailIntent)
            .expect("MailIntent record in witness.log");
        let expected_first = hosted_plane::atlas::live_mail_message_id("alice", op_id);
        assert_eq!(
            intent.payload.get("message_id").and_then(JsonValue::as_str),
            Some(expected_first.as_str())
        );
        let wpath = jail.resolve_rel("witness.log").unwrap();
        let raw = fs::read(&wpath).unwrap();
        let cut: Vec<u8> = raw
            .split_inclusive(|b| *b == b'\n')
            .take(intent.seq as usize)
            .flatten()
            .copied()
            .collect();
        fs::write(&wpath, &cut).unwrap();
        let records = HostedWitness::verify_and_read_all(jail, "witness.log").unwrap();
        assert_eq!(
            records.last().map(|r| r.kind),
            Some(WitnessKind::MailIntent)
        );
        records
    }

    /// Catches `advance_counters` counting only delivered mail: after a crash between
    /// `MailIntent` and `MailDeliver`, the next send must allocate `msg_2` rather than
    /// reusing `msg_1` and permanently locking the profile on reopen.
    #[test]
    fn mail_intent_cut_advances_number_and_profile_reopens() {
        let dir = CleanupDir(temp_profile_dir("z27-num"));
        let jail = ProfileJail::open(&dir.0).unwrap();
        let server = HostedServer::start(jail.clone()).unwrap();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let first = text_args(&[
            ("recipient", "bob"),
            ("idempotency_key", "k1"),
            ("subject", "s1"),
            ("body", "first-body"),
        ]);
        let sent = fos
            .call("alice", true, "op-first", "mail.send", first)
            .unwrap();
        assert_eq!(verdict(&sent), "ok");
        assert!(server.shutdown().unwrap());

        cut_witness_after_mail_intent(&jail, "op-first");

        let server = HostedServer::start(jail.clone()).unwrap();
        let second = text_args(&[
            ("recipient", "bob"),
            ("idempotency_key", "k2"),
            ("subject", "s2"),
            ("body", "second-body"),
        ]);
        let reply = fos
            .call("alice", true, "op-second", "mail.send", second.clone())
            .unwrap();
        assert_eq!(verdict(&reply), "ok");
        let msg1 = hosted_plane::atlas::live_mail_message_id("alice", "op-first");
        let msg2 = hosted_plane::atlas::live_mail_message_id("alice", "op-second");
        assert_ne!(msg1, msg2);
        assert_eq!(at(&reply, "data.message_id").as_str(), Some(msg2.as_str()));
        assert_eq!(at(&reply, "data.delivered_count").as_u64(), Some(1));
        assert_eq!(at(&reply, "data.replayed").as_bool(), Some(false));
        assert!(server.shutdown().unwrap());

        // Reopen once more and verify the profile loads cleanly and `k2` still resolves
        // to its single first delivery.
        let server = HostedServer::start(jail.clone()).unwrap();
        let replay = fos
            .call("alice", true, "op-second-retry", "mail.send", second)
            .unwrap();
        assert_eq!(verdict(&replay), "ok");
        assert_eq!(at(&replay, "data.message_id").as_str(), Some(msg2.as_str()));
        assert_eq!(at(&replay, "data.delivered_count").as_u64(), Some(1));
        assert_eq!(at(&replay, "data.replayed").as_bool(), Some(true));
        assert!(server.shutdown().unwrap());

        let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        let atlas = HostedAtlas::rebuild_from_records(&records).unwrap();
        assert_eq!(atlas.mail.len(), 1);
        assert!(atlas.mail.contains_key(&msg2));
        assert!(!atlas.mail.contains_key(&msg1));
    }

    /// Catches `Method::MailSend` checking only `mail_by_idem` (delivered mail): after a
    /// crash between `MailIntent` and `MailDeliver`, reusing the same key with a new
    /// `op_id` must refuse before appending anything instead of writing a duplicate
    /// admission that breaks every subsequent reopen.
    #[test]
    fn mail_intent_cut_same_key_new_op_refuses_before_append_and_reopens() {
        let dir = CleanupDir(temp_profile_dir("z27-key"));
        let jail = ProfileJail::open(&dir.0).unwrap();
        let server = HostedServer::start(jail.clone()).unwrap();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let first = text_args(&[
            ("recipient", "bob"),
            ("idempotency_key", "idem-cut-k1"),
            ("subject", "subj-cut-s1"),
            ("body", "first-body"),
        ]);
        let sent = fos
            .call("alice", true, "op-first", "mail.send", first.clone())
            .unwrap();
        assert_eq!(verdict(&sent), "ok");
        assert!(server.shutdown().unwrap());

        let cut_records = cut_witness_after_mail_intent(&jail, "op-first");

        let server = HostedServer::start(jail.clone()).unwrap();
        let same_key = fos
            .call("alice", true, "op-new-same", "mail.send", first.clone())
            .unwrap();
        assert_eq!(verdict(&same_key), "UNRESOLVED_OP_REQUIRES_RECONCILE");
        assert_eq!(hosted_plane::reply::exit_code(&same_key), 11);
        assert_eq!(at(&same_key, "error.wrote").as_str(), Some("unknown"));
        assert_eq!(at(&same_key, "error.retryable").as_bool(), Some(false));
        assert_eq!(
            at(&same_key, "error.evidence.op_id").as_str(),
            Some("op-first")
        );

        let changed = text_args(&[
            ("recipient", "bob"),
            ("idempotency_key", "idem-cut-k1"),
            ("subject", "subj-cut-s1"),
            ("body", "different-body"),
        ]);
        let conflict = fos
            .call("alice", true, "op-new-conflict", "mail.send", changed)
            .unwrap();
        assert_eq!(verdict(&conflict), "IDEMPOTENCY_CONFLICT");
        assert_eq!(hosted_plane::reply::exit_code(&conflict), 4);
        assert_eq!(at(&conflict, "error.wrote").as_str(), Some("none"));
        let msg1 = hosted_plane::atlas::live_mail_message_id("alice", "op-first");
        let wire = conflict.to_canonical_string();
        for hidden in [
            msg1.as_str(),
            "idem-cut-k1",
            "bob",
            "subj-cut-s1",
            "first-body",
        ] {
            assert!(!wire.contains(hidden), "conflict disclosed {hidden}");
        }

        // Neither refusal appended a record to Witness.
        assert_eq!(
            HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap(),
            cut_records
        );
        assert!(server.shutdown().unwrap());

        // Reopen once more: profile opens cleanly, `k1` still leads to `op-first`,
        // and no duplicate delivery occurred.
        let server = HostedServer::start(jail.clone()).unwrap();
        let again = fos
            .call("alice", true, "op-after-reopen", "mail.send", first)
            .unwrap();
        assert_eq!(verdict(&again), "UNRESOLVED_OP_REQUIRES_RECONCILE");
        assert_eq!(
            at(&again, "error.evidence.op_id").as_str(),
            Some("op-first")
        );
        let fresh = text_args(&[
            ("recipient", "bob"),
            ("idempotency_key", "k2"),
            ("subject", "s2"),
            ("body", "second-body"),
        ]);
        let ok = fos
            .call("alice", true, "op-fresh", "mail.send", fresh)
            .unwrap();
        assert_eq!(verdict(&ok), "ok");
        let msg_fresh = hosted_plane::atlas::live_mail_message_id("alice", "op-fresh");
        assert_ne!(msg1, msg_fresh);
        assert_eq!(
            at(&ok, "data.message_id").as_str(),
            Some(msg_fresh.as_str())
        );
        assert!(server.shutdown().unwrap());

        let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        let atlas = HostedAtlas::rebuild_from_records(&records).unwrap();
        assert_eq!(atlas.mail.len(), 1);
        assert!(atlas.mail.contains_key(&msg_fresh));
        assert!(!atlas.mail.contains_key(&msg1));
    }

    /// Catches `migration::import_mail_archive` appending a `MailDeliver` whose
    /// deterministic `op-imp_mail_<hex>` collides with a live `mail.send` operation,
    /// which previously left an unapplicable record in Witness and bricked reopen.
    #[test]
    fn migration_import_colliding_op_id_refuses_before_append_and_reopens() {
        let dir = CleanupDir(temp_profile_dir("z27-mig"));
        let plane_root = dir.0.join("plane");
        let archive_root = dir.0.join("archive");
        let jail = ProfileJail::open(&plane_root).unwrap();

        let stable_id = hosted_plane::migration::imported_mail_stable_id(
            hosted_plane::migration::MAIL_ARCHIVE_KIND,
            "demo",
            900,
            "bob",
        );
        let colliding_op = format!("op-{stable_id}");

        let server = HostedServer::start(jail.clone()).unwrap();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let live = text_args(&[
            ("recipient", "bob"),
            ("idempotency_key", "live-k1"),
            ("subject", "live"),
            ("body", "live-body"),
        ]);
        let sent = fos
            .call("alice", true, &colliding_op, "mail.send", live)
            .unwrap();
        assert_eq!(verdict(&sent), "ok");
        assert!(server.shutdown().unwrap());

        let before = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        let msg_dir = archive_root.join("projects/demo/messages/2026/12");
        fs::create_dir_all(&msg_dir).unwrap();
        let letter = concat!(
            "---json\n",
            "{\n",
            "  \"id\": 900,\n",
            "  \"from\": \"alice\",\n",
            "  \"to\": [\"bob\"],\n",
            "  \"cc\": [],\n",
            "  \"bcc\": [],\n",
            "  \"subject\": \"imp\",\n",
            "  \"created\": \"2026-12-22T04:16:18.268327Z\",\n",
            "  \"thread_id\": null,\n",
            "  \"topic\": null,\n",
            "  \"project\": \"/srv/demo\",\n",
            "  \"project_slug\": \"demo\",\n",
            "  \"importance\": \"normal\",\n",
            "  \"ack_required\": false,\n",
            "  \"attachments\": []\n",
            "}\n",
            "---\n",
            "archive-body-1\n"
        );
        fs::write(
            msg_dir.join("2026-12-22T04-16-18Z__imp__900.md"),
            letter.as_bytes(),
        )
        .unwrap();

        let res = hosted_plane::migration::import_mail_archive(
            &plane_root,
            &archive_root,
            &hosted_plane::migration::ImportOptions::default(),
        );
        assert!(
            matches!(res, Err(PlaneError::OperationTaken(_))),
            "colliding import op_id must refuse before appending: {res:?}"
        );
        assert_eq!(
            HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap(),
            before
        );

        // Profile must still rebuild and reopen cleanly.
        let atlas = HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view").unwrap();
        assert_eq!(atlas.mail.len(), 1);
        let server = HostedServer::start(jail).unwrap();
        assert!(server.shutdown().unwrap());
    }
}

mod fos_644h7_tests {
    use super::*;
    use hosted_plane::crash::{
        CRASH_PARTITION_FILE, CRASH_STORE_FILE, CrashKind, CrashOrigin, CrashRecord,
        LocalCrashStore, MAX_RETAINED_CRASH_RECORDS, SealedCrashBlob,
    };

    fn assert_canary_absent_in_profile(root: &Path, canary: &str) {
        let mut dirs = vec![root.to_path_buf()];
        let mut files_checked = 0usize;
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = fs::symlink_metadata(&path).unwrap();
                if meta.is_dir() {
                    dirs.push(path);
                } else if meta.is_file() {
                    files_checked += 1;
                    let bytes = fs::read(&path).unwrap();
                    assert!(
                        !bytes
                            .windows(canary.len())
                            .any(|window| window == canary.as_bytes()),
                        "private canary `{canary}` leaked in plaintext file {}",
                        path.display()
                    );
                }
            }
        }
        assert!(files_checked > 0);
    }

    /// The first record of the log, which `workspace_init` wrote. Every caller sees it, so it
    /// is position 1 for each of them.
    const CAPTURED_AT: u64 = 1;

    fn make_worker_record(crash_id: &str, region_id: u64, canary: &str) -> CrashRecord {
        let status = Command::new("sh")
            .args(["-c", "exit 7"])
            .status()
            .expect("spawn exit-7 child");
        assert_eq!(status.code(), Some(7));
        CrashRecord::capture(
            crash_id,
            CrashKind::ComponentFault,
            "service.worker_a",
            CrashOrigin::Worker(status),
            &status.to_string(),
            region_id,
            vec![],
            CAPTURED_AT,
            &format!("worker_pid=4242 secret={canary}"),
            false,
        )
    }

    fn call_approved(
        profile: &Path,
        fos: &mut FosUnixClient,
        op: &str,
        method: &str,
        args: JsonValue,
    ) -> JsonValue {
        person::approved(profile, op, method, args, |op, method, args| {
            fos.call("operator", true, op, method, args).unwrap()
        })
    }

    /// Catches in-memory crash storage, plaintext private_payload leaks in `crash_store.json`,
    /// and unread `crash_partition.sealed` in `HostedServer`: local metadata, pending sealed
    /// partition blobs, harvested records, once-only harvest replay refusal, clearance tiers,
    /// honest PrivateSecret refusal for unsealed post-restart records, and vault re-locking
    /// all hold across server restarts.
    #[test]
    fn hosted_crash_records_and_sealed_partition_survive_server_restart() {
        let dir = CleanupDir(temp_profile_dir("c644-rst"));
        let profile = dir.0.join("p");
        let ws = dir.0.join("w");
        fs::create_dir(&ws).unwrap();
        hosted_plane::workflow::workspace_init(&profile, &ws, 200, 20, 20).unwrap();
        let jail = ProfileJail::open(&profile).unwrap();
        let start = || HostedServer::serve_workspace(&profile, &ws, Some(PASSPHRASE)).unwrap();
        let local_canary = "CANARY_HST02_LOCAL_990";
        let sealed_canary = "CANARY_HST02_SEALED_991";
        let vault_key = "vault-key-644h7-restart";

        // Seed one unsealed local worker crash and one sealed worker crash before restart.
        let local_rec = make_worker_record("crash-fault-0001", 41, local_canary);
        let sealed_rec = make_worker_record("crash-fault-0002", 42, sealed_canary);
        let sealed_blob =
            SealedCrashBlob::try_seal(&sealed_rec, 0, vault_key, &sealed_rec.record_digest)
                .expect("seal worker crash");
        {
            let mut store = LocalCrashStore::open(&jail).unwrap();
            store.store_local_crash_durable(local_rec).unwrap();
            store.store_local_crash_durable(sealed_rec).unwrap();
            store.write_partition_blob_durable(sealed_blob).unwrap();
        }

        // Neither canary may appear in ANY file of the profile on disk.
        assert_canary_absent_in_profile(&profile, local_canary);
        assert_canary_absent_in_profile(&profile, sealed_canary);

        let part_path = jail.resolve_rel(CRASH_PARTITION_FILE).unwrap();
        assert!(part_path.exists());

        // Boot #1 (after seal, before harvest): local records & pending partition survive restart.
        {
            let server = start();
            let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());

            let listed = fos
                .call("operator", true, "op-c1-list", "crash.list", no_args())
                .unwrap();
            assert_eq!(verdict(&listed), "ok");
            assert_eq!(at(&listed, "data.count").as_u64(), Some(2));
            assert_eq!(at(&listed, "data.pending_partition").as_bool(), Some(true));
            assert_eq!(at(&listed, "data.harvested_count").as_u64(), Some(0));
            assert_eq!(at(&listed, "data.vault_unlocked").as_bool(), Some(false));
            assert_eq!(at(&listed, "data.external_egress_bytes").as_u64(), Some(0));
            assert!(!listed.to_canonical_string().contains(local_canary));
            assert!(!listed.to_canonical_string().contains(sealed_canary));

            let pub_view = call_approved(
                &profile,
                &mut fos,
                "op-c1-view-pub",
                "crash.view",
                text_args(&[("crash_id", "crash-fault-0001"), ("clearance", "public")]),
            );
            assert_eq!(verdict(&pub_view), "ok");
            assert!(at(&pub_view, "data").get("region_id").is_none());
            assert!(at(&pub_view, "data").get("witness_seq").is_none());
            assert!(at(&pub_view, "data").get("private_payload").is_none());
            assert!(!pub_view.to_canonical_string().contains(local_canary));

            let op_view = call_approved(
                &profile,
                &mut fos,
                "op-c1-view-op",
                "crash.view",
                text_args(&[("crash_id", "crash-fault-0001"), ("clearance", "operator")]),
            );
            assert_eq!(verdict(&op_view), "ok");
            assert_eq!(at(&op_view, "data.region_id").as_u64(), Some(41));
            assert_eq!(at(&op_view, "data.witness_seq").as_u64(), Some(CAPTURED_AT));
            assert_eq!(at(&op_view, "data.exit_code").as_i64(), Some(7));
            assert_eq!(
                at(&op_view, "data.backtrace_state").as_str(),
                Some("unavailable")
            );
            assert!(at(&op_view, "data").get("private_payload").is_none());
            assert!(!op_view.to_canonical_string().contains(local_canary));

            let dup_seal = fos
                .call(
                    "operator",
                    true,
                    "op-c1-dup-seal",
                    "crash.seal-core",
                    text_args(&[("crash_id", "crash-fault-0002"), ("vault_key", vault_key)]),
                )
                .unwrap();
            assert_eq!(verdict(&dup_seal), "CRASH_CONFLICT");
            assert_eq!(hosted_plane::reply::exit_code(&dup_seal), 4);

            let harvested = fos
                .call(
                    "operator",
                    true,
                    "op-c1-harvest",
                    "crash.harvest",
                    text_args(&[("active_slot", "slot-a")]),
                )
                .unwrap();
            assert_eq!(verdict(&harvested), "ok");
            assert_eq!(
                at(&harvested, "data.crash_id").as_str(),
                Some("crash-fault-0002")
            );
            assert_eq!(at(&harvested, "data.harvested_count").as_u64(), Some(1));
            assert!(!part_path.exists());
            assert!(server.shutdown().unwrap());
        }

        // Boot #2 (after harvest): harvested record survives, replay_last refuses, clearance
        // gates hold before and after vault unlock, and unsealed PrivateSecret reports not-kept.
        {
            let server = start();
            let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());

            let listed = fos
                .call("operator", true, "op-c2-list", "crash.list", no_args())
                .unwrap();
            assert_eq!(verdict(&listed), "ok");
            assert_eq!(at(&listed, "data.count").as_u64(), Some(2));
            assert_eq!(at(&listed, "data.pending_partition").as_bool(), Some(false));
            assert_eq!(at(&listed, "data.harvested_count").as_u64(), Some(1));
            assert_eq!(at(&listed, "data.vault_unlocked").as_bool(), Some(false));

            let replay = fos
                .call(
                    "operator",
                    true,
                    "op-c2-replay",
                    "crash.harvest",
                    JsonValue::obj(vec![
                        ("active_slot", JsonValue::str_val("slot-a")),
                        ("replay_last", JsonValue::Bool(true)),
                    ]),
                )
                .unwrap();
            assert_eq!(verdict(&replay), "ALREADY_HARVESTED");
            assert_eq!(hosted_plane::reply::exit_code(&replay), 4);

            let pub_refused = call_approved(
                &profile,
                &mut fos,
                "op-c2-open-pub-locked",
                "crash.open-harvest",
                text_args(&[("crash_id", "crash-fault-0002"), ("clearance", "public")]),
            );
            assert_eq!(verdict(&pub_refused), "UNAUTHORIZED_READER");
            assert_eq!(hosted_plane::reply::exit_code(&pub_refused), 5);

            let locked = call_approved(
                &profile,
                &mut fos,
                "op-c2-open-op-locked",
                "crash.open-harvest",
                text_args(&[("crash_id", "crash-fault-0002"), ("clearance", "operator")]),
            );
            assert_eq!(verdict(&locked), "VAULT_LOCKED");
            assert_eq!(hosted_plane::reply::exit_code(&locked), 5);

            let unlocked = call_approved(
                &profile,
                &mut fos,
                "op-c2-unlock",
                "crash.unlock-vault",
                text_args(&[("vault_key", vault_key)]),
            );
            assert_eq!(verdict(&unlocked), "ok");
            assert_eq!(at(&unlocked, "data.vault_unlocked").as_bool(), Some(true));

            let sec_unlocked = call_approved(
                &profile,
                &mut fos,
                "op-c2-sec-unlock",
                "secret.unlock",
                text_args(&[("passphrase", PASSPHRASE)]),
            );
            assert_eq!(verdict(&sec_unlocked), "ok");

            let pub_still_refused = call_approved(
                &profile,
                &mut fos,
                "op-c2-open-pub-unlocked",
                "crash.open-harvest",
                text_args(&[("crash_id", "crash-fault-0002"), ("clearance", "public")]),
            );
            assert_eq!(verdict(&pub_still_refused), "UNAUTHORIZED_READER");
            assert_eq!(hosted_plane::reply::exit_code(&pub_still_refused), 5);

            let wrong_key = call_approved(
                &profile,
                &mut fos,
                "op-c2-open-bad-key",
                "crash.open-harvest",
                text_args(&[
                    ("crash_id", "crash-fault-0002"),
                    ("clearance", "operator"),
                    ("key", "wrong-vault-key"),
                ]),
            );
            assert_eq!(verdict(&wrong_key), "WRONG_VAULT_KEY");
            assert_eq!(hosted_plane::reply::exit_code(&wrong_key), 5);

            let op_open = call_approved(
                &profile,
                &mut fos,
                "op-c2-open-op",
                "crash.open-harvest",
                text_args(&[
                    ("crash_id", "crash-fault-0002"),
                    ("clearance", "operator"),
                    ("key", vault_key),
                ]),
            );
            assert_eq!(verdict(&op_open), "ok");
            assert_eq!(at(&op_open, "data.region_id").as_u64(), Some(42));
            assert_eq!(at(&op_open, "data.exit_code").as_i64(), Some(7));
            assert!(at(&op_open, "data").get("private_payload").is_none());
            assert!(!op_open.to_canonical_string().contains(sealed_canary));

            let priv_open = call_approved(
                &profile,
                &mut fos,
                "op-c2-open-priv",
                "crash.open-harvest",
                text_args(&[
                    ("crash_id", "crash-fault-0002"),
                    ("clearance", "private_secret"),
                    ("key", vault_key),
                ]),
            );
            assert_eq!(verdict(&priv_open), "ok");
            assert!(
                at(&priv_open, "data.private_payload")
                    .as_str()
                    .is_some_and(|p| p.contains(sealed_canary))
            );

            // Unsealed local record after restart: PrivateSecret reader is explicitly told the
            // private payload was not kept across restart, rather than receiving "".
            let priv_not_kept = call_approved(
                &profile,
                &mut fos,
                "op-c2-view-unsealed-priv",
                "crash.view",
                text_args(&[
                    ("crash_id", "crash-fault-0001"),
                    ("clearance", "private_secret"),
                ]),
            );
            assert_eq!(verdict(&priv_not_kept), "REPORT_UNAVAILABLE");
            assert_eq!(hosted_plane::reply::exit_code(&priv_not_kept), 7);

            // Sealing an already-restarted record without its private payload is also refused.
            let seal_stripped = fos
                .call(
                    "operator",
                    true,
                    "op-c2-seal-stripped",
                    "crash.seal-core",
                    text_args(&[("crash_id", "crash-fault-0001"), ("vault_key", vault_key)]),
                )
                .unwrap();
            assert_eq!(verdict(&seal_stripped), "REPORT_UNAVAILABLE");
            assert_eq!(hosted_plane::reply::exit_code(&seal_stripped), 7);

            assert!(server.shutdown().unwrap());
        }

        // Boot #3: vault is locked again after restart and disk still holds no plaintext canaries.
        {
            let server = start();
            let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
            let listed = fos
                .call("operator", true, "op-c3-list", "crash.list", no_args())
                .unwrap();
            assert_eq!(verdict(&listed), "ok");
            assert_eq!(at(&listed, "data.vault_unlocked").as_bool(), Some(false));
            let locked_again = call_approved(
                &profile,
                &mut fos,
                "op-c3-open-locked",
                "crash.open-harvest",
                text_args(&[("crash_id", "crash-fault-0002"), ("clearance", "operator")]),
            );
            assert_eq!(verdict(&locked_again), "VAULT_LOCKED");
            assert_eq!(hosted_plane::reply::exit_code(&locked_again), 5);
            assert!(server.shutdown().unwrap());
        }
        assert_canary_absent_in_profile(&profile, local_canary);
        assert_canary_absent_in_profile(&profile, sealed_canary);
    }

    /// Catches silent recovery or overwriting damaged crash files on restart when
    /// `crash_partition.sealed` or `crash_store.json` is cut in the middle.
    #[test]
    fn hosted_cut_crash_files_fail_closed_on_restart() {
        let vault_key = "vault-key-644h7-cut";

        // Case A: `crash_partition.sealed` cut in the middle.
        {
            let dir = CleanupDir(temp_profile_dir("c644-cutp"));
            let jail = ProfileJail::open(&dir.0).unwrap();
            let rec = make_worker_record("crash-fault-0001", 42, "CANARY_CUT_PART_1");
            let blob = SealedCrashBlob::try_seal(&rec, 0, vault_key, &rec.record_digest).unwrap();
            {
                let mut store = LocalCrashStore::open(&jail).unwrap();
                store.store_local_crash_durable(rec).unwrap();
                store.write_partition_blob_durable(blob).unwrap();
            }

            let part_path = jail.resolve_rel(CRASH_PARTITION_FILE).unwrap();
            let raw = fs::read(&part_path).unwrap();
            let cut = raw[..raw.len() / 2].to_vec();
            fs::write(&part_path, &cut).unwrap();

            let server = HostedServer::start(jail.clone()).unwrap();
            let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());

            let list = fos
                .call("operator", true, "op-cutp-list", "crash.list", no_args())
                .unwrap();
            assert_eq!(verdict(&list), "TAMPERED_RECORD");
            assert_eq!(hosted_plane::reply::exit_code(&list), 14);

            let harvest = fos
                .call(
                    "operator",
                    true,
                    "op-cutp-harvest",
                    "crash.harvest",
                    text_args(&[("active_slot", "slot-a")]),
                )
                .unwrap();
            assert_eq!(verdict(&harvest), "TAMPERED_RECORD");
            assert_eq!(hosted_plane::reply::exit_code(&harvest), 14);

            let pub_open = call_approved(
                &dir.0,
                &mut fos,
                "op-cutp-open-pub",
                "crash.open-harvest",
                text_args(&[("crash_id", "crash-fault-0001"), ("clearance", "public")]),
            );
            assert_eq!(verdict(&pub_open), "UNAUTHORIZED_READER");
            assert_eq!(hosted_plane::reply::exit_code(&pub_open), 5);

            let op_open = call_approved(
                &dir.0,
                &mut fos,
                "op-cutp-open-op",
                "crash.open-harvest",
                text_args(&[("crash_id", "crash-fault-0001"), ("clearance", "operator")]),
            );
            assert_eq!(verdict(&op_open), "TAMPERED_RECORD");
            assert_eq!(hosted_plane::reply::exit_code(&op_open), 14);

            // Damaged file must not be overwritten, and non-crash queries still succeed.
            assert_eq!(fs::read(&part_path).unwrap(), cut);
            let atlas = fos
                .call("operator", true, "op-cutp-atlas", "atlas.query", no_args())
                .unwrap();
            assert_eq!(verdict(&atlas), "ok");
            assert!(server.shutdown().unwrap());
        }

        // Case B: `crash_store.json` cut in the middle.
        {
            let dir = CleanupDir(temp_profile_dir("c644-cuts"));
            let jail = ProfileJail::open(&dir.0).unwrap();
            let rec = make_worker_record("crash-fault-0001", 42, "CANARY_CUT_STORE_2");
            {
                let mut store = LocalCrashStore::open(&jail).unwrap();
                store.store_local_crash_durable(rec).unwrap();
            }

            let store_path = jail.resolve_rel(CRASH_STORE_FILE).unwrap();
            let raw = fs::read(&store_path).unwrap();
            let cut = raw[..raw.len() / 2].to_vec();
            fs::write(&store_path, &cut).unwrap();

            let server = HostedServer::start(jail.clone()).unwrap();
            let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());

            let list = fos
                .call("operator", true, "op-cuts-list", "crash.list", no_args())
                .unwrap();
            assert_eq!(verdict(&list), "TAMPERED_RECORD");
            assert_eq!(hosted_plane::reply::exit_code(&list), 14);

            let view = call_approved(
                &dir.0,
                &mut fos,
                "op-cuts-view",
                "crash.view",
                text_args(&[("crash_id", "crash-fault-0001"), ("clearance", "public")]),
            );
            assert_eq!(verdict(&view), "TAMPERED_RECORD");
            assert_eq!(hosted_plane::reply::exit_code(&view), 14);

            let pub_open = call_approved(
                &dir.0,
                &mut fos,
                "op-cuts-open-pub",
                "crash.open-harvest",
                text_args(&[("crash_id", "crash-fault-0001"), ("clearance", "public")]),
            );
            assert_eq!(verdict(&pub_open), "UNAUTHORIZED_READER");
            assert_eq!(hosted_plane::reply::exit_code(&pub_open), 5);

            let op_open = call_approved(
                &dir.0,
                &mut fos,
                "op-cuts-open-op",
                "crash.open-harvest",
                text_args(&[("crash_id", "crash-fault-0001"), ("clearance", "operator")]),
            );
            assert_eq!(verdict(&op_open), "TAMPERED_RECORD");
            assert_eq!(hosted_plane::reply::exit_code(&op_open), 14);

            assert_eq!(fs::read(&store_path).unwrap(), cut);
            assert!(server.shutdown().unwrap());
        }
    }

    /// Catches unbounded `crash_store.json` growth and unreported evictions on `crash.list`.
    #[test]
    fn hosted_crash_list_warns_when_records_evicted_past_256() {
        let dir = CleanupDir(temp_profile_dir("c644-256"));
        let jail = ProfileJail::open(&dir.0).unwrap();
        let canary = "CANARY_HST02_EVICT_256";
        let status = Command::new("sh")
            .args(["-c", "exit 3"])
            .status()
            .expect("spawn exit-3 child");
        {
            let mut store = LocalCrashStore::open(&jail).unwrap();
            for i in 1..=(MAX_RETAINED_CRASH_RECORDS + 4) {
                store.store_local_crash(CrashRecord::capture(
                    &format!("crash-fault-{i:04}"),
                    CrashKind::ComponentFault,
                    "service.flaky",
                    CrashOrigin::Worker(status),
                    &status.to_string(),
                    i as u64,
                    vec![],
                    i as u64,
                    &format!("worker_pid={i} secret={canary}"),
                    false,
                ));
            }
            store.persist().unwrap();
        }
        assert_canary_absent_in_profile(&dir.0, canary);

        let server = HostedServer::start(jail).unwrap();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let listed = fos
            .call("operator", true, "op-c256-list", "crash.list", no_args())
            .unwrap();
        assert_eq!(verdict(&listed), "ok");
        assert_eq!(
            at(&listed, "data.count").as_u64(),
            Some(MAX_RETAINED_CRASH_RECORDS as u64)
        );
        let warnings = listed
            .get("warnings")
            .and_then(JsonValue::as_array)
            .expect("warnings array");
        assert!(
            warnings.iter().any(|w| {
                w.get("code").and_then(JsonValue::as_str) == Some("REPORT_UNAVAILABLE")
                    && w.get("message")
                        .and_then(JsonValue::as_str)
                        .is_some_and(|m| m.contains("evicted_records=4"))
            }),
            "expected eviction warning in crash.list: {warnings:?}"
        );
        assert!(server.shutdown().unwrap());
    }

    #[test]
    fn hosted_cut_crash_store_refuses_crash_unlock_vault() {
        let dir = CleanupDir(temp_profile_dir("c644-ulcut"));
        let jail = ProfileJail::open(&dir.0).unwrap();
        let rec = make_worker_record("crash-fault-0001", 42, "CANARY_UNLOCK_CUT");
        {
            let mut store = LocalCrashStore::open(&jail).unwrap();
            store.store_local_crash_durable(rec).unwrap();
        }

        let store_path = jail.resolve_rel(CRASH_STORE_FILE).unwrap();
        let raw = fs::read(&store_path).unwrap();
        let cut = raw[..raw.len() / 2].to_vec();
        fs::write(&store_path, &cut).unwrap();

        let server = HostedServer::start(jail.clone()).unwrap();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());

        let list = fos
            .call("operator", true, "op-ulcut-list", "crash.list", no_args())
            .unwrap();
        assert_eq!(verdict(&list), "TAMPERED_RECORD");

        let unlock = call_approved(
            &dir.0,
            &mut fos,
            "op-ulcut-unlock",
            "crash.unlock-vault",
            text_args(&[("vault_key", "vault-key-cut")]),
        );
        assert_eq!(
            verdict(&unlock),
            "TAMPERED_RECORD",
            "unlocking a tampered crash store must fail closed: {unlock:?}"
        );
        assert_eq!(hosted_plane::reply::exit_code(&unlock), 14);

        let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        assert!(
            !records.iter().any(|r| {
                r.kind == WitnessKind::SessionEvent
                    && r.payload.get("event").and_then(JsonValue::as_str)
                        == Some("crash.vault_opened")
            }),
            "tampered crash store must not record crash.vault_opened in Witness"
        );
        assert_eq!(fs::read(&store_path).unwrap(), cut);
        assert!(server.shutdown().unwrap());
    }

    #[test]
    fn fos_3a9uy_second_session_of_same_principal_cannot_read_first_sessions_mail() {
        let dir = CleanupDir(temp_profile_dir("mail-priv"));
        let jail = ProfileJail::open(&dir.0).unwrap();
        let s1_secret = format!("fos-session-{:064x}", 0x1111_u64);
        let s2_secret = format!("fos-session-{:064x}", 0x2222_u64);

        let s1_subject = "sess1-private-subject-9941";
        let s1_recipient = "bob-private-rcpt-9941";
        let s1_idem = "sess1-private-idem-9941";
        let s1_body = "sess1-private-body-9941";
        let s1_send_op = "op-mail-s1-send";
        let s1_replay_op = "op-mail-s1-replay";

        let s2_subject = "sess2-own-subject-8832";
        let s2_recipient = "carol-own-rcpt-8832";
        let s2_idem = "sess2-own-idem-8832";
        let s2_body = "sess2-own-body-8832";
        let s2_send_op = "op-mail-s2-send";
        let missing_op = "op-does-not-exist-9941";

        let call_with_session =
            |sock: &Path, secret: &str, op_id: &str, method: &str, args: JsonValue| -> JsonValue {
                let frame = JsonValue::obj(vec![
                    ("request_id", JsonValue::str_val(format!("req-{op_id}"))),
                    ("surface", JsonValue::str_val("fos")),
                    ("principal", JsonValue::str_val("alice")),
                    ("session", JsonValue::str_val(secret)),
                    ("tool_participating", JsonValue::Bool(true)),
                    ("op_id", JsonValue::str_val(op_id)),
                    ("method", JsonValue::str_val(method)),
                    ("args", args),
                ]);
                let mut stream = UnixStream::connect(sock).expect("connect nerve.sock");
                stream
                    .write_all(format!("{}\n", frame.to_canonical_string()).as_bytes())
                    .expect("write frame");
                stream.flush().expect("flush frame");
                let mut line = String::new();
                BufReader::new(stream)
                    .read_line(&mut line)
                    .expect("read reply");
                parse_json(line.trim()).expect("parse json reply")
            };

        let assert_sees_own_mail = |sock: &Path,
                                    secret: &str,
                                    tag: &str,
                                    msg_id: &str,
                                    op_id: &str,
                                    subject: &str,
                                    recipient: &str,
                                    idem: &str| {
            let q = call_with_session(sock, secret, &format!("q-{tag}"), "atlas.query", no_args());
            assert_eq!(verdict(&q), "ok", "{tag}: atlas.query");
            let mail = q
                .get("data")
                .and_then(|d| d.get("mail"))
                .and_then(JsonValue::as_array)
                .expect("mail array");
            fn epistemic_str(v: Option<&JsonValue>) -> Option<&str> {
                let v = v?;
                v.get("value")
                    .and_then(|inner| inner.get("untrusted"))
                    .unwrap_or(v)
                    .as_str()
            }
            assert!(
                mail.iter().any(|m| {
                    m.get("message_id").and_then(JsonValue::as_str) == Some(msg_id)
                        && epistemic_str(m.get("subject")) == Some(subject)
                        && m.get("recipient").and_then(JsonValue::as_str) == Some(recipient)
                        && epistemic_str(m.get("idempotency_key")) == Some(idem)
                }),
                "{tag}: session must see its own mail in atlas.query: {q:?}"
            );
            let ops = q
                .get("data")
                .and_then(|d| d.get("operations"))
                .and_then(JsonValue::as_array)
                .expect("operations array");
            assert!(
                ops.iter()
                    .any(|o| o.get("op_id").and_then(JsonValue::as_str) == Some(op_id)),
                "{tag}: session must see its own mail.send operation in atlas.query"
            );

            let r = call_with_session(
                sock,
                secret,
                &format!("r-{tag}"),
                "session.replay",
                text_args(&[("name", "alice")]),
            );
            assert_eq!(verdict(&r), "ok", "{tag}: session.replay");
            let events = r
                .get("data")
                .and_then(|d| d.get("events"))
                .and_then(JsonValue::as_array)
                .expect("replay events");
            assert!(
                events.iter().any(|e| {
                    e.get("op_id").and_then(JsonValue::as_str) == Some(op_id)
                        && e.get("kind").and_then(JsonValue::as_str) == Some("MailDeliver")
                }),
                "{tag}: session must see its own MailDeliver in session.replay"
            );

            let rec = call_with_session(
                sock,
                secret,
                &format!("rec-{tag}"),
                "op.reconcile",
                text_args(&[("op_id", op_id)]),
            );
            assert_eq!(at(&rec, "data.status").as_str(), Some("Committed"), "{tag}");
            assert_eq!(at(&rec, "data.receipt.message_id").as_str(), Some(msg_id));
            assert_eq!(at(&rec, "data.receipt.recipient").as_str(), Some(recipient));
        };

        let assert_s2_sees_none_of_s1 = |sock: &Path, tag: &str, s1_msg_id: &str| {
            // 1. atlas.query: s2 sees none of s1's mail or mail.send operations.
            let q2 = call_with_session(
                sock,
                &s2_secret,
                &format!("q2-{tag}"),
                "atlas.query",
                no_args(),
            );
            assert_eq!(verdict(&q2), "ok", "{tag}: s2 atlas.query");
            let q2_wire = q2.to_canonical_string();
            for hidden in [
                s1_subject,
                s1_recipient,
                s1_idem,
                s1_body,
                s1_msg_id,
                s1_send_op,
                s1_replay_op,
            ] {
                assert!(
                    !q2_wire.contains(hidden),
                    "{tag}: s2 atlas.query disclosed `{hidden}`: {q2_wire}"
                );
            }

            // 2. session.replay: s2 sees none of s1's mail records.
            let r2 = call_with_session(
                sock,
                &s2_secret,
                &format!("r2-{tag}"),
                "session.replay",
                text_args(&[("name", "alice")]),
            );
            assert_eq!(verdict(&r2), "ok", "{tag}: s2 session.replay");
            let r2_events = r2
                .get("data")
                .and_then(|d| d.get("events"))
                .and_then(JsonValue::as_array)
                .expect("s2 replay events");
            assert!(
                !r2_events.iter().any(|e| {
                    matches!(
                        e.get("op_id").and_then(JsonValue::as_str),
                        Some(id) if id == s1_send_op || id == s1_replay_op
                    )
                }),
                "{tag}: s2 session.replay disclosed s1 mail records: {r2_events:?}"
            );

            // 3. op.reconcile: hidden mail ops answer identically to a nonexistent op.
            let rec_missing = call_with_session(
                sock,
                &s2_secret,
                &format!("rm-{tag}"),
                "op.reconcile",
                text_args(&[("op_id", missing_op)]),
            );
            let missing_data = rec_missing.get("data").unwrap().as_object().unwrap();
            for hidden_op in [s1_send_op, s1_replay_op] {
                let rec_hidden = call_with_session(
                    sock,
                    &s2_secret,
                    &format!("rh-{hidden_op}-{tag}"),
                    "op.reconcile",
                    text_args(&[("op_id", hidden_op)]),
                );
                assert_eq!(verdict(&rec_hidden), verdict(&rec_missing));
                let hidden_data = rec_hidden.get("data").unwrap().as_object().unwrap();
                let mut norm_hidden = hidden_data.clone();
                let mut norm_missing = missing_data.clone();
                norm_hidden.remove("op_id");
                norm_missing.remove("op_id");
                assert_eq!(
                    norm_hidden, norm_missing,
                    "{tag}: hidden op `{hidden_op}` must answer identically to nonexistent op"
                );
                assert_eq!(
                    hidden_data.get("status").and_then(JsonValue::as_str),
                    Some("NotFound")
                );
            }

            // 4. Reusing s1's `op_id` on `mail.send` must NOT return s1's receipt
            //    (`bus.rs:867`/`bus.rs:1276`) or act as an argument oracle.
            let steal = call_with_session(
                sock,
                &s2_secret,
                s1_send_op,
                "mail.send",
                text_args(&[
                    ("recipient", s1_recipient),
                    ("idempotency_key", s1_idem),
                    ("subject", s1_subject),
                    ("body", s1_body),
                ]),
            );
            assert_eq!(
                verdict(&steal),
                "OP_ID_CONFLICT",
                "{tag}: s2 reusing s1 mail.send op_id must get OP_ID_CONFLICT, not s1 receipt: {steal:?}"
            );
            let steal_wire = steal.to_canonical_string();
            for hidden in [s1_subject, s1_recipient, s1_idem, s1_body, s1_msg_id] {
                assert!(
                    !steal_wire.contains(hidden),
                    "{tag}: s2 op_id conflict disclosed `{hidden}`: {steal_wire}"
                );
            }
        };

        // Boot 1: session 1 registers, sends & replays mail, and reads its own mail.
        let s1_msg_id = {
            let server = HostedServer::start(jail.clone()).unwrap();
            let sock = server.nerve_socket().to_path_buf();
            assert_eq!(
                verdict(&call_with_session(
                    &sock,
                    &s1_secret,
                    "reg-s1",
                    "session.register",
                    no_args(),
                )),
                "ok"
            );
            let send_args = text_args(&[
                ("recipient", s1_recipient),
                ("idempotency_key", s1_idem),
                ("subject", s1_subject),
                ("body", s1_body),
            ]);
            let sent = call_with_session(
                &sock,
                &s1_secret,
                s1_send_op,
                "mail.send",
                send_args.clone(),
            );
            assert_eq!(verdict(&sent), "ok");
            let s1_msg_id = at(&sent, "data.message_id")
                .as_str()
                .expect("s1 message_id")
                .to_owned();
            let replayed =
                call_with_session(&sock, &s1_secret, s1_replay_op, "mail.send", send_args);
            assert_eq!(verdict(&replayed), "ok");
            assert_eq!(at(&replayed, "data.replayed").as_bool(), Some(true));

            assert_sees_own_mail(
                &sock,
                &s1_secret,
                "s1-live",
                &s1_msg_id,
                s1_send_op,
                s1_subject,
                s1_recipient,
                s1_idem,
            );
            assert!(server.shutdown().unwrap());
            s1_msg_id
        };

        // Boot 2: after restart, session 1 still sees all of its own mail; then session 1 ends
        // and session 2 of the same principal registers, sends its own mail, sees all of its own,
        // and sees nothing of session 1's mail in any of the three replies.
        let s2_msg_id = {
            let server = HostedServer::start(jail.clone()).unwrap();
            let sock = server.nerve_socket().to_path_buf();
            assert_sees_own_mail(
                &sock,
                &s1_secret,
                "s1-restarted",
                &s1_msg_id,
                s1_send_op,
                s1_subject,
                s1_recipient,
                s1_idem,
            );
            assert_eq!(
                verdict(&call_with_session(
                    &sock,
                    &s1_secret,
                    "end-s1",
                    "session.end",
                    no_args(),
                )),
                "ok"
            );
            assert_eq!(
                verdict(&call_with_session(
                    &sock,
                    &s2_secret,
                    "reg-s2",
                    "session.register",
                    no_args(),
                )),
                "ok"
            );
            let s2_sent = call_with_session(
                &sock,
                &s2_secret,
                s2_send_op,
                "mail.send",
                text_args(&[
                    ("recipient", s2_recipient),
                    ("idempotency_key", s2_idem),
                    ("subject", s2_subject),
                    ("body", s2_body),
                ]),
            );
            assert_eq!(verdict(&s2_sent), "ok");
            let s2_msg_id = at(&s2_sent, "data.message_id")
                .as_str()
                .expect("s2 message_id")
                .to_owned();

            assert_s2_sees_none_of_s1(&sock, "live", &s1_msg_id);
            assert_sees_own_mail(
                &sock,
                &s2_secret,
                "s2-live",
                &s2_msg_id,
                s2_send_op,
                s2_subject,
                s2_recipient,
                s2_idem,
            );
            assert!(server.shutdown().unwrap());
            s2_msg_id
        };

        // Boot 3: after another restart, session 2 still sees nothing of session 1's mail
        // and still sees all of its own.
        let server = HostedServer::start(jail).unwrap();
        let sock = server.nerve_socket().to_path_buf();
        assert_s2_sees_none_of_s1(&sock, "restarted", &s1_msg_id);
        assert_sees_own_mail(
            &sock,
            &s2_secret,
            "s2-restarted",
            &s2_msg_id,
            s2_send_op,
            s2_subject,
            s2_recipient,
            s2_idem,
        );
        assert!(server.shutdown().unwrap());
    }

    #[test]
    fn hosted_legacy_main_crash_partition_opens_reports_unopenable_and_warns_on_replace() {
        use hosted_plane::crash::{
            BootSlot, CRASH_PARTITION_FILE, CrashKind, CrashOrigin, CrashRecord, LocalCrashStore,
            SealedCrashBlob,
        };

        let dir = CleanupDir(temp_profile_dir("legacy-part"));
        let jail = ProfileJail::open(&dir.0).unwrap();
        let part_path = jail.resolve_rel(CRASH_PARTITION_FILE).unwrap();
        let legacy_rec = CrashRecord::capture(
            "crash-legacy-0001",
            CrashKind::CoreFault,
            "fos-nucleus-mm",
            CrashOrigin::Boot(BootSlot::SlotB),
            "PAGE_FAULT",
            11,
            vec![],
            42,
            "legacy-secret",
            false,
        );
        let legacy_blob = SealedCrashBlob::seal(&legacy_rec, 0, "legacy-key", "legacy-seed");
        // Exact format written by `main` (`bus.rs:7661`, `crash.rs:1051`): raw lowercase hex, no newline.
        let legacy_bytes = legacy_blob.ciphertext_hex.as_bytes().to_vec();

        // Seed one local worker crash and a `main`-format raw-hex `crash_partition.sealed`.
        {
            let mut store = LocalCrashStore::open(&jail).unwrap();
            store
                .store_local_crash_durable(make_worker_record(
                    "crash-fault-0001",
                    41,
                    "worker-canary",
                ))
                .unwrap();
        }
        fs::write(&part_path, &legacy_bytes).unwrap();

        // Boot: profile with `main`-format `crash_partition.sealed` must open cleanly (NOT TamperedRecord),
        // leave the file untouched, and report the unopenable legacy core in crash.list and crash.harvest.
        {
            let server = HostedServer::start(jail.clone()).unwrap();
            let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());

            let listed = fos
                .call("operator", true, "op-leg-l2", "crash.list", no_args())
                .unwrap();
            assert_eq!(
                verdict(&listed),
                "ok",
                "legacy main crash_partition.sealed must not fail as damaged: {listed:?}"
            );
            assert_eq!(
                at(&listed, "data.count").as_u64(),
                Some(1),
                "existing local crash records must remain readable"
            );
            assert_eq!(at(&listed, "data.pending_partition").as_bool(), Some(false));
            let warnings = listed
                .get("warnings")
                .and_then(JsonValue::as_array)
                .expect("warnings array");
            assert!(
                warnings.iter().any(|w| {
                    w.to_canonical_string()
                        .to_ascii_lowercase()
                        .contains("earlier version")
                }),
                "crash.list must report unopenable legacy partition: {listed:?}"
            );
            assert_eq!(
                fs::read(&part_path).unwrap(),
                legacy_bytes,
                "opening must leave legacy crash_partition.sealed untouched on disk"
            );

            // crash.harvest must NOT say damaged or empty — must report unopenable earlier-version core.
            let harvested = fos
                .call(
                    "operator",
                    true,
                    "op-leg-h",
                    "crash.harvest",
                    text_args(&[("active_slot", "slot-a")]),
                )
                .unwrap();
            assert_eq!(
                verdict(&harvested),
                "REPORT_UNAVAILABLE",
                "harvest must report legacy unopenable core, not damaged or empty: {harvested:?}"
            );
            assert!(
                harvested
                    .to_canonical_string()
                    .to_ascii_lowercase()
                    .contains("earlier version"),
                "harvest message must explain earlier-version core: {harvested:?}"
            );
            assert!(server.shutdown().unwrap());
        }

        // Negative controls: files that are neither framed JSON nor plain lowercase hex stay TamperedRecord.
        let bad_cases: [(&str, Vec<u8>); 5] = [
            ("empty", b"".to_vec()),
            ("odd-hex", b"abc".to_vec()),
            ("upper-hex", b"DEADBEEF".to_vec()),
            (
                "hex-with-newline",
                format!("{}\n", legacy_blob.ciphertext_hex).into_bytes(),
            ),
            ("cut-json", b"{\"blob\":".to_vec()),
        ];
        for (label, bytes) in bad_cases {
            fs::write(&part_path, &bytes).unwrap();
            let server = HostedServer::start(jail.clone()).unwrap();
            let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
            let listed = fos
                .call(
                    "operator",
                    true,
                    &format!("op-bad-{label}"),
                    "crash.list",
                    no_args(),
                )
                .unwrap();
            assert_eq!(
                verdict(&listed),
                "TAMPERED_RECORD",
                "malformed partition `{label}` must still fail closed: {listed:?}"
            );
            assert!(server.shutdown().unwrap());
        }
    }

    #[test]
    fn fos_approval_list_two_agents_and_operator_over_real_sockets_across_restart() {
        let dir = CleanupDir(temp_profile_dir("appr-list"));
        let jail = ProfileJail::open(&dir.0).unwrap();

        let assert_views = |server: &HostedServer, tag: &str| {
            let mut agent = FosUnixClient::new(server.nerve_socket().to_path_buf());
            let person = terminal::Terminal::beside(server.operator_socket());
            let mut oper = FosUnixClient::new(person.door().to_path_buf());

            let ann_list = agent
                .call(
                    "ann",
                    true,
                    &format!("al-ann-{tag}"),
                    "approval.list",
                    no_args(),
                )
                .unwrap();
            assert_eq!(verdict(&ann_list), "ok", "{tag}: ann approval.list");
            assert_eq!(at(&ann_list, "data.total").as_u64(), Some(1), "{tag}");
            assert_eq!(
                at(&ann_list, "data.waiting_for_decision").as_u64(),
                Some(1),
                "{tag}"
            );
            assert_eq!(
                at(&ann_list, "data.ready_to_use").as_u64(),
                Some(0),
                "{tag}"
            );
            assert_eq!(
                at(&ann_list, "data.others_count").as_u64(),
                Some(1),
                "{tag}"
            );
            let ann_wire = ann_list.to_canonical_string();
            assert!(ann_wire.contains("op-al-ann"), "{tag}: {ann_wire}");
            assert!(!ann_wire.contains("op-al-bob"), "{tag}: {ann_wire}");
            assert!(!ann_wire.contains("\"bob\""), "{tag}: {ann_wire}");

            let bob_list = agent
                .call(
                    "bob",
                    true,
                    &format!("al-bob-{tag}"),
                    "approval.list",
                    no_args(),
                )
                .unwrap();
            assert_eq!(verdict(&bob_list), "ok", "{tag}: bob approval.list");
            assert_eq!(at(&bob_list, "data.total").as_u64(), Some(1), "{tag}");
            assert_eq!(
                at(&bob_list, "data.others_count").as_u64(),
                Some(1),
                "{tag}"
            );
            let bob_wire = bob_list.to_canonical_string();
            assert!(bob_wire.contains("op-al-bob"), "{tag}: {bob_wire}");
            assert!(!bob_wire.contains("op-al-ann"), "{tag}: {bob_wire}");
            assert!(!bob_wire.contains("\"ann\""), "{tag}: {bob_wire}");

            let op_list = oper
                .call(
                    "op",
                    true,
                    &format!("al-op-{tag}"),
                    "approval.list",
                    no_args(),
                )
                .unwrap();
            assert_eq!(
                verdict(&op_list),
                "ok",
                "{tag}: op approval.list on oper.sock"
            );
            assert_eq!(at(&op_list, "data.total").as_u64(), Some(2), "{tag}");
            assert_eq!(at(&op_list, "data.others_count").as_u64(), Some(0), "{tag}");
            let entries = op_list
                .get("data")
                .and_then(|d| d.get("entries"))
                .and_then(JsonValue::as_array)
                .expect("op entries");
            assert_eq!(entries.len(), 2, "{tag}");
            let ids: Vec<&str> = entries
                .iter()
                .map(|e| e.get("operation_id").and_then(JsonValue::as_str).unwrap())
                .collect();
            assert_eq!(ids, vec!["op-al-ann", "op-al-bob"], "{tag}");
            assert_eq!(
                entries[0].get("proposer_id").and_then(JsonValue::as_str),
                Some("ann")
            );
            assert_eq!(
                entries[1].get("proposer_id").and_then(JsonValue::as_str),
                Some("bob")
            );
        };

        {
            let server = HostedServer::start(jail.clone()).unwrap();
            let mut agent = FosUnixClient::new(server.nerve_socket().to_path_buf());
            let eff = JsonValue::obj(vec![("vault_key", JsonValue::str_val("vault-key-e2e"))])
                .to_canonical_string();
            for (who, op, nonce, ttl) in [
                ("ann", "op-al-ann", "n-al-ann", 3_600_000i64),
                ("bob", "op-al-bob", "n-al-bob", 3_660_000i64),
            ] {
                let ch = agent
                    .call(
                        who,
                        true,
                        op,
                        "approval.challenge",
                        JsonValue::obj(vec![
                            ("operation_id", JsonValue::str_val(op)),
                            ("effect_method", JsonValue::str_val("crash.unlock-vault")),
                            ("effect_args", JsonValue::str_val(&eff)),
                            ("compensation_summary", JsonValue::str_val("undo")),
                            ("presence_nonce", JsonValue::str_val(nonce)),
                            ("ttl_ms", JsonValue::Int(ttl)),
                        ]),
                    )
                    .unwrap();
                assert_eq!(verdict(&ch), "ok", "{who}: {ch:?}");
            }
            assert_views(&server, "live");
            assert!(server.shutdown().unwrap());
        }

        let server = HostedServer::start(jail).unwrap();
        assert_views(&server, "restarted");
        assert!(server.shutdown().unwrap());
    }
}

mod fos_zckc7_26_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    fn pid_alive(pid: u32) -> bool {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    fn wait_until(what: &str, limit: Duration, mut pred: impl FnMut() -> bool) {
        let end = Instant::now() + limit;
        while !pred() {
            assert!(Instant::now() < end, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Write a tiny executable Python script that mimics `service-worker` up to
    /// printing its ready JSON line and binding `--sock`, records its PID to
    /// `pidfile`, accepts connections on `--sock`, and then stays silent forever.
    fn write_silent_worker_script(dir: &Path, name: &str, pidfile: &Path) -> PathBuf {
        let script = dir.join(name);
        let body = format!(
            r#"#!/usr/bin/env python3
import json, os, socket, sys, time

args = sys.argv[1:]
sock_path = args[args.index("--sock") + 1]
svc_name = args[args.index("--name") + 1]
region = int(args[args.index("--region") + 1])
gen = int(args[args.index("--gen") + 1])

if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
os.chmod(sock_path, 0o600)
srv.listen(8)

pid = os.getpid()
pid_tmp = {pidfile:?} + ".tmp"
with open(pid_tmp, "w") as f:
    f.write(str(pid))
os.replace(pid_tmp, {pidfile:?})

ready = {{
    "ready": True,
    "service": svc_name,
    "pid": pid,
    "region": region,
    "gen": gen,
    "sock": sock_path,
}}
print(json.dumps(ready), flush=True)

# Accept the initial ping connection and stay silent without replying.
conns = []
while True:
    try:
        conn, _ = srv.accept()
        conns.append(conn)
    except Exception:
        time.sleep(1)
"#,
            pidfile = pidfile.to_string_lossy()
        );
        // The file that runs is never open for writing here, because a child that another test
        // starts at that moment would have it open too, and nobody could run it then.
        let written = script.with_extension("written");
        fs::write(&written, body).unwrap();
        fs::set_permissions(&written, fs::Permissions::from_mode(0o700)).unwrap();
        let copied = Command::new("cp").arg(&written).arg(&script).status();
        assert!(copied.unwrap().success());
        script
    }

    /// After a handler panics inside a real Nerve request, the panicking request
    /// itself is reported as `OUTCOME_UNKNOWN` (never `ok`), `is_broken()` is true,
    /// subsequent Nerve and MCP clients get typed `SERVER_STOPPING` refusals within
    /// a bound instead of EOF, and a fresh server recovers cleanly from Witness
    /// (`fos-zckc7.26` Item 1).
    #[test]
    fn fos_zckc7_26_handler_panic_reports_unknown_and_typed_refusals() {
        let shared = Shared::new("panic-op");
        let server = shared.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let mut mcp = McpUnixClient::new(&server);
        assert_eq!(
            verdict(
                &fos.call("alice", true, "before-panic", "atlas.query", text_args(&[]))
                    .unwrap()
            ),
            "ok"
        );
        assert!(!server.is_broken());

        // Inject a panic inside `serve()` for `op-boom`.
        server.state().lock().unwrap().faults_mut().panic_next_op = Some("op-boom".into());
        let panic_reply = fos
            .call(
                "alice",
                true,
                "op-boom",
                "lease.acquire",
                text_args(&[("path", "a")]),
            )
            .expect("panicking request must receive a typed OUTCOME_UNKNOWN reply, not EOF");
        assert_eq!(
            panic_reply.get("ok").and_then(JsonValue::as_bool),
            Some(false)
        );
        assert_eq!(verdict(&panic_reply), "OUTCOME_UNKNOWN", "{panic_reply:?}");
        assert_eq!(hosted_plane::reply::exit_code(&panic_reply), 11);
        let panic_err = panic_reply.get("error").unwrap();
        assert_eq!(
            panic_err.get("wrote").and_then(JsonValue::as_str),
            Some("unknown")
        );
        assert_eq!(
            panic_err.get("retryable").and_then(JsonValue::as_bool),
            Some(false)
        );
        let fix = panic_err.get("fix").and_then(JsonValue::as_array).unwrap();
        assert_eq!(fix.len(), 1);
        assert!(
            fix[0]
                .get("command")
                .and_then(JsonValue::as_str)
                .is_some_and(|cmd| cmd.starts_with("fos op status alice op_")),
            "unexpected fix: {fix:?}"
        );
        assert!(server.is_broken());
        assert!(server.state().is_poisoned());

        // Next Nerve client gets a typed SERVER_STOPPING refusal within a bound,
        // never TransportInterrupted / EOF.
        let start = Instant::now();
        let reply = fos
            .call("alice", true, "after-panic", "atlas.query", text_args(&[]))
            .expect("broken server must return a typed refusal rather than EOF");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "next Nerve client took {:?}",
            start.elapsed()
        );
        assert_eq!(reply.get("ok").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(verdict(&reply), "SERVER_STOPPING", "{reply:?}");
        assert_eq!(hosted_plane::reply::exit_code(&reply), 7);
        let err = reply.get("error").unwrap();
        assert_eq!(err.get("wrote").and_then(JsonValue::as_str), Some("none"));
        assert_eq!(
            err.get("retryable").and_then(JsonValue::as_bool),
            Some(true)
        );

        // Next MCP client gets a typed JSON-RPC refusal on handshake rather than EOF.
        let mcp_start = Instant::now();
        let mcp_err = mcp
            .call_tool(
                "alice",
                true,
                "mcp-after-panic",
                "atlas.query",
                text_args(&[]),
            )
            .expect_err("broken server must refuse MCP client");
        assert!(
            mcp_start.elapsed() < Duration::from_secs(2),
            "next MCP client took {:?}",
            mcp_start.elapsed()
        );
        match mcp_err {
            PlaneError::InvalidInput(msg) => {
                assert!(
                    msg.contains("panicked") && msg.contains("stopping"),
                    "unexpected MCP refusal: {msg}"
                );
            }
            other => {
                panic!("expected typed InvalidInput refusal from MCP handshake, got {other:?}")
            }
        }

        assert!(
            server.shutdown().unwrap(),
            "sockets must be removed on shutdown"
        );
        let fresh = shared.serve();
        let mut fresh_fos = FosUnixClient::new(fresh.nerve_socket().to_path_buf());
        let ok = fresh_fos
            .call(
                "alice",
                true,
                "after-restart",
                "atlas.query",
                text_args(&[]),
            )
            .unwrap();
        assert_eq!(verdict(&ok), "ok", "{ok:?}");
        assert!(fresh.shutdown().unwrap());
    }

    /// A panic inside pre-turn `Work::run()` happens outside `state.lock()`, so the
    /// mutex is not poisoned, yet `is_broken()` must still return true so
    /// `workspace-serve` stops and exits non-zero, and subsequent clients receive
    /// typed refusals (`fos-zckc7.26` Item 1).
    #[test]
    fn fos_zckc7_26_work_run_panic_marks_server_broken_without_poisoned_mutex() {
        let shared = Shared::new("panic-work");
        let server = shared.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        assert_eq!(
            verdict(
                &fos.call("alice", true, "warm", "atlas.query", text_args(&[]))
                    .unwrap()
            ),
            "ok"
        );
        assert!(!server.is_broken());

        server.state().lock().unwrap().faults_mut().panic_next_work =
            Some(Arc::new(std::sync::atomic::AtomicBool::new(true)));
        let panic_reply = fos
            .call("alice", true, "op-work-boom", "atlas.query", text_args(&[]))
            .expect("work.run panic must return typed OUTCOME_UNKNOWN");
        assert_eq!(verdict(&panic_reply), "OUTCOME_UNKNOWN", "{panic_reply:?}");
        assert_eq!(hosted_plane::reply::exit_code(&panic_reply), 11);
        assert_eq!(
            panic_reply
                .get("error")
                .and_then(|e| e.get("wrote"))
                .and_then(JsonValue::as_str),
            Some("unknown")
        );

        // Mutex is NOT poisoned because `Work::run` ran outside `state.lock()`, yet
        // `is_broken()` MUST observe `lines.is_broken()`.
        assert!(!server.state().is_poisoned());
        assert!(
            server.is_broken(),
            "is_broken() must observe lines.is_broken() after a work.run() panic"
        );

        let start = Instant::now();
        let next = fos
            .call(
                "alice",
                true,
                "after-work-panic",
                "atlas.query",
                text_args(&[]),
            )
            .expect("next client must get typed refusal");
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(verdict(&next), "SERVER_STOPPING", "{next:?}");
        assert_eq!(hosted_plane::reply::exit_code(&next), 7);
        assert_eq!(
            next.get("error")
                .and_then(|e| e.get("wrote"))
                .and_then(JsonValue::as_str),
            Some("none")
        );

        assert!(server.shutdown().unwrap());
    }

    /// A worker that goes silent after printing its ready line must fail `service.start`
    /// with a typed refusal within the bound, kill and reap its process, remove its
    /// socket, and NOT block a second client while waiting (`fos-zckc7.26` Item 2).
    #[test]
    fn fos_zckc7_26_silent_worker_times_out_reaps_process_and_serves_other_clients() {
        let shared = Shared::new("silent-start");
        let pidfile = shared.root.0.join("silent.pid");
        let script = write_silent_worker_script(&shared.root.0, "silent_worker.py", &pidfile);
        let server = shared.serve();
        {
            let mut st = server.state().lock().unwrap();
            st.faults_mut().service_worker_bin = Some(script);
            st.faults_mut().service_worker_limit = Some(Duration::from_millis(1200));
        }

        let mut c1 = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let mut c2 = FosUnixClient::new(server.nerve_socket().to_path_buf());
        c1.introduce("alice").unwrap();
        c2.introduce("bob").unwrap();

        let start = Instant::now();
        let (reply1, other_elapsed) = thread::scope(|scope| {
            let t1 = scope.spawn(move || {
                c1.call(
                    "alice",
                    true,
                    "op-silent-1",
                    "service.start",
                    text_args(&[("name", "silent-svc")]),
                )
                .expect("silent worker must return typed refusal")
            });
            wait_until("silent worker pidfile", Duration::from_secs(5), || {
                pidfile.exists() && !fs::read_to_string(&pidfile).unwrap_or_default().is_empty()
            });
            // While Client 1 waits on the silent worker's initial ping, Client 2 must
            // be served immediately (both read and write, proving neither state.lock
            // nor the profile lock is held).
            let c2_start = Instant::now();
            let q = c2
                .call("bob", true, "op-c2-q", "atlas.query", text_args(&[]))
                .unwrap();
            assert_eq!(verdict(&q), "ok", "{q:?}");
            let lease = c2
                .call(
                    "bob",
                    true,
                    "op-c2-lease",
                    "workspace.lease.acquire",
                    text_args(&[("path", "a")]),
                )
                .unwrap();
            assert_eq!(verdict(&lease), "ok", "{lease:?}");
            let other_elapsed = c2_start.elapsed();
            assert!(
                !t1.is_finished(),
                "Client 2 must complete while Client 1 is still waiting on the silent worker"
            );
            (t1.join().unwrap(), other_elapsed)
        });
        let total = start.elapsed();

        assert!(
            other_elapsed < Duration::from_millis(900),
            "second client was blocked during worker start: {other_elapsed:?}"
        );
        assert!(
            total < Duration::from_secs(4),
            "silent worker start took too long: {total:?}"
        );
        assert_eq!(verdict(&reply1), "SERVICE_SPAWN_ERROR", "{reply1:?}");
        assert_eq!(hosted_plane::reply::exit_code(&reply1), 9);
        assert_eq!(
            reply1
                .get("error")
                .and_then(|e| e.get("wrote"))
                .and_then(JsonValue::as_str),
            Some("none")
        );

        let worker_pid: u32 = fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            !pid_alive(worker_pid),
            "silent worker pid {worker_pid} must be killed and reaped on timeout"
        );
        let leftover_socks: Vec<_> = fs::read_dir(&shared.profile)
            .unwrap()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with('s') && n.ends_with(".sock")
            })
            .collect();
        assert!(
            leftover_socks.is_empty(),
            "stale worker sockets left behind: {leftover_socks:?}"
        );

        // Positive control: a real `hosted-plane` service-worker starts, answers
        // `service.ping`, and stops cleanly over the same off-lock path.
        {
            let mut st = server.state().lock().unwrap();
            st.faults_mut().service_worker_bin = Some(PathBuf::from(hosted_plane_bin()));
            st.faults_mut().service_worker_limit = Some(Duration::from_secs(10));
        }
        let mut c3 = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let started = c3
            .call(
                "alice",
                true,
                "op-real-start",
                "service.start",
                text_args(&[("name", "real-svc")]),
            )
            .unwrap();
        assert_eq!(verdict(&started), "ok", "{started:?}");
        let real_pid = started
            .get("data")
            .and_then(|d| d.get("pid"))
            .and_then(JsonValue::as_u64)
            .unwrap() as u32;
        assert!(pid_alive(real_pid));
        let ping = c3
            .call(
                "alice",
                true,
                "op-real-ping",
                "service.ping",
                text_args(&[("name", "real-svc")]),
            )
            .unwrap();
        assert_eq!(verdict(&ping), "ok", "{ping:?}");
        let stopped = c3
            .call(
                "alice",
                true,
                "op-real-stop",
                "service.stop",
                text_args(&[("name", "real-svc")]),
            )
            .unwrap();
        assert_eq!(verdict(&stopped), "ok", "{stopped:?}");
        assert!(!pid_alive(real_pid));

        assert!(server.shutdown().unwrap());
    }

    /// `service.restart` must retire the old worker first (`FOS-INV-04`), release both
    /// the state lock and the profile lock while waiting for the replacement worker,
    /// refuse concurrent mutations to the same restarting service, and bound a silent
    /// replacement worker (`fos-zckc7.26` Item 3).
    #[test]
    fn fos_zckc7_26_service_restart_releases_locks_during_replacement_spawn() {
        let shared = Shared::new("silent-restart");
        let pidfile = shared.root.0.join("restart-silent.pid");
        let script = write_silent_worker_script(&shared.root.0, "silent_restart.py", &pidfile);
        let server = shared.serve();
        {
            let mut st = server.state().lock().unwrap();
            st.faults_mut().service_worker_bin = Some(PathBuf::from(hosted_plane_bin()));
            st.faults_mut().service_worker_limit = Some(Duration::from_secs(10));
        }

        let mut c1 = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let mut c2 = FosUnixClient::new(server.nerve_socket().to_path_buf());
        c1.introduce("alice").unwrap();
        c2.introduce("bob").unwrap();

        let started = c1
            .call(
                "alice",
                true,
                "op-r-start",
                "service.start",
                text_args(&[("name", "web")]),
            )
            .unwrap();
        assert_eq!(verdict(&started), "ok", "{started:?}");
        let old_pid = started
            .get("data")
            .and_then(|d| d.get("pid"))
            .and_then(JsonValue::as_u64)
            .unwrap() as u32;
        assert!(pid_alive(old_pid));

        // Healthy restart first (positive control).
        let restarted_ok = c1
            .call(
                "alice",
                true,
                "op-r-ok",
                "service.restart",
                text_args(&[("name", "web")]),
            )
            .unwrap();
        assert_eq!(verdict(&restarted_ok), "ok", "{restarted_ok:?}");
        let healthy_pid = restarted_ok
            .get("data")
            .and_then(|d| d.get("new_pid"))
            .and_then(JsonValue::as_u64)
            .unwrap() as u32;
        assert!(!pid_alive(old_pid), "old worker must be reaped");
        assert!(pid_alive(healthy_pid));

        // Switch worker binary to silent script and restart again.
        {
            let mut st = server.state().lock().unwrap();
            st.faults_mut().service_worker_bin = Some(script);
            st.faults_mut().service_worker_limit = Some(Duration::from_millis(1200));
        }
        let start = Instant::now();
        let (reply1, other_elapsed) = thread::scope(|scope| {
            let t1 = scope.spawn(move || {
                c1.call(
                    "alice",
                    true,
                    "op-r-silent",
                    "service.restart",
                    text_args(&[("name", "web")]),
                )
                .expect("silent replacement must return typed refusal")
            });
            wait_until("silent replacement pidfile", Duration::from_secs(5), || {
                pidfile.exists() && !fs::read_to_string(&pidfile).unwrap_or_default().is_empty()
            });
            // Non-overlapping restart (FOS-INV-04): previous worker is already dead
            // before the replacement starts.
            assert!(
                !pid_alive(healthy_pid),
                "previous worker must already be reaped while replacement starts"
            );
            // Unrelated client is served immediately without waiting on the restart.
            let c2_start = Instant::now();
            let q = c2
                .call("bob", true, "op-r-c2-q", "atlas.query", text_args(&[]))
                .unwrap();
            assert_eq!(verdict(&q), "ok", "{q:?}");
            let lease = c2
                .call(
                    "bob",
                    true,
                    "op-r-c2-lease",
                    "workspace.lease.acquire",
                    text_args(&[("path", "b")]),
                )
                .unwrap();
            assert_eq!(verdict(&lease), "ok", "{lease:?}");
            let other_elapsed = c2_start.elapsed();
            // Concurrent start on the same restarting service is refused cleanly.
            let race = c2
                .call(
                    "bob",
                    true,
                    "op-r-race-start",
                    "service.start",
                    text_args(&[("name", "web")]),
                )
                .unwrap();
            assert_eq!(verdict(&race), "SERVICE_ALREADY_RUNNING", "{race:?}");
            assert!(
                !t1.is_finished(),
                "Client 2 must complete during restart wait"
            );
            (t1.join().unwrap(), other_elapsed)
        });
        assert!(
            other_elapsed < Duration::from_millis(900),
            "second client was blocked during service.restart: {other_elapsed:?}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "silent restart took too long: {:?}",
            start.elapsed()
        );
        // OpIntent was already recorded and the old worker stopped, so the refusal
        // is promoted to OUTCOME_UNKNOWN with cause SERVICE_SPAWN_ERROR.
        assert_eq!(verdict(&reply1), "OUTCOME_UNKNOWN", "{reply1:?}");
        assert_eq!(hosted_plane::reply::exit_code(&reply1), 11);
        assert_eq!(
            reply1
                .get("error")
                .and_then(|e| e.get("evidence"))
                .and_then(|ev| ev.get("cause"))
                .and_then(JsonValue::as_str),
            Some("SERVICE_SPAWN_ERROR")
        );
        let silent_pid: u32 = fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            !pid_alive(silent_pid),
            "silent replacement pid {silent_pid} must be killed and reaped"
        );

        assert!(server.shutdown().unwrap());
    }

    fn send_raw_nerve(sock: &Path, frame: &JsonValue) -> JsonValue {
        let mut stream = UnixStream::connect(sock).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let line = format!("{}\n", frame.to_canonical_string());
        stream.write_all(line.as_bytes()).unwrap();
        let mut reader = BufReader::new(stream);
        let mut resp = String::new();
        reader.read_line(&mut resp).unwrap();
        parse_json(resp.trim()).unwrap()
    }

    /// A client-supplied `deadline_ms` shorter than `SERVICE_WORKER_LIMIT` must end
    /// `service.start` with `DEADLINE_EXCEEDED` (`wrote=none`, exit 8), kill and reap
    /// the silent worker, and remove its socket (`fos-zckc7.26` Item 2).
    #[test]
    fn fos_zckc7_26_silent_worker_honors_client_deadline_and_reaps_process() {
        let shared = Shared::new("silent-deadline");
        let pidfile = shared.root.0.join("silent-deadline.pid");
        let script = write_silent_worker_script(&shared.root.0, "silent_dl.py", &pidfile);
        let server = shared.serve();
        {
            let mut st = server.state().lock().unwrap();
            st.faults_mut().service_worker_bin = Some(script);
            st.faults_mut().service_worker_limit = Some(Duration::from_secs(5));
        }

        let secret = hosted_plane::session::new_secret().unwrap();
        let reg = JsonValue::obj(vec![
            ("request_id", JsonValue::str_val("reg-dl")),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val("alice")),
            ("session", JsonValue::str_val(&secret)),
            ("tool_participating", JsonValue::Bool(true)),
            ("method", JsonValue::str_val("session.register")),
        ]);
        let reg_reply = send_raw_nerve(server.nerve_socket(), &reg);
        assert_eq!(verdict(&reg_reply), "ok", "{reg_reply:?}");

        let req = JsonValue::obj(vec![
            ("request_id", JsonValue::str_val("req-dl")),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val("alice")),
            ("session", JsonValue::str_val(&secret)),
            ("tool_participating", JsonValue::Bool(true)),
            ("op_id", JsonValue::str_val("op-dl-start")),
            ("method", JsonValue::str_val("service.start")),
            ("args", text_args(&[("name", "dl-svc")])),
            ("deadline_ms", JsonValue::Int(400)),
        ]);
        let started = Instant::now();
        let reply = send_raw_nerve(server.nerve_socket(), &req);
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(3),
            "client deadline_ms=400 was ignored (waited {elapsed:?})"
        );
        assert_eq!(verdict(&reply), "DEADLINE_EXCEEDED", "{reply:?}");
        assert_eq!(hosted_plane::reply::exit_code(&reply), 8);
        let err = reply.get("error").unwrap();
        assert_eq!(err.get("wrote").and_then(JsonValue::as_str), Some("none"));
        assert_eq!(
            err.get("retryable").and_then(JsonValue::as_bool),
            Some(true)
        );
        if pidfile.exists() {
            let worker_pid: u32 = fs::read_to_string(&pidfile)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(
                !pid_alive(worker_pid),
                "silent worker pid {worker_pid} must be killed and reaped on client deadline"
            );
        }
        let leftover_socks: Vec<_> = fs::read_dir(&shared.profile)
            .unwrap()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with('s') && n.ends_with(".sock")
            })
            .collect();
        assert!(
            leftover_socks.is_empty(),
            "stale worker sockets left behind: {leftover_socks:?}"
        );

        // Ending early must leave no service or Witness intent behind, and the
        // next real start gets a fresh region id without reusing the aborted one.
        let mut client = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let listed = client
            .call(
                "bob",
                true,
                "op-after-dl-list",
                "service.list",
                text_args(&[]),
            )
            .unwrap();
        assert_eq!(verdict(&listed), "ok", "{listed:?}");
        assert_eq!(
            listed
                .get("data")
                .and_then(|d| d.get("services"))
                .and_then(JsonValue::as_array)
                .map(<[_]>::len),
            Some(0),
            "timed-out service.start must leave no service registered: {listed:?}"
        );
        {
            let mut st = server.state().lock().unwrap();
            st.faults_mut().service_worker_bin = Some(PathBuf::from(hosted_plane_bin()));
            st.faults_mut().service_worker_limit = Some(Duration::from_secs(10));
        }
        let ok = client
            .call(
                "bob",
                true,
                "op-after-dl-start",
                "service.start",
                text_args(&[("name", "real-after-dl")]),
            )
            .unwrap();
        assert_eq!(verdict(&ok), "ok", "{ok:?}");
        assert!(
            ok.get("data")
                .and_then(|d| d.get("region_id"))
                .and_then(JsonValue::as_u64)
                .is_some_and(|r| r >= 11),
            "subsequent service.start must get a fresh region id after reserved abort: {ok:?}"
        );
        let stopped = client
            .call(
                "bob",
                true,
                "op-after-dl-stop",
                "service.stop",
                text_args(&[("name", "real-after-dl")]),
            )
            .unwrap();
        assert_eq!(verdict(&stopped), "ok", "{stopped:?}");

        assert!(server.shutdown().unwrap());
    }
}

mod fos_vcejd_tests {
    use super::*;
    use hosted_plane::session::new_secret;
    use std::sync::{Arc, Mutex};

    fn introduce(server: &HostedServer, principal: &str, secret: &str) {
        let frame = JsonValue::obj(vec![
            ("request_id", JsonValue::str_val("introduce")),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val(principal)),
            ("tool_participating", JsonValue::Bool(true)),
            ("session", JsonValue::str_val(secret)),
            ("method", JsonValue::str_val("session.register")),
        ]);
        let mut nerve = BufReader::new(UnixStream::connect(server.nerve_socket()).unwrap());
        writeln!(nerve.get_mut(), "{}", frame.to_canonical_string()).unwrap();
        let mut reply = String::new();
        nerve.read_line(&mut reply).unwrap();
        assert_eq!(verdict(&parse_json(reply.trim_end()).unwrap()), "ok");
    }

    /// Point 1: wrong ID on a mutating `tools/call` over `hosted-plane mcp-stdio`
    /// sends one JSON-RPC error with the harness's ID naming the operation and
    /// `fos_op_reconcile`, never forwards the forged reply, and exits non-zero.
    #[test]
    fn fos_vcejd_wrong_id_on_mutator_tells_harness_op_and_reconcile() {
        let shared = Shared::new("vcejd-red-1");
        let server = shared.serve();
        let secret = new_secret().unwrap();
        introduce(&server, "ann", &secret);

        let digest = fos_kernel_crypto::sha256::sha256(
            b"fos-operation-v1\nann\nlease.acquire\nred-wrong-id",
        );
        let digits: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let op = format!("nervec-fos-op-{}", &digits[..32]);

        server
            .state()
            .lock()
            .unwrap()
            .faults_mut()
            .mismatch_next_mcp_req_id = Some("forged-mutator-id".into());

        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"t","version":"1"},"capabilities":{}}}"#;
        let ready = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let call = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"fos_catalogue_invoke","arguments":{"name":"fos_lease_acquire","arguments":{"path":"a","idempotency_key":"red-wrong-id"}}}}"#;
        let wire = format!("{init}\n{ready}\n{call}\n");

        let mut child = Command::new(hosted_plane_bin())
            .args(["mcp-stdio", "--profile"])
            .arg(&shared.profile)
            .env("FOS_MCP_PRINCIPAL", "ann")
            .env("FOS_MCP_SESSION", &secret)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(wire.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            !out.status.success(),
            "bridge must exit non-zero on wrong ID"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let replies: Vec<JsonValue> = stdout
            .lines()
            .map(|l| parse_json(l).expect("valid JSON-RPC line"))
            .collect();
        assert!(server.shutdown().unwrap());
        assert_eq!(
            replies.len(),
            2,
            "harness got no error line for mutator with wrong ID (stdout={stdout:?})"
        );
        assert_eq!(replies[1].get("id"), Some(&JsonValue::Int(9)));
        let msg = replies[1]
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        assert!(
            msg.contains(&op) && msg.contains("fos_op_reconcile"),
            "error must name operation `{op}` and `fos_op_reconcile`: {msg:?}"
        );
        assert!(!stdout.contains("forged-mutator-id"));
    }

    /// Point 3: `notifications/cancelled` while a mutating call waits in pre-turn
    /// work takes it out of the queue so Witness has zero records and the harness
    /// receives no response for the cancelled ID (only the follow-up ping reply).
    #[test]
    fn fos_vcejd_cancel_while_waiting_removes_call_without_running() {
        let shared = Shared::new("vcejd-red-3");
        let store = Arc::new(Mutex::new(()));
        let server = shared.serve();
        server.state().lock().unwrap().faults_mut().hold_files = Some(Arc::clone(&store));
        let secret = new_secret().unwrap();
        introduce(&server, "ann", &secret);

        let mut gateway = Command::new(hosted_plane_bin())
            .args(["mcp-stdio", "--profile"])
            .arg(&shared.profile)
            .env("FOS_MCP_PRINCIPAL", "ann")
            .env("FOS_MCP_SESSION", &secret)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut harness = gateway.stdin.take().unwrap();
        let mut replies = BufReader::new(gateway.stdout.take().unwrap());

        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"t","version":"1"},"capabilities":{}}}"#;
        let ready = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        writeln!(harness, "{init}").unwrap();
        let mut line = String::new();
        replies.read_line(&mut line).unwrap();
        assert!(parse_json(line.trim_end()).unwrap().get("result").is_some());
        writeln!(harness, "{ready}").unwrap();

        let still = store.lock().unwrap();
        let fork = r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"fos_workspace_fork","arguments":{"branch":"cancelled-b"},"_meta":{"fos/op_id":"op-cancel-fork"}}}"#;
        writeln!(harness, "{fork}").unwrap();
        harness.flush().unwrap();

        let copies = || {
            std::fs::read_dir(shared.profile.join("forks"))
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(".copy-"))
                .count()
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while copies() == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "fork never entered copy"
            );
            std::thread::yield_now();
        }

        // Send notifications/cancelled while fork is still waiting before its durable turn.
        let cancel = r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":10,"reason":"user cancelled"}}"#;
        let ping = r#"{"jsonrpc":"2.0","id":11,"method":"ping"}"#;
        writeln!(harness, "{cancel}").unwrap();
        writeln!(harness, "{ping}").unwrap();
        harness.flush().unwrap();

        // Release store so the server could proceed if it failed to cancel.
        drop(still);

        line.clear();
        replies.read_line(&mut line).unwrap();
        let first_reply = parse_json(line.trim_end()).unwrap();
        drop(harness);
        let _ = gateway.wait().unwrap();
        let records = shared.records();
        let committed = records
            .iter()
            .filter(|r| r.op_id == "op-cancel-fork")
            .count();
        assert!(server.shutdown().unwrap());
        assert_eq!(
            committed, 0,
            "cancelled fork was still carried out in Witness (records={committed}, first_reply={first_reply:?})"
        );
        assert_eq!(
            first_reply.get("id"),
            Some(&JsonValue::Int(11)),
            "expected ping reply (no reply for cancelled id 10), got: {first_reply:?}"
        );
    }
}

#[test]
fn fos_59528_socket_path_limit_exact_fit_and_one_byte_over() {
    use hosted_plane::confinement::{
        AdmittedBroker, EgressBroker, ObservingPeer, WorkerTargets, probe_live_host_confinement,
    };
    use hosted_plane::witness::{
        PROFILE_LONGEST_SOCKET_NAME, UNIX_SOCKET_PATH_MAX_BYTES, check_profile_socket_paths,
        short_test_dir,
    };
    use hosted_plane::workflow::workspace_init;
    use std::os::unix::ffi::OsStrExt;
    use std::process::Stdio;

    let base = CleanupDir(short_test_dir("bnd59528"));
    fs::create_dir_all(&base.0).expect("create base dir");
    let canon_base = fs::canonicalize(&base.0).expect("canonicalize base dir");
    let ws = canon_base.join("w");
    fs::create_dir_all(&ws).expect("create workspace dir");

    let prefix_len = canon_base.as_os_str().as_bytes().len() + 1;
    let suffix_len = 1 + PROFILE_LONGEST_SOCKET_NAME.len();
    assert!(
        UNIX_SOCKET_PATH_MAX_BYTES > prefix_len + suffix_len,
        "base dir {} too long for exact boundary test",
        canon_base.display()
    );
    let exact_leaf_len = UNIX_SOCKET_PATH_MAX_BYTES - prefix_len - suffix_len;
    let exact_profile = canon_base.join("e".repeat(exact_leaf_len));
    let exact_ws_profile = canon_base.join("s".repeat(exact_leaf_len));
    let over_profile = canon_base.join("o".repeat(exact_leaf_len + 1));

    assert_eq!(
        exact_profile
            .join(PROFILE_LONGEST_SOCKET_NAME)
            .as_os_str()
            .as_bytes()
            .len(),
        UNIX_SOCKET_PATH_MAX_BYTES
    );
    assert_eq!(
        over_profile
            .join(PROFILE_LONGEST_SOCKET_NAME)
            .as_os_str()
            .as_bytes()
            .len(),
        UNIX_SOCKET_PATH_MAX_BYTES + 1
    );

    let limit_s = UNIX_SOCKET_PATH_MAX_BYTES.to_string();
    let over_s = (UNIX_SOCKET_PATH_MAX_BYTES + 1).to_string();
    let bin = hosted_plane_bin();

    // A. One byte too long: every start and client refuses with typed usage error (exit 2)
    //    naming the path, length, limit, and remediation, without writing anything to the profile.
    let serve_err = HostedServer::serve_workspace(&over_profile, &ws, None)
        .err()
        .expect("serve_workspace must refuse profile 1 byte over sun_path");
    assert_eq!(serve_err.code, "SOCKET_PATH_TOO_LONG");
    assert!(serve_err.message.contains(PROFILE_LONGEST_SOCKET_NAME));
    assert!(serve_err.message.contains(&over_s));
    assert!(serve_err.message.contains(&limit_s));
    assert!(serve_err.message.contains("shorter"));
    assert!(
        !over_profile.exists(),
        "serve_workspace must not create over_profile before refusal"
    );

    let ws_serve_out = Command::new(&bin)
        .args(["workspace-serve", "--profile"])
        .arg(&over_profile)
        .arg("--workspace")
        .arg(&ws)
        .args(["--timeout-secs", "5"])
        .output()
        .expect("run hosted-plane workspace-serve");
    assert_eq!(
        ws_serve_out.status.code(),
        Some(2),
        "workspace-serve must exit 2 on oversized profile: stdout={} stderr={}",
        String::from_utf8_lossy(&ws_serve_out.stdout),
        String::from_utf8_lossy(&ws_serve_out.stderr)
    );
    let ws_env = parse_json(String::from_utf8_lossy(&ws_serve_out.stdout).trim())
        .expect("workspace-serve refusal must be JSON envelope");
    assert_eq!(ws_env.get("ok").and_then(JsonValue::as_bool), Some(false));
    let ws_err = ws_env.get("error").expect("error object");
    assert_eq!(
        ws_err.get("code").and_then(JsonValue::as_str),
        Some("SOCKET_PATH_TOO_LONG")
    );
    assert_eq!(
        ws_err.get("class").and_then(JsonValue::as_str),
        Some("usage")
    );
    let ws_msg = ws_err
        .get("message")
        .and_then(JsonValue::as_str)
        .expect("error message");
    assert!(ws_msg.contains(PROFILE_LONGEST_SOCKET_NAME), "{ws_msg}");
    assert!(ws_msg.contains(&over_s), "{ws_msg}");
    assert!(ws_msg.contains(&limit_s), "{ws_msg}");
    assert!(ws_msg.contains("shorter"), "{ws_msg}");
    let ws_ev = ws_err.get("evidence").expect("error evidence");
    assert_eq!(
        ws_ev.get("len_bytes").and_then(JsonValue::as_u64),
        Some((UNIX_SOCKET_PATH_MAX_BYTES + 1) as u64)
    );
    assert_eq!(
        ws_ev.get("limit_bytes").and_then(JsonValue::as_u64),
        Some(UNIX_SOCKET_PATH_MAX_BYTES as u64)
    );
    assert!(
        !over_profile.exists(),
        "workspace-serve binary must not write anything to profile before refusal"
    );

    let mcp_out = Command::new(&bin)
        .args(["mcp-stdio", "--profile"])
        .arg(&over_profile)
        .stdin(Stdio::null())
        .output()
        .expect("run hosted-plane mcp-stdio");
    let mcp_err = String::from_utf8_lossy(&mcp_out.stderr);
    assert_eq!(mcp_out.status.code(), Some(2), "mcp-stdio stderr={mcp_err}");
    assert!(mcp_err.contains("SOCKET_PATH_TOO_LONG"), "{mcp_err}");
    assert!(mcp_err.contains(PROFILE_LONGEST_SOCKET_NAME), "{mcp_err}");
    assert!(mcp_err.contains(&over_s), "{mcp_err}");
    assert!(mcp_err.contains(&limit_s), "{mcp_err}");
    assert!(mcp_err.contains("shorter"), "{mcp_err}");
    assert!(
        !over_profile.exists(),
        "mcp-stdio must not create over_profile before refusal"
    );

    let over_sock = over_profile.join(PROFILE_LONGEST_SOCKET_NAME);
    let sw_out = Command::new(&bin)
        .env("FOS_SERVICE_TOKEN", "tok-1")
        .args(["service-worker", "--name", "svc", "--sock"])
        .arg(&over_sock)
        .args(["--region", "1", "--gen", "1"])
        .output()
        .expect("run hosted-plane service-worker");
    let sw_err = String::from_utf8_lossy(&sw_out.stderr);
    assert_eq!(
        sw_out.status.code(),
        Some(2),
        "service-worker stderr={sw_err}"
    );
    assert!(sw_err.contains("SOCKET_PATH_TOO_LONG"), "{sw_err}");
    assert!(sw_err.contains(&over_s), "{sw_err}");
    assert!(sw_err.contains(&limit_s), "{sw_err}");
    assert!(sw_err.contains("shorter"), "{sw_err}");
    assert!(!over_profile.exists());

    let mut over_client = FosUnixClient::new(over_sock);
    let client_err = over_client
        .call(
            "operator",
            true,
            "op-59528-over",
            "workspace.situation",
            JsonValue::obj(vec![]),
        )
        .expect_err("FosUnixClient must refuse socket 1 byte over limit");
    assert!(
        matches!(
            client_err,
            PlaneError::SocketPathTooLong { len, limit, .. }
                if len == UNIX_SOCKET_PATH_MAX_BYTES + 1 && limit == UNIX_SOCKET_PATH_MAX_BYTES
        ),
        "expected SocketPathTooLong, got {client_err:?}"
    );

    // Even when an oversized profile directory already exists, HostedServer::start and
    // EgressBroker::start must refuse before creating any lock, witness, or `.s` directory.
    let over_jail = ProfileJail::open(&over_profile).expect("open pre-existing over_profile");
    let peer = ObservingPeer::start().expect("start observing peer");
    let probe = probe_live_host_confinement(true, WorkerTargets::Running(&[]), None);
    assert!(matches!(
        HostedServer::start(over_jail.clone()),
        Err(PlaneError::SocketPathTooLong { len, limit, .. })
            if len == UNIX_SOCKET_PATH_MAX_BYTES + 1 && limit == UNIX_SOCKET_PATH_MAX_BYTES
    ));
    assert!(matches!(
        EgressBroker::start(&over_jail, probe.clone(), peer.addr()),
        Err(PlaneError::SocketPathTooLong { len, limit, .. })
            if len == UNIX_SOCKET_PATH_MAX_BYTES + 1 && limit == UNIX_SOCKET_PATH_MAX_BYTES
    ));
    assert_eq!(
        fs::read_dir(&over_profile)
            .expect("read over_profile")
            .count(),
        0,
        "neither HostedServer::start nor EgressBroker::start may write files before refusal"
    );

    // B. Exact fit (longest profile socket == UNIX_SOCKET_PATH_MAX_BYTES): starts, binds,
    //    and serves live RPC over both nerve.sock and exact-limit broker.sock.
    check_profile_socket_paths(&exact_profile).expect("exact-fit profile must pass check");
    let exact_jail = ProfileJail::open(&exact_profile).expect("open exact jail");
    let server = HostedServer::start(exact_jail.clone()).expect("exact-fit HostedServer::start");
    let broker = EgressBroker::start(&exact_jail, probe, peer.addr())
        .expect("exact-fit EgressBroker::start");
    assert_eq!(
        broker.socket_path().as_os_str().as_bytes().len(),
        UNIX_SOCKET_PATH_MAX_BYTES
    );
    let _admitted = AdmittedBroker::admit(broker.socket_path())
        .expect("connect to exact-limit broker.sock must succeed");
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let reg = fos
        .call(
            "agent-bnd",
            true,
            "op-59528-exact",
            "session.register",
            JsonValue::obj(vec![("alias", JsonValue::str_val("bnd"))]),
        )
        .expect("live RPC on exact-fit nerve.sock must succeed");
    assert_eq!(reg.get("ok").and_then(JsonValue::as_bool), Some(true));
    drop(broker);
    assert!(server.shutdown().expect("shutdown exact-fit server"));

    // Exact-fit `hosted-plane workspace-serve` binary starts cleanly and exits 0.
    workspace_init(&exact_ws_profile, &ws, 1000, 100, 100).expect("init exact workspace profile");
    let exact_serve_out = Command::new(&bin)
        .args(["workspace-serve", "--profile"])
        .arg(&exact_ws_profile)
        .arg("--workspace")
        .arg(&ws)
        .args(["--max-requests", "0", "--timeout-secs", "5"])
        .output()
        .expect("run exact-fit workspace-serve");
    let exact_stdout = String::from_utf8_lossy(&exact_serve_out.stdout);
    let exact_stderr = String::from_utf8_lossy(&exact_serve_out.stderr);
    assert_eq!(
        exact_serve_out.status.code(),
        Some(0),
        "exact-fit workspace-serve must succeed: stdout={exact_stdout} stderr={exact_stderr}"
    );
    assert!(
        exact_stdout.contains("\"event\":\"workspace.serve.ready\""),
        "expected ready event on exact-fit workspace-serve: {exact_stdout}"
    );
}

/// `fos-s37n`: catches a `session.renew` implementation whose real
/// Witness-writing renewal path (`renewed: true`, `witness_seq` present, `expires_ms`
/// extended by `>= 1h`, plus `SESSION_RENEW_LIMITED`, `oper.sock` refusal, and restart
/// persistence) is broken on any of the three live surfaces: `nerve.sock`, `fos`
/// (`nervec fos`), and `mcp.sock` (`hosted-plane mcp-stdio`).
#[test]
fn fos_s37n_session_renew_writes_record_over_nerve_fos_and_mcp() {
    use depotd::blake3_hex;
    use hosted_plane::session::{LIFETIME_MS, RENEW_MIN_ADVANCE_MS};
    use hosted_plane::workflow::workspace_init;
    use std::process::Stdio;
    use std::time::{SystemTime, UNIX_EPOCH};

    let (plane_bin, repo_root) = bin_and_repo();
    let root = CleanupDir(temp_profile_dir("s37n-3surf"));
    let profile = root.0.join("prof");
    let ws = root.0.join("ws");
    let sess_dir = root.0.join("sessions");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&sess_dir).unwrap();
    workspace_init(&profile, &ws, 1000, 2, 1).unwrap();

    // Resolve or build the `nervec` CLI binary (exact same offline pattern as `fos_zckc7_2`).
    let nervec_bin = if let Ok(path) = std::env::var("FOS_NERVEC_BIN")
        && !path.is_empty()
    {
        PathBuf::from(path)
    } else {
        let target_dir = root.0.join("target");
        let status = Command::new("cargo")
            .args([
                "build",
                "-j",
                "1",
                "--locked",
                "--offline",
                "--manifest-path",
                repo_root
                    .join("crates/tools/nervec/Cargo.toml")
                    .to_str()
                    .expect("manifest utf8"),
                "--bin",
                "nervec",
                "--target-dir",
                target_dir.to_str().expect("target dir utf8"),
            ])
            .status()
            .expect("build nervec");
        assert!(status.success(), "cargo build nervec failed: {status}");
        target_dir.join("debug").join("nervec")
    };

    let mk_secret = |n: u8| format!("fos-session-{}", format!("{n:02x}").repeat(32));
    let digest_of = |sec: &str| blake3_hex(format!("fos-session-digest-v1\0{sec}").as_bytes());
    let now_wall = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let two_hours_ago = now_wall.saturating_sub(2 * RENEW_MIN_ADVANCE_MS);
    let old_end = two_hours_ago + LIFETIME_MS;

    let sec_sock = mk_secret(0xa1);
    let sec_fos = mk_secret(0xa2);
    let sec_mcp = mk_secret(0xa3);
    let sec_parent = mk_secret(0xa4);
    let sec_child = mk_secret(0xa5);

    {
        let jail = ProfileJail::open(&profile).unwrap();
        let mut witness = HostedWitness::open(&jail, "witness.log").unwrap();
        for (op_id, who, sid, sec, spawner) in [
            ("seed-sock", "ren-sock", "sess_100", &sec_sock, None),
            ("seed-fos", "ren-fos", "sess_101", &sec_fos, None),
            ("seed-mcp", "ren-mcp", "sess_102", &sec_mcp, None),
            ("seed-parent", "ren-parent", "sess_103", &sec_parent, None),
            (
                "seed-child",
                "ren-child",
                "sess_104",
                &sec_child,
                Some("sess_103"),
            ),
        ] {
            witness
                .append(
                    op_id,
                    who,
                    WitnessKind::SessionRegister,
                    JsonValue::obj(vec![
                        ("session_id", JsonValue::str_val(sid)),
                        ("alias", JsonValue::str_val(who)),
                        ("zone_id", JsonValue::str_val(format!("hosted_zone_{sid}"))),
                        ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                        ("secret_digest", JsonValue::str_val(digest_of(sec))),
                        (
                            "spawner",
                            spawner.map_or(JsonValue::Null, JsonValue::str_val),
                        ),
                        ("channel", JsonValue::str_val("agent")),
                        ("issued_at_ms", JsonValue::from(two_hours_ago)),
                        ("expires_ms", JsonValue::from(old_end)),
                        (
                            "peer",
                            JsonValue::obj(vec![
                                ("uid", JsonValue::Null),
                                ("processes", JsonValue::Null),
                            ]),
                        ),
                    ]),
                )
                .unwrap();
        }
    }

    let jail = ProfileJail::open(&profile).unwrap();
    let server = HostedServer::start_with_workspace(jail.clone(), ws.clone()).unwrap();
    let nerve_sock = server.nerve_socket().to_path_buf();
    let oper_sock = profile.join("oper.sock");

    let wire_u64 = |v: &JsonValue| -> Option<u64> { v.as_str()?.parse::<u64>().ok() };
    let send_raw = |sock: &Path, frame: &JsonValue| -> JsonValue {
        let mut stream = UnixStream::connect(sock).expect("connect socket");
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let line = format!("{}\n", frame.to_canonical_string());
        stream.write_all(line.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply).unwrap();
        parse_json(reply.trim()).expect("parse socket reply JSON")
    };
    let renew_frame = |who: &str, sec: &str, op_id: &str| {
        JsonValue::obj(vec![
            ("request_id", JsonValue::str_val(op_id)),
            ("op_id", JsonValue::str_val(op_id)),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val(who)),
            ("tool_participating", JsonValue::Bool(true)),
            ("session", JsonValue::str_val(sec)),
            ("method", JsonValue::str_val("session.renew")),
            ("args", JsonValue::obj(vec![])),
        ])
    };
    let renew_count_for = |sid: &str| -> usize {
        HostedWitness::verify_and_read_all(&jail, "witness.log")
            .unwrap()
            .into_iter()
            .filter(|r| {
                r.kind == WitnessKind::SessionEvent
                    && r.payload.get("event").and_then(JsonValue::as_str) == Some("session.renew")
                    && r.payload.get("session_id").and_then(JsonValue::as_str) == Some(sid)
            })
            .count()
    };
    let mcp_stdio_renew = |who: &str, sec: &str, op_id: &str| -> JsonValue {
        let mut child = Command::new(&plane_bin)
            .args(["mcp-stdio", "--profile"])
            .arg(&profile)
            .env("FOS_MCP_PRINCIPAL", who)
            .env("FOS_MCP_SESSION", sec)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hosted-plane mcp-stdio");
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let init = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::str_val("2.0")),
            ("id", JsonValue::Int(1)),
            ("method", JsonValue::str_val("initialize")),
            (
                "params",
                JsonValue::obj(vec![
                    ("protocolVersion", JsonValue::str_val("2024-11-05")),
                    ("capabilities", JsonValue::obj(vec![])),
                    (
                        "clientInfo",
                        JsonValue::obj(vec![
                            ("name", JsonValue::str_val("hst02")),
                            ("version", JsonValue::str_val("1")),
                        ]),
                    ),
                ]),
            ),
        ]);
        let notif = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::str_val("2.0")),
            ("method", JsonValue::str_val("notifications/initialized")),
        ]);
        let call = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::str_val("2.0")),
            ("id", JsonValue::Int(2)),
            ("method", JsonValue::str_val("tools/call")),
            (
                "params",
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val("fos_catalogue_invoke")),
                    (
                        "arguments",
                        JsonValue::obj(vec![
                            ("name", JsonValue::str_val("fos_session_renew")),
                            ("arguments", JsonValue::obj(vec![])),
                        ]),
                    ),
                    (
                        "_meta",
                        JsonValue::obj(vec![("fos/op_id", JsonValue::str_val(op_id))]),
                    ),
                ]),
            ),
        ]);
        writeln!(stdin, "{}", init.to_canonical_string()).unwrap();
        stdin.flush().unwrap();
        let mut line1 = String::new();
        stdout.read_line(&mut line1).unwrap();
        let init_rep = parse_json(line1.trim()).expect("mcp initialize reply");
        assert!(
            init_rep.get("result").is_some(),
            "mcp init failed: {init_rep:?}"
        );

        writeln!(stdin, "{}", notif.to_canonical_string()).unwrap();
        writeln!(stdin, "{}", call.to_canonical_string()).unwrap();
        stdin.flush().unwrap();
        let mut line2 = String::new();
        stdout.read_line(&mut line2).unwrap();
        drop(stdin);
        let _ = child.wait();
        let call_rep = parse_json(line2.trim()).expect("mcp tools/call reply");
        let res = call_rep.get("result").expect("mcp result");
        assert_eq!(
            res.get("isError").and_then(JsonValue::as_bool),
            Some(false),
            "{call_rep:?}"
        );
        res.get("structuredContent")
            .expect("structuredContent")
            .clone()
    };

    // Surface 1: `nerve.sock` writes a real `session.renew` record, then throttles repeat.
    let sock_rep = send_raw(
        &nerve_sock,
        &renew_frame("ren-sock", &sec_sock, "s37n-sock-1"),
    );
    assert_eq!(
        sock_rep.get("ok"),
        Some(&JsonValue::Bool(true)),
        "{sock_rep:?}"
    );
    let sock_data = sock_rep.get("data").unwrap();
    assert_eq!(
        sock_data.get("session_id").and_then(JsonValue::as_str),
        Some("sess_100")
    );
    assert_eq!(sock_data.get("renewed"), Some(&JsonValue::Bool(true)));
    assert!(sock_data.get("witness_seq").and_then(wire_u64).is_some());
    let sock_new_end = sock_data.get("expires_ms").and_then(wire_u64).unwrap();
    assert!(sock_new_end >= old_end + RENEW_MIN_ADVANCE_MS);
    assert_eq!(renew_count_for("sess_100"), 1);

    let sock_noop = send_raw(
        &nerve_sock,
        &renew_frame("ren-sock", &sec_sock, "s37n-sock-2"),
    );
    assert_eq!(
        sock_noop.get("ok"),
        Some(&JsonValue::Bool(true)),
        "{sock_noop:?}"
    );
    assert_eq!(
        sock_noop.get("data").and_then(|d| d.get("renewed")),
        Some(&JsonValue::Bool(false))
    );
    assert!(
        sock_noop
            .get("data")
            .and_then(|d| d.get("witness_seq"))
            .is_none()
    );
    assert_eq!(renew_count_for("sess_100"), 1);

    // Surface 2: `fos` (`nervec fos`) writes a real `session.renew` record over `nerve.sock`.
    let encode_session_component = |text: &str| -> String {
        let mut out = String::new();
        for (at, b) in text.bytes().enumerate() {
            match b {
                b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => out.push(b.into()),
                b'.' if at > 0 => out.push('.'),
                _ => out.push_str(&format!("%{b:02x}")),
            }
        }
        out
    };
    let canon_sock = fs::canonicalize(&nerve_sock).unwrap();
    let fos_secret_dir = sess_dir.join(encode_session_component(&canon_sock.to_string_lossy()));
    fs::create_dir_all(&fos_secret_dir).unwrap();
    let fos_secret_file = fos_secret_dir.join(encode_session_component("ren-fos"));
    fs::write(&fos_secret_file, format!("{sec_fos}\n")).unwrap();
    for (path, mode) in [
        (&sess_dir, 0o700),
        (&fos_secret_dir, 0o700),
        (&fos_secret_file, 0o600),
    ] {
        fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    }
    let fos_out = Command::new(&nervec_bin)
        .env("FOS_SESSION_DIR", &sess_dir)
        .args(["fos", "--nerve"])
        .arg(repo_root.join("nerve/plane.nerve"))
        .args([
            "session",
            "renew",
            "--principal",
            "ren-fos",
            "--plane-socket",
        ])
        .arg(&nerve_sock)
        .args(["--format", "json"])
        .output()
        .expect("run nervec fos session renew");
    let fos_stdout = String::from_utf8_lossy(&fos_out.stdout);
    let fos_stderr = String::from_utf8_lossy(&fos_out.stderr);
    assert_eq!(
        fos_out.status.code(),
        Some(0),
        "nervec fos session renew failed: stdout={fos_stdout} stderr={fos_stderr}"
    );
    let fos_rep = parse_json(fos_stdout.trim()).expect("parse fos JSON");
    assert_eq!(
        fos_rep.get("ok"),
        Some(&JsonValue::Bool(true)),
        "{fos_rep:?}"
    );
    let fos_data = fos_rep.get("data").unwrap();
    assert_eq!(
        fos_data.get("session_id").and_then(JsonValue::as_str),
        Some("sess_101")
    );
    assert_eq!(fos_data.get("renewed"), Some(&JsonValue::Bool(true)));
    assert!(fos_data.get("witness_seq").and_then(wire_u64).is_some());
    assert!(
        fos_data.get("expires_ms").and_then(wire_u64).unwrap() >= old_end + RENEW_MIN_ADVANCE_MS
    );
    assert_eq!(renew_count_for("sess_101"), 1);

    // Surface 3: `mcp.sock` (`hosted-plane mcp-stdio`) writes a real `session.renew` record.
    let mcp_rep = mcp_stdio_renew("ren-mcp", &sec_mcp, "s37n-mcp-1");
    assert_eq!(
        mcp_rep.get("ok"),
        Some(&JsonValue::Bool(true)),
        "{mcp_rep:?}"
    );
    let mcp_data = mcp_rep.get("data").unwrap();
    assert_eq!(
        mcp_data.get("session_id").and_then(JsonValue::as_str),
        Some("sess_102")
    );
    assert_eq!(mcp_data.get("renewed"), Some(&JsonValue::Bool(true)));
    assert!(mcp_data.get("witness_seq").and_then(wire_u64).is_some());
    assert!(
        mcp_data.get("expires_ms").and_then(wire_u64).unwrap() >= old_end + RENEW_MIN_ADVANCE_MS
    );
    assert_eq!(renew_count_for("sess_102"), 1);

    // Ancestor clamping (`SESSION_RENEW_LIMITED`) then parent -> child write over `mcp.sock`.
    let child_clamped = send_raw(
        &nerve_sock,
        &renew_frame("ren-child", &sec_child, "s37n-child-clamped"),
    );
    assert_eq!(
        child_clamped.get("ok"),
        Some(&JsonValue::Bool(true)),
        "{child_clamped:?}"
    );
    assert_eq!(
        child_clamped.get("data").and_then(|d| d.get("renewed")),
        Some(&JsonValue::Bool(false))
    );
    assert!(
        child_clamped
            .get("warnings")
            .and_then(JsonValue::as_array)
            .is_some_and(|ws| ws.iter().any(
                |w| w.get("code").and_then(JsonValue::as_str) == Some("SESSION_RENEW_LIMITED")
            )),
        "{child_clamped:?}"
    );
    assert_eq!(renew_count_for("sess_104"), 0);

    let parent_rep = send_raw(
        &nerve_sock,
        &renew_frame("ren-parent", &sec_parent, "s37n-parent-1"),
    );
    assert_eq!(
        parent_rep.get("data").and_then(|d| d.get("renewed")),
        Some(&JsonValue::Bool(true))
    );
    let parent_new_end = parent_rep
        .get("data")
        .and_then(|d| d.get("expires_ms"))
        .and_then(wire_u64)
        .unwrap();
    let child_mcp = mcp_stdio_renew("ren-child", &sec_child, "s37n-child-mcp");
    assert_eq!(
        child_mcp.get("data").and_then(|d| d.get("renewed")),
        Some(&JsonValue::Bool(true))
    );
    assert_eq!(
        child_mcp
            .get("data")
            .and_then(|d| d.get("expires_ms"))
            .and_then(wire_u64),
        Some(parent_new_end)
    );
    assert_eq!(renew_count_for("sess_104"), 1);

    // `oper.sock` refuses `session.renew` with `WRONG_CHANNEL`.
    let oper_rep = send_raw(
        &oper_sock,
        &renew_frame("ren-sock", &sec_sock, "s37n-oper-1"),
    );
    assert_eq!(
        oper_rep
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("WRONG_CHANNEL"),
        "{oper_rep:?}"
    );

    // Restart preserves the renewed expiry.
    assert!(server.shutdown().unwrap());
    let restarted = HostedServer::start_with_workspace(jail, ws).unwrap();
    let after_restart = send_raw(
        restarted.nerve_socket(),
        &renew_frame("ren-sock", &sec_sock, "s37n-sock-after-restart"),
    );
    assert_eq!(
        after_restart.get("data").and_then(|d| d.get("renewed")),
        Some(&JsonValue::Bool(false))
    );
    assert_eq!(
        after_restart
            .get("data")
            .and_then(|d| d.get("expires_ms"))
            .and_then(wire_u64),
        Some(sock_new_end)
    );
    assert!(restarted.shutdown().unwrap());
}
