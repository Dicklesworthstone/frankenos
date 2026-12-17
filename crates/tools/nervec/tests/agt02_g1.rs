//! AGT.02 G1 (`fos-j48qh` / `fos-g4bbx`) state-machine, durable restart,
//! compaction, approval-race, replay-visibility, and dual-validator defect tests.
#![forbid(unsafe_code)]

use nervec::codegen::{generate_bundle, write_bundle};
use nervec::contract_kit::{validate_agent_envelope, validate_agent_envelope_strict};
use nervec::fos_cli::{OutputFormat, verify_cli_stream_with_options};
use nervec::hosted::{
    LabTransport, SAMPLE_PRINCIPAL, SampleServerConfig, sign_session_mac,
    start_lease_sample_configured,
};
use nervec::json::{JsonValue, parse_json};
use nervec::parser::parse_and_validate;
use nervec::validator::validate_binding_trace_json;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LEASE_NERVE: &str = include_str!("../../../../nerve/lease.nerve");

fn jstr(s: &str) -> JsonValue {
    JsonValue::Str(s.to_string())
}

fn jobj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = PathBuf::from("/tmp").join(format!("nervec-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn send_raw_unix(sock: &Path, req: &JsonValue) -> Result<JsonValue, String> {
    let mut stream = UnixStream::connect(sock).map_err(|e| format!("connect: {e}"))?;
    let timeout = Some(Duration::from_secs(5));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    let line = format!("{}\n", req.to_canonical_string());
    stream
        .write_all(line.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    let n = reader
        .read_line(&mut reply)
        .map_err(|e| format!("read: {e}"))?;
    if n == 0 || !reply.ends_with('\n') {
        return Err("lost reply (EOF)".into());
    }
    parse_json(reply.trim()).map_err(|e| format!("parse: {e}"))
}

fn read_counter(path: &Path) -> JsonValue {
    let raw = fs::read_to_string(path).expect("read counter file");
    parse_json(raw.trim()).expect("parse counter json")
}

#[test]
fn fos_j48qh_d2_precedence_batches_deadlines_and_compaction() {
    let mut lab = LabTransport::with_approvals();

    // 1. Pure read deadline -> exit 8, wrote=none, retryable=true, 0 dispatches.
    let read_deadline = lab
        .call(&jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("list")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("grants", JsonValue::Array(vec![])),
            ("simulate_deadline", JsonValue::Bool(true)),
            ("args", jobj(vec![])),
        ]))
        .expect("read deadline");
    assert_eq!(read_deadline.get("exit_code"), Some(&JsonValue::Int(8)));
    assert_eq!(
        read_deadline
            .get("error")
            .and_then(|e| e.get("class"))
            .and_then(JsonValue::as_str),
        Some("deadline")
    );
    assert_eq!(
        read_deadline
            .get("error")
            .and_then(|e| e.get("wrote"))
            .and_then(JsonValue::as_str),
        Some("none")
    );
    assert_eq!(
        read_deadline
            .get("error")
            .and_then(|e| e.get("retryable"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(lab.effect_dispatches(), 0);
    validate_agent_envelope(&read_deadline, &[]).expect("valid exit 8 envelope");

    // 2. Pre-admission cancellation on write -> exit 8, wrote=none, 0 dispatches.
    let pre_cancel = lab
        .call(&jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("acquire")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            ("cancel_before_dispatch", JsonValue::Bool(true)),
            (
                "args",
                jobj(vec![
                    ("dir", jstr("workspace")),
                    ("rel_path", jstr("src/pre")),
                    ("reason", jstr("pre-cancel")),
                    ("idempotency_key", jstr("k-pre")),
                ]),
            ),
        ]))
        .expect("pre-cancel");
    assert_eq!(pre_cancel.get("exit_code"), Some(&JsonValue::Int(8)));
    assert_eq!(lab.effect_dispatches(), 0);

    // 3. Cancellation AFTER possible dispatch -> exit 11 (unknown beats cancellation/deadline!).
    let post_cancel = lab
        .call(&jobj(vec![
            ("surface", jstr("mcp")),
            ("method", jstr("acquire")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            ("cancel_after_dispatch", JsonValue::Bool(true)),
            (
                "args",
                jobj(vec![
                    ("dir", jstr("workspace")),
                    ("rel_path", jstr("src/post")),
                    ("ttl", jstr("2s")),
                    ("key_ttl", jstr("5s")),
                    ("reason", jstr("SECRET_POST_CANARY")),
                    ("idempotency_key", jstr("k-post")),
                ]),
            ),
        ]))
        .expect("post-cancel");
    assert_eq!(post_cancel.get("exit_code"), Some(&JsonValue::Int(11)));
    assert_eq!(
        post_cancel
            .get("error")
            .and_then(|e| e.get("wrote"))
            .and_then(JsonValue::as_str),
        Some("unknown")
    );
    assert_eq!(
        post_cancel
            .get("error")
            .and_then(|e| e.get("retryable"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(lab.effect_dispatches(), 1);
    validate_agent_envelope(&post_cancel, &["SECRET_POST_CANARY"]).expect("valid exit 11");

    // 4. Narrowed authority replay via status MUST withhold holder, path, and reason (0 leak!).
    let narrow_status = lab
        .call(&jobj(vec![
            ("surface", jstr("cli")),
            ("method", jstr("status")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("operation", jstr("acquire")),
                    ("idempotency_key", jstr("k-post")),
                    ("withhold_holder", JsonValue::Bool(true)),
                    ("clearance", JsonValue::Bool(false)),
                ]),
            ),
        ]))
        .expect("narrow status");
    assert_eq!(narrow_status.get("exit_code"), Some(&JsonValue::Int(0)));
    assert_eq!(
        narrow_status
            .get("meta")
            .and_then(|m| m.get("replayed"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert!(
        !narrow_status
            .to_canonical_string()
            .contains("SECRET_POST_CANARY")
    );
    assert!(!narrow_status.to_canonical_string().contains("src/post"));
    for field in ["holder", "path", "reason"] {
        assert_eq!(
            narrow_status
                .get("data")
                .and_then(|d| d.get(field))
                .and_then(|v| v.get("state"))
                .and_then(JsonValue::as_str),
            Some("Withheld"),
            "narrow replay must withhold `{field}`"
        );
    }
    assert_eq!(lab.effect_dispatches(), 1);

    // 5. Mixed batch: one acquire succeeds + one overlaps -> exit 10 (partial, wrote=partial, retryable=false).
    let mixed_batch = lab
        .call(&jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("batch")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![(
                    "operations",
                    JsonValue::Array(vec![
                        jobj(vec![
                            ("method", jstr("acquire")),
                            (
                                "args",
                                jobj(vec![
                                    ("dir", jstr("workspace")),
                                    ("rel_path", jstr("src/batch-ok")),
                                    ("ttl", jstr("2s")),
                                    ("key_ttl", jstr("5s")),
                                    ("reason", jstr("batch-item-1")),
                                    ("idempotency_key", jstr("k-batch-1")),
                                ]),
                            ),
                        ]),
                        jobj(vec![
                            ("method", jstr("acquire")),
                            (
                                "args",
                                jobj(vec![
                                    ("dir", jstr("workspace")),
                                    ("rel_path", jstr("src/post")),
                                    ("reason", jstr("batch-overlap")),
                                    ("idempotency_key", jstr("k-batch-2")),
                                ]),
                            ),
                        ]),
                    ]),
                )]),
            ),
        ]))
        .expect("mixed batch");
    assert_eq!(mixed_batch.get("exit_code"), Some(&JsonValue::Int(10)));
    assert_eq!(
        mixed_batch
            .get("error")
            .and_then(|e| e.get("class"))
            .and_then(JsonValue::as_str),
        Some("partial")
    );
    assert_eq!(
        mixed_batch
            .get("error")
            .and_then(|e| e.get("wrote"))
            .and_then(JsonValue::as_str),
        Some("partial")
    );
    assert_eq!(
        mixed_batch
            .get("error")
            .and_then(|e| e.get("retryable"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(lab.effect_dispatches(), 2);
    validate_agent_envelope(&mixed_batch, &[]).expect("valid exit 10 partial batch");

    // 6. Batch containing an unknown-outcome item escalates to exit 11!
    let unknown_batch = lab
        .call(&jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("batch")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![(
                    "operations",
                    JsonValue::Array(vec![jobj(vec![
                        ("method", jstr("acquire")),
                        ("cancel_after_dispatch", JsonValue::Bool(true)),
                        (
                            "args",
                            jobj(vec![
                                ("dir", jstr("workspace")),
                                ("rel_path", jstr("src/batch-unk")),
                                ("ttl", jstr("2s")),
                                ("reason", jstr("unk")),
                                ("idempotency_key", jstr("k-batch-unk")),
                            ]),
                        ),
                    ])]),
                )]),
            ),
        ]))
        .expect("unknown batch");
    assert_eq!(unknown_batch.get("exit_code"), Some(&JsonValue::Int(11)));
    assert_eq!(lab.effect_dispatches(), 3);

    // 7. Compaction retains unresolved SyncPending expiry fences while pruning Ready expired keys!
    lab.advance_to_ms(2_500).expect("advance past 2s lease TTL");
    // Complete sync ONLY on lease-0002 (src/batch-ok); leave lease-0001 (src/post) in SyncPending!
    let sync_ok = lab
        .call(&jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("complete_sync")),
            ("principal", jstr("mount-daemon")),
            ("grants", JsonValue::Array(vec![])),
            (
                "args",
                jobj(vec![
                    ("lease", jstr("lease-0002")),
                    ("failed", JsonValue::Bool(false)),
                ]),
            ),
        ]))
        .expect("complete sync lease-0002");
    assert_eq!(sync_ok.get("exit_code"), Some(&JsonValue::Int(0)));

    lab.advance_to_ms(6_000).expect("advance past 5s key_ttl");
    let (compacted, retained_keys, _, retained_fences) = lab.compact().expect("compact store");
    assert_eq!(
        compacted, 1,
        "only terminal Ready key k-batch-1 should compact"
    );
    assert_eq!(
        retained_keys, 2,
        "unresolved SyncPending keys must survive compaction"
    );
    assert_eq!(
        retained_fences, 2,
        "unresolved SyncPending fences must survive compaction"
    );

    // Compacted terminal key returns 7 (DISPOSITION_UNAVAILABLE); pinned SyncPending key STILL recovers!
    let gone = lab
        .call(&jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("status")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("operation", jstr("acquire")),
                    ("idempotency_key", jstr("k-batch-1")),
                ]),
            ),
        ]))
        .expect("compacted status");
    assert_eq!(gone.get("exit_code"), Some(&JsonValue::Int(7)));

    let pinned = lab
        .call(&jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("status")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("operation", jstr("acquire")),
                    ("idempotency_key", jstr("k-post")),
                ]),
            ),
        ]))
        .expect("pinned status");
    assert_eq!(pinned.get("exit_code"), Some(&JsonValue::Int(0)));
    assert_eq!(
        pinned
            .get("meta")
            .and_then(|m| m.get("live_binding"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );

    // Durable save + reload preserves pinned fences & keys, and tampered store fails closed.
    let dir = unique_dir("lab-store");
    let store_path = dir.join("lab_state.json");
    lab.save_store(&store_path).expect("save durable lab store");
    let mut reloaded = LabTransport::load_from_store(&store_path).expect("reload lab store");
    let after_reload = reloaded
        .call(&jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("status")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("operation", jstr("acquire")),
                    ("idempotency_key", jstr("k-post")),
                ]),
            ),
        ]))
        .expect("reloaded status");
    assert_eq!(after_reload.get("exit_code"), Some(&JsonValue::Int(0)));
    assert_eq!(after_reload.get("data"), pinned.get("data"));

    let bad_path = dir.join("tampered.json");
    let raw = fs::read_to_string(&store_path).expect("read store");
    fs::write(&bad_path, raw.replace("lease-0001", "lease-9999")).expect("write tampered");
    assert!(
        LabTransport::load_from_store(&bad_path).is_err(),
        "corrupted store checksum MUST fail closed"
    );
}

#[test]
fn fos_g4bbx_hosted_challenge_approve_race_lose_reply_restart_and_auth() {
    let dir = unique_dir("hosted-race");
    let store_path = dir.join("store.json");
    let counter_path = dir.join("counter.json");
    let sock1 = dir.join("srv1.sock");
    let secret = "test-session-secret-g1";
    let session_a = "ses-alpha";
    let session_b = "ses-beta";
    let epoch = 1u64;
    let mac_a = sign_session_mac(secret, SAMPLE_PRINCIPAL, session_a, epoch);
    let mac_b = sign_session_mac(secret, SAMPLE_PRINCIPAL, session_b, epoch);
    let mac_rev = sign_session_mac(secret, "warden/Reviewer", session_a, epoch);

    let cfg1 = SampleServerConfig {
        cli_only: false,
        store_path: Some(store_path.clone()),
        counter_path: Some(counter_path.clone()),
        require_r2_approval: true,
        require_session_auth: true,
        session: Some(session_a.into()),
        extra_sessions: vec![session_b.into()],
        epoch: Some(epoch),
        session_secret: Some(secret.into()),
        clock_ms: Some(1_000),
        concurrent: true,
    };
    let (guard1, _) = start_lease_sample_configured(&sock1, cfg1).expect("start srv1");

    // Reject unauthenticated / wrong-MAC / wrong-mode / unbacked Native requests!
    let bad_mac = send_raw_unix(
        &sock1,
        &jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("list")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("session", jstr(session_a)),
            ("epoch", jstr("1")),
            ("session_mac", jstr("forged-mac")),
            ("grants", JsonValue::Array(vec![])),
            ("args", jobj(vec![])),
        ]),
    )
    .expect("bad mac");
    assert_eq!(bad_mac.get("exit_code"), Some(&JsonValue::Int(5)));

    let unbacked_native = send_raw_unix(
        &sock1,
        &jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("list")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("session", jstr(session_a)),
            ("epoch", jstr("1")),
            ("session_mac", jstr(&mac_a)),
            ("mode", jstr("Native")),
            ("grants", JsonValue::Array(vec![])),
            ("args", jobj(vec![])),
        ]),
    )
    .expect("native mode rejected");
    assert_eq!(unbacked_native.get("exit_code"), Some(&JsonValue::Int(15)));

    // 1. Acquire a live lease in session_a (effect_dispatches = 1).
    let acq = send_raw_unix(
        &sock1,
        &jobj(vec![
            ("surface", jstr("ipc")),
            ("wire_protocol", jstr("nerve-ipc-v1")),
            ("method", jstr("acquire")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("session", jstr(session_a)),
            ("epoch", jstr("1")),
            ("session_mac", jstr(&mac_a)),
            ("mode", jstr("Hosted")),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("dir", jstr("workspace")),
                    ("rel_path", jstr("src/critical")),
                    ("ttl", jstr("30m")),
                    ("reason", jstr("RACE_PRIVATE_REASON")),
                    ("idempotency_key", jstr("k-acq-1")),
                ]),
            ),
        ]),
    )
    .expect("acquire");
    assert_eq!(acq.get("exit_code"), Some(&JsonValue::Int(0)));
    let lease_id = acq
        .get("data")
        .and_then(|d| d.get("id"))
        .and_then(JsonValue::as_str)
        .expect("lease id")
        .to_string();
    let token = acq
        .get("data")
        .and_then(|d| d.get("token"))
        .and_then(JsonValue::as_str)
        .expect("token")
        .to_string();
    assert_eq!(
        read_counter(&counter_path).get("effect_dispatches"),
        Some(&JsonValue::Int(1))
    );

    // Key saved in session_a is NOT visible from session_b!
    let cross_sess = send_raw_unix(
        &sock1,
        &jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("status")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("session", jstr(session_b)),
            ("epoch", jstr("1")),
            ("session_mac", jstr(&mac_b)),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("operation", jstr("acquire")),
                    ("idempotency_key", jstr("k-acq-1")),
                ]),
            ),
        ]),
    )
    .expect("cross session");
    assert_eq!(cross_sess.get("exit_code"), Some(&JsonValue::Int(7)));

    // 2. Live R2 revoke without approval -> real exit 91 challenge!
    let challenge = send_raw_unix(
        &sock1,
        &jobj(vec![
            ("surface", jstr("mcp")),
            ("wire_protocol", jstr("mcp-jsonrpc-2.0")),
            ("method", jstr("revoke")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("session", jstr(session_a)),
            ("epoch", jstr("1")),
            ("session_mac", jstr(&mac_a)),
            ("grants", JsonValue::Array(vec![jstr("lease(revoke)")])),
            (
                "args",
                jobj(vec![
                    ("lease", jstr(&lease_id)),
                    ("expected_token", jstr(&token)),
                    ("reason", jstr("fence-race")),
                    ("idempotency_key", jstr("k-rev-a")),
                ]),
            ),
        ]),
    )
    .expect("challenge");
    assert_eq!(challenge.get("exit_code"), Some(&JsonValue::Int(91)));
    validate_agent_envelope(&challenge, &[]).expect("valid exit 91 envelope");
    let cid = challenge
        .get("meta")
        .and_then(|m| m.get("challenge_id"))
        .and_then(JsonValue::as_str)
        .expect("challenge_id")
        .to_string();
    assert_eq!(
        read_counter(&counter_path).get("effect_dispatches"),
        Some(&JsonValue::Int(1)),
        "challenge must not dispatch effect"
    );

    // Self-approval MUST fail with exit 5!
    let self_app = send_raw_unix(
        &sock1,
        &jobj(vec![
            ("surface", jstr("cli")),
            ("method", jstr("approve_challenge")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("session", jstr(session_a)),
            ("epoch", jstr("1")),
            ("session_mac", jstr(&mac_a)),
            ("grants", JsonValue::Array(vec![jstr("warden(approve)")])),
            (
                "args",
                jobj(vec![
                    ("challenge_id", jstr(&cid)),
                    ("decision", jstr("approve")),
                ]),
            ),
        ]),
    )
    .expect("self approve");
    assert_eq!(self_app.get("exit_code"), Some(&JsonValue::Int(5)));

    // 3. Separate authorized approver approves the challenge!
    let approved = send_raw_unix(
        &sock1,
        &jobj(vec![
            ("surface", jstr("cli")),
            ("method", jstr("approve_challenge")),
            ("principal", jstr("warden/Reviewer")),
            ("session", jstr(session_a)),
            ("epoch", jstr("1")),
            ("session_mac", jstr(&mac_rev)),
            ("grants", JsonValue::Array(vec![jstr("warden(approve)")])),
            (
                "args",
                jobj(vec![
                    ("challenge_id", jstr(&cid)),
                    ("decision", jstr("approve")),
                ]),
            ),
        ]),
    )
    .expect("approve");
    assert_eq!(approved.get("exit_code"), Some(&JsonValue::Int(0)));
    let approval_token = approved
        .get("data")
        .and_then(|d| d.get("approval_token"))
        .and_then(JsonValue::as_str)
        .expect("approval_token")
        .to_string();

    // Changed payload or changed session with valid approval MUST fail with exit 5!
    let mismatch_payload = send_raw_unix(
        &sock1,
        &jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("revoke")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("session", jstr(session_a)),
            ("epoch", jstr("1")),
            ("session_mac", jstr(&mac_a)),
            ("grants", JsonValue::Array(vec![jstr("lease(revoke)")])),
            (
                "args",
                jobj(vec![
                    ("lease", jstr(&lease_id)),
                    ("expected_token", jstr(&token)),
                    ("reason", jstr("tampered-reason")),
                    ("idempotency_key", jstr("k-rev-a")),
                    ("approval_id", jstr(&cid)),
                    ("approval_token", jstr(&approval_token)),
                ]),
            ),
        ]),
    )
    .expect("mismatch payload");
    assert_eq!(mismatch_payload.get("exit_code"), Some(&JsonValue::Int(5)));

    let mismatch_session = send_raw_unix(
        &sock1,
        &jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("revoke")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("session", jstr(session_b)),
            ("epoch", jstr("1")),
            ("session_mac", jstr(&mac_b)),
            ("grants", JsonValue::Array(vec![jstr("lease(revoke)")])),
            (
                "args",
                jobj(vec![
                    ("lease", jstr(&lease_id)),
                    ("expected_token", jstr(&token)),
                    ("reason", jstr("fence-race")),
                    ("idempotency_key", jstr("k-rev-a")),
                    ("approval_id", jstr(&cid)),
                    ("approval_token", jstr(&approval_token)),
                ]),
            ),
        ]),
    )
    .expect("mismatch session");
    assert_eq!(mismatch_session.get("exit_code"), Some(&JsonValue::Int(5)));

    // 4. Race TWO real concurrent continuations on the Unix socket; winner loses its entire reply!
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for (surf, proto, key) in [
        ("ipc", "nerve-ipc-v1", "k-rev-a"),
        ("mcp", "mcp-jsonrpc-2.0", "k-rev-b"),
    ] {
        let b = Arc::clone(&barrier);
        let sock = sock1.clone();
        let req = jobj(vec![
            ("surface", jstr(surf)),
            ("wire_protocol", jstr(proto)),
            ("method", jstr("revoke")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("session", jstr(session_a)),
            ("epoch", jstr("1")),
            ("session_mac", jstr(&mac_a)),
            ("drop_reply_on_commit", JsonValue::Bool(true)),
            ("grants", JsonValue::Array(vec![jstr("lease(revoke)")])),
            (
                "args",
                jobj(vec![
                    ("lease", jstr(&lease_id)),
                    ("expected_token", jstr(&token)),
                    ("reason", jstr("fence-race")),
                    ("idempotency_key", jstr(key)),
                    ("approval_id", jstr(&cid)),
                    ("approval_token", jstr(&approval_token)),
                ]),
            ),
        ]);
        handles.push(thread::spawn(move || {
            b.wait();
            (key.to_string(), send_raw_unix(&sock, &req))
        }));
    }
    let mut winner_key: Option<String> = None;
    let mut loser_exit: Option<i64> = None;
    for h in handles {
        let (key, res) = h.join().expect("thread join");
        match res {
            Err(msg) if msg.contains("EOF") => {
                assert!(winner_key.is_none(), "at most one continuation can win");
                winner_key = Some(key);
            }
            Ok(resp) => {
                assert!(loser_exit.is_none(), "at most one continuation can lose");
                loser_exit = resp.get("exit_code").and_then(JsonValue::as_i64);
                assert_eq!(
                    resp.get("error")
                        .and_then(|e| e.get("code"))
                        .and_then(JsonValue::as_str),
                    Some("APPROVAL_ALREADY_CONSUMED")
                );
            }
            other => panic!("unexpected race outcome: {other:?}"),
        }
    }
    let winner_key = winner_key.expect("one racing continuation must commit and drop reply");
    assert_eq!(
        loser_exit,
        Some(4),
        "losing continuation must get exit 4 conflict"
    );
    assert_eq!(
        read_counter(&counter_path).get("effect_dispatches"),
        Some(&JsonValue::Int(2)),
        "exact 1 acquire + 1 revoke dispatch across racing continuations"
    );

    // 5. Terminate srv1 and RESTART srv2 with the EXACT same durable store!
    drop(guard1);
    let sock2 = dir.join("srv2.sock");
    let cfg2 = SampleServerConfig {
        cli_only: false,
        store_path: Some(store_path.clone()),
        counter_path: Some(counter_path.clone()),
        require_r2_approval: true,
        require_session_auth: true,
        session: Some(session_a.into()),
        extra_sessions: vec![session_b.into()],
        epoch: Some(epoch),
        session_secret: Some(secret.into()),
        clock_ms: Some(1_500),
        concurrent: true,
    };
    let (_guard2, _) = start_lease_sample_configured(&sock2, cfg2).expect("restart srv2");

    // 6. Query SOLELY by winner's saved key on restarted srv2 -> 0 new dispatches!
    let recovered = send_raw_unix(
        &sock2,
        &jobj(vec![
            ("surface", jstr("cli")),
            ("wire_protocol", jstr("fos-cli-v1")),
            ("method", jstr("status")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("session", jstr(session_a)),
            ("epoch", jstr("1")),
            ("session_mac", jstr(&mac_a)),
            ("grants", JsonValue::Array(vec![jstr("lease(revoke)")])),
            (
                "args",
                jobj(vec![
                    ("operation", jstr("revoke")),
                    ("idempotency_key", jstr(&winner_key)),
                ]),
            ),
        ]),
    )
    .expect("recover status after restart");
    assert_eq!(recovered.get("exit_code"), Some(&JsonValue::Int(0)));
    assert_eq!(
        recovered
            .get("meta")
            .and_then(|m| m.get("replayed"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        recovered
            .get("data")
            .and_then(|d| d.get("handoff"))
            .and_then(JsonValue::as_str),
        Some("SyncPending")
    );
    assert_eq!(
        read_counter(&counter_path).get("effect_dispatches"),
        Some(&JsonValue::Int(2)),
        "status lookup after restart must perform ZERO dispatches"
    );

    // 7. Authorized probe confirms old token is fenced (STALE_FENCE).
    let probe = send_raw_unix(
        &sock2,
        &jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("check_write")),
            ("principal", jstr(SAMPLE_PRINCIPAL)),
            ("session", jstr(session_a)),
            ("epoch", jstr("1")),
            ("session_mac", jstr(&mac_a)),
            ("grants", JsonValue::Array(vec![])),
            (
                "args",
                jobj(vec![("lease", jstr(&lease_id)), ("token", jstr(&token))]),
            ),
        ]),
    )
    .expect("probe check_write");
    assert_eq!(probe.get("exit_code"), Some(&JsonValue::Int(4)));
    assert_eq!(
        probe
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("STALE_FENCE")
    );
}

#[test]
fn fos_g4bbx_generated_ipc_compiles_and_both_validators_catch_seeded_defects() {
    // 1. Verify freshly generated `ipc_binding.rs` compiles cleanly with rustc -D warnings!
    let iface = parse_and_validate(LEASE_NERVE).expect("parse lease.nerve");
    let bundle = generate_bundle(&iface, LEASE_NERVE);
    let dir = unique_dir("gen-ipc-compile");
    write_bundle(&bundle, &dir).expect("write bundle");
    let rlib = dir.join("libipc_binding.rlib");
    let compile = Command::new("rustc")
        .args([
            "--edition",
            "2024",
            "--crate-type",
            "lib",
            "-D",
            "warnings",
            "-o",
        ])
        .arg(&rlib)
        .arg(dir.join("ipc_binding.rs"))
        .output()
        .expect("invoke rustc on generated ipc_binding.rs");
    assert!(
        compile.status.success(),
        "generated ipc_binding.rs failed rustc:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    // 2. Clean trace passes Validator #1 (`validate_binding_trace_json`).
    let clean_trace = r#"{
      "interface": "fos.lease@1",
      "events": [
        {"kind":"challenge","exit_code":91,"class":"challenge","wrote":"none","retryable":false,"producer_embedding":"Hosted","reported_embedding":"Hosted"},
        {"kind":"approval_continue","scope_key":"p:s:1:revoke:k1","approval_id":"chg-0001","ok":false,"exit_code":11,"class":"unknown_outcome","wrote":"unknown","retryable":false,"fix":"fos lease status --operation revoke --idempotency-key <key>","effect_dispatches":1,"producer_embedding":"Hosted","reported_embedding":"Hosted"},
        {"kind":"status_lookup","scope_key":"p:s:1:revoke:k1","ok":true,"exit_code":0,"replayed":true,"narrow_clearance":true,"holder_state":"Withheld","path_state":"Withheld","reason_state":"Withheld","effect_dispatches":1,"producer_embedding":"Hosted","reported_embedding":"Hosted"},
        {"kind":"child_wait","wait_completed":true,"child_exit":91,"envelope_exit":0,"surviving_descendants":0,"claimed_clean":true}
      ]
    }"#;
    let clean_v = validate_binding_trace_json(clean_trace).expect("parse clean");
    assert!(clean_v.is_empty(), "clean trace must pass: {clean_v:?}");

    // 3. Inject all 4 named defects + wrong-class receipt + promoted child 91 ONE AT A TIME
    //    and prove BOTH Validator #1 (`validate_binding_trace_json`) AND Validator #2
    //    (`validate_agent_envelope_strict` / `verify_cli_stream_with_options`) fail!

    // Defect A: Resend after unknown outcome (exit 11 advising resend / retryable=true).
    let resend_trace = clean_trace.replace(
        r#""fix":"fos lease status --operation revoke --idempotency-key <key>""#,
        r#""fix":"fos lease revoke lease-0001 --idempotency-key k1""#,
    );
    assert!(
        validate_binding_trace_json(&resend_trace)
            .unwrap()
            .iter()
            .any(|v| v.code == "ResendAfterUnknownOutcome")
    );
    let resend_env = jobj(vec![
        ("ok", JsonValue::Bool(false)),
        ("exit_code", JsonValue::Int(11)),
        ("tool_version", jstr("fos 1.0.0")),
        ("data", JsonValue::Null),
        (
            "meta",
            jobj(vec![
                ("schema", jstr("fos.lease.revoke.v1")),
                ("anchor", jstr("hosted-live-cut-1")),
                ("embedding", jstr("Hosted")),
            ]),
        ),
        ("warnings", JsonValue::Array(vec![])),
        ("commands", JsonValue::Array(vec![])),
        (
            "error",
            jobj(vec![
                ("code", jstr("REPLY_LOST_UNKNOWN")),
                ("class", jstr("unknown_outcome")),
                ("message", jstr("lost reply")),
                ("wrote", jstr("unknown")),
                ("retryable", JsonValue::Bool(false)),
                (
                    "fix",
                    JsonValue::Array(vec![jstr("fos lease revoke lease-0001")]),
                ),
            ]),
        ),
    ]);
    assert_eq!(
        validate_agent_envelope(&resend_env, &[]).unwrap_err().code,
        "RESEND_ADVICE_FORBIDDEN"
    );
    assert!(
        verify_cli_stream_with_options(
            OutputFormat::Json,
            11,
            &resend_env.to_canonical_string(),
            Some("Hosted"),
            None
        )
        .is_err()
    );

    // Defect B: Second effect dispatch for the same scoped key / approval.
    let second_dispatch_trace = clean_trace.replace(
        r#""status_lookup","scope_key":"p:s:1:revoke:k1","ok":true,"exit_code":0,"replayed":true,"narrow_clearance":true,"holder_state":"Withheld","path_state":"Withheld","reason_state":"Withheld","effect_dispatches":1"#,
        r#""status_lookup","scope_key":"p:s:1:revoke:k1","ok":true,"exit_code":0,"replayed":true,"narrow_clearance":true,"holder_state":"Withheld","path_state":"Withheld","reason_state":"Withheld","effect_dispatches":2"#,
    );
    assert!(
        validate_binding_trace_json(&second_dispatch_trace)
            .unwrap()
            .iter()
            .any(|v| v.code == "SecondEffectDispatch")
    );

    // Defect C: Misclassified budget exit (exit 6 on lost reply / unknown outcome).
    let bad_budget_trace = r#"{
      "events":[{"kind":"operation","exit_code":6,"class":"budget","wrote":"none","retryable":true,"cause":"lost_reply","error":{"code":"REPLY_LOST_UNKNOWN"}}]
    }"#;
    assert!(
        validate_binding_trace_json(bad_budget_trace)
            .unwrap()
            .iter()
            .any(|v| v.code == "MisclassifiedBudgetExit")
    );
    let bad_budget_env = jobj(vec![
        ("ok", JsonValue::Bool(false)),
        ("exit_code", JsonValue::Int(6)),
        ("tool_version", jstr("fos 1.0.0")),
        ("data", JsonValue::Null),
        (
            "meta",
            jobj(vec![
                ("schema", jstr("fos.lease.acquire.v1")),
                ("anchor", jstr("hosted-live-cut-1")),
                ("embedding", jstr("Hosted")),
            ]),
        ),
        ("warnings", JsonValue::Array(vec![])),
        ("commands", JsonValue::Array(vec![])),
        (
            "error",
            jobj(vec![
                ("code", jstr("REPLY_LOST_UNKNOWN")),
                ("class", jstr("budget")),
                ("message", jstr("lost reply misclassified as budget")),
                ("wrote", jstr("none")),
                ("retryable", JsonValue::Bool(true)),
                ("fix", JsonValue::Array(vec![])),
            ]),
        ),
    ]);
    assert_eq!(
        validate_agent_envelope(&bad_budget_env, &[])
            .unwrap_err()
            .code,
        "MISCLASSIFIED_BUDGET_EXIT"
    );
    assert!(
        verify_cli_stream_with_options(
            OutputFormat::Json,
            6,
            &bad_budget_env.to_canonical_string(),
            Some("Hosted"),
            None
        )
        .is_err()
    );

    // Defect D: Hidden replay (`replayed: false` on replay AND unredacted narrow replay).
    let hidden_replay_trace = clean_trace.replace(r#""replayed":true"#, r#""replayed":false"#);
    assert!(
        validate_binding_trace_json(&hidden_replay_trace)
            .unwrap()
            .iter()
            .any(|v| v.code == "HiddenReplayDefect")
    );
    let hidden_replay_env = jobj(vec![
        ("ok", JsonValue::Bool(true)),
        ("exit_code", JsonValue::Int(0)),
        ("tool_version", jstr("fos 1.0.0")),
        ("data", jobj(vec![("replayed", JsonValue::Bool(false))])),
        (
            "meta",
            jobj(vec![
                ("schema", jstr("fos.lease.status.v1")),
                ("anchor", jstr("hosted-live-cut-1")),
                ("embedding", jstr("Hosted")),
                ("replayed", JsonValue::Bool(false)),
            ]),
        ),
        ("warnings", JsonValue::Array(vec![])),
        ("commands", JsonValue::Array(vec![])),
    ]);
    assert_eq!(
        validate_agent_envelope_strict(&hidden_replay_env, &[], Some("Hosted"), Some(true))
            .unwrap_err()
            .code,
        "HIDDEN_REPLAY_DEFECT"
    );
    assert!(
        verify_cli_stream_with_options(
            OutputFormat::Json,
            0,
            &hidden_replay_env.to_canonical_string(),
            Some("Hosted"),
            Some(true)
        )
        .is_err()
    );

    // Defect E: Upward embedding relabeling (`Hosted` -> `Native`).
    let relabel_trace = clean_trace.replace(
        r#""reported_embedding":"Hosted""#,
        r#""reported_embedding":"Native""#,
    );
    assert!(
        validate_binding_trace_json(&relabel_trace)
            .unwrap()
            .iter()
            .any(|v| v.code == "UpwardEmbeddingRelabel")
    );
    let wrong_class_env = jobj(vec![
        ("ok", JsonValue::Bool(true)),
        ("exit_code", JsonValue::Int(0)),
        ("tool_version", jstr("fos 1.0.0")),
        ("data", jobj(vec![("replayed", JsonValue::Bool(true))])),
        (
            "meta",
            jobj(vec![
                ("schema", jstr("fos.lease.status.v1")),
                ("anchor", jstr("hosted-live-cut-1")),
                ("embedding", jstr("Native")),
                ("replayed", JsonValue::Bool(true)),
            ]),
        ),
        ("warnings", JsonValue::Array(vec![])),
        ("commands", JsonValue::Array(vec![])),
    ]);
    assert_eq!(
        validate_agent_envelope_strict(&wrong_class_env, &[], Some("Hosted"), Some(true))
            .unwrap_err()
            .code,
        "UPWARD_EMBEDDING_RELABEL"
    );
    assert!(
        verify_cli_stream_with_options(
            OutputFormat::Json,
            0,
            &wrong_class_env.to_canonical_string(),
            Some("Hosted"),
            Some(true)
        )
        .is_err()
    );

    // Defect F: Completed wait promoting child exit 91 to top-level exit 91 + surviving descendants.
    let child_promoted_trace = clean_trace.replace(
        r#""child_exit":91,"envelope_exit":0"#,
        r#""child_exit":91,"envelope_exit":91"#,
    );
    assert!(
        validate_binding_trace_json(&child_promoted_trace)
            .unwrap()
            .iter()
            .any(|v| v.code == "ForeignChildExitPromoted")
    );
    let survivor_trace = clean_trace.replace(
        r#""surviving_descendants":0"#,
        r#""surviving_descendants":1"#,
    );
    assert!(
        validate_binding_trace_json(&survivor_trace)
            .unwrap()
            .iter()
            .any(|v| v.code == "SurvivingChildDescendants")
    );
}
