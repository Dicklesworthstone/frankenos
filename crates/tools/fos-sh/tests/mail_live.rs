//! Live-plane integration tests for `fos mail` (`fos-lvb12.1`, G1).
//!
//! Exercises two distinct principals (`ann` and `bob`) over real `hosted-plane`
//! sockets via both `fos-sh` (`fos mail ...`) and `fos-sh mcp serve`, across a
//! full server stop/restart and a lost-reply retry injected on the wire.
#![forbid(unsafe_code)]

mod live;

use fos_sh::plane_client::{JsonVal, parse_json};
use live::{LivePlane, McpServeChild, find_programs};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

fn run_fos_on_sock_with_stdin(
    plane: &LivePlane,
    sock: &Path,
    sessions_dir: &Path,
    script: &str,
    stdin_bytes: &[u8],
) -> Output {
    let mut child = Command::new(&plane.fos_sh_bin)
        .arg("--nerve-sock")
        .arg(sock)
        .args(["-c", script])
        .env("FOS_SESSION_DIR", sessions_dir)
        .env_remove("FOS_PLANE_PROFILE")
        .env_remove("FOS_NERVE_SOCK")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn fos-sh with stdin for `{script}`: {e}"));
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_bytes)
            .expect("write stdin bytes to fos-sh");
    }
    child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("wait fos-sh with stdin for `{script}`: {e}"))
}

fn fos_json_ok(out: &Output, label: &str) -> JsonVal {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "[{label}] expected exit 0, got {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
    assert!(
        stderr.is_empty(),
        "[{label}] expected empty stderr on --json success:\n{stderr}"
    );
    let env = parse_json(stdout.trim())
        .unwrap_or_else(|e| panic!("[{label}] invalid JSON stdout `{stdout}`: {e}"));
    assert_eq!(
        env.get("ok"),
        Some(&JsonVal::Bool(true)),
        "[{label}] expected ok=true: {stdout}"
    );
    env.get("data")
        .cloned()
        .unwrap_or_else(|| panic!("[{label}] missing data in {stdout}"))
}

fn req_str<'a>(val: &'a JsonVal, key: &str, label: &str) -> &'a str {
    val.get(key).and_then(JsonVal::as_str).unwrap_or_else(|| {
        panic!(
            "[{label}] missing string `{key}` in {}",
            val.to_json_string()
        )
    })
}

fn req_i64(val: &JsonVal, key: &str, label: &str) -> i64 {
    val.get(key)
        .and_then(JsonVal::as_i64)
        .unwrap_or_else(|| panic!("[{label}] missing int `{key}` in {}", val.to_json_string()))
}

fn known_untrusted_text<'a>(val: &'a JsonVal, key: &str, label: &str) -> &'a str {
    let ep = val.get(key).unwrap_or_else(|| {
        panic!(
            "[{label}] missing epistemic `{key}` in {}",
            val.to_json_string()
        )
    });
    assert_eq!(
        ep.get("state").and_then(JsonVal::as_str),
        Some("Known"),
        "[{label}] expected Known `{key}` in {}",
        ep.to_json_string()
    );
    ep.get("value")
        .and_then(|v| v.get("untrusted"))
        .and_then(JsonVal::as_str)
        .unwrap_or_else(|| {
            panic!(
                "[{label}] missing `{key}.value.untrusted` in {}",
                ep.to_json_string()
            )
        })
}

fn mcp_initialize(bridge: &mut McpServeChild, label: &str) {
    let init = bridge.rpc(
        &JsonVal::obj(vec![
            ("jsonrpc", JsonVal::s("2.0")),
            ("id", JsonVal::Int(1)),
            ("method", JsonVal::s("initialize")),
            (
                "params",
                JsonVal::obj(vec![
                    ("protocolVersion", JsonVal::s("2025-11-25")),
                    ("capabilities", JsonVal::obj(vec![])),
                    (
                        "clientInfo",
                        JsonVal::obj(vec![
                            ("name", JsonVal::s("fos-sh-mail-live-test")),
                            ("version", JsonVal::s("0.1.0")),
                        ]),
                    ),
                ]),
            ),
        ]),
        &format!("{label} initialize"),
    );
    assert!(
        init.get("error").is_none(),
        "[{label}] initialize error: {}",
        init.to_json_string()
    );
    assert_eq!(
        init.get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(JsonVal::as_str),
        Some("2025-11-25"),
        "[{label}] unexpected protocolVersion: {}",
        init.to_json_string()
    );
    bridge.send_json(&JsonVal::obj(vec![
        ("jsonrpc", JsonVal::s("2.0")),
        ("method", JsonVal::s("notifications/initialized")),
    ]));
}

fn mcp_call_ok(
    bridge: &mut McpServeChild,
    id: i64,
    tool: &str,
    arguments: JsonVal,
    label: &str,
) -> JsonVal {
    let rep = bridge.rpc(
        &JsonVal::obj(vec![
            ("jsonrpc", JsonVal::s("2.0")),
            ("id", JsonVal::Int(id)),
            ("method", JsonVal::s("tools/call")),
            (
                "params",
                JsonVal::obj(vec![("name", JsonVal::s(tool)), ("arguments", arguments)]),
            ),
        ]),
        label,
    );
    assert!(
        rep.get("error").is_none(),
        "[{label}] JSON-RPC error: {}",
        rep.to_json_string()
    );
    let res = rep
        .get("result")
        .unwrap_or_else(|| panic!("[{label}] missing result: {}", rep.to_json_string()));
    assert_eq!(
        res.get("isError"),
        Some(&JsonVal::Bool(false)),
        "[{label}] tool returned isError!=false: {}",
        rep.to_json_string()
    );
    let structured = res.get("structuredContent").unwrap_or_else(|| {
        panic!(
            "[{label}] missing structuredContent: {}",
            rep.to_json_string()
        )
    });
    assert_eq!(
        structured.get("ok"),
        Some(&JsonVal::Bool(true)),
        "[{label}] structuredContent.ok!=true: {}",
        structured.to_json_string()
    );
    structured
        .get("data")
        .cloned()
        .unwrap_or_else(|| panic!("[{label}] missing data in structuredContent"))
}

#[test]
fn fos_lvb12_1_live_exchange_fos_and_mcp_survives_restart() {
    let (fos_sh_bin, hosted_bin) = find_programs();
    let mut plane = LivePlane::start("mail-ex", fos_sh_bin, hosted_bin);

    // -------------------------------------------------------------------------
    // Phase 1: `ann` and `bob` exchange, read, mark-read, reply, and ack via `fos`.
    // -------------------------------------------------------------------------
    let send1 = fos_json_ok(
        &plane.run_fos(
            "fos mail send bob 'plan review' --body 'please check lane 4' --actor ann --json",
        ),
        "ann send1",
    );
    let m1 = req_str(&send1, "message_id", "ann send1").to_string();
    assert_eq!(req_str(&send1, "sender", "ann send1"), "ann");
    assert_eq!(req_str(&send1, "recipient", "ann send1"), "bob");
    assert_eq!(req_i64(&send1, "delivered_count", "ann send1"), 1);
    assert_eq!(send1.get("replayed"), Some(&JsonVal::Bool(false)));

    // Second letter from `ann` to `bob` via piped process stdin (no `--body` flag).
    let send2 = fos_json_ok(
        &plane.run_fos_with_stdin(
            "fos mail send bob 'stdin check' --actor ann --json",
            b"piped line 1\npiped line 2",
        ),
        "ann send2 stdin",
    );
    let m2 = req_str(&send2, "message_id", "ann send2 stdin").to_string();
    assert_ne!(m1, m2);

    // `bob` polls events and reads inbox (both text and JSON).
    let bob_ev1 = fos_json_ok(
        &plane.run_fos("fos mail events --actor bob --json"),
        "bob events 1",
    );
    assert_eq!(req_i64(&bob_ev1, "count", "bob events 1"), 2);
    assert_eq!(req_i64(&bob_ev1, "acked_cursor", "bob events 1"), 0);
    assert_eq!(req_i64(&bob_ev1, "latest_cursor", "bob events 1"), 2);

    let bob_in_txt = plane.run_fos("fos mail inbox --actor bob");
    assert_eq!(
        bob_in_txt.status.code(),
        Some(0),
        "bob text inbox failed: {}",
        String::from_utf8_lossy(&bob_in_txt.stderr)
    );
    let bob_in_stdout = String::from_utf8_lossy(&bob_in_txt.stdout);
    assert!(
        bob_in_stdout.contains("untrusted")
            && bob_in_stdout.contains("  | please check lane 4")
            && bob_in_stdout.contains("  | piped line 1")
            && bob_in_stdout.contains("  | piped line 2"),
        "bob text inbox missing untrusted notice or prefixed body lines:\n{bob_in_stdout}"
    );

    let bob_in1 = fos_json_ok(
        &plane.run_fos("fos mail inbox --actor bob --json"),
        "bob inbox 1",
    );
    let bob_msgs1 = bob_in1
        .get("messages")
        .and_then(JsonVal::as_array)
        .expect("bob messages");
    assert_eq!(bob_msgs1.len(), 2);
    assert_eq!(req_str(&bob_msgs1[0], "message_id", "m1 row"), m1);
    assert_eq!(
        known_untrusted_text(&bob_msgs1[0], "subject", "m1 row"),
        "plan review"
    );
    assert_eq!(
        known_untrusted_text(&bob_msgs1[0], "body", "m1 row"),
        "please check lane 4"
    );
    assert_eq!(req_str(&bob_msgs1[1], "message_id", "m2 row"), m2);
    assert_eq!(
        known_untrusted_text(&bob_msgs1[1], "body", "m2 row"),
        "piped line 1\npiped line 2"
    );

    // `bob` marks `m1` read (acked_cursor stays 0), replies to `m1`, then acks `m1` (acked_cursor -> 1).
    let mr1 = fos_json_ok(
        &plane.run_fos(&format!("fos mail mark-read {m1} --actor bob --json")),
        "bob mark-read m1",
    );
    assert_eq!(mr1.get("read"), Some(&JsonVal::Bool(true)));
    assert_eq!(mr1.get("already_read"), Some(&JsonVal::Bool(false)));
    assert_eq!(req_i64(&mr1, "acked_cursor", "bob mark-read m1"), 0);

    let rep1 = fos_json_ok(
        &plane.run_fos(&format!(
            "fos mail reply {m1} --body 'looks good' --actor bob --json"
        )),
        "bob reply m1",
    );
    let rep1_id = req_str(&rep1, "message_id", "bob reply m1").to_string();
    assert_eq!(req_str(&rep1, "reply_to", "bob reply m1"), m1);
    assert_eq!(req_str(&rep1, "sender", "bob reply m1"), "bob");
    assert_eq!(req_str(&rep1, "recipient", "bob reply m1"), "ann");

    let ack1 = fos_json_ok(
        &plane.run_fos(&format!("fos mail ack {m1} --actor bob --json")),
        "bob ack m1",
    );
    assert_eq!(ack1.get("already_acked"), Some(&JsonVal::Bool(false)));
    assert_eq!(req_i64(&ack1, "acked_cursor", "bob ack m1"), 1);

    // `ann` reads `bob`'s reply and acks it.
    let ann_in1 = fos_json_ok(
        &plane.run_fos("fos mail inbox --actor ann --json"),
        "ann inbox 1",
    );
    let ann_msgs1 = ann_in1
        .get("messages")
        .and_then(JsonVal::as_array)
        .expect("ann messages");
    assert_eq!(ann_msgs1.len(), 1);
    assert_eq!(req_str(&ann_msgs1[0], "message_id", "rep1 row"), rep1_id);
    assert_eq!(req_str(&ann_msgs1[0], "reply_to", "rep1 row"), m1);
    assert_eq!(
        known_untrusted_text(&ann_msgs1[0], "subject", "rep1 row"),
        "Re: plan review"
    );
    assert_eq!(
        known_untrusted_text(&ann_msgs1[0], "body", "rep1 row"),
        "looks good"
    );
    let ann_ack1 = fos_json_ok(
        &plane.run_fos(&format!("fos mail ack {rep1_id} --actor ann --json")),
        "ann ack rep1",
    );
    assert_eq!(req_i64(&ann_ack1, "acked_cursor", "ann ack rep1"), 1);

    // -------------------------------------------------------------------------
    // Phase 2: Send, read, reply, and acknowledge once through `fos mcp serve`.
    // -------------------------------------------------------------------------
    let mcp_msg_id = {
        let mut mcp_ann = plane.spawn_mcp_serve(Some("ann"));
        mcp_initialize(&mut mcp_ann, "mcp_ann");

        let list = mcp_ann.rpc(
            &JsonVal::obj(vec![
                ("jsonrpc", JsonVal::s("2.0")),
                ("id", JsonVal::Int(2)),
                ("method", JsonVal::s("tools/list")),
                ("params", JsonVal::obj(vec![])),
            ]),
            "mcp_ann tools/list",
        );
        let tool_names: BTreeSet<String> = list
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonVal::as_array)
            .expect("tools array")
            .iter()
            .filter_map(|t| t.get("name").and_then(JsonVal::as_str).map(str::to_owned))
            .collect();
        for tool in [
            "fos_mail_send",
            "fos_mail_inbox",
            "fos_mail_events",
            "fos_mail_reply",
            "fos_mail_ack",
            "fos_mail_mark_read",
        ] {
            assert!(
                tool_names.contains(tool),
                "fos mcp serve missing mail tool `{tool}`: {tool_names:?}"
            );
        }

        let sent = mcp_call_ok(
            &mut mcp_ann,
            3,
            "fos_mail_send",
            JsonVal::obj(vec![
                ("recipient", JsonVal::s("bob")),
                ("idempotency_key", JsonVal::s("k-mcp-ann-1")),
                ("subject", JsonVal::s("via mcp")),
                ("body", JsonVal::s("mcp body text")),
            ]),
            "mcp_ann fos_mail_send",
        );
        let id = req_str(&sent, "message_id", "mcp send").to_string();
        mcp_ann.close_and_expect_exit_0("mcp_ann close");
        id
    };

    let mcp_reply_id = {
        let mut mcp_bob = plane.spawn_mcp_serve(Some("bob"));
        mcp_initialize(&mut mcp_bob, "mcp_bob");

        let inbox = mcp_call_ok(
            &mut mcp_bob,
            2,
            "fos_mail_inbox",
            JsonVal::obj(vec![]),
            "mcp_bob fos_mail_inbox",
        );
        let rows = inbox
            .get("messages")
            .and_then(JsonVal::as_array)
            .expect("mcp bob messages");
        let found = rows
            .iter()
            .find(|r| r.get("message_id").and_then(JsonVal::as_str) == Some(mcp_msg_id.as_str()))
            .unwrap_or_else(|| {
                panic!(
                    "bob MCP inbox missing `{mcp_msg_id}`: {}",
                    inbox.to_json_string()
                )
            });
        assert_eq!(known_untrusted_text(found, "subject", "mcp row"), "via mcp");
        assert_eq!(
            known_untrusted_text(found, "body", "mcp row"),
            "mcp body text"
        );

        let evs = mcp_call_ok(
            &mut mcp_bob,
            3,
            "fos_mail_events",
            JsonVal::obj(vec![("after_cursor", JsonVal::wide(0))]),
            "mcp_bob fos_mail_events",
        );
        assert_eq!(req_i64(&evs, "count", "mcp events"), 3);
        assert_eq!(req_i64(&evs, "latest_cursor", "mcp events"), 3);
        assert_eq!(req_i64(&evs, "acked_cursor", "mcp events"), 1);
        let ev_rows = evs
            .get("events")
            .and_then(JsonVal::as_array)
            .expect("mcp events array");
        assert!(
            ev_rows
                .iter()
                .any(|e| e.get("message_id").and_then(JsonVal::as_str) == Some(mcp_msg_id.as_str())),
            "fos_mail_events missing `{mcp_msg_id}`: {}",
            evs.to_json_string()
        );

        let mr1 = mcp_call_ok(
            &mut mcp_bob,
            4,
            "fos_mail_mark_read",
            JsonVal::obj(vec![
                ("message_id", JsonVal::s(&mcp_msg_id)),
                ("idempotency_key", JsonVal::s("k-mcp-bob-mr-1")),
            ]),
            "mcp_bob fos_mail_mark_read first",
        );
        assert_eq!(req_str(&mr1, "message_id", "mcp mark_read 1"), mcp_msg_id);
        assert_eq!(mr1.get("read"), Some(&JsonVal::Bool(true)));
        assert_eq!(mr1.get("already_read"), Some(&JsonVal::Bool(false)));

        let mr2 = mcp_call_ok(
            &mut mcp_bob,
            5,
            "fos_mail_mark_read",
            JsonVal::obj(vec![
                ("message_id", JsonVal::s(&mcp_msg_id)),
                ("idempotency_key", JsonVal::s("k-mcp-bob-mr-2")),
            ]),
            "mcp_bob fos_mail_mark_read second",
        );
        assert_eq!(mr2.get("read"), Some(&JsonVal::Bool(true)));
        assert_eq!(mr2.get("already_read"), Some(&JsonVal::Bool(true)));

        let replied = mcp_call_ok(
            &mut mcp_bob,
            6,
            "fos_mail_reply",
            JsonVal::obj(vec![
                ("message_id", JsonVal::s(&mcp_msg_id)),
                ("idempotency_key", JsonVal::s("k-mcp-bob-rep-1")),
                ("body", JsonVal::s("mcp reply text")),
            ]),
            "mcp_bob fos_mail_reply",
        );
        let rep_id = req_str(&replied, "message_id", "mcp reply").to_string();
        assert_eq!(req_str(&replied, "reply_to", "mcp reply"), mcp_msg_id);

        // Ack `mcp_msg_id` (seq 3) while `m2` (seq 2) stays unacked -> out-of-order ack!
        let acked = mcp_call_ok(
            &mut mcp_bob,
            7,
            "fos_mail_ack",
            JsonVal::obj(vec![
                ("message_id", JsonVal::s(&mcp_msg_id)),
                ("idempotency_key", JsonVal::s("k-mcp-bob-ack-1")),
            ]),
            "mcp_bob fos_mail_ack",
        );
        assert_eq!(acked.get("already_acked"), Some(&JsonVal::Bool(false)));
        assert_eq!(req_i64(&acked, "acked_cursor", "mcp ack"), 1);

        mcp_bob.close_and_expect_exit_0("mcp_bob close");
        rep_id
    };

    // -------------------------------------------------------------------------
    // Phase 3: Snapshot inbox/events/cursors/acks -> STOP -> RESTART -> compare!
    // -------------------------------------------------------------------------
    let ann_inbox_before = fos_json_ok(
        &plane.run_fos("fos mail inbox --actor ann --json"),
        "ann inbox before restart",
    );
    let ann_events_before = fos_json_ok(
        &plane.run_fos("fos mail events --after 0 --actor ann --json"),
        "ann events before restart",
    );
    let bob_inbox_before = fos_json_ok(
        &plane.run_fos("fos mail inbox --actor bob --json"),
        "bob inbox before restart",
    );
    let bob_events_before = fos_json_ok(
        &plane.run_fos("fos mail events --after 0 --actor bob --json"),
        "bob events before restart",
    );

    assert_eq!(req_i64(&ann_inbox_before, "acked_cursor", "ann before"), 1);
    assert_eq!(req_i64(&ann_inbox_before, "latest_cursor", "ann before"), 2);
    assert_eq!(req_i64(&ann_inbox_before, "count", "ann before"), 1);
    assert_eq!(req_i64(&bob_inbox_before, "acked_cursor", "bob before"), 1);
    assert_eq!(req_i64(&bob_inbox_before, "latest_cursor", "bob before"), 3);
    assert_eq!(req_i64(&bob_inbox_before, "count", "bob before"), 1);

    plane.restart();

    let ann_inbox_after = fos_json_ok(
        &plane.run_fos("fos mail inbox --actor ann --json"),
        "ann inbox after restart",
    );
    let ann_events_after = fos_json_ok(
        &plane.run_fos("fos mail events --after 0 --actor ann --json"),
        "ann events after restart",
    );
    let bob_inbox_after = fos_json_ok(
        &plane.run_fos("fos mail inbox --actor bob --json"),
        "bob inbox after restart",
    );
    let bob_events_after = fos_json_ok(
        &plane.run_fos("fos mail events --after 0 --actor bob --json"),
        "bob events after restart",
    );

    assert_eq!(
        ann_inbox_after, ann_inbox_before,
        "ann inbox diverged across restart"
    );
    assert_eq!(
        ann_events_after, ann_events_before,
        "ann events/cursors/acks diverged across restart"
    );
    assert_eq!(
        bob_inbox_after, bob_inbox_before,
        "bob inbox diverged across restart"
    );
    assert_eq!(
        bob_events_after, bob_events_before,
        "bob events/cursors/acks diverged across restart"
    );

    // Verify `ann` sees `bob`'s MCP reply after restart.
    let ann_post_msgs = ann_inbox_after
        .get("messages")
        .and_then(JsonVal::as_array)
        .expect("ann post-restart messages");
    assert_eq!(
        req_str(&ann_post_msgs[0], "message_id", "mcp reply post"),
        mcp_reply_id
    );
    assert_eq!(
        known_untrusted_text(&ann_post_msgs[0], "body", "mcp reply post"),
        "mcp reply text"
    );

    // Acking `m2` (seq 2) after restart advances `acked_cursor` straight from 1 to 3,
    // proving the out-of-order ack of `mcp_msg_id` (seq 3) survived restart intact.
    let ack2 = fos_json_ok(
        &plane.run_fos(&format!("fos mail ack {m2} --actor bob --json")),
        "bob ack m2 after restart",
    );
    assert_eq!(
        req_i64(&ack2, "acked_cursor", "bob ack m2 after restart"),
        3
    );

    // Live exit code checks (Point 6): foreign/missing message -> exit 3; wrong session -> exit 5.
    let foreign_ack = plane.run_fos(&format!("fos mail ack {m2} --actor ann --json"));
    assert_eq!(
        foreign_ack.status.code(),
        Some(3),
        "foreign message ack must exit 3: out={} err={}",
        String::from_utf8_lossy(&foreign_ack.stdout),
        String::from_utf8_lossy(&foreign_ack.stderr)
    );
    let foreign_env = parse_json(String::from_utf8_lossy(&foreign_ack.stdout).trim())
        .expect("parse foreign ack json");
    assert_eq!(
        foreign_env
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("MESSAGE_NOT_FOUND")
    );

    // Build an isolated session dir where `bob` holds `ann`'s session secret -> live exit 5 (`SESSION_MISMATCH`).
    let wrong_sessions = plane.root.join("wrong_s");
    let sock_dir = fs::read_dir(&plane.sessions)
        .expect("read sessions dir")
        .filter_map(Result::ok)
        .find(|e| e.path().is_dir())
        .expect("session subdir for nerve.sock");
    let ann_secret = fs::read_to_string(sock_dir.path().join("ann")).expect("read ann session");
    let wrong_sock_dir = wrong_sessions.join(sock_dir.file_name());
    fs::create_dir_all(&wrong_sock_dir).expect("create wrong session subdir");
    let as_bob = wrong_sock_dir.join("bob");
    fs::write(&as_bob, &ann_secret).expect("write ann secret as bob");
    for (path, mode) in [
        (&wrong_sessions, 0o700),
        (&wrong_sock_dir, 0o700),
        (&as_bob, 0o600),
    ] {
        fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))
            .expect("only the owner writes there");
    }

    let mismatch = plane.run_fos_on_sock(
        &plane.nerve_sock(),
        &wrong_sessions,
        "fos mail inbox --actor bob --json",
    );
    assert_eq!(
        mismatch.status.code(),
        Some(5),
        "foreign session must exit 5: out={} err={}",
        String::from_utf8_lossy(&mismatch.stdout),
        String::from_utf8_lossy(&mismatch.stderr)
    );
    let mismatch_env =
        parse_json(String::from_utf8_lossy(&mismatch.stdout).trim()).expect("parse mismatch json");
    assert_eq!(
        mismatch_env
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("SESSION_MISMATCH")
    );
}

#[test]
fn fos_lvb12_1_live_lost_reply_retry_delivers_one_letter() {
    let (fos_sh_bin, hosted_bin) = find_programs();
    let plane = LivePlane::start("mail-retry", fos_sh_bin, hosted_bin);

    // Fault-injecting Unix proxy in front of the live server's `nerve.sock`.
    // When armed with a method name, it forwards the authenticated request to the live
    // server, verifies the server committed (`ok: true`), and closes the client socket
    // BEFORE forwarding the reply.
    struct DropOnceProxy {
        sock: PathBuf,
        drop_method: Arc<Mutex<Option<String>>>,
        dropped_count: Arc<Mutex<usize>>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl DropOnceProxy {
        fn start(proxy_sock: PathBuf, upstream_sock: PathBuf) -> Self {
            let listener = UnixListener::bind(&proxy_sock).expect("bind live proxy sock");
            let drop_method: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
            let dropped_count = Arc::new(Mutex::new(0usize));
            let stop = Arc::new(AtomicBool::new(false));
            let drop_bg = Arc::clone(&drop_method);
            let cnt_bg = Arc::clone(&dropped_count);
            let stop_bg = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                for incoming in listener.incoming() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut client) = incoming else {
                        break;
                    };
                    let mut reader = BufReader::new(client.try_clone().expect("clone client"));
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        continue;
                    }
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let req = parse_json(line.trim()).expect("parse proxied request");
                    let method = req
                        .get("method")
                        .and_then(JsonVal::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let has_session = req.get("session").is_some();

                    let mut upstream =
                        UnixStream::connect(&upstream_sock).expect("connect upstream nerve.sock");
                    upstream
                        .write_all(line.as_bytes())
                        .expect("forward request to upstream");
                    let mut uread = BufReader::new(upstream);
                    let mut urep = String::new();
                    uread
                        .read_line(&mut urep)
                        .expect("read upstream reply line");

                    let should_drop = has_session && {
                        let mut guard = drop_bg.lock().unwrap();
                        let matched = guard.as_deref() == Some(method.as_str());
                        if matched {
                            *guard = None;
                        }
                        matched
                    };

                    if should_drop {
                        let parsed = parse_json(urep.trim()).expect("parse upstream reply");
                        assert_eq!(
                            parsed.get("ok"),
                            Some(&JsonVal::Bool(true)),
                            "upstream refused `{method}` before injected lost reply: {urep}"
                        );
                        *cnt_bg.lock().unwrap() += 1;
                        // Close client socket without sending the reply!
                        drop(client);
                    } else {
                        drop(client.write_all(urep.as_bytes()));
                    }
                }
            });
            Self {
                sock: proxy_sock,
                drop_method,
                dropped_count,
                stop,
                handle: Some(handle),
            }
        }

        fn arm_drop_once(&self, method: &str) {
            *self.drop_method.lock().unwrap() = Some(method.to_string());
        }

        fn dropped(&self) -> usize {
            *self.dropped_count.lock().unwrap()
        }
    }

    impl Drop for DropOnceProxy {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            drop(UnixStream::connect(&self.sock));
            if let Some(h) = self.handle.take() {
                drop(h.join());
            }
            drop(fs::remove_file(&self.sock));
        }
    }

    let proxy = DropOnceProxy::start(plane.root.join("x.sock"), plane.nerve_sock());
    // The shell keeps one session per socket and name, and the server gives a name to one session.
    // So every command of this test takes the way over the proxy.

    // 1. Lost reply on `fos mail send` (auto-generated key): exit 11, retry delivers 1 letter.
    proxy.arm_drop_once("mail.send");
    let lost_send = plane.run_fos_on_sock(
        &proxy.sock,
        &plane.sessions,
        "fos mail send bob 'lost reply test' --body 'deliver exactly once' --actor ann",
    );
    assert_eq!(
        proxy.dropped(),
        1,
        "proxy must have dropped mail.send reply"
    );
    assert_eq!(
        lost_send.status.code(),
        Some(11),
        "lost mail.send must exit 11: out={} err={}",
        String::from_utf8_lossy(&lost_send.stdout),
        String::from_utf8_lossy(&lost_send.stderr)
    );
    let lost_stderr = String::from_utf8_lossy(&lost_send.stderr);
    let retry_cmd = lost_stderr
        .lines()
        .next()
        .and_then(|l| l.split("Repeat with the same key: ").nth(1))
        .unwrap_or_else(|| panic!("missing retry command in stderr:\n{lost_stderr}"))
        .to_string();
    assert!(
        retry_cmd.contains("--idem ") && retry_cmd.contains("--actor ann"),
        "retry command incomplete: `{retry_cmd}`"
    );

    // Repeat the exact command printed by the shell (same session & same key).
    let retried_send = fos_json_ok(
        &plane.run_fos_on_sock(&proxy.sock, &plane.sessions, &format!("{retry_cmd} --json")),
        "retry lost mail.send",
    );
    let msg_id = req_str(&retried_send, "message_id", "retried send").to_string();
    assert_eq!(retried_send.get("replayed"), Some(&JsonVal::Bool(true)));
    assert_eq!(req_i64(&retried_send, "delivered_count", "retried send"), 1);

    // Count letters in `bob`'s inbox: MUST be exactly 1!
    let bob_in = fos_json_ok(
        &plane.run_fos_on_sock(
            &proxy.sock,
            &plane.sessions,
            "fos mail inbox --actor bob --json",
        ),
        "bob inbox after retry",
    );
    assert_eq!(req_i64(&bob_in, "count", "bob inbox after retry"), 1);
    let bob_msgs = bob_in
        .get("messages")
        .and_then(JsonVal::as_array)
        .expect("bob messages");
    assert_eq!(bob_msgs.len(), 1);
    assert_eq!(req_str(&bob_msgs[0], "message_id", "bob msg 0"), msg_id);
    assert_eq!(
        known_untrusted_text(&bob_msgs[0], "subject", "bob msg 0"),
        "lost reply test"
    );
    assert_eq!(
        known_untrusted_text(&bob_msgs[0], "body", "bob msg 0"),
        "deliver exactly once"
    );

    // Reusing the same key with a different body refuses with exit 4 (`IDEMPOTENCY_CONFLICT`)
    // and still leaves exactly 1 letter in `bob`'s inbox.
    let idem_key = retry_cmd
        .split("--idem ")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .expect("extract idem key from retry command");
    let conflict = plane.run_fos_on_sock(
        &proxy.sock,
        &plane.sessions,
        &format!(
            "fos mail send bob 'lost reply test' --body 'changed body' --idem {idem_key} --actor ann --json"
        ),
    );
    assert_eq!(
        conflict.status.code(),
        Some(4),
        "conflicting reuse of idem key must exit 4: out={} err={}",
        String::from_utf8_lossy(&conflict.stdout),
        String::from_utf8_lossy(&conflict.stderr)
    );
    let conflict_env =
        parse_json(String::from_utf8_lossy(&conflict.stdout).trim()).expect("parse conflict json");
    assert_eq!(
        conflict_env
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("IDEMPOTENCY_CONFLICT")
    );
    let bob_in_after_conflict = fos_json_ok(
        &plane.run_fos_on_sock(
            &proxy.sock,
            &plane.sessions,
            "fos mail inbox --actor bob --json",
        ),
        "bob inbox after conflict",
    );
    assert_eq!(
        req_i64(&bob_in_after_conflict, "count", "bob inbox after conflict"),
        1
    );

    // 2. Lost reply on `fos mail reply`: exit 11, retry delivers exactly 1 reply to `ann`.
    proxy.arm_drop_once("mail.reply");
    let lost_reply = plane.run_fos_on_sock(
        &proxy.sock,
        &plane.sessions,
        &format!("fos mail reply {msg_id} --body 'reply once only' --actor bob"),
    );
    assert_eq!(
        proxy.dropped(),
        2,
        "proxy must have dropped mail.reply reply"
    );
    assert_eq!(
        lost_reply.status.code(),
        Some(11),
        "lost mail.reply must exit 11: out={} err={}",
        String::from_utf8_lossy(&lost_reply.stdout),
        String::from_utf8_lossy(&lost_reply.stderr)
    );
    let reply_stderr = String::from_utf8_lossy(&lost_reply.stderr);
    let reply_retry_cmd = reply_stderr
        .lines()
        .next()
        .and_then(|l| l.split("Repeat with the same key: ").nth(1))
        .unwrap_or_else(|| panic!("missing reply retry command in stderr:\n{reply_stderr}"))
        .to_string();

    let retried_reply = fos_json_ok(
        &plane.run_fos_on_sock(
            &proxy.sock,
            &plane.sessions,
            &format!("{reply_retry_cmd} --json"),
        ),
        "retry lost mail.reply",
    );
    assert_eq!(retried_reply.get("replayed"), Some(&JsonVal::Bool(true)));
    assert_eq!(
        req_i64(&retried_reply, "delivered_count", "retried reply"),
        1
    );

    let ann_in = fos_json_ok(
        &plane.run_fos_on_sock(
            &proxy.sock,
            &plane.sessions,
            "fos mail inbox --actor ann --json",
        ),
        "ann inbox after reply retry",
    );
    assert_eq!(req_i64(&ann_in, "count", "ann inbox after reply retry"), 1);
    let ann_msgs = ann_in
        .get("messages")
        .and_then(JsonVal::as_array)
        .expect("ann messages");
    assert_eq!(ann_msgs.len(), 1);
    assert_eq!(req_str(&ann_msgs[0], "reply_to", "ann reply row"), msg_id);
    assert_eq!(
        known_untrusted_text(&ann_msgs[0], "body", "ann reply row"),
        "reply once only"
    );

    // 3. Lost reply on `echo hello | fos mail send …`: printed command has no `--body`,
    //    message says to feed the same body on stdin, and re-running with the same stdin
    //    exits 0 with `replayed=true`, 1 letter, body `"hello\n"`.
    proxy.arm_drop_once("mail.send");
    let lost_stdin_send = plane.run_fos_on_sock(
        &proxy.sock,
        &plane.sessions,
        "echo hello | fos mail send bob 'stdin lost' --actor ann",
    );
    assert_eq!(proxy.dropped(), 3, "proxy must drop stdin mail.send reply");
    assert_eq!(
        lost_stdin_send.status.code(),
        Some(11),
        "lost stdin mail.send must exit 11: out={} err={}",
        String::from_utf8_lossy(&lost_stdin_send.stdout),
        String::from_utf8_lossy(&lost_stdin_send.stderr)
    );
    let lost_stdin_err = String::from_utf8_lossy(&lost_stdin_send.stderr);
    let stdin_line = lost_stdin_err.lines().next().unwrap_or("");
    let stdin_retry_cmd = stdin_line
        .split("Repeat with the same key: ")
        .nth(1)
        .unwrap_or_else(|| panic!("missing stdin retry command:\n{lost_stdin_err}"))
        .to_string();
    assert!(
        stdin_line.contains("standard input")
            && !stdin_retry_cmd.contains("--body")
            && !stdin_retry_cmd.contains(r"\u{")
            && stdin_retry_cmd.contains("--idem ")
            && stdin_retry_cmd.contains("--actor ann"),
        "stdin retry output wrong:\n{lost_stdin_err}"
    );
    let retried_stdin_send = fos_json_ok(
        &plane.run_fos_on_sock(
            &proxy.sock,
            &plane.sessions,
            &format!("echo hello | {stdin_retry_cmd} --json"),
        ),
        "retry lost stdin mail.send",
    );
    let stdin_msg_id = req_str(&retried_stdin_send, "message_id", "retried stdin send").to_string();
    assert_eq!(
        retried_stdin_send.get("replayed"),
        Some(&JsonVal::Bool(true))
    );
    assert_eq!(
        req_i64(&retried_stdin_send, "delivered_count", "retried stdin send"),
        1
    );
    let bob_in_2 = fos_json_ok(
        &plane.run_fos_on_sock(
            &proxy.sock,
            &plane.sessions,
            "fos mail inbox --actor bob --json",
        ),
        "bob inbox after stdin send retry",
    );
    assert_eq!(req_i64(&bob_in_2, "count", "bob inbox after stdin send"), 2);
    let bob_msgs_2 = bob_in_2
        .get("messages")
        .and_then(JsonVal::as_array)
        .expect("bob messages 2");
    let stdin_row = bob_msgs_2
        .iter()
        .find(|r| req_str(r, "message_id", "row") == stdin_msg_id)
        .expect("stdin letter present");
    assert_eq!(
        known_untrusted_text(stdin_row, "body", "stdin letter"),
        "hello\n"
    );

    // 4. Same lost-reply stdin retry for `fos mail reply`.
    proxy.arm_drop_once("mail.reply");
    let lost_stdin_reply = plane.run_fos_on_sock(
        &proxy.sock,
        &plane.sessions,
        &format!("echo hello | fos mail reply {stdin_msg_id} --actor bob"),
    );
    assert_eq!(proxy.dropped(), 4, "proxy must drop stdin mail.reply reply");
    assert_eq!(
        lost_stdin_reply.status.code(),
        Some(11),
        "lost stdin mail.reply must exit 11: out={} err={}",
        String::from_utf8_lossy(&lost_stdin_reply.stdout),
        String::from_utf8_lossy(&lost_stdin_reply.stderr)
    );
    let lost_srep_err = String::from_utf8_lossy(&lost_stdin_reply.stderr);
    let srep_line = lost_srep_err.lines().next().unwrap_or("");
    let srep_retry_cmd = srep_line
        .split("Repeat with the same key: ")
        .nth(1)
        .unwrap_or_else(|| panic!("missing stdin reply retry command:\n{lost_srep_err}"))
        .to_string();
    assert!(
        srep_line.contains("standard input")
            && !srep_retry_cmd.contains("--body")
            && !srep_retry_cmd.contains(r"\u{")
            && srep_retry_cmd.contains("--idem ")
            && srep_retry_cmd.contains("--actor bob"),
        "stdin reply retry output wrong:\n{lost_srep_err}"
    );
    let retried_stdin_reply = fos_json_ok(
        &plane.run_fos_on_sock(
            &proxy.sock,
            &plane.sessions,
            &format!("echo hello | {srep_retry_cmd} --json"),
        ),
        "retry lost stdin mail.reply",
    );
    let srep_id = req_str(&retried_stdin_reply, "message_id", "retried stdin reply").to_string();
    assert_eq!(
        retried_stdin_reply.get("replayed"),
        Some(&JsonVal::Bool(true))
    );
    assert_eq!(
        req_i64(
            &retried_stdin_reply,
            "delivered_count",
            "retried stdin reply"
        ),
        1
    );
    let ann_in_2 = fos_json_ok(
        &plane.run_fos_on_sock(
            &proxy.sock,
            &plane.sessions,
            "fos mail inbox --actor ann --json",
        ),
        "ann inbox after stdin reply retry",
    );
    assert_eq!(
        req_i64(&ann_in_2, "count", "ann inbox after stdin reply"),
        2
    );
    let ann_msgs_2 = ann_in_2
        .get("messages")
        .and_then(JsonVal::as_array)
        .expect("ann messages 2");
    let srep_row = ann_msgs_2
        .iter()
        .find(|r| req_str(r, "message_id", "row") == srep_id)
        .expect("stdin reply present");
    assert_eq!(req_str(srep_row, "reply_to", "stdin reply"), stdin_msg_id);
    assert_eq!(
        known_untrusted_text(srep_row, "body", "stdin reply"),
        "hello\n"
    );

    // 5. Lost reply on `--body` with a tab (`\t`): `visible()` would change it, so printed
    //    command omits `--body` and repeating with the same body on stdin replays cleanly.
    proxy.arm_drop_once("mail.send");
    let lost_tab = plane.run_fos_on_sock(
        &proxy.sock,
        &plane.sessions,
        "fos mail send bob 'tab lost' --body 'a\tb' --actor ann",
    );
    assert_eq!(proxy.dropped(), 5, "proxy must drop tab mail.send reply");
    assert_eq!(
        lost_tab.status.code(),
        Some(11),
        "lost tab mail.send must exit 11: out={} err={}",
        String::from_utf8_lossy(&lost_tab.stdout),
        String::from_utf8_lossy(&lost_tab.stderr)
    );
    let lost_tab_err = String::from_utf8_lossy(&lost_tab.stderr);
    let tab_line = lost_tab_err.lines().next().unwrap_or("");
    let tab_retry_cmd = tab_line
        .split("Repeat with the same key: ")
        .nth(1)
        .unwrap_or_else(|| panic!("missing tab retry command:\n{lost_tab_err}"))
        .to_string();
    assert!(
        tab_line.contains("standard input")
            && !tab_retry_cmd.contains("--body")
            && !tab_retry_cmd.contains(r"\u{")
            && tab_retry_cmd.contains("--idem ")
            && tab_retry_cmd.contains("--actor ann"),
        "tab retry output wrong:\n{lost_tab_err}"
    );
    let retried_tab = fos_json_ok(
        &run_fos_on_sock_with_stdin(
            &plane,
            &proxy.sock,
            &plane.sessions,
            &format!("{tab_retry_cmd} --json"),
            b"a\tb",
        ),
        "retry lost tab mail.send",
    );
    let tab_msg_id = req_str(&retried_tab, "message_id", "retried tab send").to_string();
    assert_eq!(retried_tab.get("replayed"), Some(&JsonVal::Bool(true)));
    assert_eq!(req_i64(&retried_tab, "delivered_count", "retried tab"), 1);
    let bob_in_3 = fos_json_ok(
        &plane.run_fos_on_sock(
            &proxy.sock,
            &plane.sessions,
            "fos mail inbox --actor bob --json",
        ),
        "bob inbox after tab retry",
    );
    assert_eq!(req_i64(&bob_in_3, "count", "bob inbox after tab retry"), 3);
    let bob_msgs_3 = bob_in_3
        .get("messages")
        .and_then(JsonVal::as_array)
        .expect("bob messages 3");
    let tab_row = bob_msgs_3
        .iter()
        .find(|r| req_str(r, "message_id", "row") == tab_msg_id)
        .expect("tab letter present");
    assert_eq!(known_untrusted_text(tab_row, "body", "tab letter"), "a\tb");
}

#[test]
fn fos_lvb12_1_live_pagination_with_mid_walk_arrival() {
    let (fos_sh_bin, hosted_bin) = find_programs();
    let plane = LivePlane::start("ml-page", fos_sh_bin, hosted_bin);

    // Send 3 initial letters from `ann` to `bob`.
    let mut initial_ids = Vec::new();
    for (i, body) in [(1, "page 1"), (2, "page 2"), (3, "page 3")] {
        let sent = fos_json_ok(
            &plane.run_fos(&format!(
                "fos mail send bob 'letter {i}' --body '{body}' --actor ann --json"
            )),
            &format!("send letter {i}"),
        );
        initial_ids.push(req_str(&sent, "message_id", "initial send").to_string());
    }

    // Text-mode page 1 emits the exact continuation command.
    let page1_txt = plane.run_fos("fos mail inbox --limit 1 --actor bob");
    assert_eq!(
        page1_txt.status.code(),
        Some(0),
        "text page 1 failed: {}",
        String::from_utf8_lossy(&page1_txt.stderr)
    );
    let page1_stdout = String::from_utf8_lossy(&page1_txt.stdout);
    assert!(
        page1_stdout
            .lines()
            .any(|l| l.starts_with("next: fos mail inbox --after ")
                && l.ends_with(" --limit 1 --actor bob")),
        "text page 1 missing continuation line:\n{page1_stdout}"
    );

    // Walk `bob`'s inbox with `--limit 1`, delivering a 4th letter between page 1 and page 2.
    let mut cmd = "fos mail inbox --limit 1 --actor bob --json".to_string();
    let mut seen_ids = Vec::new();
    let mut seen_bodies = Vec::new();
    let mut arrived_id: Option<String> = None;
    let mut pages = 0usize;

    loop {
        pages += 1;
        assert!(pages <= 10, "inbox pagination did not terminate");
        let out = plane.run_fos(&cmd);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(0),
            "inbox page {pages} (`{cmd}`) failed: stdout={stdout} stderr={stderr}"
        );
        let env = parse_json(stdout.trim()).expect("parse inbox page env");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(true)));
        let data = env.get("data").expect("page data");
        assert_eq!(req_i64(data, "count", "inbox page"), 1);
        let msgs = data
            .get("messages")
            .and_then(JsonVal::as_array)
            .expect("page messages");
        assert_eq!(msgs.len(), 1);
        seen_ids.push(req_str(&msgs[0], "message_id", "page msg").to_string());
        seen_bodies.push(known_untrusted_text(&msgs[0], "body", "page msg").to_string());

        if pages == 1 {
            let arrived = fos_json_ok(
                &plane.run_fos(
                    "fos mail send bob 'letter 4' --body 'arrived mid-walk' --actor ann --json",
                ),
                "send mid-walk letter",
            );
            arrived_id = Some(req_str(&arrived, "message_id", "mid-walk send").to_string());
        }

        let truncated = data
            .get("truncated")
            .and_then(JsonVal::as_bool)
            .expect("truncated bool");
        if truncated {
            let next = env
                .get("commands")
                .and_then(JsonVal::as_array)
                .and_then(|a| a.first())
                .and_then(JsonVal::as_str)
                .unwrap_or_else(|| panic!("missing next command on page {pages}: {stdout}"));
            assert!(
                next.starts_with("fos mail inbox --after ")
                    && next.contains(" --limit 1")
                    && next.contains(" --actor bob"),
                "unexpected inbox next command: `{next}`"
            );
            cmd = format!("{next} --json");
        } else {
            break;
        }
    }

    let id4 = arrived_id.expect("mid-walk letter sent");
    let expected_ids = vec![
        initial_ids[0].clone(),
        initial_ids[1].clone(),
        initial_ids[2].clone(),
        id4.clone(),
    ];
    assert_eq!(pages, 4, "must walk 4 single-item pages");
    assert_eq!(
        seen_ids, expected_ids,
        "every letter including mid-walk arrival must appear once in order"
    );
    assert_eq!(
        seen_ids.iter().collect::<BTreeSet<_>>().len(),
        4,
        "no letter may repeat"
    );
    assert_eq!(
        seen_bodies,
        vec!["page 1", "page 2", "page 3", "arrived mid-walk"]
    );

    // Also walk `fos mail events --limit 1` while a 5th letter arrives between page 1 and page 2.
    let mut ev_cmd = "fos mail events --limit 1 --actor bob --json".to_string();
    let mut ev_ids = Vec::new();
    let mut arrived_ev_id: Option<String> = None;
    let mut ev_pages = 0usize;

    loop {
        ev_pages += 1;
        assert!(ev_pages <= 10, "events pagination did not terminate");
        let out = plane.run_fos(&ev_cmd);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(0),
            "events page {ev_pages} (`{ev_cmd}`) failed: stdout={stdout} stderr={stderr}"
        );
        let env = parse_json(stdout.trim()).expect("parse events page env");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(true)));
        let data = env.get("data").expect("events data");
        assert_eq!(req_i64(data, "count", "events page"), 1);
        let rows = data
            .get("events")
            .and_then(JsonVal::as_array)
            .expect("events rows");
        assert_eq!(rows.len(), 1);
        ev_ids.push(req_str(&rows[0], "message_id", "event row").to_string());

        if ev_pages == 1 {
            let arrived = fos_json_ok(
                &plane.run_fos(
                    "fos mail send bob 'letter 5' --body 'arrived during events' --actor ann --json",
                ),
                "send mid-events letter",
            );
            arrived_ev_id = Some(req_str(&arrived, "message_id", "mid-events send").to_string());
        }

        let truncated = data
            .get("truncated")
            .and_then(JsonVal::as_bool)
            .expect("events truncated bool");
        if truncated {
            let next = env
                .get("commands")
                .and_then(JsonVal::as_array)
                .and_then(|a| a.first())
                .and_then(JsonVal::as_str)
                .unwrap_or_else(|| {
                    panic!("missing events next command on page {ev_pages}: {stdout}")
                });
            assert!(
                next.starts_with("fos mail events --after ")
                    && next.contains(" --limit 1")
                    && next.contains(" --actor bob"),
                "unexpected events next command: `{next}`"
            );
            ev_cmd = format!("{next} --json");
        } else {
            break;
        }
    }

    let id5 = arrived_ev_id.expect("mid-events letter sent");
    let expected_ev_ids = vec![
        initial_ids[0].clone(),
        initial_ids[1].clone(),
        initial_ids[2].clone(),
        id4,
        id5,
    ];
    assert_eq!(ev_pages, 5);
    assert_eq!(ev_ids, expected_ev_ids);
    assert_eq!(ev_ids.iter().collect::<BTreeSet<_>>().len(), 5);
}

/// A session that can only read, from the file that all clients share: the shell shows what
/// there is, and the plane refuses every change, also after its restart and when the next
/// session takes the place of this one (`fos-j446s`).
#[test]
fn fos_j446s_a_read_only_session_reads_and_never_changes_from_the_shell() {
    use nervec::plane_session::{Next, PlaneSession};

    let (fos_sh_bin, hosted_bin) = find_programs();
    let mut plane = LivePlane::start("ro-shell", fos_sh_bin, hosted_bin);
    let log = plane.profile.join("witness.log");
    let session = |plane: &LivePlane| {
        let store = Some(plane.sessions.clone());
        PlaneSession::kept_in(store, &plane.nerve_sock(), "eve").expect("session of eve")
    };
    fos_json_ok(
        &plane.run_fos("fos mail send eve 'for you' --body 'read this' --actor ann --json"),
        "ann sends",
    );
    // `nervec fos session register --read-only` leaves this in the file.
    let mut own = session(&plane);
    own.register_as(true);
    let next = own.after(Some("SESSION_REQUIRED")).expect("keep a session");
    assert_eq!(next, Next::Introduce);

    let look = |plane: &LivePlane, label: &str| {
        let inbox = fos_json_ok(&plane.run_fos("fos mail inbox --actor eve --json"), label);
        let letters = inbox.get("messages").and_then(JsonVal::as_array);
        assert_eq!(letters.map(<[JsonVal]>::len), Some(1), "[{label}]");
    };
    let refused = |plane: &LivePlane, label: &str| {
        let before = fs::read(&log).expect("read the log");
        for script in [
            "fos mail send ann 'back' --body 'no' --actor eve --json",
            "fos lease acquire eve a.txt --json",
            "fos edit eve a.txt changed --json",
        ] {
            let out = plane.run_fos(script);
            let shown = String::from_utf8_lossy(&out.stdout).into_owned();
            assert_eq!(out.status.code(), Some(5), "[{label}] {script}: {shown}");
            let reply = parse_json(shown.trim()).expect("a refusal is JSON");
            let error = |key| reply.get("error").and_then(|e| e.get(key));
            let code = error("code").and_then(JsonVal::as_str);
            assert_eq!(
                code,
                Some("PERMISSION_DENIED"),
                "[{label}] {script}: {shown}"
            );
        }
        assert!(
            fs::read(&log).expect("read the log") == before,
            "[{label}] the log grew"
        );
        let file = fs::read_to_string(plane.workspace.join("a.txt")).expect("read a.txt");
        assert_eq!(file, "initial\n", "[{label}]");
    };
    look(&plane, "eve reads");
    refused(&plane, "eve");
    plane.restart();
    look(&plane, "eve reads after a restart");
    refused(&plane, "eve after a restart");

    // Its session is over. The next command introduces another one with the same limit.
    let secret = own.secret().expect("secret of eve").to_owned();
    let line = parse_json(&format!(
        r#"{{"request_id":"r","surface":"fos","principal":"eve","session":"{secret}","op_id":"eve-out","method":"session.end","args":{{}}}}"#
    ));
    let mut nerve = BufReader::new(UnixStream::connect(plane.nerve_sock()).expect("connect"));
    writeln!(
        nerve.get_mut(),
        "{}",
        line.expect("a request").to_json_string()
    )
    .expect("send session.end");
    let mut ended = String::new();
    nerve.read_line(&mut ended).expect("read the reply");
    let ended = parse_json(ended.trim()).expect("the reply is JSON");
    assert_eq!(ended.get("ok"), Some(&JsonVal::Bool(true)), "{ended:?}");
    look(&plane, "eve reads with the next session");
    assert_ne!(session(&plane).secret(), Some(secret.as_str()));
    refused(&plane, "eve with the next session");
}

/// The scenario of AGT.06 for G1: a lease and the other names of its file, the sender of a letter,
/// the cursor after a killed server, what a refusal tells, and the plane's own account of it. The
/// script also has to see each fault that it puts between the clients and the server.
#[test]
fn fos_808v_mail_and_leases_end_to_end() {
    let (fos_sh, hosted_plane) = find_programs();
    let out = Command::new("python3")
        .arg("-IB")
        .arg(live::repo_root().join("scripts/test_agt06_hosted_e2e.py"))
        .arg("--fos-sh")
        .arg(fos_sh)
        .arg("--hosted-plane")
        .arg(hosted_plane)
        .output()
        .expect("did-not-run: python3 does not start");
    assert!(
        out.status.success(),
        "the scenario ended with {:?}:\n{}\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Without an RAII guard around `workspace-serve` startup, a panic while parsing or
/// validating the `ready` line leaks the running server child process.
#[test]
fn live_plane_kills_child_on_unparseable_ready_line() {
    use std::os::unix::fs::PermissionsExt as _;

    let scratch = live::temp_root("bad-ready");
    fs::create_dir_all(&scratch).expect("mkdir scratch");
    let pid_file = scratch.join("child.pid");
    let written = scratch.join("written.sh");
    let fake_bin = scratch.join("fake-hosted-plane.sh");
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"workspace-init\" ]; then\n  exit 0\nfi\necho $$ > \"{}\"\nprintf 'not-valid-json\\n'\nexec sleep 30\n",
        pid_file.display()
    );
    fs::write(&written, script).expect("write fake script");
    let mut perms = fs::metadata(&written).expect("stat script").permissions();
    perms.set_mode(0o700);
    fs::set_permissions(&written, perms).expect("chmod script");
    // Another test can start a program while this process has a file open for writing. Its child
    // then has the file open too, and until it runs its own program nobody can run that file
    // ("Text file busy"). So the file that is run is never open in this process.
    let copied = Command::new("cp").arg(&written).arg(&fake_bin).status();
    assert!(copied.expect("start cp").success(), "cp of the fake script");

    let (fos_sh_bin, _) = find_programs();
    let res = std::panic::catch_unwind(move || {
        drop(LivePlane::start("bad-rdy-c", fos_sh_bin, fake_bin));
    });
    assert!(
        res.is_err(),
        "LivePlane::start must panic when ready line is invalid JSON"
    );

    let pid_text = fs::read_to_string(&pid_file).expect("fake script wrote pid");
    let pid = pid_text.trim();
    assert!(!pid.is_empty(), "empty pid file");
    let still_alive = Command::new("/bin/sh")
        .args(["-c", "kill -0 \"$1\" 2>/dev/null", "--", pid])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if still_alive {
        // Clean up any leaked child before failing the assertion.
        drop(
            Command::new("/bin/sh")
                .args(["-c", "kill -9 \"$1\" 2>/dev/null", "--", pid])
                .status(),
        );
    }
    drop(fs::remove_dir_all(&scratch));
    assert!(
        !still_alive,
        "LivePlane::start left child pid {pid} running after invalid ready line"
    );
}
