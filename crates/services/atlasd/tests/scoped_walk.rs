#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

#[path = "../../hosted-plane/tests/person/terminal.rs"]
mod terminal;

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atlasd::hosted::{self, Scope};
use atlasd::query::{self, Limits};
use atlasd::verify;
use hosted_plane::bus::HostedServer;
use hosted_plane::json::{JsonValue, parse_json};
use hosted_plane::migration::{ImportOptions, import_mail_archive, import_transcripts};
use hosted_plane::reply::exit_code;
use hosted_plane::witness::{ProfileJail, short_test_dir};
use hosted_plane::workflow::workspace_init;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = short_test_dir(tag);
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).expect("create temp dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn secret_for(tag: &str) -> String {
    let hex = blake3::hash(format!("scoped-walk-secret:{tag}").as_bytes()).to_hex();
    format!("fos-session-{hex}")
}

fn code_of(reply: &JsonValue) -> &str {
    reply
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_str)
        .unwrap_or("ok")
}

struct AgentClient {
    nerve_sock: PathBuf,
    oper_sock: PathBuf,
    secrets: BTreeMap<String, String>,
    seq: u64,
}

impl AgentClient {
    fn new(nerve_sock: &Path, oper_sock: &Path) -> Self {
        Self {
            nerve_sock: nerve_sock.to_path_buf(),
            oper_sock: oper_sock.to_path_buf(),
            secrets: BTreeMap::new(),
            seq: 0,
        }
    }

    fn roundtrip(sock: &Path, frame: &JsonValue) -> JsonValue {
        let mut stream = UnixStream::connect(sock).expect("connect unix socket");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .expect("set write timeout");
        let mut wire = frame.to_canonical_string();
        wire.push('\n');
        stream.write_all(wire.as_bytes()).expect("write request");
        stream.flush().expect("flush request");
        let mut line = String::new();
        let mut reader = BufReader::new(stream);
        reader.read_line(&mut line).expect("read reply line");
        parse_json(line.trim()).expect("parse reply json")
    }

    fn register(&mut self, principal: &str, operator: bool, spawner: Option<&str>) -> String {
        self.seq += 1;
        let secret = secret_for(&format!("{principal}-{operator}-{}", self.seq));
        let mut fields = vec![
            (
                "request_id",
                JsonValue::str_val(format!("req-{}", self.seq)),
            ),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val(principal)),
            ("tool_participating", JsonValue::Bool(true)),
            ("session", JsonValue::str_val(&secret)),
            (
                "op_id",
                JsonValue::str_val(format!("walk-reg-{}", self.seq)),
            ),
            ("method", JsonValue::str_val("session.register")),
            ("args", JsonValue::obj(vec![])),
        ];
        if let Some(parent) = spawner {
            let parent_secret = self
                .secrets
                .get(parent)
                .unwrap_or_else(|| panic!("unknown spawner `{parent}`"));
            fields.push(("spawner", JsonValue::str_val(parent_secret)));
        }
        let sock = if operator {
            &self.oper_sock
        } else {
            &self.nerve_sock
        };
        let rep = Self::roundtrip(sock, &JsonValue::obj(fields));
        assert_eq!(code_of(&rep), "ok", "register {principal}: {rep:?}");
        let sid = rep
            .get("data")
            .and_then(|d| d.get("session_id"))
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_owned();
        let key = if operator {
            format!("op:{principal}")
        } else {
            principal.to_owned()
        };
        self.secrets.insert(key, secret);
        sid
    }

    fn call(
        &mut self,
        principal: &str,
        operator: bool,
        method: &str,
        args: JsonValue,
    ) -> JsonValue {
        self.seq += 1;
        let key = if operator {
            format!("op:{principal}")
        } else {
            principal.to_owned()
        };
        let secret = self
            .secrets
            .get(&key)
            .unwrap_or_else(|| panic!("principal `{key}` not registered"))
            .clone();
        let frame = JsonValue::obj(vec![
            (
                "request_id",
                JsonValue::str_val(format!("req-{}", self.seq)),
            ),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val(principal)),
            ("tool_participating", JsonValue::Bool(true)),
            ("session", JsonValue::str_val(&secret)),
            ("op_id", JsonValue::str_val(format!("op-walk-{}", self.seq))),
            ("method", JsonValue::str_val(method)),
            ("args", args),
        ]);
        let sock = if operator {
            &self.oper_sock
        } else {
            &self.nerve_sock
        };
        Self::roundtrip(sock, &frame)
    }

    fn approve(
        &mut self,
        proposer: &str,
        approval_id: &str,
        effect_method: &str,
        effect_args: JsonValue,
    ) {
        let encoded = effect_args.to_canonical_string();
        let nonce = format!("nonce-{approval_id}");
        let ch = self.call(
            proposer,
            false,
            "approval.challenge",
            JsonValue::obj(vec![
                ("operation_id", JsonValue::str_val(approval_id)),
                ("effect_method", JsonValue::str_val(effect_method)),
                ("effect_args", JsonValue::str_val(&encoded)),
                (
                    "compensation_summary",
                    JsonValue::str_val("walk reversible"),
                ),
                ("presence_nonce", JsonValue::str_val(&nonce)),
                ("ttl_ms", JsonValue::str_val("3600000")),
            ]),
        );
        assert_eq!(code_of(&ch), "ok", "challenge {approval_id}: {ch:?}");
        let digest = ch
            .get("data")
            .and_then(|d| d.get("canonical_digest"))
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_owned();
        let vote = self.call(
            "op",
            true,
            "approval.vote",
            JsonValue::obj(vec![
                ("operation_id", JsonValue::str_val(approval_id)),
                ("signed_challenge_digest", JsonValue::str_val(&digest)),
                (
                    "presented_compensation_summary",
                    JsonValue::str_val("walk reversible"),
                ),
                ("presence_nonce", JsonValue::str_val(&nonce)),
                ("approved", JsonValue::Bool(true)),
            ]),
        );
        assert_eq!(code_of(&vote), "ok", "vote {approval_id}: {vote:?}");
    }
}

fn check_atlasd_step(
    step: &str,
    profile_dir: &Path,
    scopes: &[(&str, &str)],
    failures: &mut Vec<String>,
) {
    let full = match query::open(profile_dir, None) {
        Ok(store) => store,
        Err(err) => {
            failures.push(format!("{step}: atlasd query::open failed: {err}"));
            return;
        }
    };
    let table_queries = [
        (
            "events",
            "SELECT seq, kind, op_id, payload FROM events ORDER BY seq",
        ),
        (
            "operations",
            "SELECT op_id, principal, method, state, intent_seq, commit_seq, receipt \
             FROM operations WHERE valid_to_seq IS NULL ORDER BY op_id",
        ),
        (
            "sessions",
            "SELECT session_id, principal, alias FROM sessions WHERE valid_to_seq IS NULL ORDER BY session_id",
        ),
        (
            "leases",
            "SELECT path, lease_id, holder, reason FROM leases WHERE valid_to_seq IS NULL ORDER BY path",
        ),
        (
            "slots",
            "SELECT slot_id, pool, holder, session_id FROM slots WHERE valid_to_seq IS NULL ORDER BY slot_id",
        ),
        (
            "mail",
            "SELECT message_id, sender, recipient, acked FROM mail WHERE valid_to_seq IS NULL ORDER BY message_id",
        ),
        (
            "mail_admissions",
            "SELECT op_id, principal, method, message_id FROM mail_admissions ORDER BY op_id",
        ),
        (
            "depot_roots",
            "SELECT domain, root_name, owner FROM depot_roots WHERE valid_to_seq IS NULL ORDER BY domain, root_name",
        ),
    ];

    for &(principal, session) in scopes {
        let scope = Scope {
            principal: principal.to_owned(),
            session: Some(session.to_owned()),
        };
        let mut scoped = match hosted::assemble_scoped(&full, &scope, None) {
            Ok(s) => s,
            Err(err) => {
                failures.push(format!(
                    "{step}: assemble_scoped failed for `{principal}` (`{session}`): {err:?}"
                ));
                continue;
            }
        };
        for (table, sql) in table_queries {
            if let Err(err) = query::answer(&mut scoped, sql, Limits::default()) {
                failures.push(format!(
                    "{step}: scoped query on `{table}` failed for `{principal}`: {err}"
                ));
            }
        }
    }
}

fn check_atlasd_cli_and_verify(
    step: &str,
    profile_dir: &Path,
    receipt_dir: &Path,
    scopes: &[(&str, &str)],
    failures: &mut Vec<String>,
) {
    let profile_str = profile_dir.to_str().unwrap();
    let queries = [
        (
            "events",
            "SELECT seq, kind, op_id, payload FROM events ORDER BY seq, kind, op_id, payload",
        ),
        (
            "operations",
            "SELECT op_id, method, state, intent_seq, commit_seq, receipt \
             FROM operations WHERE valid_to_seq IS NULL \
             ORDER BY op_id, method, state, intent_seq, commit_seq, receipt",
        ),
    ];
    for &(principal, session) in scopes {
        for (label, sql) in queries {
            let reply = query::command(&[
                "--profile".to_owned(),
                profile_str.to_owned(),
                "--as".to_owned(),
                principal.to_owned(),
                "--session".to_owned(),
                session.to_owned(),
                "--verifiable".to_owned(),
                sql.to_owned(),
            ]);
            if exit_code(&reply) != 0 {
                failures.push(format!(
                    "{step}: atlasd query CLI ({label}) failed for `{principal}`: {reply:?}"
                ));
                continue;
            }
            let Some(receipt) = reply.get("meta").and_then(|m| m.get("receipt")) else {
                failures.push(format!(
                    "{step}: atlasd query CLI ({label}) missing meta.receipt for `{principal}`"
                ));
                continue;
            };
            let receipt_path = receipt_dir.join(format!(
                "{step}-{label}-{}.json",
                principal.replace(':', "_")
            ));
            fs::write(&receipt_path, receipt.to_canonical_string()).expect("write receipt");
            let ver = verify::command(&[
                "--profile".to_owned(),
                profile_str.to_owned(),
                "--receipt".to_owned(),
                receipt_path.to_str().unwrap().to_owned(),
                "--sql".to_owned(),
                sql.to_owned(),
                "--as".to_owned(),
                principal.to_owned(),
                "--session".to_owned(),
                session.to_owned(),
            ]);
            let verdict = ver
                .get("data")
                .and_then(|d| d.get("verdict"))
                .and_then(JsonValue::as_str);
            if exit_code(&ver) != 0 || verdict != Some("matches") {
                failures.push(format!(
                    "{step}: atlasd verify CLI ({label}) failed for `{principal}`: {ver:?}"
                ));
            }
        }
    }
}

#[test]
fn atlasd_scoped_queries_succeed_after_every_record_kind() {
    let base = TempDir::new("w");
    let profile_dir = base.path().join("p");
    let ws_dir = base.path().join("ws");
    let receipt_dir = base.path().join("rcpt");
    let worker_dir = base.path().join("wk");
    fs::create_dir_all(&profile_dir).unwrap();
    fs::create_dir_all(&ws_dir).unwrap();
    fs::create_dir_all(&receipt_dir).unwrap();
    fs::create_dir_all(&worker_dir).unwrap();

    let worker_path = worker_dir.join("worker.py");
    fs::write(
        &worker_path,
        r#"#!/usr/bin/env python3
import json, os, socket, sys
args = sys.argv[1:]
name = args[args.index("--name") + 1]
sock_path = args[args.index("--sock") + 1]
region = int(args[args.index("--region") + 1])
gen = int(args[args.index("--gen") + 1])
if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(4)
print(json.dumps({"ready": True, "service": name, "pid": os.getpid(), "region": region, "gen": gen, "sock": sock_path}), flush=True)
while True:
    conn, _ = srv.accept()
    raw = conn.recv(4096).decode()
    op = json.loads(raw).get("op") if raw.strip() else ""
    if op == "shutdown":
        conn.sendall((json.dumps({"ok": True, "stopping": True, "pid": os.getpid()}) + "\n").encode())
        conn.close()
        break
    conn.sendall((json.dumps({"ok": True, "service": name, "pid": os.getpid(), "region": region, "gen": gen, "token_digest": "ok"}) + "\n").encode())
    conn.close()
"#,
    )
    .unwrap();
    fs::set_permissions(&worker_path, fs::Permissions::from_mode(0o700)).unwrap();

    let ws_canon = fs::canonicalize(&ws_dir).unwrap();
    workspace_init(&profile_dir, &ws_canon, 1000, 2, 1).unwrap();
    let jail = ProfileJail::open(&profile_dir).unwrap();
    let server = HostedServer::start_with_workspace(jail, ws_canon).unwrap();
    let mut lease_clock = now_ms();
    {
        let mut st = server.state().lock().unwrap();
        st.faults_mut().lease_clock_ms = Some(lease_clock);
        st.faults_mut().service_worker_bin = Some(worker_path.clone());
        st.faults_mut().service_worker_limit = Some(Duration::from_secs(10));
    }

    let person = terminal::Terminal::beside(server.operator_socket());
    let mut cli = AgentClient::new(server.nerve_socket(), person.door());
    let _op_sid = cli.register("op", true, None);
    let ann_sid = cli.register("ann", false, None);
    let bob_sid = cli.register("bob", false, None);
    let kid_sid = cli.register("kid", false, Some("ann"));
    let sys_sid = cli.register("admin:sys", false, None);
    let net_sid = cli.register("admin:net", false, None);
    let eve_sid = cli.register("eve", false, None);

    let live_all: [(&str, &str); 6] = [
        ("ann", ann_sid.as_str()),
        ("bob", bob_sid.as_str()),
        ("kid", kid_sid.as_str()),
        ("admin:sys", sys_sid.as_str()),
        ("admin:net", net_sid.as_str()),
        ("eve", eve_sid.as_str()),
    ];
    let mut failures: Vec<String> = Vec::new();
    let mut cap_n: u64 = 0;

    let mut verify_step = |step: &str, cli: &mut AgentClient, scopes: &[(&str, &str)]| {
        check_atlasd_step(step, &profile_dir, scopes, &mut failures);
        for &(who, _) in scopes {
            cap_n += 1;
            let cap = cli.call(
                who,
                false,
                "anchor.capture",
                JsonValue::obj(vec![(
                    "anchor_id",
                    JsonValue::str_val(format!("sw-cap-{cap_n}")),
                )]),
            );
            if code_of(&cap) != "ok" {
                failures.push(format!("{step}: {who} anchor.capture failed: {cap:?}"));
            }
        }
        check_atlasd_step(
            &format!("{step}_after_capture"),
            &profile_dir,
            scopes,
            &mut failures,
        );
    };

    verify_step("sessions_with_child", &mut cli, &live_all);

    // 1. Letters in both directions: send, mark_read, ack, reply.
    let m_ab = cli.call(
        "ann",
        false,
        "mail.send",
        JsonValue::obj(vec![
            ("recipient", JsonValue::str_val("bob")),
            ("idempotency_key", JsonValue::str_val("sw-m-ab")),
            ("subject", JsonValue::str_val("from ann")),
            ("body", JsonValue::str_val("hello bob")),
        ]),
    );
    assert_eq!(code_of(&m_ab), "ok", "{m_ab:?}");
    let msg_ab = m_ab
        .get("data")
        .and_then(|d| d.get("message_id"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    verify_step("mail_send_ann_to_bob", &mut cli, &live_all);

    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "mail.mark_read",
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val(&msg_ab)),
                ("idempotency_key", JsonValue::str_val("sw-read-bob")),
            ]),
        )),
        "ok"
    );
    verify_step("mail_mark_read_bob", &mut cli, &live_all);

    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "mail.ack",
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val(&msg_ab)),
                ("idempotency_key", JsonValue::str_val("sw-ack-bob")),
            ]),
        )),
        "ok"
    );
    verify_step("mail_ack_bob", &mut cli, &live_all);

    let rep_ba = cli.call(
        "bob",
        false,
        "mail.reply",
        JsonValue::obj(vec![
            ("message_id", JsonValue::str_val(&msg_ab)),
            ("subject", JsonValue::str_val("re: from ann")),
            ("body", JsonValue::str_val("reply from bob")),
            ("idempotency_key", JsonValue::str_val("sw-rep-ba")),
        ]),
    );
    assert_eq!(code_of(&rep_ba), "ok", "{rep_ba:?}");
    let msg_ba_reply = rep_ba
        .get("data")
        .and_then(|d| d.get("message_id"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "mail.mark_read",
            JsonValue::obj(vec![("message_id", JsonValue::str_val(&msg_ba_reply))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "mail.ack",
            JsonValue::obj(vec![("message_id", JsonValue::str_val(&msg_ba_reply))]),
        )),
        "ok"
    );
    verify_step("mail_reply_and_settle_ann", &mut cli, &live_all);

    // 2. Contacts (policy, request, accept, block, refused send, send after block/unblock).
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "mail.contact.policy",
            JsonValue::obj(vec![("policy", JsonValue::str_val("contacts_only"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "mail.contact.request",
            JsonValue::obj(vec![
                ("to", JsonValue::str_val("bob")),
                ("reason", JsonValue::str_val("pair work")),
                ("idempotency_key", JsonValue::str_val("sw-cr-1")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "mail.contact.respond",
            JsonValue::obj(vec![
                ("from", JsonValue::str_val("ann")),
                ("accept", JsonValue::Bool(true)),
                ("idempotency_key", JsonValue::str_val("sw-resp-ok")),
            ]),
        )),
        "ok"
    );
    verify_step("contacts_policy_request_approve", &mut cli, &live_all);

    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "mail.contact.respond",
            JsonValue::obj(vec![
                ("from", JsonValue::str_val("ann")),
                ("accept", JsonValue::Bool(false)),
            ]),
        )),
        "ok"
    );
    let blocked = cli.call(
        "ann",
        false,
        "mail.send",
        JsonValue::obj(vec![
            ("recipient", JsonValue::str_val("bob")),
            ("idempotency_key", JsonValue::str_val("sw-m-blocked")),
            ("subject", JsonValue::str_val("blocked")),
            ("body", JsonValue::str_val("no")),
        ]),
    );
    assert_eq!(code_of(&blocked), "CONTACT_BLOCKED", "{blocked:?}");
    let m_after_block = cli.call(
        "bob",
        false,
        "mail.send",
        JsonValue::obj(vec![
            ("recipient", JsonValue::str_val("ann")),
            ("idempotency_key", JsonValue::str_val("sw-m-after-block")),
            ("subject", JsonValue::str_val("post-block")),
            ("body", JsonValue::str_val("from blocker")),
        ]),
    );
    assert_eq!(code_of(&m_after_block), "ok", "{m_after_block:?}");
    let msg_after_block = m_after_block
        .get("data")
        .and_then(|d| d.get("message_id"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "mail.ack",
            JsonValue::obj(vec![("message_id", JsonValue::str_val(&msg_after_block))]),
        )),
        "ok"
    );
    verify_step("contacts_block_and_mail_after_block", &mut cli, &live_all);

    // 3. Leases: own, conflict, renew, release, self-revoke, approved foreign revoke, expire.
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.lease.acquire",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/own.rs")),
                ("reason", JsonValue::str_val("ann private reason")),
                ("ttl_ms", JsonValue::str_val("60000")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "lease.acquire",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/own.rs")),
                ("ttl_ms", JsonValue::str_val("60000")),
            ]),
        )),
        "LEASE_CONFLICT"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "lease.renew",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/own.rs")),
                ("ttl_ms", JsonValue::str_val("120000")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "lease.release",
            JsonValue::obj(vec![("path", JsonValue::str_val("src/own.rs"))]),
        )),
        "ok"
    );
    verify_step("lease_own_conflict_renew_release", &mut cli, &live_all);

    let for_acq = cli.call(
        "ann",
        false,
        "workspace.lease.acquire",
        JsonValue::obj(vec![
            ("path", JsonValue::str_val("src/forrev.rs")),
            ("reason", JsonValue::str_val("ann rev secret")),
            ("ttl_ms", JsonValue::str_val("60000")),
        ]),
    );
    assert_eq!(code_of(&for_acq), "ok", "{for_acq:?}");
    let for_id = for_acq
        .get("data")
        .and_then(|d| d.get("lease_id"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    cli.approve(
        "bob",
        "sw-appr-rev",
        "lease.revoke",
        JsonValue::obj(vec![
            ("path", JsonValue::str_val("src/forrev.rs")),
            ("lease_id", JsonValue::str_val(&for_id)),
        ]),
    );
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "lease.revoke",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/forrev.rs")),
                ("lease_id", JsonValue::str_val(&for_id)),
                ("approval_op_id", JsonValue::str_val("sw-appr-rev")),
                ("idempotency_key", JsonValue::str_val("sw-rev-k1")),
            ]),
        )),
        "ok"
    );
    verify_step("lease_foreign_revoked_and_approved", &mut cli, &live_all);

    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "lease.acquire",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/exp.rs")),
                ("ttl_ms", JsonValue::str_val("5000")),
            ]),
        )),
        "ok"
    );
    lease_clock += 10_000;
    server.state().lock().unwrap().faults_mut().lease_clock_ms = Some(lease_clock);
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "lease.acquire",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/exp.rs")),
                ("ttl_ms", JsonValue::str_val("60000")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "lease.release",
            JsonValue::obj(vec![("path", JsonValue::str_val("src/exp.rs"))]),
        )),
        "ok"
    );
    verify_step("lease_expired", &mut cli, &live_all);

    // 4. Slots: configure pool via approved config.commit, acquire, renew, child acquire, release.
    let head0 = cli
        .call("admin:sys", false, "config.get", JsonValue::obj(vec![]))
        .get("data")
        .and_then(|d| d.get("authority_head"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    let pool_args = JsonValue::obj(vec![
        ("expected_head", JsonValue::str_val(&head0)),
        (
            "changes",
            JsonValue::obj(vec![("slots.build", JsonValue::Int(2))]),
        ),
    ]);
    cli.approve("admin:sys", "sw-appr-pool", "config.commit", pool_args);
    assert_eq!(
        code_of(&cli.call(
            "admin:sys",
            false,
            "config.commit",
            JsonValue::obj(vec![
                ("expected_head", JsonValue::str_val(&head0)),
                (
                    "changes",
                    JsonValue::obj(vec![("slots.build", JsonValue::Int(2))]),
                ),
                ("approval_op_id", JsonValue::str_val("sw-appr-pool")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "slot.acquire",
            JsonValue::obj(vec![
                ("pool", JsonValue::str_val("build")),
                ("ttl_ms", JsonValue::str_val("60000")),
                ("idempotency_key", JsonValue::str_val("sw-slot-acq")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "slot.renew",
            JsonValue::obj(vec![
                ("pool", JsonValue::str_val("build")),
                ("ttl_ms", JsonValue::str_val("120000")),
                ("idempotency_key", JsonValue::str_val("sw-slot-ren")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "kid",
            false,
            "slot.acquire",
            JsonValue::obj(vec![
                ("pool", JsonValue::str_val("build")),
                ("ttl_ms", JsonValue::str_val("60000")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "slot.release",
            JsonValue::obj(vec![("pool", JsonValue::str_val("build"))]),
        )),
        "ok"
    );
    verify_step("slots_lifecycle", &mut cli, &live_all);

    // 5. Branches, edits, promotions, discard, undo.
    for who_name in ["ann", "bob"] {
        assert_eq!(
            code_of(&cli.call(
                who_name,
                false,
                "workspace.budget.carve",
                JsonValue::obj(vec![
                    ("agent", JsonValue::str_val(who_name)),
                    ("amount", JsonValue::str_val("50")),
                ]),
            )),
            "ok"
        );
    }
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "lease.acquire",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/w.rs")),
                ("ttl_ms", JsonValue::str_val("120000")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.edit",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/w.rs")),
                ("content", JsonValue::str_val("v1\n")),
                ("cost", JsonValue::str_val("2")),
                ("idempotency_key", JsonValue::str_val("sw-edit-k1")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.fork",
            JsonValue::obj(vec![("branch", JsonValue::str_val("br-own"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.fork.edit",
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val("br-own")),
                ("path", JsonValue::str_val("src/w.rs")),
                ("content", JsonValue::str_val("v2\n")),
                ("cost", JsonValue::str_val("2")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.promote",
            JsonValue::obj(vec![("branch", JsonValue::str_val("br-own"))]),
        )),
        "ok"
    );
    verify_step("workspace_edit_fork_promote", &mut cli, &live_all);

    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "workspace.fork",
            JsonValue::obj(vec![("branch", JsonValue::str_val("br-bob"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "workspace.fork.edit",
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val("br-bob")),
                ("path", JsonValue::str_val("src/w.rs")),
                ("content", JsonValue::str_val("v3\n")),
                ("cost", JsonValue::str_val("2")),
            ]),
        )),
        "ok"
    );
    cli.approve(
        "bob",
        "sw-appr-promo",
        "workspace.promote",
        JsonValue::obj(vec![
            ("branch", JsonValue::str_val("br-bob")),
            ("force", JsonValue::Bool(true)),
        ]),
    );
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "workspace.promote",
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val("br-bob")),
                ("force", JsonValue::Bool(true)),
                ("approval_op_id", JsonValue::str_val("sw-appr-promo")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.fork",
            JsonValue::obj(vec![("branch", JsonValue::str_val("br-drop"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.discard",
            JsonValue::obj(vec![("branch", JsonValue::str_val("br-drop"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "lease.release",
            JsonValue::obj(vec![("path", JsonValue::str_val("src/w.rs"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "workspace.undo",
            JsonValue::obj(vec![("agent", JsonValue::str_val("bob"))]),
        )),
        "ok"
    );
    verify_step(
        "workspace_approved_promote_discard_undo",
        &mut cli,
        &live_all,
    );

    // 6. Services: start, restart, stop, fault.
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "service.start",
            JsonValue::obj(vec![("name", JsonValue::str_val("svc-a"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "service.restart",
            JsonValue::obj(vec![("name", JsonValue::str_val("svc-a"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "service.stop",
            JsonValue::obj(vec![("name", JsonValue::str_val("svc-a"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "service.start",
            JsonValue::obj(vec![("name", JsonValue::str_val("svc-b"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "service.fault",
            JsonValue::obj(vec![("name", JsonValue::str_val("svc-b"))]),
        )),
        "ok"
    );
    verify_step("services_start_restart_stop_fault", &mut cli, &live_all);

    // 7. Approvals: expired challenge and returned approval (`approval.return`).
    let ch_exp = cli.call(
        "ann",
        false,
        "approval.challenge",
        JsonValue::obj(vec![
            ("operation_id", JsonValue::str_val("sw-appr-expired")),
            ("effect_method", JsonValue::str_val("exposure.grant")),
            ("effect_args", JsonValue::str_val(r#"{"amount":"10"}"#)),
            ("compensation_summary", JsonValue::str_val("expires soon")),
            ("presence_nonce", JsonValue::str_val("nonce-sw-exp")),
            ("ttl_ms", JsonValue::str_val("1")),
        ]),
    );
    assert_eq!(code_of(&ch_exp), "ok", "{ch_exp:?}");
    std::thread::sleep(Duration::from_millis(15));
    let exp_digest = ch_exp
        .get("data")
        .and_then(|d| d.get("canonical_digest"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    assert_eq!(
        code_of(&cli.call(
            "op",
            true,
            "approval.vote",
            JsonValue::obj(vec![
                ("operation_id", JsonValue::str_val("sw-appr-expired")),
                ("signed_challenge_digest", JsonValue::str_val(&exp_digest)),
                (
                    "presented_compensation_summary",
                    JsonValue::str_val("expires soon"),
                ),
                ("presence_nonce", JsonValue::str_val("nonce-sw-exp")),
                ("approved", JsonValue::Bool(true)),
            ]),
        )),
        "CHALLENGE_EXPIRED"
    );
    cli.approve(
        "ann",
        "sw-appr-return",
        "workspace.epoch.advance",
        JsonValue::obj(vec![("epoch", JsonValue::str_val("0"))]),
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.epoch.advance",
            JsonValue::obj(vec![
                ("epoch", JsonValue::str_val("0")),
                ("approval_op_id", JsonValue::str_val("sw-appr-return")),
            ]),
        )),
        "STALE_EPOCH"
    );
    verify_step("approvals_expired_and_returned", &mut cli, &live_all);

    // 8. Trials (confirmed, reverted) and rollback.
    let head1 = cli
        .call("admin:net", false, "config.get", JsonValue::obj(vec![]))
        .get("data")
        .and_then(|d| d.get("authority_head"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    cli.approve(
        "admin:net",
        "sw-appr-t-ok",
        "config.trial.start",
        JsonValue::obj(vec![
            ("trial_id", JsonValue::str_val("sw-t-ok")),
            ("expected_head", JsonValue::str_val(&head1)),
            (
                "changes",
                JsonValue::obj(vec![(
                    "net.dns.nameserver",
                    JsonValue::str_val("10.0.0.51"),
                )]),
            ),
            ("window_ms", JsonValue::str_val("60000")),
        ]),
    );
    assert_eq!(
        code_of(&cli.call(
            "admin:net",
            false,
            "config.trial.start",
            JsonValue::obj(vec![
                ("trial_id", JsonValue::str_val("sw-t-ok")),
                ("expected_head", JsonValue::str_val(&head1)),
                (
                    "changes",
                    JsonValue::obj(vec![(
                        "net.dns.nameserver",
                        JsonValue::str_val("10.0.0.51")
                    )]),
                ),
                ("window_ms", JsonValue::str_val("60000")),
                ("approval_op_id", JsonValue::str_val("sw-appr-t-ok")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "admin:net",
            false,
            "config.trial.eval",
            JsonValue::obj(vec![("health_credited", JsonValue::Bool(true))]),
        )),
        "ok"
    );
    verify_step("config_trial_confirmed", &mut cli, &live_all);

    let head2 = cli
        .call("admin:net", false, "config.get", JsonValue::obj(vec![]))
        .get("data")
        .and_then(|d| d.get("authority_head"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    cli.approve(
        "admin:net",
        "sw-appr-t-rev",
        "config.trial.start",
        JsonValue::obj(vec![
            ("trial_id", JsonValue::str_val("sw-t-rev")),
            ("expected_head", JsonValue::str_val(&head2)),
            (
                "changes",
                JsonValue::obj(vec![(
                    "net.dns.nameserver",
                    JsonValue::str_val("10.0.0.52"),
                )]),
            ),
            ("window_ms", JsonValue::str_val("60000")),
        ]),
    );
    assert_eq!(
        code_of(&cli.call(
            "admin:net",
            false,
            "config.trial.start",
            JsonValue::obj(vec![
                ("trial_id", JsonValue::str_val("sw-t-rev")),
                ("expected_head", JsonValue::str_val(&head2)),
                (
                    "changes",
                    JsonValue::obj(vec![(
                        "net.dns.nameserver",
                        JsonValue::str_val("10.0.0.52")
                    )]),
                ),
                ("window_ms", JsonValue::str_val("60000")),
                ("approval_op_id", JsonValue::str_val("sw-appr-t-rev")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "admin:net",
            false,
            "config.trial.eval",
            JsonValue::obj(vec![("health_credited", JsonValue::Bool(false))]),
        )),
        "ok"
    );
    cli.approve(
        "admin:net",
        "sw-appr-rb",
        "config.rollback",
        JsonValue::obj(vec![("target_revision", JsonValue::str_val("1"))]),
    );
    assert_eq!(
        code_of(&cli.call(
            "admin:net",
            false,
            "config.rollback",
            JsonValue::obj(vec![
                ("target_revision", JsonValue::str_val("1")),
                ("approval_op_id", JsonValue::str_val("sw-appr-rb")),
            ]),
        )),
        "ok"
    );
    verify_step("config_trial_reverted_and_rollback", &mut cli, &live_all);

    // 9. Exposures: grant, reserve, cancel, reconcile.
    cli.approve(
        "ann",
        "sw-appr-grant",
        "exposure.grant",
        JsonValue::obj(vec![("amount", JsonValue::str_val("200"))]),
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "exposure.grant",
            JsonValue::obj(vec![
                ("amount", JsonValue::str_val("200")),
                ("approval_op_id", JsonValue::str_val("sw-appr-grant")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "exposure.reserve",
            JsonValue::obj(vec![
                ("res_id", JsonValue::str_val("sw-res-1")),
                ("max_exposure", JsonValue::str_val("40")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "exposure.cancel",
            JsonValue::obj(vec![("res_id", JsonValue::str_val("sw-res-1"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "exposure.reconcile",
            JsonValue::obj(vec![
                ("res_id", JsonValue::str_val("sw-res-1")),
                ("actual_usage", JsonValue::str_val("15")),
            ]),
        )),
        "ok"
    );
    verify_step("exposures_lifecycle", &mut cli, &live_all);

    // 10. Child session renew and end (expiring child's slot).
    assert_eq!(
        code_of(&cli.call("kid", false, "session.renew", JsonValue::obj(vec![]))),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "session.end",
            JsonValue::obj(vec![("name", JsonValue::str_val("kid"))]),
        )),
        "ok"
    );
    let after_kid: [(&str, &str); 5] = [
        ("ann", ann_sid.as_str()),
        ("bob", bob_sid.as_str()),
        ("admin:sys", sys_sid.as_str()),
        ("admin:net", net_sid.as_str()),
        ("eve", eve_sid.as_str()),
    ];
    verify_step("session_child_ended", &mut cli, &after_kid);

    // 11. Shut down server cleanly, import archive mail and transcripts, and verify atlasd
    //     scoped assembly, CLI query, and verifiable receipt verification across all readers.
    drop(person);
    assert!(server.shutdown().expect("shutdown server"));

    let mail_arch = base.path().join("mail-arch");
    let msg_dir = mail_arch.join("projects/demo/messages/2026/12");
    fs::create_dir_all(&msg_dir).unwrap();
    let raw_mail = concat!(
        "---json\n",
        "{\n",
        "  \"id\": 401,\n",
        "  \"from\": \"bob\",\n",
        "  \"to\": [\"ann\"],\n",
        "  \"cc\": [],\n",
        "  \"bcc\": [],\n",
        "  \"subject\": \"archived handoff\",\n",
        "  \"created\": \"2026-12-22T04:16:18.000000Z\",\n",
        "  \"thread_id\": null,\n",
        "  \"topic\": null,\n",
        "  \"project\": \"/srv/demo\",\n",
        "  \"project_slug\": \"demo\",\n",
        "  \"importance\": \"normal\",\n",
        "  \"ack_required\": false,\n",
        "  \"attachments\": []\n",
        "}\n",
        "---\n",
        "archived mail body\n"
    );
    fs::write(
        msg_dir.join("2026-12-22T04-16-18Z__archived-handoff__401.md"),
        raw_mail.as_bytes(),
    )
    .unwrap();
    let tr_src = base.path().join("codex-src");
    let tr_dir = tr_src.join("2026/12/22");
    fs::create_dir_all(&tr_dir).unwrap();
    let raw_tr = "{\"id\":\"codex-sw-1\",\"timestamp\":\"2026-12-22T06:00:00Z\",\"instructions\":\"walk prompt\"}\n\
{\"type\":\"message\",\"role\":\"assistant\",\"content\":\"walk reply\"}\n";
    fs::write(tr_dir.join("rollout-legacy.jsonl"), raw_tr.as_bytes()).unwrap();

    import_mail_archive(&profile_dir, &mail_arch, &ImportOptions::default()).unwrap();
    import_transcripts(
        &profile_dir,
        std::slice::from_ref(&tr_src),
        &ImportOptions::default(),
    )
    .unwrap();

    let all_readers: [(&str, &str); 6] = [
        ("ann", ann_sid.as_str()),
        ("bob", bob_sid.as_str()),
        ("kid", kid_sid.as_str()),
        ("admin:sys", sys_sid.as_str()),
        ("admin:net", net_sid.as_str()),
        ("eve", eve_sid.as_str()),
    ];
    check_atlasd_step(
        "imported_history",
        &profile_dir,
        &all_readers,
        &mut failures,
    );
    check_atlasd_cli_and_verify(
        "final_walk",
        &profile_dir,
        &receipt_dir,
        &all_readers,
        &mut failures,
    );

    assert!(
        failures.is_empty(),
        "atlasd scoped walk found {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn scoped_export_atlas_query_workspace_atlas_and_store_agree_across_links_prefixes_and_unfinished_requests()
 {
    use fsqlite::SqliteValue;
    use hosted_plane::witness::{HostedWitness, WitnessKind};

    fn blake3_str(bytes: &[u8]) -> String {
        format!("blake3:{}", blake3::hash(bytes).to_hex())
    }

    fn s_str(val: &SqliteValue) -> &str {
        match val {
            SqliteValue::Text(s) => s,
            other => panic!("expected SQL text, got {other:?}"),
        }
    }

    fn s_i64(val: &SqliteValue) -> i64 {
        match val {
            SqliteValue::Integer(n) => *n,
            other => panic!("expected SQL integer, got {other:?}"),
        }
    }

    fn s_opt_str(val: &SqliteValue) -> Option<&str> {
        match val {
            SqliteValue::Null => None,
            SqliteValue::Text(s) => Some(s),
            other => panic!("expected nullable SQL text, got {other:?}"),
        }
    }

    fn s_opt_i64(val: &SqliteValue) -> Option<i64> {
        match val {
            SqliteValue::Null => None,
            SqliteValue::Integer(n) => Some(*n),
            other => panic!("expected nullable SQL integer, got {other:?}"),
        }
    }

    fn wire_u64_to_int(val: &JsonValue) -> JsonValue {
        match val {
            JsonValue::Null => JsonValue::Null,
            JsonValue::Str(text) => {
                let parsed: u64 = text
                    .parse()
                    .unwrap_or_else(|e| panic!("expected canonical u64 text `{text}`: {e}"));
                JsonValue::from(parsed)
            }
            JsonValue::Int(n) => JsonValue::Int(*n),
            JsonValue::Wide(n) => JsonValue::Wide(*n),
            other => panic!("expected wire u64 or null, got {other:?}"),
        }
    }

    fn unwrap_known_once(val: &JsonValue) -> JsonValue {
        match val {
            JsonValue::Array(items) => {
                JsonValue::Array(items.iter().map(unwrap_known_once).collect())
            }
            JsonValue::Object(map) => {
                if map.len() == 2
                    && map.get("state").and_then(JsonValue::as_str) == Some("Known")
                    && let Some(inner) = map.get("value").and_then(JsonValue::as_object)
                    && inner.len() == 3
                    && let Some(plain) = inner.get("untrusted").and_then(JsonValue::as_str)
                    && inner.get("origin").and_then(JsonValue::as_str).is_some()
                    && inner.get("label").and_then(JsonValue::as_str) == Some("Internal")
                {
                    return JsonValue::str_val(plain);
                }
                JsonValue::Object(
                    map.iter()
                        .map(|(k, v)| (k.clone(), unwrap_known_once(v)))
                        .collect(),
                )
            }
            other => other.clone(),
        }
    }

    fn normalize_wire_scoped_view(wire_view: &JsonValue) -> JsonValue {
        let mut view = unwrap_known_once(wire_view);
        let JsonValue::Object(ref mut top) = view else {
            panic!("expected Atlas view object, got {wire_view:?}");
        };
        if let Some(v) = top.get_mut("applied_seq") {
            *v = wire_u64_to_int(v);
        }
        if let Some(JsonValue::Array(rows)) = top.get_mut("sessions") {
            for row in rows {
                if let JsonValue::Object(obj) = row
                    && let Some(JsonValue::Array(seqs)) = obj.get_mut("event_seqs")
                {
                    for seq in seqs {
                        *seq = wire_u64_to_int(seq);
                    }
                }
            }
        }
        if let Some(JsonValue::Array(rows)) = top.get_mut("leases") {
            for row in rows {
                if let JsonValue::Object(obj) = row {
                    for key in ["fence_token", "expires_at_ms", "conflicts"] {
                        if let Some(v) = obj.get_mut(key) {
                            *v = wire_u64_to_int(v);
                        }
                    }
                }
            }
        }
        if let Some(JsonValue::Array(rows)) = top.get_mut("slots") {
            for row in rows {
                if let JsonValue::Object(obj) = row {
                    for key in ["fence_token", "expires_at_ms"] {
                        if let Some(v) = obj.get_mut(key) {
                            *v = wire_u64_to_int(v);
                        }
                    }
                }
            }
        }
        if let Some(JsonValue::Array(rows)) = top.get_mut("mail") {
            for row in rows {
                if let JsonValue::Object(obj) = row
                    && let Some(v) = obj.get_mut("delivered_count")
                {
                    *v = wire_u64_to_int(v);
                }
            }
        }
        if let Some(JsonValue::Array(rows)) = top.get_mut("operations") {
            for row in rows {
                if let JsonValue::Object(obj) = row {
                    for key in ["execution_count", "intent_seq", "commit_seq"] {
                        if let Some(v) = obj.get_mut(key) {
                            *v = wire_u64_to_int(v);
                        }
                    }
                }
            }
        }
        if let Some(JsonValue::Array(rows)) = top.get_mut("depot_roots") {
            for row in rows {
                if let JsonValue::Object(obj) = row
                    && let Some(v) = obj.get_mut("generation")
                {
                    *v = wire_u64_to_int(v);
                }
            }
        }
        for ext in ["slots", "contact_policies", "contact_links"] {
            if top
                .get(ext)
                .and_then(JsonValue::as_array)
                .is_some_and(<[JsonValue]>::is_empty)
            {
                top.remove(ext);
            }
        }
        view
    }

    fn hashed_view_from_scoped_store(store: &atlasd::store::Store) -> JsonValue {
        let meta = store
            .query("SELECT applied_seq FROM witness_meta")
            .expect("query witness_meta");
        let applied_seq = s_i64(&meta[0][0]);

        let events: Vec<(i64, String, String)> = store
            .query("SELECT seq, kind, principal FROM events ORDER BY seq")
            .expect("query events")
            .into_iter()
            .map(|row| {
                (
                    s_i64(&row[0]),
                    s_str(&row[1]).to_owned(),
                    s_str(&row[2]).to_owned(),
                )
            })
            .collect();

        let sessions: Vec<JsonValue> = store
            .query(
                "SELECT session_id, principal, alias, zone_id, posture, valid_from_seq \
                 FROM sessions WHERE valid_to_seq IS NULL ORDER BY session_id",
            )
            .expect("query sessions")
            .into_iter()
            .map(|row| {
                let sid = s_str(&row[0]);
                let principal = s_str(&row[1]);
                let alias = s_str(&row[2]);
                let zone_id = s_str(&row[3]);
                let posture = s_str(&row[4]);
                let from_seq = s_i64(&row[5]);
                let event_seqs: Vec<JsonValue> = events
                    .iter()
                    .filter(|(seq, kind, who)| {
                        *seq == from_seq
                            || (*seq > from_seq
                                && who == principal
                                && !matches!(kind.as_str(), "SessionRegister" | "DepotPublish"))
                    })
                    .map(|(seq, _, _)| JsonValue::Int(*seq))
                    .collect();
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(sid)),
                    ("principal", JsonValue::str_val(principal)),
                    ("alias", JsonValue::str_val(alias)),
                    ("zone_id", JsonValue::str_val(zone_id)),
                    ("posture", JsonValue::str_val(posture)),
                    ("event_seqs", JsonValue::Array(event_seqs)),
                ])
            })
            .collect();

        let leases: Vec<JsonValue> = store
            .query(
                "SELECT path, lease_id, holder, fence_token, expires_at_ms, conflicts \
                 FROM leases WHERE valid_to_seq IS NULL ORDER BY path",
            )
            .expect("query leases")
            .into_iter()
            .map(|row| {
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val(s_str(&row[0]))),
                    ("lease_id", JsonValue::str_val(s_str(&row[1]))),
                    ("holder", JsonValue::str_val(s_str(&row[2]))),
                    ("fence_token", JsonValue::Int(s_i64(&row[3]))),
                    (
                        "expires_at_ms",
                        s_opt_i64(&row[4]).map_or(JsonValue::Null, JsonValue::Int),
                    ),
                    ("conflicts", JsonValue::Int(s_i64(&row[5]))),
                ])
            })
            .collect();

        let slots: Vec<JsonValue> = store
            .query(
                "SELECT slot_id, pool, holder, session_id, fence_token, expires_at_ms \
                 FROM slots WHERE valid_to_seq IS NULL ORDER BY slot_id",
            )
            .expect("query slots")
            .into_iter()
            .map(|row| {
                JsonValue::obj(vec![
                    ("slot_id", JsonValue::str_val(s_str(&row[0]))),
                    ("pool", JsonValue::str_val(s_str(&row[1]))),
                    ("holder", JsonValue::str_val(s_str(&row[2]))),
                    (
                        "session_id",
                        s_opt_str(&row[3]).map_or(JsonValue::Null, JsonValue::str_val),
                    ),
                    ("fence_token", JsonValue::Int(s_i64(&row[4]))),
                    ("expires_at_ms", JsonValue::Int(s_i64(&row[5]))),
                ])
            })
            .collect();

        let mail: Vec<JsonValue> = store
            .query(
                "SELECT message_id, sender, recipient, idempotency_key, subject, body_digest, \
                        deliveries, acked \
                 FROM mail WHERE valid_to_seq IS NULL ORDER BY message_id",
            )
            .expect("query mail")
            .into_iter()
            .map(|row| {
                JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val(s_str(&row[0]))),
                    ("sender", JsonValue::str_val(s_str(&row[1]))),
                    ("recipient", JsonValue::str_val(s_str(&row[2]))),
                    ("idempotency_key", JsonValue::str_val(s_str(&row[3]))),
                    ("subject", JsonValue::str_val(s_str(&row[4]))),
                    ("body_digest", JsonValue::str_val(s_str(&row[5]))),
                    ("delivered_count", JsonValue::Int(s_i64(&row[6]))),
                    ("acked", JsonValue::Bool(s_i64(&row[7]) != 0)),
                ])
            })
            .collect();

        let depot_roots: Vec<JsonValue> = store
            .query(
                "SELECT domain, root_name, digest, generation, owner \
                 FROM depot_roots WHERE valid_to_seq IS NULL ORDER BY domain, root_name",
            )
            .expect("query depot_roots")
            .into_iter()
            .map(|row| {
                JsonValue::obj(vec![
                    ("domain", JsonValue::str_val(s_str(&row[0]))),
                    ("root_name", JsonValue::str_val(s_str(&row[1]))),
                    ("digest", JsonValue::str_val(s_str(&row[2]))),
                    ("generation", JsonValue::Int(s_i64(&row[3]))),
                    ("owner", JsonValue::str_val(s_str(&row[4]))),
                ])
            })
            .collect();

        let operations: Vec<JsonValue> = store
            .query(
                "SELECT op_id, principal, method, state, intent_seq, commit_seq, executions \
                 FROM operations WHERE valid_to_seq IS NULL ORDER BY op_id",
            )
            .expect("query operations")
            .into_iter()
            .map(|row| {
                JsonValue::obj(vec![
                    ("op_id", JsonValue::str_val(s_str(&row[0]))),
                    ("principal", JsonValue::str_val(s_str(&row[1]))),
                    ("method", JsonValue::str_val(s_str(&row[2]))),
                    ("state", JsonValue::str_val(s_str(&row[3]))),
                    ("intent_seq", JsonValue::Int(s_i64(&row[4]))),
                    (
                        "commit_seq",
                        s_opt_i64(&row[5]).map_or(JsonValue::Null, JsonValue::Int),
                    ),
                    ("execution_count", JsonValue::Int(s_i64(&row[6]))),
                ])
            })
            .collect();

        let mut fields = vec![
            ("applied_seq", JsonValue::Int(applied_seq)),
            ("sessions", JsonValue::Array(sessions)),
            ("leases", JsonValue::Array(leases)),
            ("mail", JsonValue::Array(mail)),
            ("depot_roots", JsonValue::Array(depot_roots)),
            ("operations", JsonValue::Array(operations)),
        ];
        if !slots.is_empty() {
            fields.push(("slots", JsonValue::Array(slots)));
        }
        let semantic = JsonValue::obj(fields);
        let cut_digest = blake3_str(semantic.to_canonical_string().as_bytes());
        let mut out = match semantic {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        };
        out.insert("cut_digest".into(), JsonValue::str_val(cut_digest));
        JsonValue::Object(out)
    }

    let base = TempDir::new("links");
    let profile_dir = base.path().join("p");
    let ws_dir = base.path().join("ws");
    fs::create_dir_all(&profile_dir).unwrap();
    fs::create_dir_all(&ws_dir).unwrap();
    let ws_canon = fs::canonicalize(&ws_dir).unwrap();
    workspace_init(&profile_dir, &ws_canon, 1000, 2, 1).unwrap();

    let jail = ProfileJail::open(&profile_dir).unwrap();
    let server = HostedServer::start_with_workspace(jail, ws_canon.clone()).unwrap();
    let person = terminal::Terminal::beside(server.operator_socket());
    let mut cli = AgentClient::new(server.nerve_socket(), person.door());

    let _op_sid = cli.register("op", true, None);
    let _sys_sid = cli.register("admin:sys", false, None);
    let ann_sid = cli.register("ann", false, None);
    let bob_sid = cli.register("bob", false, None);

    // Held build slot.
    let head = cli
        .call("admin:sys", false, "config.get", JsonValue::obj(vec![]))
        .get("data")
        .and_then(|d| d.get("authority_head"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    cli.approve(
        "admin:sys",
        "lk-appr-pool",
        "config.commit",
        JsonValue::obj(vec![
            ("expected_head", JsonValue::str_val(&head)),
            (
                "changes",
                JsonValue::obj(vec![("slots.build", JsonValue::Int(2))]),
            ),
        ]),
    );
    assert_eq!(
        code_of(&cli.call(
            "admin:sys",
            false,
            "config.commit",
            JsonValue::obj(vec![
                ("expected_head", JsonValue::str_val(&head)),
                (
                    "changes",
                    JsonValue::obj(vec![("slots.build", JsonValue::Int(2))]),
                ),
                ("approval_op_id", JsonValue::str_val("lk-appr-pool")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "slot.acquire",
            JsonValue::obj(vec![
                ("pool", JsonValue::str_val("build")),
                ("ttl_ms", JsonValue::str_val("60000")),
                ("idempotency_key", JsonValue::str_val("lk-slot-ann")),
            ]),
        )),
        "ok"
    );

    // Contacts and live mail in both directions.
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "mail.contact.policy",
            JsonValue::obj(vec![("policy", JsonValue::str_val("contacts_only"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "mail.contact.request",
            JsonValue::obj(vec![
                ("to", JsonValue::str_val("bob")),
                ("reason", JsonValue::str_val("links pair")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "mail.contact.respond",
            JsonValue::obj(vec![
                ("from", JsonValue::str_val("ann")),
                ("accept", JsonValue::Bool(true)),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "mail.send",
            JsonValue::obj(vec![
                ("recipient", JsonValue::str_val("bob")),
                ("idempotency_key", JsonValue::str_val("lk-mail-ab")),
                ("subject", JsonValue::str_val("ann private")),
                ("body", JsonValue::str_val("hello bob")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "mail.send",
            JsonValue::obj(vec![
                ("recipient", JsonValue::str_val("ann")),
                ("idempotency_key", JsonValue::str_val("lk-mail-ba")),
                ("subject", JsonValue::str_val("bob private")),
                ("body", JsonValue::str_val("hello ann")),
            ]),
        )),
        "ok"
    );

    // Every kind of public operation that writes a link: carve, fork, fork edit,
    // promote, discard, undo, and OCI import/materialize.
    for who in ["ann", "bob"] {
        assert_eq!(
            code_of(&cli.call(
                who,
                false,
                "workspace.budget.carve",
                JsonValue::obj(vec![
                    ("agent", JsonValue::str_val(who)),
                    ("amount", JsonValue::str_val("50")),
                ]),
            )),
            "ok"
        );
    }
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "lease.acquire",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/w.rs")),
                ("ttl_ms", JsonValue::str_val("120000")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "lease.acquire",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/held.rs")),
                ("ttl_ms", JsonValue::str_val("120000")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.edit",
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/w.rs")),
                ("content", JsonValue::str_val("v1\n")),
                ("cost", JsonValue::str_val("2")),
                ("idempotency_key", JsonValue::str_val("lk-edit-1")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.fork",
            JsonValue::obj(vec![("branch", JsonValue::str_val("br-promo"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.fork.edit",
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val("br-promo")),
                ("path", JsonValue::str_val("src/w.rs")),
                ("content", JsonValue::str_val("v2\n")),
                ("cost", JsonValue::str_val("2")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.promote",
            JsonValue::obj(vec![("branch", JsonValue::str_val("br-promo"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "workspace.fork",
            JsonValue::obj(vec![("branch", JsonValue::str_val("br-bob"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "bob",
            false,
            "workspace.fork.edit",
            JsonValue::obj(vec![
                ("branch", JsonValue::str_val("br-bob")),
                ("path", JsonValue::str_val("src/held.rs")),
                ("content", JsonValue::str_val("bob-v1\n")),
                ("cost", JsonValue::str_val("2")),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.fork",
            JsonValue::obj(vec![("branch", JsonValue::str_val("br-drop"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.discard",
            JsonValue::obj(vec![("branch", JsonValue::str_val("br-drop"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "lease.release",
            JsonValue::obj(vec![("path", JsonValue::str_val("src/w.rs"))]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "workspace.undo",
            JsonValue::obj(vec![("agent", JsonValue::str_val("ann"))]),
        )),
        "ok"
    );

    // Deterministic 1-file USTAR tar layer written after workspace undo for OCI import/materialize.
    let mut tar = vec![0u8; 2048];
    tar[0..9].copy_from_slice(b"hello.txt");
    tar[100..108].copy_from_slice(b"0000644\0");
    tar[108..116].copy_from_slice(b"0000000\0");
    tar[116..124].copy_from_slice(b"0000000\0");
    tar[124..136].copy_from_slice(b"00000000002\0");
    tar[136..148].copy_from_slice(b"00000000000\0");
    tar[148..156].copy_from_slice(b"007601\0 ");
    tar[156] = b'0';
    tar[257..263].copy_from_slice(b"ustar\0");
    tar[263..265].copy_from_slice(b"00");
    tar[512..514].copy_from_slice(b"hi");
    fs::write(ws_canon.join("layer.tar"), &tar).unwrap();
    const LAYER_SHA: &str = "1e600f3d3e3db420446e699611bc8d8f09e33ea96c34468aa675e7b66a37b4f8";

    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "oci.import",
            JsonValue::obj(vec![
                ("image", JsonValue::str_val("img:1")),
                ("domain", JsonValue::str_val("oci")),
                (
                    "layers",
                    JsonValue::Array(vec![JsonValue::obj(vec![
                        ("path", JsonValue::str_val("layer.tar")),
                        ("sha256", JsonValue::str_val(LAYER_SHA)),
                    ])]),
                ),
            ]),
        )),
        "ok"
    );
    assert_eq!(
        code_of(&cli.call(
            "ann",
            false,
            "oci.materialize",
            JsonValue::obj(vec![
                ("image", JsonValue::str_val("img:1")),
                ("domain", JsonValue::str_val("oci")),
                ("zone", JsonValue::str_val("zone-0")),
            ]),
        )),
        "ok"
    );

    // Shut down, verify the raw log carries `of_request` links for every link-writing
    // public workspace method, append one unfinished request that stopped before its
    // `request.done`, and restart the plane on the same profile.
    drop(person);
    assert!(server.shutdown().expect("shutdown first server"));

    let unfinished_req_digest = blake3_str(b"unfinished-fork-request-digest");
    {
        let jail = ProfileJail::open(&profile_dir).unwrap();
        let mut log = HostedWitness::open(&jail, "witness.log").unwrap();
        for method in [
            "workspace.budget.carve",
            "workspace.fork",
            "workspace.fork.edit",
            "workspace.promote",
            "workspace.discard",
            "workspace.undo",
        ] {
            assert!(
                log.records().iter().any(|r| {
                    r.payload
                        .get("of_request")
                        .and_then(|req| req.get("method"))
                        .and_then(JsonValue::as_str)
                        == Some(method)
                }),
                "raw witness.log must contain an of_request link for `{method}`"
            );
        }
        log.append(
            "op-fork-unfinished-sub",
            "ann",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                ("branch", JsonValue::str_val("br-unfinished")),
                (
                    "base_tree_digest",
                    JsonValue::str_val(blake3_str(b"unfinished-base")),
                ),
                (
                    "of_request",
                    JsonValue::obj(vec![
                        ("op_id", JsonValue::str_val("req-ann-stopped-fork")),
                        ("principal", JsonValue::str_val("ann")),
                        ("method", JsonValue::str_val("workspace.fork")),
                        ("digest", JsonValue::str_val(&unfinished_req_digest)),
                    ]),
                ),
            ]),
        )
        .expect("append unfinished workspace.fork OpIntent");
    }

    let jail2 = ProfileJail::open(&profile_dir).unwrap();
    let server2 = HostedServer::start_with_workspace(jail2, ws_canon).unwrap();
    let person2 = terminal::Terminal::beside(server2.operator_socket());
    cli.nerve_sock = server2.nerve_socket().to_path_buf();
    cli.oper_sock = person2.door().to_path_buf();

    let full = query::open(&profile_dir, None).expect("atlasd open full store");
    let mut final_digests = BTreeMap::new();

    for (who, sid) in [("ann", ann_sid.as_str()), ("bob", bob_sid.as_str())] {
        let scope = Scope {
            principal: who.to_owned(),
            session: Some(sid.to_owned()),
        };

        // 1. Full end (including the unfinished `req-ann-stopped-fork` request).
        let aq = cli.call(who, false, "atlas.query", JsonValue::obj(vec![]));
        assert_eq!(code_of(&aq), "ok", "{who} atlas.query: {aq:?}");
        let wa = cli.call(who, false, "workspace.atlas", JsonValue::obj(vec![]));
        assert_eq!(code_of(&wa), "ok", "{who} workspace.atlas: {wa:?}");

        let aq_view = normalize_wire_scoped_view(aq.get("data").unwrap());
        let wa_view =
            normalize_wire_scoped_view(wa.get("data").and_then(|d| d.get("atlas")).unwrap());
        let scoped_end = hosted::assemble_scoped(&full, &scope, None).expect("assemble scoped end");
        let store_end_view = hashed_view_from_scoped_store(&scoped_end);

        assert_eq!(
            aq_view, wa_view,
            "{who}: atlas.query and workspace.atlas views must match"
        );
        assert_eq!(
            aq_view, store_end_view,
            "{who}: atlas.query and atlasd scoped store views must match at end"
        );
        assert!(
            aq_view
                .get("slots")
                .and_then(JsonValue::as_array)
                .is_some_and(|rows| !rows.is_empty()),
            "{who}: held build slot must appear in scoped views"
        );
        let ops_arr = aq_view
            .get("operations")
            .and_then(JsonValue::as_array)
            .expect("operations array");
        let stopped_op = ops_arr
            .iter()
            .find(|op| op.get("op_id").and_then(JsonValue::as_str) == Some("req-ann-stopped-fork"))
            .unwrap_or_else(|| panic!("{who}: missing unfinished request req-ann-stopped-fork"));
        assert_eq!(
            stopped_op.get("state").and_then(JsonValue::as_str),
            Some("UnresolvedAfterDurableIntent")
        );
        assert_eq!(stopped_op.get("commit_seq"), Some(&JsonValue::Null));

        let end_atlas_digest = blake3_str(aq_view.to_canonical_string().as_bytes());
        let exp_end = cli.call(who, false, "anchor.export-verify", JsonValue::obj(vec![]));
        assert_eq!(
            code_of(&exp_end),
            "ok",
            "{who} export-verify end: {exp_end:?}"
        );
        let exp_end_data = exp_end.get("data").unwrap();
        assert_eq!(
            exp_end_data.get("offline_verified"),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            exp_end_data.get("fresh_restore_matches"),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            exp_end_data.get("atlas_digest").and_then(JsonValue::as_str),
            Some(end_atlas_digest.as_str()),
            "{who}: scoped export checkpoint must agree with atlas.query, workspace.atlas, and atlasd at end"
        );

        let end_seq = aq_view
            .get("applied_seq")
            .and_then(JsonValue::as_u64)
            .unwrap();
        let asof_end = cli.call(
            who,
            false,
            "anchor.as-of",
            JsonValue::obj(vec![
                ("cut_seq", JsonValue::str_val(end_seq.to_string())),
                ("table", JsonValue::str_val("atlas")),
            ]),
        );
        assert_eq!(code_of(&asof_end), "ok", "{who} as-of end: {asof_end:?}");
        assert_eq!(
            asof_end
                .get("data")
                .and_then(|d| d.get("result_hash"))
                .and_then(JsonValue::as_str),
            Some(
                blake3_str(
                    format!(
                        "FOS-ASOF-SCOPED-V1\0atlas\0{}",
                        aq_view.to_canonical_string()
                    )
                    .as_bytes()
                )
                .as_str()
            )
        );
        final_digests.insert(who, end_atlas_digest.clone());

        // Foreign reader `bob` must see `{op_id, principal, method}` without `digest` on
        // `ann`'s unfinished and completed public `of_request` records in both
        // `workspace.atlas` and `atlasd` `events`.
        if who == "bob" {
            let wa_wire = wa.to_canonical_string();
            assert!(
                wa_wire.contains("req-ann-stopped-fork")
                    && !wa_wire.contains(&unfinished_req_digest),
                "bob workspace.atlas must keep unfinished foreign of_request link without digest"
            );
            let bob_ev_rows = scoped_end
                .query("SELECT op_id, payload FROM events ORDER BY seq")
                .unwrap();
            let stopped_ev = bob_ev_rows
                .iter()
                .find(|r| s_str(&r[0]) == "op-fork-unfinished-sub")
                .expect("bob atlasd events must contain unfinished foreign OpIntent");
            let stopped_payload = parse_json(s_str(&stopped_ev[1])).unwrap();
            assert_eq!(
                stopped_payload.get("of_request"),
                Some(&JsonValue::obj(vec![
                    ("op_id", JsonValue::str_val("req-ann-stopped-fork")),
                    ("principal", JsonValue::str_val("ann")),
                    ("method", JsonValue::str_val("workspace.fork")),
                ]))
            );
        }

        // 2. Earlier `prefix_seq` slicing mid-request right at `br-promo`'s `workspace.fork`
        //    `OpIntent` (carrying `of_request`, before its `OpCommit` and `request.done`).
        let ev_rows = scoped_end
            .query("SELECT seq, kind, payload FROM events ORDER BY seq")
            .unwrap();
        let (early_prefix, fork_req_id) = ev_rows
            .iter()
            .find_map(|row| {
                if s_str(&row[1]) != "OpIntent" {
                    return None;
                }
                let payload = parse_json(s_str(&row[2])).ok()?;
                if payload.get("method").and_then(JsonValue::as_str) != Some("workspace.fork")
                    || payload.get("branch").and_then(JsonValue::as_str) != Some("br-promo")
                {
                    return None;
                }
                let req_id = payload
                    .get("of_request")
                    .and_then(|req| req.get("op_id"))
                    .and_then(JsonValue::as_str)?
                    .to_owned();
                let seq = usize::try_from(s_i64(&row[0])).ok()?;
                Some((seq, req_id))
            })
            .unwrap_or_else(|| panic!("{who}: missing br-promo workspace.fork OpIntent"));

        let scoped_early = hosted::assemble_scoped(&full, &scope, Some(early_prefix))
            .expect("assemble scoped early prefix");
        let store_early_view = hashed_view_from_scoped_store(&scoped_early);
        let early_op = store_early_view
            .get("operations")
            .and_then(JsonValue::as_array)
            .unwrap()
            .iter()
            .find(|op| op.get("op_id").and_then(JsonValue::as_str) == Some(fork_req_id.as_str()))
            .unwrap_or_else(|| {
                panic!("{who}: missing mid-request `{fork_req_id}` at early prefix")
            });
        assert_eq!(
            early_op.get("state").and_then(JsonValue::as_str),
            Some("UnresolvedAfterDurableIntent")
        );
        assert_eq!(early_op.get("commit_seq"), Some(&JsonValue::Null));
        assert_eq!(
            early_op.get("intent_seq"),
            Some(&JsonValue::Int(early_prefix as i64))
        );

        let early_atlas_digest = blake3_str(store_early_view.to_canonical_string().as_bytes());
        let exp_early = cli.call(
            who,
            false,
            "anchor.export-verify",
            JsonValue::obj(vec![(
                "prefix_seq",
                JsonValue::str_val(early_prefix.to_string()),
            )]),
        );
        assert_eq!(
            code_of(&exp_early),
            "ok",
            "{who} export-verify early: {exp_early:?}"
        );
        assert_eq!(
            exp_early
                .get("data")
                .and_then(|d| d.get("atlas_digest"))
                .and_then(JsonValue::as_str),
            Some(early_atlas_digest.as_str()),
            "{who}: scoped export at earlier prefix_seq must agree with atlasd mid-request"
        );

        let asof_early = cli.call(
            who,
            false,
            "anchor.as-of",
            JsonValue::obj(vec![
                ("cut_seq", JsonValue::str_val(early_prefix.to_string())),
                ("table", JsonValue::str_val("atlas")),
            ]),
        );
        assert_eq!(
            code_of(&asof_early),
            "ok",
            "{who} as-of early: {asof_early:?}"
        );
        assert_eq!(
            asof_early
                .get("data")
                .and_then(|d| d.get("result_hash"))
                .and_then(JsonValue::as_str),
            Some(
                blake3_str(
                    format!(
                        "FOS-ASOF-SCOPED-V1\0atlas\0{}",
                        store_early_view.to_canonical_string()
                    )
                    .as_bytes()
                )
                .as_str()
            )
        );

        // Positive control: omitting the unfinished `of_request` operation from the view
        // changes `atlas_digest` away from the verified export digest.
        let mut dropped = aq_view.clone();
        if let JsonValue::Object(ref mut map) = dropped {
            map.remove("cut_digest");
            if let Some(JsonValue::Array(ops)) = map.get_mut("operations") {
                ops.retain(|op| {
                    op.get("op_id").and_then(JsonValue::as_str) != Some("req-ann-stopped-fork")
                });
            }
            let d = blake3_str(
                JsonValue::Object(map.clone())
                    .to_canonical_string()
                    .as_bytes(),
            );
            map.insert("cut_digest".into(), JsonValue::str_val(d));
        }
        assert_ne!(
            blake3_str(dropped.to_canonical_string().as_bytes()),
            end_atlas_digest,
            "positive control: dropping unfinished foreign request must change atlas_digest"
        );
    }

    assert_ne!(
        final_digests.get("ann"),
        final_digests.get("bob"),
        "positive control: ann and bob hold distinct scoped views (own live mail & policies)"
    );

    drop(person2);
    assert!(server2.shutdown().expect("shutdown second server"));
}
