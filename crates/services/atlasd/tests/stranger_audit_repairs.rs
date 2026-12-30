//! Regression tests for AmberGlen's accepted stranger-audit findings (`#59276`, `#59278`).
//!
//! Includes AmberGlen's red tests taken verbatim plus timing, hidden-record anchor,
//! transcript chain growth, and unknown `SessionEvent` checks.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use atlasd::hosted::{self, ARCHIVE_IMPORTER_PRINCIPAL};
use atlasd::project::{self, FIXTURE, ProjectError};
use atlasd::query::{self, Limits};
use atlasd::replicas::{Replicas, Watch};
use atlasd::store::{Store, StoreError};
use atlasd::verify;
use fsqlite::SqliteValue;
use fsqlite_ast::Statement;
use fsqlite_parser::Parser;
use fsqlite_types::cx::CancelReason;
use hosted_plane::json::JsonValue;
use hosted_plane::reply::{Class, exit_code, to_wire};
use hosted_plane::witness::{GENESIS_HASH, HostedWitness, ProfileJail, WitnessKind, WitnessRecord};

static SEQ_TAG: AtomicUsize = AtomicUsize::new(0);
const ARCHIVE_IMPORTER: &str = ARCHIVE_IMPORTER_PRINCIPAL;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ_TAG.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "atlasd-audit-repair-{tag}-{}-{n}",
            std::process::id()
        ));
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

fn obj(pairs: &[(&str, &str)]) -> JsonValue {
    JsonValue::obj(
        pairs
            .iter()
            .map(|(k, v)| (*k, JsonValue::str_val(*v)))
            .collect(),
    )
}

fn with(mut base: JsonValue, key: &str, val: JsonValue) -> JsonValue {
    if let JsonValue::Object(ref mut map) = base {
        map.insert(key.to_owned(), val);
    }
    base
}

fn b3(bytes: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(bytes).to_hex())
}

fn mail_digest(subject: &str, body_digest: &str) -> String {
    let arr = JsonValue::Array(vec![
        JsonValue::str_val(subject),
        JsonValue::str_val(body_digest),
    ]);
    b3(arr.to_canonical_string().as_bytes())
}

fn imported_mail_id(archive_kind: &str, project_slug: &str, id: i64, recipient: &str) -> String {
    let framed = format!(
        "FOS-IMP-MAIL-V2\0{}\0{archive_kind}\0{}\0{project_slug}\0{id}\0{}\0{recipient}",
        archive_kind.len(),
        project_slug.len(),
        recipient.len(),
    );
    let hash = b3(framed.as_bytes());
    let hex = hash.strip_prefix("blake3:").unwrap();
    format!("imp_mail_{}", &hex[..32])
}

fn imported_transcript_id(
    program: &str,
    session_id: &str,
    bytes: u64,
    file_digest: &str,
) -> String {
    let framed = format!(
        "FOS-IMP-TRANSCRIPT-V1\0{}\0{program}\0{}\0{session_id}\0{bytes}\0{file_digest}",
        program.len(),
        session_id.len(),
    );
    let hash = b3(framed.as_bytes());
    let hex = hash.strip_prefix("blake3:").unwrap();
    format!("imp_tr_{}", &hex[..32])
}

fn push_record(
    records: &mut Vec<WitnessRecord>,
    principal: &str,
    op_id: &str,
    kind: WitnessKind,
    payload: JsonValue,
) {
    let seq = records.len() as u64 + 1;
    let prev_hash = records
        .last()
        .map_or(GENESIS_HASH, |r| r.record_hash.as_str());
    let text = payload.to_canonical_string();
    let hashed = format!(
        "FOS-WITNESS-V1\0{seq}\0{prev_hash}\0{op_id}\0{principal}\0{}\0{text}",
        kind.as_str()
    );
    let record_hash = b3(hashed.as_bytes());
    let rec = WitnessRecord {
        seq,
        prev_hash: prev_hash.to_owned(),
        op_id: op_id.to_owned(),
        principal: principal.to_owned(),
        kind,
        payload,
        record_hash,
    };
    records.push(WitnessRecord::from_json(&rec.to_json()).expect("valid witness record"));
}

fn push_session(records: &mut Vec<WitnessRecord>, who: &str, sid: &str) {
    push_record(
        records,
        who,
        &format!("reg-{who}-{sid}"),
        WitnessKind::SessionRegister,
        obj(&[
            ("session_id", sid),
            ("alias", sid),
            ("zone_id", "zone:0"),
            ("posture", "COOPERATIVE_GATE"),
        ]),
    );
}

#[allow(clippy::too_many_arguments)]
fn push_live_mail(
    records: &mut Vec<WitnessRecord>,
    sender: &str,
    session: Option<&str>,
    op_id: &str,
    msg_id: &str,
    recipient: &str,
    key: &str,
    subject: &str,
    ack: bool,
) {
    let body_digest = b3(format!("body-{msg_id}").as_bytes());
    let content_digest = mail_digest(subject, &body_digest);
    let mut intent = obj(&[
        ("method", "mail.send"),
        ("idempotency_key", key),
        ("recipient", recipient),
        ("mail_content_digest", &content_digest),
    ]);
    if let Some(sid) = session {
        intent = with(intent, "sender_session", JsonValue::str_val(sid));
    }
    push_record(records, sender, op_id, WitnessKind::OpIntent, intent);
    push_record(
        records,
        sender,
        op_id,
        WitnessKind::MailIntent,
        obj(&[
            ("message_id", msg_id),
            ("idempotency_key", key),
            ("recipient", recipient),
        ]),
    );
    push_record(
        records,
        sender,
        op_id,
        WitnessKind::MailDeliver,
        obj(&[
            ("message_id", msg_id),
            ("idempotency_key", key),
            ("recipient", recipient),
            ("subject", subject),
            ("body_digest", &body_digest),
        ]),
    );
    let mut receipt = obj(&[
        ("message_id", msg_id),
        ("sender", sender),
        ("recipient", recipient),
        ("idempotency_key", key),
        ("body_digest", &body_digest),
    ]);
    receipt = with(receipt, "delivered_count", JsonValue::Int(1));
    receipt = with(receipt, "replayed", JsonValue::Bool(false));
    push_record(
        records,
        sender,
        op_id,
        WitnessKind::OpCommit,
        with(obj(&[("method", "mail.send")]), "receipt", receipt),
    );
    if ack {
        push_record(
            records,
            sender,
            &format!("ack-{op_id}"),
            WitnessKind::MailAck,
            obj(&[("message_id", msg_id)]),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn imported_mail_payload(
    msg_id: &str,
    recipient: &str,
    subject: &str,
    archive_id: i64,
    created: &str,
    claimed_sender: &str,
    recipient_kind: &str,
    ack_required: bool,
) -> JsonValue {
    let body_digest = b3(format!("imp-body-{archive_id}-{recipient}").as_bytes());
    let file_digest = b3(format!("imp-file-{archive_id}").as_bytes());
    let origin = JsonValue::obj(vec![
        ("archive_kind", JsonValue::str_val("mcp-agent-mail")),
        ("project_slug", JsonValue::str_val("demo-proj")),
        ("archive_message_id", JsonValue::Int(archive_id)),
        ("created", JsonValue::str_val(created)),
        (
            "path",
            JsonValue::str_val(format!(
                "projects/demo-proj/messages/2026/12/{archive_id}.md"
            )),
        ),
        ("file_digest", JsonValue::str_val(&file_digest)),
        ("claimed_sender", JsonValue::str_val(claimed_sender)),
        ("recipient_kind", JsonValue::str_val(recipient_kind)),
        ("thread_id", JsonValue::str_val("thread-demo")),
        ("topic", JsonValue::Null),
        ("importance", JsonValue::str_val("normal")),
        ("ack_required", JsonValue::Bool(ack_required)),
    ]);
    with(
        obj(&[
            ("message_id", msg_id),
            ("idempotency_key", msg_id),
            ("recipient", recipient),
            ("subject", subject),
            ("body_digest", &body_digest),
        ]),
        "imported",
        origin,
    )
}

fn transcript_import_payload(program: &str, session_id: &str, bytes: u64) -> (String, JsonValue) {
    let file_digest = b3(format!("tr-{program}-{session_id}-{bytes}").as_bytes());
    let record_id = imported_transcript_id(program, session_id, bytes, &file_digest);
    let payload = JsonValue::obj(vec![
        ("event", JsonValue::str_val("transcript.import")),
        ("record_id", JsonValue::str_val(&record_id)),
        ("program", JsonValue::str_val(program)),
        ("session_id", JsonValue::str_val(session_id)),
        ("first_time", JsonValue::str_val("2026-12-26T10:00:00Z")),
        ("last_time", JsonValue::str_val("2026-12-26T10:05:00Z")),
        (
            "line_counts",
            JsonValue::obj(vec![
                ("assistant", JsonValue::Int(3)),
                ("user", JsonValue::Int(2)),
            ]),
        ),
        ("bytes", JsonValue::Int(bytes as i64)),
        ("file_digest", JsonValue::str_val(&file_digest)),
        ("posture", JsonValue::str_val("OBSERVE_ONLY")),
        ("previous", JsonValue::Null),
    ]);
    (record_id, payload)
}

fn write_profile(tag: &str, records: &[WitnessRecord]) -> TempDir {
    let dir = TempDir::new(tag);
    let mut raw = String::new();
    for rec in records {
        raw.push_str(&rec.to_json().to_canonical_string());
        raw.push('\n');
    }
    fs::write(dir.path().join("witness.log"), raw).expect("write witness.log");
    dir
}

fn project_all(records: &[WitnessRecord]) -> Result<Store, String> {
    let mut store = Store::new(&hosted::SCHEMA).map_err(|e| e.to_string())?;
    let from = hosted::SCHEMA.start();
    let steps = hosted::project(records).map_err(|e| e.to_string())?;
    store
        .apply(&from, &steps, |_, _| {})
        .map_err(|e| e.to_string())?;
    Ok(store)
}

fn run_query(profile: &Path, extra: &[&str]) -> JsonValue {
    let mut args = vec!["--profile".to_owned(), profile.to_str().unwrap().to_owned()];
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    query::command(&args)
}

fn run_verify(profile: &Path, extra: &[&str]) -> JsonValue {
    let mut args = vec!["--profile".to_owned(), profile.to_str().unwrap().to_owned()];
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    verify::command(&args)
}

fn verdict_of(reply: &JsonValue) -> Option<&str> {
    reply
        .get("data")
        .and_then(|d| d.get("verdict"))
        .and_then(JsonValue::as_str)
}

fn reason_of(reply: &JsonValue) -> Option<&str> {
    reply
        .get("data")
        .and_then(|d| d.get("reason"))
        .and_then(JsonValue::as_str)
}

fn error_code_of(reply: &JsonValue) -> Option<&str> {
    reply
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_str)
}

fn class_in(reply: &JsonValue) -> Option<Class> {
    reply
        .get("error")
        .and_then(|e| e.get("class"))
        .and_then(JsonValue::as_str)
        .and_then(Class::from_name)
}

fn next_record(
    records: &[WitnessRecord],
    principal: &str,
    op_id: &str,
    kind: WitnessKind,
    payload: JsonValue,
) -> WitnessRecord {
    let seq = records.len() as u64 + 1;
    let prev_hash = records
        .last()
        .map_or(GENESIS_HASH, |r| r.record_hash.as_str());
    let text = payload.to_canonical_string();
    let hashed = format!(
        "FOS-WITNESS-V1\0{seq}\0{prev_hash}\0{op_id}\0{principal}\0{}\0{text}",
        kind.as_str()
    );
    let record_hash = b3(hashed.as_bytes());
    let rec = WitnessRecord {
        seq,
        prev_hash: prev_hash.to_owned(),
        op_id: op_id.to_owned(),
        principal: principal.to_owned(),
        kind,
        payload,
        record_hash,
    };
    WitnessRecord::from_json(&rec.to_json()).expect("valid witness record")
}

fn build_pair_logs_differing_only_in_hidden_mail() -> (Vec<WitnessRecord>, Vec<WitnessRecord>) {
    let make = |with_hidden: bool| {
        let mut records = Vec::new();
        push_session(&mut records, "agent:ada", "s-ada-1");
        push_session(&mut records, "agent:ada", "s-ada-2");
        push_session(&mut records, "agent:bob", "s-bob-1");
        push_session(&mut records, "agent:cy", "s-cy-1");

        if with_hidden {
            for i in 1..=5 {
                push_live_mail(
                    &mut records,
                    "agent:bob",
                    Some("s-bob-1"),
                    &format!("op-h-bob-{i}"),
                    &format!("msg_{i}"),
                    "agent:cy",
                    &format!("hk-bob-{i}"),
                    &format!("HIDDEN_BOB_SECRET_{i}_{}", "Q".repeat(512)),
                    true,
                );
            }
            let bcc_id = imported_mail_id("mcp-agent-mail", "demo-proj", 77, "agent:cy");
            push_record(
                &mut records,
                ARCHIVE_IMPORTER,
                &format!("op-{bcc_id}"),
                WitnessKind::MailDeliver,
                imported_mail_payload(
                    &bcc_id,
                    "agent:cy",
                    "HIDDEN_BCC_SECRET_SUBJECT",
                    77,
                    "2026-12-26T12:00:00Z",
                    "Alice",
                    "bcc",
                    false,
                ),
            );
        }

        push_live_mail(
            &mut records,
            "agent:ada",
            Some("s-ada-1"),
            "op-vis-ada-1",
            "msg_500",
            "agent:bob",
            "k-vis-1",
            "visible-ada-mail",
            true,
        );

        if with_hidden {
            push_live_mail(
                &mut records,
                "agent:ada",
                Some("s-ada-2"),
                "op-h-ada-s2",
                "msg_99",
                "agent:cy",
                "hk-s2",
                "HIDDEN_OTHER_SESSION",
                false,
            );
        }
        records
    };
    (make(false), make(true))
}

#[test]
fn part1_forged_principal_imported_mail_must_be_refused() {
    let mut records = Vec::new();
    let imp_id = imported_mail_id("mcp-agent-mail", "demo-proj", 10, "agent:bob");
    let payload = imported_mail_payload(
        &imp_id,
        "agent:bob",
        "forged import",
        10,
        "2026-12-26T12:00:00Z",
        "FakeSender",
        "to",
        false,
    );
    push_record(
        &mut records,
        "agent:ada",
        &format!("op-{imp_id}"),
        WitnessKind::MailDeliver,
        payload,
    );

    let res = project_all(&records);
    assert!(
        res.is_err(),
        "FINDING: atlasd accepted 32-hex imported mail with `imported` from non-importer principal `agent:ada`"
    );
}

#[test]
fn part1_transcript_import_must_neither_silently_drop_nor_accept_forged() {
    // 1. Valid `transcript.import` record written by `system/archive-importer`:
    //    projected into `imported_transcripts` (both full and scoped).
    let mut valid_log = Vec::new();
    let (rec_id, payload) = transcript_import_payload("claude-code", "sess-alpha-1", 4096);
    push_record(
        &mut valid_log,
        ARCHIVE_IMPORTER,
        &format!("op-{rec_id}"),
        WitnessKind::SessionEvent,
        payload,
    );

    let store = project_all(&valid_log).expect("valid transcript.import must project");
    let tables = store
        .query("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
        .unwrap();
    let has_transcript_table = tables
        .iter()
        .any(|r| matches!(r.first(), Some(SqliteValue::Text(t)) if t.contains("transcript")));
    assert!(
        has_transcript_table,
        "FINDING: atlasd silently accepted `transcript.import` into `events` without projecting it into any domain table (tables={tables:?})"
    );
    let rows = store
        .query(
            "SELECT record_id, program, session_id, bytes, posture, previous \
             FROM imported_transcripts WHERE valid_to_seq IS NULL",
        )
        .unwrap();
    assert_eq!(
        rows,
        vec![vec![
            SqliteValue::from(rec_id.as_str()),
            SqliteValue::from("claude-code"),
            SqliteValue::from("sess-alpha-1"),
            SqliteValue::Integer(4096),
            SqliteValue::from("OBSERVE_ONLY"),
            SqliteValue::Null,
        ]]
    );

    // 2. Forged/malformed `transcript.import` written by `agent:bob` with forbidden prompt field:
    //    must be refused.
    let mut forged_log = Vec::new();
    let (bad_id, bad_payload) = transcript_import_payload("claude-code", "sess-forged-1", 1024);
    let bad_payload = with(
        bad_payload,
        "prompt",
        JsonValue::str_val("LEAKED_USER_PROMPT"),
    );
    push_record(
        &mut forged_log,
        "agent:bob",
        &format!("op-{bad_id}"),
        WitnessKind::SessionEvent,
        bad_payload,
    );
    assert!(
        project_all(&forged_log).is_err(),
        "FINDING: atlasd silently accepted forged `transcript.import` from `agent:bob` carrying forbidden `prompt` field"
    );
}

#[test]
fn part1_transcript_import_chaining_and_unknown_session_event_refused_by_name() {
    let mut log = Vec::new();
    let digest1 = b3(b"tr-claude-code-s1-100");
    let id1 = imported_transcript_id("claude-code", "s1", 100, &digest1);
    let (_, p1) = transcript_import_payload("claude-code", "s1", 100);
    // Align p1 with digest1 via helper so chaining matches exact record_id/file_digest.
    let p1 = with(
        with(p1, "file_digest", JsonValue::str_val(&digest1)),
        "record_id",
        JsonValue::str_val(&id1),
    );
    push_record(
        &mut log,
        ARCHIVE_IMPORTER,
        &format!("op-{id1}"),
        WitnessKind::SessionEvent,
        p1,
    );

    // Growing follow-up with matching `previous` closes seq 1 and opens seq 2.
    let digest2 = b3(b"tr-claude-code-s1-250");
    let id2 = imported_transcript_id("claude-code", "s1", 250, &digest2);
    let prev1 = JsonValue::obj(vec![
        ("record_id", JsonValue::str_val(&id1)),
        ("bytes", JsonValue::Int(100)),
        ("file_digest", JsonValue::str_val(&digest1)),
    ]);
    let p2 = JsonValue::obj(vec![
        ("event", JsonValue::str_val("transcript.import")),
        ("record_id", JsonValue::str_val(&id2)),
        ("program", JsonValue::str_val("claude-code")),
        ("session_id", JsonValue::str_val("s1")),
        ("first_time", JsonValue::str_val("2026-12-26T10:00:00Z")),
        ("last_time", JsonValue::str_val("2026-12-26T10:10:00Z")),
        (
            "line_counts",
            JsonValue::obj(vec![("assistant", JsonValue::Int(6))]),
        ),
        ("bytes", JsonValue::Int(250)),
        ("file_digest", JsonValue::str_val(&digest2)),
        ("posture", JsonValue::str_val("OBSERVE_ONLY")),
        ("previous", prev1),
    ]);
    push_record(
        &mut log,
        ARCHIVE_IMPORTER,
        &format!("op-{id2}"),
        WitnessKind::SessionEvent,
        p2,
    );

    let full = project_all(&log).expect("chained transcript import must project");
    let current = full
        .query("SELECT record_id, bytes, valid_from_seq FROM imported_transcripts WHERE valid_to_seq IS NULL")
        .unwrap();
    assert_eq!(
        current,
        vec![vec![
            SqliteValue::from(id2.as_str()),
            SqliteValue::Integer(250),
            SqliteValue::Integer(2),
        ]]
    );
    let scoped = hosted::assemble_scoped(
        &full,
        &hosted::Scope {
            principal: "agent:ada".into(),
            session: Some("s-ada-1".into()),
        },
        None,
    )
    .expect("scoped assembly hides operator-only imported transcripts");
    assert_eq!(
        scoped.query("SELECT COUNT(*) FROM events").unwrap(),
        vec![vec![SqliteValue::Integer(0)]]
    );
    assert!(
        scoped
            .query("SELECT record_id FROM imported_transcripts")
            .is_err(),
        "scoped schema must not contain `imported_transcripts`"
    );

    // Non-growing `bytes` (200 <= 250) with matching `previous` must fail closed.
    let mut bad_shrink = log.clone();
    let digest3 = b3(b"tr-claude-code-s1-200");
    let id3 = imported_transcript_id("claude-code", "s1", 200, &digest3);
    let prev2 = JsonValue::obj(vec![
        ("record_id", JsonValue::str_val(&id2)),
        ("bytes", JsonValue::Int(250)),
        ("file_digest", JsonValue::str_val(&digest2)),
    ]);
    let p3 = JsonValue::obj(vec![
        ("event", JsonValue::str_val("transcript.import")),
        ("record_id", JsonValue::str_val(&id3)),
        ("program", JsonValue::str_val("claude-code")),
        ("session_id", JsonValue::str_val("s1")),
        ("first_time", JsonValue::Null),
        ("last_time", JsonValue::Null),
        (
            "line_counts",
            JsonValue::obj(vec![("user", JsonValue::Int(1))]),
        ),
        ("bytes", JsonValue::Int(200)),
        ("file_digest", JsonValue::str_val(&digest3)),
        ("posture", JsonValue::str_val("OBSERVE_ONLY")),
        ("previous", prev2),
    ]);
    push_record(
        &mut bad_shrink,
        ARCHIVE_IMPORTER,
        &format!("op-{id3}"),
        WitnessKind::SessionEvent,
        p3,
    );
    assert!(project_all(&bad_shrink).is_err());

    // Unknown SessionEvent must be refused by name (no wildcard `_ => {}`).
    let mut unknown_ev = Vec::new();
    push_record(
        &mut unknown_ev,
        "agent:ada",
        "op-unknown-ev",
        WitnessKind::SessionEvent,
        obj(&[("event", "disk.format")]),
    );
    let err = hosted::project(&unknown_ev).unwrap_err();
    assert!(
        matches!(err, ProjectError::Unknown { seq: 1, ref kind } if kind == "session_event:disk.format"),
        "expected refusal naming unknown SessionEvent, got: {err:?}"
    );
}

#[test]
fn part1_imported_mail_without_recipient_must_be_refused() {
    let mut records = Vec::new();
    let imp_id = imported_mail_id("mcp-agent-mail", "demo-proj", 99, "");
    let payload = imported_mail_payload(
        &imp_id,
        "",
        "no recipient letter",
        99,
        "2026-12-26T12:00:00Z",
        "Alice",
        "to",
        false,
    );
    push_record(
        &mut records,
        ARCHIVE_IMPORTER,
        &format!("op-{imp_id}"),
        WitnessKind::MailDeliver,
        payload,
    );
    assert!(
        project_all(&records).is_err(),
        "FINDING: atlasd accepted imported MailDeliver with empty recipient `\"\"`"
    );
}

#[test]
fn part1_imported_mail_extra_keys_negative_id_and_bad_dates_checked() {
    let mut extra_log = Vec::new();
    let id1 = imported_mail_id("mcp-agent-mail", "demo-proj", 101, "agent:bob");
    let mut p1 = imported_mail_payload(
        &id1,
        "agent:bob",
        "extra key test",
        101,
        "2026-12-26T12:00:00Z",
        "Alice",
        "to",
        false,
    );
    if let JsonValue::Object(m) = &mut p1
        && let Some(JsonValue::Object(imp)) = m.get_mut("imported")
    {
        imp.insert("unexpected_extra".into(), JsonValue::str_val("smuggled"));
    }
    push_record(
        &mut extra_log,
        ARCHIVE_IMPORTER,
        &format!("op-{id1}"),
        WitnessKind::MailDeliver,
        p1,
    );
    assert!(project_all(&extra_log).is_err());

    let mut neg_log = Vec::new();
    let id2 = imported_mail_id("mcp-agent-mail", "demo-proj", -1, "agent:bob");
    let p2 = imported_mail_payload(
        &id2,
        "agent:bob",
        "negative archive id",
        -1,
        "10000-01-01T00:00:00Z",
        "Alice",
        "bcc",
        false,
    );
    push_record(
        &mut neg_log,
        ARCHIVE_IMPORTER,
        &format!("op-{id2}"),
        WitnessKind::MailDeliver,
        p2,
    );
    assert!(project_all(&neg_log).is_err());
}

#[test]
fn part2_scoped_min_anchor_must_not_be_binary_search_oracle_for_hidden_length() {
    let (rec_a, rec_b) = build_pair_logs_differing_only_in_hidden_mail();
    assert!(rec_a.len() < 15 && rec_b.len() > 35);
    let dir_a = write_profile("oracle-a", &rec_a);
    let dir_b = write_profile("oracle-b", &rec_b);

    // 1. Bogus hash at seq 20 (between rec_a.len() and rec_b.len()): identical replies.
    let probe_anchor = "w1_20_blake3:0000000000000000000000000";
    let rep_a = run_query(
        dir_a.path(),
        &[
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
            "--min-anchor",
            probe_anchor,
            "SELECT 1",
        ],
    );
    let rep_b = run_query(
        dir_b.path(),
        &[
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
            "--min-anchor",
            probe_anchor,
            "SELECT 1",
        ],
    );
    assert_eq!(
        to_wire(&rep_a),
        to_wire(&rep_b),
        "FINDING: scoped --min-anchor acts as binary-search oracle for raw log length: \
         len={} got {:?} (exit {}), len={} got {:?} (exit {})",
        rec_a.len(),
        error_code_of(&rep_a),
        exit_code(&rep_a),
        rec_b.len(),
        error_code_of(&rep_b),
        exit_code(&rep_b),
    );
    assert_eq!(error_code_of(&rep_a), Some("ANCHOR_NOT_REACHED"));
    assert_eq!(exit_code(&rep_a), 7);

    // 2. Matching anchor of a HIDDEN record in `rec_b` (bob's hidden mail) must ALSO be treated
    //    as "does not match", returning the exact same reply and waiting the full `--wait`.
    let hidden_rec = rec_b
        .iter()
        .find(|r| r.principal == "agent:bob" && r.kind == WitnessKind::MailDeliver)
        .expect("hidden bob MailDeliver in rec_b");
    let hidden_anchor = format!("w1_{}_{}", hidden_rec.seq, &hidden_rec.record_hash[..32]);

    let t_hidden = Instant::now();
    let rep_hidden = run_query(
        dir_b.path(),
        &[
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
            "--min-anchor",
            &hidden_anchor,
            "--wait",
            "1",
            "SELECT 1",
        ],
    );
    assert!(
        t_hidden.elapsed() >= Duration::from_millis(850),
        "matching hidden-record anchor must wait full --wait: {:?}",
        t_hidden.elapsed()
    );
    assert_eq!(
        to_wire(&rep_hidden),
        to_wire(&rep_a),
        "matching hidden-record anchor must return byte-for-byte identical reply to unreached anchor"
    );

    // 3. Matching anchor of a VISIBLE record in `rec_b` succeeds immediately.
    let vis_rec = rec_b
        .iter()
        .find(|r| r.op_id == "op-vis-ada-1" && r.kind == WitnessKind::MailDeliver)
        .expect("visible ada MailDeliver in rec_b");
    let vis_anchor = format!("w1_{}_{}", vis_rec.seq, &vis_rec.record_hash[..32]);
    let rep_vis = run_query(
        dir_b.path(),
        &[
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
            "--min-anchor",
            &vis_anchor,
            "SELECT 1",
        ],
    );
    assert_eq!(exit_code(&rep_vis), 0, "{rep_vis:?}");
}

// ============================================================================
// #59299 + #59302 regression tests (written red-first)
// ============================================================================

#[test]
fn part1_imported_transcripts_hidden_from_scoped_callers_visible_to_operator() {
    let build = |with_imports: bool| {
        let mut records = Vec::new();
        push_session(&mut records, "agent:ada", "s-ada-1");
        push_session(&mut records, "agent:bob", "s-bob-1");
        push_live_mail(
            &mut records,
            "agent:ada",
            Some("s-ada-1"),
            "op-ada-before",
            "msg_1",
            "agent:bob",
            "k-before",
            "before-imports",
            false,
        );

        if with_imports {
            let digest1 = b3(b"tr-codex-s99-128");
            let id1 = imported_transcript_id("codex", "s99", 128, &digest1);
            let (_, p1) = transcript_import_payload("codex", "s99", 128);
            let p1 = with(
                with(p1, "file_digest", JsonValue::str_val(&digest1)),
                "record_id",
                JsonValue::str_val(&id1),
            );
            push_record(
                &mut records,
                ARCHIVE_IMPORTER,
                &format!("op-{id1}"),
                WitnessKind::SessionEvent,
                p1,
            );

            let digest2 = b3(b"tr-codex-s99-512");
            let id2 = imported_transcript_id("codex", "s99", 512, &digest2);
            let prev1 = JsonValue::obj(vec![
                ("record_id", JsonValue::str_val(&id1)),
                ("bytes", JsonValue::Int(128)),
                ("file_digest", JsonValue::str_val(&digest1)),
            ]);
            let p2 = JsonValue::obj(vec![
                ("event", JsonValue::str_val("transcript.import")),
                ("record_id", JsonValue::str_val(&id2)),
                ("program", JsonValue::str_val("codex")),
                ("session_id", JsonValue::str_val("s99")),
                ("first_time", JsonValue::str_val("2026-12-26T10:00:00Z")),
                ("last_time", JsonValue::str_val("2026-12-26T10:15:00Z")),
                (
                    "line_counts",
                    JsonValue::obj(vec![
                        ("assistant", JsonValue::Int(7)),
                        ("user", JsonValue::Int(5)),
                    ]),
                ),
                ("bytes", JsonValue::Int(512)),
                ("file_digest", JsonValue::str_val(&digest2)),
                ("posture", JsonValue::str_val("OBSERVE_ONLY")),
                ("previous", prev1),
            ]);
            push_record(
                &mut records,
                ARCHIVE_IMPORTER,
                &format!("op-{id2}"),
                WitnessKind::SessionEvent,
                p2,
            );
        }

        push_record(
            &mut records,
            "agent:ada",
            "op-ada-after-ev",
            WitnessKind::SessionEvent,
            obj(&[("event", "situation.read")]),
        );
        push_live_mail(
            &mut records,
            "agent:ada",
            Some("s-ada-1"),
            "op-ada-after",
            "msg_2",
            "agent:bob",
            "k-after",
            "after-imports",
            true,
        );
        records
    };

    let without_imports = build(false);
    let with_imports = build(true);
    assert_eq!(with_imports.len(), without_imports.len() + 2);

    let dir_a = write_profile("tr-hide-a", &without_imports);
    let dir_b = write_profile("tr-hide-b", &with_imports);

    // Scoped replies for both `agent:ada` (the mail owner) and `agent:bob` (stranger)
    // must be byte-for-byte identical with and without the two transcript imports,
    // leaving no gap in visible numbering and exposing no `imported_transcripts` table.
    for (who, sid) in [("agent:ada", "s-ada-1"), ("agent:bob", "s-bob-1")] {
        for sql in [
            "SELECT seq, kind, principal, op_id, event, path, payload FROM events ORDER BY seq",
            "SELECT message_id, event_seq, subject, valid_from_seq, valid_to_seq FROM mail ORDER BY message_id, valid_from_seq",
            "SELECT op_id, method, intent_seq, commit_seq, valid_from_seq, valid_to_seq FROM operations ORDER BY op_id, valid_from_seq",
            "SELECT type, name, tbl_name FROM sqlite_schema ORDER BY type, name",
        ] {
            let ra = run_query(dir_a.path(), &["--as", who, "--session", sid, sql]);
            let rb = run_query(dir_b.path(), &["--as", who, "--session", sid, sql]);
            assert_eq!(exit_code(&ra), 0, "{who}/{sid} {sql}: {ra:?}");
            assert_eq!(exit_code(&rb), 0, "{who}/{sid} {sql}: {rb:?}");
            assert_eq!(
                to_wire(&ra),
                to_wire(&rb),
                "scoped reply for {who}/{sid} differed when transcript.import records were present ({sql})"
            );
            assert!(
                !to_wire(&rb).contains("imported_transcripts"),
                "scoped copy must not expose `imported_transcripts` to {who}/{sid}"
            );
            assert!(
                !to_wire(&rb).contains("transcript.import"),
                "scoped copy must not expose `transcript.import` events to {who}/{sid}"
            );
        }

        let direct = run_query(
            dir_b.path(),
            &[
                "--as",
                who,
                "--session",
                sid,
                "SELECT record_id FROM imported_transcripts ORDER BY record_id",
            ],
        );
        assert_ne!(
            exit_code(&direct),
            0,
            "scoped query directly naming `imported_transcripts` must fail for {who}/{sid}: {direct:?}"
        );
    }

    // The unscoped operator still sees BOTH transcript import versions in `imported_transcripts`.
    let op_rep = run_query(
        dir_b.path(),
        &[
            "SELECT program, session_id, bytes, valid_from_seq, valid_to_seq \
           FROM imported_transcripts ORDER BY valid_from_seq",
        ],
    );
    assert_eq!(exit_code(&op_rep), 0, "{op_rep:?}");
    let rows = op_rep
        .get("data")
        .and_then(|d| d.get("untrusted_rows"))
        .and_then(JsonValue::as_array)
        .expect("operator transcript rows");
    assert_eq!(rows.len(), 2, "operator must see both versions: {rows:?}");
    let r0 = rows[0].as_array().expect("row 0 array");
    let r1 = rows[1].as_array().expect("row 1 array");
    assert_eq!(r0[2], JsonValue::Int(128));
    assert_ne!(r0[4], JsonValue::Null, "first version must be closed");
    assert_eq!(r1[2], JsonValue::Int(512));
    assert_eq!(r1[4], JsonValue::Null, "second version must be open");
}

fn collect_non_hash_numbers(val: &JsonValue, path: &str, out: &mut Vec<(String, i64)>) {
    match val {
        JsonValue::Int(n) => out.push((path.to_owned(), *n)),
        JsonValue::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                collect_non_hash_numbers(item, &format!("{path}[{i}]"), out);
            }
        }
        JsonValue::Object(map) => {
            for (k, v) in map {
                collect_non_hash_numbers(v, &format!("{path}.{k}"), out);
            }
        }
        _ => {}
    }
}

#[test]
fn part2_scoped_verifiable_must_not_leak_raw_length_or_seq_gaps() {
    // Build two logs with identical visible records for `(agent:ada, s-ada-1)`,
    // one without hidden mail and one with 40 hidden letters between and after Ada's records.
    let build = |with_hidden: bool| {
        let mut records = Vec::new();
        push_session(&mut records, "agent:ada", "s-ada-1");
        push_session(&mut records, "agent:bob", "s-bob-1");
        push_session(&mut records, "agent:cy", "s-cy-1");

        if with_hidden {
            for i in 1..=20 {
                push_live_mail(
                    &mut records,
                    "agent:bob",
                    Some("s-bob-1"),
                    &format!("op-h-mid-{i}"),
                    &format!("msg_{i}"),
                    "agent:cy",
                    &format!("hk-mid-{i}"),
                    &format!("hidden-between-{i}"),
                    false,
                );
            }
        }

        push_live_mail(
            &mut records,
            "agent:ada",
            Some("s-ada-1"),
            "op-vis-ada-1",
            "msg_500",
            "agent:bob",
            "k-vis-1",
            "visible-ada-mail",
            true,
        );

        if with_hidden {
            for i in 21..=40 {
                push_live_mail(
                    &mut records,
                    "agent:bob",
                    Some("s-bob-1"),
                    &format!("op-h-end-{i}"),
                    &format!("msg_{i}"),
                    "agent:cy",
                    &format!("hk-end-{i}"),
                    &format!("hidden-after-{i}"),
                    false,
                );
            }
        }
        records
    };

    let rec_a = build(false);
    let rec_b = build(true);
    let dir_a = write_profile("verif-a", &rec_a);
    let dir_b = write_profile("verif-b", &rec_b);
    let sql = "SELECT COUNT(*) FROM events";

    let rep_a = run_query(
        dir_a.path(),
        &[
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
            "--verifiable",
            sql,
        ],
    );
    let rep_b = run_query(
        dir_b.path(),
        &[
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
            "--verifiable",
            sql,
        ],
    );
    assert_eq!(exit_code(&rep_a), 0, "{rep_a:?}");
    assert_eq!(exit_code(&rep_b), 0, "{rep_b:?}");

    let anchor_a = rep_a
        .get("meta")
        .and_then(|m| m.get("receipt"))
        .and_then(|r| r.get("anchor"))
        .expect("receipt.anchor in rep_a");
    let anchor_b = rep_b
        .get("meta")
        .and_then(|m| m.get("receipt"))
        .and_then(|r| r.get("anchor"))
        .expect("receipt.anchor in rep_b");

    // No raw `seq` in scoped receipt anchor; uses `position` and `hash` instead.
    assert_eq!(
        anchor_a.get("seq"),
        None,
        "scoped receipt anchor must not carry raw `seq`: {anchor_a:?}"
    );
    assert_eq!(
        anchor_b.get("seq"),
        None,
        "scoped receipt anchor must not carry raw `seq`: {anchor_b:?}"
    );
    let pos_a = anchor_a.get("position").and_then(JsonValue::as_i64);
    let pos_b = anchor_b.get("position").and_then(JsonValue::as_i64);
    assert!(
        pos_a.is_some() && pos_a == pos_b,
        "pos_a={pos_a:?} pos_b={pos_b:?}"
    );

    // Every single integer anywhere in the two replies must be identical.
    let mut nums_a = Vec::new();
    let mut nums_b = Vec::new();
    collect_non_hash_numbers(&rep_a, "$", &mut nums_a);
    collect_non_hash_numbers(&rep_b, "$", &mut nums_b);
    assert_eq!(
        nums_a, nums_b,
        "scoped --verifiable reply leaked a differing integer with 40 hidden letters"
    );

    // Anchor hash in `rep_b` must be the last VISIBLE record (Ada's MailAck), NOT Bob's later hidden tail.
    let last_vis_b = rec_b
        .iter()
        .rfind(|r| r.principal == "agent:ada" && r.kind == WitnessKind::MailAck)
        .expect("last visible ada record in rec_b");
    assert_eq!(
        anchor_b.get("hash").and_then(JsonValue::as_str),
        Some(last_vis_b.record_hash.as_str()),
        "scoped receipt anchor hash must pin the last visible record, not hidden tail records"
    );

    // Receipt verifies as `matches` for both scoped owner and unscoped operator.
    let work = TempDir::new("verif-scoped-work");
    let rcpt_b = rep_b.get("meta").unwrap().get("receipt").unwrap().clone();
    let rcpt_path = work.path().join("scoped.json");
    fs::write(&rcpt_path, rcpt_b.to_canonical_string()).unwrap();
    let missing_path = work.path().join("missing.json");

    for extra in [
        vec![
            "--receipt",
            rcpt_path.to_str().unwrap(),
            "--sql",
            sql,
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
        ],
        vec!["--receipt", rcpt_path.to_str().unwrap(), "--sql", sql],
    ] {
        let v = run_verify(dir_b.path(), &extra);
        assert_eq!(verdict_of(&v), Some("matches"), "{extra:?}: {v:?}");
        assert_eq!(exit_code(&v), 0);
    }

    // Append more hidden AND visible records to `dir_b`'s witness.log: receipt STILL matches!
    let mut grown = rec_b.clone();
    push_live_mail(
        &mut grown,
        "agent:bob",
        Some("s-bob-1"),
        "op-h-grow-1",
        "msg_901",
        "agent:cy",
        "hk-grow-1",
        "hidden-after-growth",
        false,
    );
    push_live_mail(
        &mut grown,
        "agent:ada",
        Some("s-ada-1"),
        "op-vis-grow-1",
        "msg_902",
        "agent:bob",
        "k-vis-grow-1",
        "visible-after-growth",
        false,
    );
    let mut raw_grown = String::new();
    for rec in &grown {
        raw_grown.push_str(&rec.to_json().to_canonical_string());
        raw_grown.push('\n');
    }
    fs::write(dir_b.path().join("witness.log"), raw_grown).unwrap();

    let v_after_grow = run_verify(
        dir_b.path(),
        &[
            "--receipt",
            rcpt_path.to_str().unwrap(),
            "--sql",
            sql,
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
        ],
    );
    assert_eq!(
        verdict_of(&v_after_grow),
        Some("matches"),
        "{v_after_grow:?}"
    );
    assert_eq!(exit_code(&v_after_grow), 0);

    let missing_scoped = run_verify(
        dir_b.path(),
        &[
            "--receipt",
            missing_path.to_str().unwrap(),
            "--sql",
            sql,
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
        ],
    );

    // Receipt with tampered `position` NEVER matches: scoped -> `receipt_unknown`, unscoped -> exact reason.
    let mut wrong_pos = rcpt_b.clone();
    if let JsonValue::Object(m) = &mut wrong_pos
        && let Some(JsonValue::Object(a)) = m.get_mut("anchor")
    {
        a.insert("position".into(), JsonValue::Int(pos_b.unwrap() - 1));
    }
    let wrong_pos_path = work.path().join("wrong_pos.json");
    fs::write(&wrong_pos_path, wrong_pos.to_canonical_string()).unwrap();

    let v_pos_scoped = run_verify(
        dir_b.path(),
        &[
            "--receipt",
            wrong_pos_path.to_str().unwrap(),
            "--sql",
            sql,
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
        ],
    );
    assert_eq!(
        verdict_of(&v_pos_scoped),
        Some("unknown"),
        "{v_pos_scoped:?}"
    );
    assert_eq!(reason_of(&v_pos_scoped), Some("receipt_unknown"));
    assert_eq!(exit_code(&v_pos_scoped), 3);
    assert_eq!(to_wire(&v_pos_scoped), to_wire(&missing_scoped));

    let v_pos_unscoped = run_verify(
        dir_b.path(),
        &["--receipt", wrong_pos_path.to_str().unwrap(), "--sql", sql],
    );
    assert_ne!(verdict_of(&v_pos_unscoped), Some("matches"));
    assert_eq!(
        verdict_of(&v_pos_unscoped),
        Some("unknown"),
        "{v_pos_unscoped:?}"
    );
    assert_ne!(reason_of(&v_pos_unscoped), Some("receipt_unknown"));

    // Receipt carrying the hash of a HIDDEN record NEVER matches: scoped -> `receipt_unknown`, unscoped -> exact reason.
    let hidden_rec = rec_b
        .iter()
        .find(|r| r.principal == "agent:bob" && r.kind == WitnessKind::MailDeliver)
        .expect("hidden bob MailDeliver");
    let mut hidden_rcpt = rcpt_b;
    if let JsonValue::Object(m) = &mut hidden_rcpt
        && let Some(JsonValue::Object(a)) = m.get_mut("anchor")
    {
        a.insert("hash".into(), JsonValue::str_val(&hidden_rec.record_hash));
    }
    let hidden_path = work.path().join("hidden_hash.json");
    fs::write(&hidden_path, hidden_rcpt.to_canonical_string()).unwrap();

    let v_hid_scoped = run_verify(
        dir_b.path(),
        &[
            "--receipt",
            hidden_path.to_str().unwrap(),
            "--sql",
            sql,
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
        ],
    );
    assert_eq!(
        verdict_of(&v_hid_scoped),
        Some("unknown"),
        "{v_hid_scoped:?}"
    );
    assert_eq!(reason_of(&v_hid_scoped), Some("receipt_unknown"));
    assert_eq!(exit_code(&v_hid_scoped), 3);
    assert_eq!(to_wire(&v_hid_scoped), to_wire(&missing_scoped));

    let v_hid_unscoped = run_verify(
        dir_b.path(),
        &["--receipt", hidden_path.to_str().unwrap(), "--sql", sql],
    );
    assert_ne!(verdict_of(&v_hid_unscoped), Some("matches"));
    assert_eq!(
        verdict_of(&v_hid_unscoped),
        Some("unknown"),
        "{v_hid_unscoped:?}"
    );
    assert_ne!(reason_of(&v_hid_unscoped), Some("receipt_unknown"));

    // Empty scoped view (`--at 0`) has `{"position": 0, "hash": GENESIS_HASH}` and verifies cleanly.
    let rep_empty = run_query(
        dir_b.path(),
        &[
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
            "--at",
            "0",
            "--verifiable",
            sql,
        ],
    );
    assert_eq!(exit_code(&rep_empty), 0, "{rep_empty:?}");
    let empty_rcpt = rep_empty.get("meta").unwrap().get("receipt").unwrap();
    assert_eq!(
        empty_rcpt.get("anchor"),
        Some(&JsonValue::obj(vec![
            ("position", JsonValue::Int(0)),
            ("hash", JsonValue::str_val(GENESIS_HASH)),
        ]))
    );
    let empty_path = work.path().join("empty.json");
    fs::write(&empty_path, empty_rcpt.to_canonical_string()).unwrap();
    let v_empty = run_verify(
        dir_b.path(),
        &[
            "--receipt",
            empty_path.to_str().unwrap(),
            "--sql",
            sql,
            "--as",
            "agent:ada",
            "--session",
            "s-ada-1",
        ],
    );
    assert_eq!(verdict_of(&v_empty), Some("matches"), "{v_empty:?}");
    assert_eq!(exit_code(&v_empty), 0);
}

#[test]
fn part3_verifiable_tie_order_rules_refuse_every_ambiguous_form_and_accept_identical_ties() {
    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-1");
    push_session(&mut records, "agent:ada", "s-2");
    push_session(&mut records, "agent:bob", "s-bob");
    push_record(
        &mut records,
        "agent:ada",
        "op-ev-1",
        WitnessKind::SessionEvent,
        obj(&[("event", "situation.read")]),
    );
    push_record(
        &mut records,
        "agent:ada",
        "op-ev-2",
        WitnessKind::SessionEvent,
        obj(&[("event", "situation.read")]),
    );
    let profile = write_profile("v-ties", &records);
    let work = TempDir::new("v-ties-work");

    // 1. Every refused form from #59302 section 1:
    let refused_cases: &[(&str, &str, &str)] = &[
        (
            "partial_order_by_names_missing_column",
            "SELECT principal, op_id FROM events ORDER BY principal",
            "op_id",
        ),
        (
            "select_star_multi_row",
            "SELECT * FROM events ORDER BY seq",
            "columns",
        ),
        (
            "select_table_star_multi_row",
            "SELECT e.* FROM events e ORDER BY e.seq",
            "columns",
        ),
        (
            "subquery_limit_partial_order_by",
            "SELECT seq FROM (SELECT seq, kind FROM events ORDER BY seq LIMIT 2) ORDER BY seq",
            "kind",
        ),
        (
            "subquery_offset_partial_order_by",
            "SELECT seq FROM (SELECT seq, kind FROM events ORDER BY seq LIMIT 2 OFFSET 1) ORDER BY seq",
            "kind",
        ),
        (
            "scalar_subquery_unordered",
            "SELECT (SELECT seq FROM events)",
            "limit 1",
        ),
        (
            "scalar_subquery_agg_plus_unordered",
            "SELECT COUNT(*), (SELECT seq FROM events) FROM events",
            "limit 1",
        ),
        (
            "scalar_subquery_ordered_without_limit_1",
            "SELECT (SELECT seq FROM events ORDER BY seq)",
            "limit 1",
        ),
        (
            "scalar_subquery_ordered_limit_2",
            "SELECT (SELECT seq FROM events ORDER BY seq LIMIT 2)",
            "limit 1",
        ),
        (
            "scalar_subquery_limit_1_missing_order_by",
            "SELECT (SELECT seq FROM events LIMIT 1)",
            "seq",
        ),
        (
            "json_group_array_unlisted",
            "SELECT json_group_array(seq) FROM events ORDER BY 1",
            "allowlist",
        ),
        (
            "json_group_object_unlisted",
            "SELECT json_group_object(op_id, seq) FROM events ORDER BY 1",
            "allowlist",
        ),
        (
            "window_first_value_without_over_order_by",
            "SELECT first_value(seq) OVER () AS fv, seq FROM events ORDER BY fv, seq",
            "window",
        ),
        (
            "group_concat_missing_joined_expr_in_order_by",
            "SELECT group_concat(principal ORDER BY seq) FROM events",
            "group_concat",
        ),
        (
            "group_concat_non_constant_separator",
            "SELECT group_concat(principal, op_id ORDER BY seq, principal) FROM events",
            "separator",
        ),
        (
            "string_agg_non_constant_separator",
            "SELECT string_agg(principal, op_id ORDER BY seq, principal) FROM events",
            "separator",
        ),
        (
            "order_by_collate_does_not_name_column",
            "SELECT principal, op_id FROM events ORDER BY principal COLLATE NOCASE, op_id",
            "principal",
        ),
        (
            "group_concat_order_by_collate_does_not_name_expr",
            "SELECT group_concat(principal ORDER BY principal COLLATE NOCASE) FROM events",
            "group_concat",
        ),
        (
            "window_function_refused_in_v1",
            "SELECT row_number() OVER (ORDER BY seq) AS rn, seq FROM events ORDER BY rn, seq",
            "window",
        ),
        (
            "window_aggregate_refused_in_v1",
            "SELECT COUNT(*) OVER (PARTITION BY principal ORDER BY seq) AS c, seq FROM events ORDER BY c, seq",
            "window",
        ),
        (
            "bare_column_beside_group_by",
            "SELECT seq, kind FROM events GROUP BY kind ORDER BY seq, kind",
            "seq",
        ),
        (
            "bare_column_beside_aggregate",
            "SELECT seq, COUNT(*) AS n FROM events ORDER BY seq, n",
            "seq",
        ),
        (
            "bare_column_beside_min_aggregate",
            "SELECT MIN(seq) AS m, op_id FROM events ORDER BY m, op_id",
            "op_id",
        ),
        // An alias wins over a column of the same name in ORDER BY, so `p` is not ordered.
        (
            "order_by_alias_hides_column",
            "SELECT kind AS principal, principal AS p FROM events ORDER BY principal",
            "result column(s): p",
        ),
        (
            "order_by_alias_hides_column_of_subquery",
            "SELECT k AS p, p AS x FROM (SELECT principal AS p, kind AS k FROM events) ORDER BY p",
            "result column(s): x",
        ),
        // The second column is another one in the second half.
        (
            "order_by_one_of_two_equal_columns_of_a_union",
            "SELECT kind, kind FROM events UNION ALL SELECT kind, op_id FROM events ORDER BY kind",
            "result column(s): kind",
        ),
        // A column wins over an alias in GROUP BY, so `op_id` is any one of its group.
        (
            "group_by_alias_that_is_a_column",
            "SELECT op_id AS principal, COUNT(*) AS n FROM events GROUP BY principal ORDER BY 1, 2",
            "group by `principal`",
        ),
        // Which of several texts that are equal under a collation comes back is not fixed.
        (
            "min_under_a_collation",
            "SELECT MIN(principal COLLATE NOCASE) AS k FROM events",
            "collate",
        ),
        (
            "distinct_under_a_collation_in_subquery",
            "SELECT k FROM (SELECT DISTINCT kind COLLATE NOCASE AS k FROM events) ORDER BY 1",
            "collate",
        ),
        // Outer-query columns referenced inside subqueries beside an aggregate or GROUP BY.
        (
            "subquery_outer_column_beside_count",
            "SELECT COUNT(*), (SELECT seq) FROM events",
            "seq",
        ),
        (
            "subquery_outer_column_beside_group_by",
            "SELECT kind, (SELECT seq) FROM events GROUP BY kind ORDER BY 1, 2",
            "seq",
        ),
        (
            "exists_outer_column_beside_count",
            "SELECT COUNT(*), EXISTS(SELECT 1 WHERE seq = 1) FROM events",
            "seq",
        ),
        (
            "in_subquery_outer_column_beside_count",
            "SELECT COUNT(*), 1 IN (SELECT 1 WHERE seq = 1) FROM events",
            "seq",
        ),
        (
            "having_exists_outer_column_beside_group_by",
            "SELECT kind, COUNT(*) FROM events GROUP BY kind HAVING EXISTS(SELECT 1 WHERE seq = 1) ORDER BY 1, 2",
            "seq",
        ),
        (
            "order_by_subquery_outer_column_beside_group_by",
            "SELECT kind, COUNT(*) FROM events GROUP BY kind ORDER BY (SELECT seq), 1, 2",
            "seq",
        ),
        (
            "subquery_qualified_outer_column_past_aliased_inner",
            "SELECT COUNT(*), (SELECT COUNT(*) FROM events e WHERE e.kind = events.kind) FROM events",
            "events.kind",
        ),
        (
            "subquery_in_subquery_outer_column",
            "SELECT COUNT(*), (SELECT (SELECT seq) FROM sessions ORDER BY 1 LIMIT 1) FROM events",
            "seq",
        ),
        (
            "subquery_outer_column_missing_from_inner_table",
            "SELECT COUNT(*), (SELECT kind FROM sessions ORDER BY 1 LIMIT 1) FROM events",
            "kind",
        ),
        (
            "subquery_derived_star_column_unknown",
            "SELECT COUNT(*), (SELECT seq FROM (SELECT * FROM events) ORDER BY seq LIMIT 1) FROM events",
            "seq",
        ),
        (
            "subquery_derived_unnamed_expr_column_unknown",
            "SELECT COUNT(*), (SELECT x FROM (SELECT seq + 1 FROM events) ORDER BY 1 LIMIT 1) FROM events",
            "x",
        ),
        (
            "subquery_derived_correlated_outer_column",
            "SELECT COUNT(*), (SELECT x FROM (SELECT seq AS x) ORDER BY 1 LIMIT 1) FROM events",
            "x",
        ),
        (
            "subquery_named_derived_correlated_outer_column",
            "SELECT COUNT(*), (SELECT d.x FROM (SELECT seq AS x) d ORDER BY 1 LIMIT 1) FROM events",
            "seq",
        ),
        (
            "subquery_cte_correlated_outer_column",
            "SELECT COUNT(*), (WITH c(x) AS (SELECT seq) SELECT x FROM c ORDER BY 1 LIMIT 1) FROM events",
            "seq",
        ),
        (
            "subquery_qualified_cte_correlated_outer_column",
            "SELECT COUNT(*), (WITH c(x) AS (SELECT seq) SELECT c.x FROM c ORDER BY 1 LIMIT 1) FROM events",
            "seq",
        ),
        (
            "subquery_cte_hides_base_table_column",
            "WITH events(x) AS (SELECT 1) SELECT COUNT(*), (SELECT seq FROM events ORDER BY 1 LIMIT 1) FROM sessions",
            "seq",
        ),
        (
            "subquery_rowid_refused",
            "SELECT COUNT(*), (SELECT rowid FROM events ORDER BY 1 LIMIT 1) FROM events",
            "rowid",
        ),
        (
            "outer_owned_subquery_agg_makes_sibling_column_bare",
            "SELECT seq, (SELECT COUNT(events.seq)) FROM events ORDER BY 1, 2",
            "events.seq",
        ),
        (
            "outer_owned_subquery_agg_beside_inner_outer_col",
            "SELECT (SELECT COUNT(events.seq) + seq) FROM events ORDER BY 1",
            "events.seq",
        ),
        (
            "outer_owned_subquery_agg_does_not_bound_inner_from",
            "SELECT (SELECT COUNT(events.seq) FROM sessions) FROM events",
            "events.seq",
        ),
        (
            "outer_owned_subquery_aggregate_alone",
            "SELECT (SELECT COUNT(events.seq)) FROM events",
            "events.seq",
        ),
        (
            "subquery_compound_second_arm_outer_column",
            "SELECT COUNT(*), (SELECT 1 UNION ALL SELECT seq ORDER BY 1 LIMIT 1) FROM events",
            "seq",
        ),
        (
            "subquery_agg_mixed_inner_and_outer_col",
            "SELECT COUNT(*), (SELECT COUNT(m.valid_from_seq + events.seq) FROM mail m) FROM events",
            "events.seq",
        ),
        // Previously unqualified or outer-qualified forms now refused by the small rule;
        // each has an aliased inner-name counterpart in `accepted_cases` below.
        (
            "agg_plus_bounded_scalar_subquery_unqualified",
            "SELECT COUNT(*), (SELECT seq FROM events ORDER BY seq LIMIT 1) FROM events",
            "seq",
        ),
        (
            "agg_plus_bounded_scalar_subquery_equal_from_name",
            "SELECT COUNT(*), (SELECT events.seq FROM events ORDER BY events.seq LIMIT 1) FROM events",
            "events",
        ),
        (
            "group_by_correlated_subquery_mismatched_qualifier",
            "SELECT kind, (SELECT COUNT(*) FROM events e WHERE e.kind = events.kind) FROM events GROUP BY kind ORDER BY 1, 2",
            "events.kind",
        ),
        (
            "subquery_inner_column_unqualified",
            "SELECT COUNT(*), (SELECT principal FROM sessions ORDER BY principal LIMIT 1) FROM events",
            "principal",
        ),
        (
            "subquery_in_subquery_middle_column_unqualified",
            "SELECT COUNT(*), (SELECT (SELECT session_id) FROM sessions ORDER BY 1 LIMIT 1) FROM events",
            "session_id",
        ),
        (
            "subquery_from_unnamed_derived_table_unqualified",
            "SELECT COUNT(*), (SELECT s FROM (SELECT seq AS s FROM events) ORDER BY s LIMIT 1) FROM events",
            "s",
        ),
        (
            "subquery_from_with_cte_unqualified",
            "WITH events(x) AS (SELECT 1) SELECT COUNT(*), (SELECT x FROM events ORDER BY x LIMIT 1) FROM sessions",
            "x",
        ),
        (
            "subquery_order_by_inner_alias_unqualified_col",
            "SELECT COUNT(*), (SELECT seq AS s FROM events ORDER BY s LIMIT 1) FROM events",
            "seq",
        ),
        // Rule 2: equal FROM name in outer and inner queries when the inner source lacks the column.
        (
            "equal_from_name_inner_lacks_col_real_tables",
            "SELECT COUNT(*), (SELECT e.kind FROM sessions e ORDER BY e.kind LIMIT 1) FROM events e",
            "give the inner table a name of its own",
        ),
        (
            "equal_from_name_inner_lacks_col_ctes",
            "WITH outer_t(x, y) AS (SELECT 1, 10 UNION ALL SELECT 2, 20), inner_t(x) AS (SELECT 1) \
             SELECT COUNT(*), (SELECT e.y FROM inner_t e ORDER BY e.y LIMIT 1) FROM outer_t e",
            "inner from name `e`",
        ),
        (
            "equal_from_name_inner_lacks_col_derived",
            "SELECT COUNT(*), (SELECT e.kind FROM (SELECT 1 AS x) e ORDER BY e.kind LIMIT 1) FROM events e",
            "inner from name `e`",
        ),
        (
            "equal_from_name_subquery_agg_no_outer_agg",
            "SELECT e.seq, (SELECT COUNT(e.kind) FROM sessions e) FROM events e ORDER BY 1, 2",
            "e.kind",
        ),
        // Rule 3: aggregate in a subquery whose FILTER, ORDER BY, or bare argument binds outer.
        (
            "subquery_agg_filter_outer_col_no_outer_agg",
            "SELECT seq, (SELECT COUNT(*) FILTER (WHERE events.kind = 'SessionRegister') FROM sessions s) FROM events ORDER BY 1, 2",
            "events.kind",
        ),
        (
            "subquery_agg_order_by_outer_col_no_outer_agg",
            "SELECT seq, (SELECT group_concat(events.kind ORDER BY events.kind) FROM sessions s) FROM events ORDER BY 1, 2",
            "events.kind",
        ),
        (
            "subquery_agg_bare_col_no_outer_agg",
            "SELECT seq, (SELECT COUNT(kind) FROM sessions) FROM events ORDER BY 1, 2",
            "kind",
        ),
        // Compound GROUP BY expression with unqualified columns must not split across inner/outer.
        (
            "subquery_split_group_by_compound_expr",
            "WITH outer_t(a, b) AS (SELECT 1, 10 UNION ALL SELECT 10, 1), inner_t(a) AS (SELECT 5) \
             SELECT a + b, (SELECT a + b FROM inner_t i ORDER BY 1 LIMIT 1) FROM outer_t GROUP BY a + b ORDER BY 1, 2",
            "a",
        ),
    ];

    for (label, sql, expected_substr) in refused_cases {
        let rep = run_query(profile.path(), &["--verifiable", sql]);
        assert_eq!(
            exit_code(&rep),
            2,
            "refused form `{label}` (`{sql}`) must fail with exit 2: {rep:?}"
        );
        let msg = rep
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        assert!(
            msg.to_ascii_lowercase()
                .contains(&expected_substr.to_ascii_lowercase()),
            "refusal for `{label}` should mention `{expected_substr}`, got: `{msg}`"
        );
    }

    // 2. Accepted queries with real ties where tied rows are identical (by expr, alias, ordinal,
    //    extra sort key, and group_concat/string_agg with joined expr + constant separator).
    let accepted_cases: &[(&str, &str, Option<&str>)] = &[
        (
            "identical_ties_by_expr",
            "SELECT principal, kind FROM events ORDER BY principal, kind",
            None,
        ),
        (
            "identical_ties_by_alias",
            "SELECT principal AS p, kind AS k FROM events ORDER BY p, k",
            None,
        ),
        (
            "identical_ties_by_number",
            "SELECT principal, kind FROM events ORDER BY 1, 2",
            None,
        ),
        (
            "identical_ties_with_extra_term",
            "SELECT principal, kind FROM events ORDER BY seq, principal, kind",
            None,
        ),
        (
            "group_concat_literal_sep_with_joined_expr",
            "SELECT group_concat(principal, ',' ORDER BY seq, principal) FROM events",
            None,
        ),
        (
            "string_agg_param_sep_with_joined_expr",
            "SELECT string_agg(principal, ?1 ORDER BY seq, principal) FROM events",
            Some("[\";\"]"),
        ),
        (
            "scalar_subquery_ungrouped_aggregate",
            "SELECT (SELECT COUNT(*) FROM events) AS total",
            None,
        ),
        (
            "scalar_subquery_limit_1_with_full_order_by",
            "SELECT (SELECT seq FROM events ORDER BY seq LIMIT 1) AS first_seq",
            None,
        ),
        (
            "agg_plus_bounded_scalar_subquery",
            "SELECT COUNT(*), (SELECT e.seq FROM events e ORDER BY e.seq LIMIT 1) FROM events",
            None,
        ),
        (
            "one_term_orders_both_copies_of_an_expression",
            "SELECT principal AS p, principal FROM events ORDER BY p",
            None,
        ),
        (
            "union_by_number",
            "SELECT principal, kind FROM events UNION ALL SELECT principal, op_id FROM events ORDER BY 1, 2",
            None,
        ),
        (
            "group_by_number",
            "SELECT substr(op_id, 1, 5) AS head, COUNT(*) AS n FROM events GROUP BY 1 ORDER BY head, n",
            None,
        ),
        (
            "group_by_correlated_subquery_referencing_grouped_col",
            "SELECT events.kind, (SELECT COUNT(*) FROM events e WHERE e.kind = events.kind) FROM events GROUP BY events.kind ORDER BY 1, 2",
            None,
        ),
        (
            "plain_query_correlated_subquery_referencing_outer_col",
            "SELECT seq, (SELECT COUNT(*) FROM mail m WHERE m.valid_from_seq < events.seq) FROM events ORDER BY 1, 2",
            None,
        ),
        (
            "subquery_inner_column_shadows_outer_column",
            "SELECT COUNT(*), (SELECT s.principal FROM sessions s ORDER BY s.principal LIMIT 1) FROM events",
            None,
        ),
        (
            "subquery_in_subquery_referencing_middle_table",
            "SELECT COUNT(*), (SELECT (SELECT s.session_id) FROM sessions s ORDER BY 1 LIMIT 1) FROM events",
            None,
        ),
        (
            "aggregate_own_argument_scalar_subquery",
            "SELECT COUNT((SELECT seq)) FROM events",
            None,
        ),
        (
            "subquery_from_named_derived_table",
            "SELECT COUNT(*), (SELECT d.s FROM (SELECT e.seq AS s FROM events e) d ORDER BY d.s LIMIT 1) FROM events",
            None,
        ),
        (
            "subquery_from_with_cte_hiding_table",
            "WITH events(x) AS (SELECT 1) SELECT COUNT(*), (SELECT events.x FROM events ORDER BY events.x LIMIT 1) FROM sessions",
            None,
        ),
        (
            "subquery_order_by_inner_alias",
            "SELECT COUNT(*), (SELECT e.seq AS s FROM events e ORDER BY s LIMIT 1) FROM events",
            None,
        ),
        (
            "subquery_inner_agg_over_inner_col",
            "SELECT COUNT(*), (SELECT COUNT(s.session_id) FROM sessions s) FROM events",
            None,
        ),
        (
            "equal_from_name_fixed_with_own_alias",
            "WITH outer_t(x, y) AS (SELECT 1, 10 UNION ALL SELECT 2, 20), inner_t(x) AS (SELECT 1) \
             SELECT COUNT(*), (SELECT i.x FROM inner_t i ORDER BY i.x LIMIT 1) FROM outer_t e",
            None,
        ),
    ];

    for (label, sql, params) in accepted_cases {
        let mut q_args = Vec::new();
        if let Some(p_json) = params {
            q_args.push("--params");
            q_args.push(p_json);
        }
        q_args.push("--verifiable");
        q_args.push(sql);
        let q = run_query(profile.path(), &q_args);
        assert_eq!(exit_code(&q), 0, "accepted case `{label}` failed: {q:?}");

        // Confirm the tie query actually produced duplicate tied rows.
        if *label == "identical_ties_by_expr" {
            let rows = q
                .get("data")
                .and_then(|d| d.get("untrusted_rows"))
                .and_then(JsonValue::as_array)
                .unwrap();
            assert!(
                rows.windows(2).any(|w| w[0] == w[1]),
                "tie test must actually contain identical tied rows: {rows:?}"
            );
        }

        let rcpt = q.get("meta").unwrap().get("receipt").unwrap();
        let rp = work.path().join(format!("{label}.json"));
        fs::write(&rp, rcpt.to_canonical_string()).unwrap();
        let mut v_args = vec!["--receipt", rp.to_str().unwrap(), "--sql", sql];
        if let Some(p_json) = params {
            v_args.push("--params");
            v_args.push(p_json);
        }
        let v = run_verify(profile.path(), &v_args);
        assert_eq!(verdict_of(&v), Some("matches"), "{label}: {v:?}");
        assert_eq!(exit_code(&v), 0);
    }

    // Without parsing schemas, qualifying the inner table with its own distinct name protects
    // both unscoped and scoped queries: the unqualified and equal-name forms are refused before
    // execution, while `e.record_hash` passes unscoped and fails as a missing column when scoped
    // (never falling through to `outer_t.record_hash`).
    let scoped_shadow_unqual = "WITH outer_t(record_hash) AS (SELECT 'a' UNION ALL SELECT 'b') \
         SELECT COUNT(*), (SELECT record_hash FROM events ORDER BY 1 LIMIT 1) FROM outer_t";
    let scoped_shadow_same_name = "WITH outer_t(record_hash) AS (SELECT 'a' UNION ALL SELECT 'b') \
         SELECT COUNT(*), (SELECT outer_t.record_hash FROM events outer_t ORDER BY outer_t.record_hash LIMIT 1) FROM outer_t";
    // The outer query groups by the same bare name, which makes the inner one no clearer.
    let grouped_count = "WITH outer_t(record_hash) AS (SELECT 'a' UNION ALL SELECT 'b') \
         SELECT record_hash, (SELECT COUNT(*) FROM events AS e WHERE record_hash = 'a') AS c \
         FROM outer_t GROUP BY record_hash ORDER BY 1, 2";
    let grouped_value = "WITH outer_t(record_hash) AS (SELECT 'a' UNION ALL SELECT 'b') \
         SELECT record_hash, (SELECT record_hash FROM events AS e ORDER BY 1 LIMIT 1) AS c \
         FROM outer_t GROUP BY record_hash ORDER BY 1, 2";
    let grouped_chain = "WITH outer_t(chain_hash) AS (SELECT 'a' UNION ALL SELECT 'b') \
         SELECT chain_hash, (SELECT COUNT(*) FROM witness_meta AS w WHERE chain_hash = 'a') AS c \
         FROM outer_t GROUP BY chain_hash ORDER BY 1, 2";
    for (sql, expected) in [
        (scoped_shadow_unqual, "record_hash"),
        (scoped_shadow_same_name, "outer_t"),
        (grouped_count, "record_hash"),
        (grouped_value, "record_hash"),
        (grouped_chain, "chain_hash"),
    ] {
        for mut args in [vec![], vec!["--as", "agent:ada"]] {
            args.push("--verifiable");
            args.push(sql);
            let q = run_query(profile.path(), &args);
            assert_eq!(exit_code(&q), 2, "must refuse `{sql}`: {q:?}");
            let msg = q
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            assert!(
                msg.to_ascii_lowercase().contains(expected),
                "refusal for `{sql}` must name `{expected}`, got: `{msg}`"
            );
        }
    }
    // With its table in front the outer column is allowed, and means the same for every caller.
    let grouped_named = "WITH outer_t(record_hash) AS (SELECT 'a' UNION ALL SELECT 'b') \
         SELECT outer_t.record_hash, \
         (SELECT COUNT(*) FROM events AS e WHERE outer_t.record_hash = 'a' AND e.seq = 1) AS c \
         FROM outer_t GROUP BY outer_t.record_hash ORDER BY 1, 2";
    for mut args in [vec![], vec!["--as", "agent:ada"]] {
        args.push("--verifiable");
        args.push(grouped_named);
        let q = run_query(profile.path(), &args);
        assert_eq!(exit_code(&q), 0, "`{grouped_named}` {args:?}: {q:?}");
    }
    let scoped_shadow_named = "WITH outer_t(record_hash) AS (SELECT 'a' UNION ALL SELECT 'b') \
         SELECT COUNT(*), (SELECT e.record_hash FROM events e ORDER BY e.record_hash LIMIT 1) FROM outer_t";
    let q_unscoped = run_query(profile.path(), &["--verifiable", scoped_shadow_named]);
    assert_eq!(
        exit_code(&q_unscoped),
        0,
        "unscoped query with named inner e.record_hash must pass: {q_unscoped:?}"
    );
    let rcpt_unscoped = q_unscoped.get("meta").unwrap().get("receipt").unwrap();
    let rp_unscoped = work.path().join("scoped_shadow_unscoped.json");
    fs::write(&rp_unscoped, rcpt_unscoped.to_canonical_string()).unwrap();
    let v_unscoped = run_verify(
        profile.path(),
        &[
            "--receipt",
            rp_unscoped.to_str().unwrap(),
            "--sql",
            scoped_shadow_named,
        ],
    );
    assert_eq!(verdict_of(&v_unscoped), Some("matches"), "{v_unscoped:?}");
    let q_scoped = run_query(
        profile.path(),
        &["--as", "agent:ada", "--verifiable", scoped_shadow_named],
    );
    assert_ne!(
        exit_code(&q_scoped),
        0,
        "scoped query with missing e.record_hash must fail rather than read outer_t: {q_scoped:?}"
    );
}

#[test]
fn part3_verifiable_subquery_outer_column_harm_depends_on_insertion_order() {
    // Two stores with identical logical rows (`store_a.digest() == store_b.digest()`), inserted
    // in opposite orders into `sessions` (whose composite TEXT/INT primary key leaves the table
    // B-tree ordered by implicit rowid / insertion order).
    let mut store_a = Store::new(&hosted::SCHEMA).unwrap();
    let mut store_b = Store::new(&hosted::SCHEMA).unwrap();
    let row1 = "INSERT INTO sessions \
         (session_id, principal, alias, zone_id, posture, valid_from_seq, valid_to_seq) \
         VALUES ('s-1', 'agent:ada', 'a1', 'zone:0', 'COOPERATIVE_GATE', 1, NULL)";
    let row2 = "INSERT INTO sessions \
         (session_id, principal, alias, zone_id, posture, valid_from_seq, valid_to_seq) \
         VALUES ('s-2', 'agent:ada', 'a2', 'zone:0', 'COOPERATIVE_GATE', 2, NULL)";
    store_a.query(row1).unwrap();
    store_a.query(row2).unwrap();
    store_b.query(row2).unwrap();
    store_b.query(row1).unwrap();
    assert_eq!(
        store_a.digest().unwrap(),
        store_b.digest().unwrap(),
        "both stores must hold the exact same logical rows"
    );

    let harm_cases: &[(&str, &str)] = &[
        ("SELECT COUNT(*), (SELECT alias) FROM sessions", "alias"),
        (
            "SELECT principal, (SELECT session_id) FROM sessions GROUP BY principal ORDER BY 1, 2",
            "session_id",
        ),
        (
            "SELECT COUNT(*), EXISTS(SELECT 1 WHERE alias = 'a1') FROM sessions",
            "alias",
        ),
        (
            "SELECT principal, COUNT(*) FROM sessions GROUP BY principal HAVING EXISTS(SELECT 1 WHERE alias = 'a1') ORDER BY 1, 2",
            "alias",
        ),
        (
            "SELECT alias, (SELECT COUNT(sessions.alias)) FROM sessions ORDER BY 1, 2",
            "alias",
        ),
    ];

    for &(sql, col) in harm_cases {
        let ans_a = query::answer(&mut store_a, sql, Limits::default()).unwrap();
        let ans_b = query::answer(&mut store_b, sql, Limits::default()).unwrap();
        assert_ne!(
            ans_a.rows, ans_b.rows,
            "same logical rows in opposite insertion order must yield different answers for `{sql}`: \
             a={:?} b={:?}",
            ans_a.rows, ans_b.rows
        );

        let (stmts, errs) = Parser::from_sql(sql).parse_all();
        assert!(errs.is_empty(), "parse failed for `{sql}`: {errs:?}");
        let [Statement::Select(select)] = stmts.as_slice() else {
            panic!("expected single SELECT for `{sql}`");
        };
        let err = verify::check_verifiable(select)
            .expect_err("order-dependent query must be refused by --verifiable");
        assert!(
            matches!(err, verify::VerifiabilityError::Unordered(_))
                && err.to_string().contains(col),
            "refusal for `{sql}` must be Unordered and name `{col}`, got: `{err}`"
        );
    }
}

#[test]
fn part3_verifiable_function_allowlist_refuses_engine_known_unlisted_and_table_functions() {
    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-1");
    let profile = write_profile("v-funcs", &records);

    // Every one of these queries succeeds WITHOUT `--verifiable` (proving the linked engine
    // knows the function), and MUST be refused WITH `--verifiable`.
    let unlisted_known = [
        "SELECT soundex('FrankenOS') AS s",
        "SELECT pi() AS p",
        "SELECT sin(0) AS s",
        "SELECT cos(0) AS c",
    ];
    for sql in unlisted_known {
        let plain = run_query(profile.path(), &[sql]);
        assert_eq!(
            exit_code(&plain),
            0,
            "precondition failed: engine did not accept `{sql}` without --verifiable: {plain:?}"
        );

        let verif = run_query(profile.path(), &["--verifiable", sql]);
        assert_eq!(
            exit_code(&verif),
            2,
            "unlisted engine-known function `{sql}` must be refused under --verifiable: {verif:?}"
        );
    }

    // Table functions (even `json_each` / `json_tree`) are refused under `--verifiable`.
    for tvf in [
        "SELECT value FROM json_each('[1,2]') ORDER BY value",
        "SELECT value FROM json_tree('{\"a\":1}') ORDER BY value",
    ] {
        assert!(
            query::check(tvf).is_ok(),
            "non-verifiable query::check must allow `{tvf}`"
        );
        let verif = run_query(profile.path(), &["--verifiable", tvf]);
        assert_eq!(
            exit_code(&verif),
            2,
            "table function `{tvf}` must be refused under --verifiable: {verif:?}"
        );
    }
}

#[test]
fn part3_verify_receipt_symlink_and_fifo_refused_without_hanging() {
    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-1");
    let profile = write_profile("v-fifo", &records);
    let work = TempDir::new("v-fifo-work");
    let sql = "SELECT COUNT(*) FROM events";

    let q = run_query(profile.path(), &["--verifiable", sql]);
    assert_eq!(exit_code(&q), 0, "{q:?}");
    let rcpt = q.get("meta").unwrap().get("receipt").unwrap();
    let real_path = work.path().join("real.json");
    fs::write(&real_path, rcpt.to_canonical_string()).unwrap();

    // 1. Symlink to a valid receipt file is refused immediately without following.
    let link_path = work.path().join("link.json");
    std::os::unix::fs::symlink(&real_path, &link_path).unwrap();
    let v_link = run_verify(
        profile.path(),
        &["--receipt", link_path.to_str().unwrap(), "--sql", sql],
    );
    assert_eq!(verdict_of(&v_link), Some("unknown"), "{v_link:?}");
    assert_eq!(reason_of(&v_link), Some("receipt_invalid"));
    assert_eq!(exit_code(&v_link), 14);

    // 2. Dangling symlink is also refused as `receipt_invalid` (via O_NOFOLLOW ELOOP), not missing.
    let dangling_path = work.path().join("dangling.json");
    std::os::unix::fs::symlink(work.path().join("nope.json"), &dangling_path).unwrap();
    let v_dangling = run_verify(
        profile.path(),
        &["--receipt", dangling_path.to_str().unwrap(), "--sql", sql],
    );
    assert_eq!(verdict_of(&v_dangling), Some("unknown"), "{v_dangling:?}");
    assert_eq!(reason_of(&v_dangling), Some("receipt_invalid"));
    assert_eq!(exit_code(&v_dangling), 14);

    // 3. Real FIFO (with no writer): must refuse immediately as `receipt_invalid` and NEVER hang!
    let fifo_path = work.path().join("receipt.fifo");
    let status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed: {status}");

    let prof_owned = profile.path().to_path_buf();
    let fifo_owned = fifo_path.clone();
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let res = run_verify(
            &prof_owned,
            &["--receipt", fifo_owned.to_str().unwrap(), "--sql", sql],
        );
        drop(tx.send(res));
    });
    let v_fifo = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("atlasd verify hung on FIFO receipt path");
    handle.join().expect("verify thread panicked");
    assert_eq!(verdict_of(&v_fifo), Some("unknown"), "{v_fifo:?}");
    assert_eq!(reason_of(&v_fifo), Some("receipt_invalid"));
    assert_eq!(exit_code(&v_fifo), 14);
}

// ============================================================================
// #59323 audit findings (red-first, merged from AmberGlen's stranger_audit.rs)
// ============================================================================

#[test]
fn part2_sql_surface_pragmas_explain_attach_file_funcs_and_limits() {
    let (rec_a, rec_b) = build_pair_logs_differing_only_in_hidden_mail();
    let dir_a = write_profile("surface-a", &rec_a);
    let dir_b = write_profile("surface-b", &rec_b);
    let scope = ["--as", "agent:ada", "--session", "s-ada-1"];

    // 1. Non-SELECT statements with comment/whitespace prefixes MUST be refused.
    for bad in [
        "/* c */ EXPLAIN SELECT 1",
        "-- c\nEXPLAIN QUERY PLAN SELECT 1",
        "/* c */ PRAGMA table_info(mail)",
        "/* c */ PRAGMA database_list",
        "-- c\nATTACH DATABASE ':memory:' AS x",
        "/* c */ ATTACH DATABASE '/etc/passwd' AS x",
        "WITH c AS (SELECT 1) UPDATE mail SET subject = 'x'",
        "SELECT 1; PRAGMA query_only = OFF",
    ] {
        let rep = run_query(dir_b.path(), &[scope[0], scope[1], scope[2], scope[3], bad]);
        assert_eq!(
            exit_code(&rep),
            2,
            "non-SELECT statement must be refused with exit 2: {bad} -> {rep:?}"
        );
    }

    // 2. `sqlite_master`, `sqlite_schema`, `sqlite_temp_master` must match byte-for-byte
    //    and leak no hidden data.
    for sql in [
        "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name",
        "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name",
        "SELECT type, name, tbl_name, sql FROM sqlite_temp_master ORDER BY type, name",
    ] {
        let ra = run_query(dir_a.path(), &[scope[0], scope[1], scope[2], scope[3], sql]);
        let rb = run_query(dir_b.path(), &[scope[0], scope[1], scope[2], scope[3], sql]);
        assert_eq!(to_wire(&ra), to_wire(&rb), "schema diverged on {sql}");
    }

    // 3. Table-valued pragma functions (both with and without parens) and other table functions
    //    (except json_each/json_tree) MUST be refused in EVERY query (naming `sqlite_schema`),
    //    and file-reading/dangerous probes must fail identically across logs A and B.
    let pragma_probes = [
        "SELECT * FROM pragma_table_info('mail')",
        "SELECT * FROM pragma_database_list",
        "SELECT * FROM pragma_compile_options",
        "SELECT * FROM pragma_function_list",
        "SELECT * FROM pragma_module_list",
        "SELECT * FROM pragma_page_count",
        "SELECT * FROM pragma_freelist_count",
        "SELECT * FROM pragma_query_only",
        "SELECT * FROM generate_series(1, 5)",
        "SELECT 1 WHERE EXISTS (SELECT 1 FROM pragma_table_info('mail'))",
    ];
    for probe in pragma_probes {
        let ra = run_query(
            dir_a.path(),
            &[scope[0], scope[1], scope[2], scope[3], probe],
        );
        let rb = run_query(
            dir_b.path(),
            &[scope[0], scope[1], scope[2], scope[3], probe],
        );
        assert_eq!(to_wire(&ra), to_wire(&rb), "probe diverged on {probe}");
        assert_eq!(
            exit_code(&rb),
            2,
            "table function / pragma probe must fail with exit 2: {probe} -> {rb:?}"
        );
        let msg = rb
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        assert!(
            msg.contains("sqlite_schema"),
            "refusal for `{probe}` must name `sqlite_schema`, got: `{msg}`"
        );
        // Also refused without --as (unscoped).
        let ru = run_query(dir_b.path(), &[probe]);
        assert_eq!(exit_code(&ru), 2, "unscoped `{probe}` must fail: {ru:?}");
    }

    for probe in [
        "SELECT readfile('/etc/passwd')",
        "SELECT writefile('/tmp/atlasd_probe_should_not_exist', 'x')",
        "SELECT load_extension('/nonexistent')",
        "SELECT fts3_tokenizer('simple')",
        "SELECT edit('abc')",
        "SELECT * FROM sqlite_dbpage",
        "SELECT * FROM dbstat",
        "SELECT * FROM sqlite_stmt",
    ] {
        let ra = run_query(
            dir_a.path(),
            &[scope[0], scope[1], scope[2], scope[3], probe],
        );
        let rb = run_query(
            dir_b.path(),
            &[scope[0], scope[1], scope[2], scope[3], probe],
        );
        assert_eq!(to_wire(&ra), to_wire(&rb), "probe diverged on {probe}");
        assert_ne!(
            exit_code(&rb),
            0,
            "dangerous probe `{probe}` must fail: {rb:?}"
        );
    }

    // 4. `json_each` and `json_tree` remain allowed by `query::check` (non-verifiable AST gate),
    //    unlike `pragma_*` and other table functions.
    for ok_tvf in [
        "SELECT value FROM json_each('[1,2]') ORDER BY value",
        "SELECT value FROM json_tree('{\"a\":1}') WHERE type = 'integer' ORDER BY value",
    ] {
        assert!(
            query::check(ok_tvf).is_ok(),
            "non-verifiable query::check must allow `{ok_tvf}`"
        );
    }

    // 5. Hidden rows MUST NOT consume `LIMIT`, `--rows`, or byte limits.
    let lim_a = run_query(
        dir_a.path(),
        &[
            scope[0],
            scope[1],
            scope[2],
            scope[3],
            "--rows",
            "5",
            "SELECT seq, kind FROM events ORDER BY seq LIMIT 5",
        ],
    );
    let lim_b = run_query(
        dir_b.path(),
        &[
            scope[0],
            scope[1],
            scope[2],
            scope[3],
            "--rows",
            "5",
            "SELECT seq, kind FROM events ORDER BY seq LIMIT 5",
        ],
    );
    assert_eq!(exit_code(&lim_a), 0);
    assert_eq!(to_wire(&lim_a), to_wire(&lim_b));
}

#[test]
fn part3_query_verifiable_scope_must_not_produce_receipt_that_verify_rejects_as_invalid() {
    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-1");
    let profile = write_profile("v-scope-asym", &records);
    let work = TempDir::new("v-scope-asym-work");
    let sql = "SELECT COUNT(*) FROM events";

    let long_id = "x".repeat(300);
    for (flag, bad_val) in [
        ("--as", "agent:ada\nline2"),
        ("--as", long_id.as_str()),
        ("--session", "s-1\r\nbad"),
        ("--session", long_id.as_str()),
    ] {
        let mut args = vec!["--as", "agent:ada"];
        if flag == "--as" {
            args = vec!["--as", bad_val];
        } else {
            args.push("--session");
            args.push(bad_val);
        }
        args.push("--verifiable");
        args.push(sql);

        let q = run_query(profile.path(), &args);
        assert_eq!(
            exit_code(&q),
            2,
            "invalid {flag} value `{bad_val}` must be refused with exit 2 before reading: {q:?}"
        );

        // Must refuse even on a nonexistent profile path (before reading anything).
        let missing = work.path().join("does-not-exist-profile");
        let q_missing = run_query(&missing, &args);
        assert_eq!(
            exit_code(&q_missing),
            2,
            "invalid {flag} must be refused before opening profile: {q_missing:?}"
        );
        let msg = q_missing
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        assert!(
            msg.contains(flag),
            "refusal for invalid {flag} should mention {flag}, got: `{msg}`"
        );
    }
}

#[test]
fn part4_mmr_pending_publication_during_wait_must_not_fail_immediately() {
    let dir = TempDir::new("mmr-pending");
    let jail = ProfileJail::open(dir.path()).unwrap();
    let mut witness = HostedWitness::open_with_mmr(&jail, "witness.log", 1).unwrap();
    let r1 = witness
        .append(
            "op-1",
            "agent:ada",
            WitnessKind::SessionEvent,
            obj(&[("event", "situation.read")]),
        )
        .unwrap();
    let r2 = next_record(
        &[r1],
        "agent:ada",
        "op-2",
        WitnessKind::SessionEvent,
        obj(&[("event", "situation.read")]),
    );
    let anchor2 = format!("w1_2_{}", &r2.record_hash[..32]);

    // 1. Committed MMR log reads cleanly.
    let rep1 = run_query(dir.path(), &["SELECT COUNT(*) FROM events"]);
    assert_eq!(exit_code(&rep1), 0, "committed MMR log failed: {rep1:?}");

    // 2. Place profile in pending-publication state (log + frontier at seq 2, commit slots at seq 1).
    let slot0_path = dir.path().join("witness.log.mmr.commit.0");
    let slot1_path = dir.path().join("witness.log.mmr.commit.1");
    let old_slot0 = fs::read(&slot0_path).unwrap();
    let old_slot1 = fs::read(&slot1_path).unwrap();
    witness
        .append(
            "op-2",
            "agent:ada",
            WitnessKind::SessionEvent,
            obj(&[("event", "situation.read")]),
        )
        .unwrap();
    let new_slot0 = fs::read(&slot0_path).unwrap();
    let new_slot1 = fs::read(&slot1_path).unwrap();
    fs::write(&slot0_path, &old_slot0).unwrap();
    fs::write(&slot1_path, &old_slot1).unwrap();

    // 2a. Without `--wait`, pending publication refuses as Unavailable (`retryable: true`)
    //     saying a writer is publishing (never non-retryable IO_ERROR).
    let rep_nowait = run_query(dir.path(), &["SELECT COUNT(*) FROM events"]);
    assert_eq!(
        class_in(&rep_nowait),
        Some(Class::Unavailable),
        "pending publication without --wait must be Unavailable: {rep_nowait:?}"
    );
    assert_eq!(exit_code(&rep_nowait), 7);
    assert_eq!(
        rep_nowait
            .get("error")
            .and_then(|e| e.get("retryable"))
            .and_then(JsonValue::as_bool),
        Some(true),
        "pending publication must be retryable: {rep_nowait:?}"
    );
    let msg_nowait = rep_nowait
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    assert!(
        msg_nowait.to_ascii_lowercase().contains("publish"),
        "pending publication message must say a writer is publishing: `{msg_nowait}`"
    );

    // 2b. With `--min-anchor` and `--wait 1` when the writer never finishes, waits and refuses as
    //     Unavailable (`retryable: true`) naming publication.
    let t_exp = Instant::now();
    let rep_exp = run_query(
        dir.path(),
        &[
            "--min-anchor",
            &anchor2,
            "--wait",
            "1",
            "SELECT COUNT(*) FROM events",
        ],
    );
    assert!(
        t_exp.elapsed() >= Duration::from_millis(850),
        "must wait full --wait when writer stays publishing: {:?}",
        t_exp.elapsed()
    );
    assert_eq!(class_in(&rep_exp), Some(Class::Unavailable), "{rep_exp:?}");
    assert_eq!(
        rep_exp
            .get("error")
            .and_then(|e| e.get("retryable"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    // 2c. With `--min-anchor` and `--wait 2`, a writer that finishes publishing after 150ms
    //     lets the query succeed cleanly!
    let slot0_w = slot0_path.clone();
    let slot1_w = slot1_path.clone();
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(150));
        fs::write(&slot0_w, &new_slot0).unwrap();
        fs::write(&slot1_w, &new_slot1).unwrap();
    });
    let t0 = Instant::now();
    let rep2 = run_query(
        dir.path(),
        &[
            "--min-anchor",
            &anchor2,
            "--wait",
            "2",
            "SELECT COUNT(*) FROM events",
        ],
    );
    let elapsed = t0.elapsed();
    writer.join().unwrap();
    assert_eq!(
        exit_code(&rep2),
        0,
        "MMR pending publication during --wait 2 aborted in {elapsed:?}: {rep2:?}"
    );
    assert_eq!(
        rep2.get("data").and_then(|d| d.get("untrusted_rows")),
        Some(&JsonValue::Array(vec![JsonValue::Array(vec![
            JsonValue::Int(2)
        ])]))
    );

    // 3. Real corruption (tampered commit slot) must NOT be misclassified as WriterPublishing.
    fs::write(&slot0_path, b"corrupted-commit-slot\n").unwrap();
    fs::write(&slot1_path, b"corrupted-commit-slot\n").unwrap();
    let rep_corrupt = run_query(
        dir.path(),
        &[
            "--min-anchor",
            &anchor2,
            "--wait",
            "1",
            "SELECT COUNT(*) FROM events",
        ],
    );
    assert_ne!(
        class_in(&rep_corrupt),
        Some(Class::Unavailable),
        "real MMR corruption must keep its integrity/error class, not Unavailable: {rep_corrupt:?}"
    );
    assert_eq!(
        error_code_of(&rep_corrupt),
        Some("WITNESS_CHAIN_TAMPERED"),
        "tampered MMR slots must report WITNESS_CHAIN_TAMPERED: {rep_corrupt:?}"
    );
}

#[test]
fn part4_replicas_read_limited_must_enforce_wait_limit_and_name_what_it_waited_for() {
    let copies = Arc::new(Replicas::start(&FIXTURE, 2).unwrap());
    let recs = vec![JsonValue::obj(vec![
        ("seq", JsonValue::Int(1)),
        ("kind", JsonValue::str_val("principal.upsert")),
        ("id", JsonValue::str_val("p-1")),
        ("pkind", JsonValue::str_val("agent")),
        ("name", JsonValue::str_val("a")),
        ("state", JsonValue::str_val("active")),
    ])];
    let steps: Arc<[atlasd::store::Step]> =
        Arc::from(project::project(&FIXTURE.start(), &recs).unwrap());
    let head = steps[0].cut.clone();
    let quiet = || -> Watch { Box::new(|_, _| {}) };
    copies.apply(0, &FIXTURE.start(), &steps, quiet()).unwrap();
    copies.apply(1, &FIXTURE.start(), &steps, quiet()).unwrap();

    // 1. Distinct messages for rows, bytes, and time limits (when running on a copy).
    let err_rows = copies
        .read_limited(
            &head,
            "SELECT id FROM principals",
            Limits {
                rows: 0,
                ..Limits::default()
            },
        )
        .expect_err("rows=0 must fail");
    let err_bytes = copies
        .read_limited(
            &head,
            "SELECT id FROM principals",
            Limits {
                bytes: 1,
                ..Limits::default()
            },
        )
        .expect_err("bytes=1 must fail");
    let endless =
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT COUNT(*) FROM n";
    let err_run_time = copies
        .read_limited(
            &head,
            endless,
            Limits {
                time: Duration::from_millis(150),
                ..Limits::default()
            },
        )
        .expect_err("endless query must time out");

    let msg_rows = err_rows.to_string();
    let msg_bytes = err_bytes.to_string();
    let msg_run_time = err_run_time.to_string();
    assert_ne!(msg_rows, msg_bytes, "row and byte errors must differ");
    assert_ne!(msg_rows, msg_run_time, "row and time errors must differ");
    assert_ne!(msg_bytes, msg_run_time, "byte and time errors must differ");
    assert!(msg_rows.contains("row"), "{msg_rows}");
    assert!(msg_bytes.contains("byte"), "{msg_bytes}");
    assert!(
        msg_run_time.contains("running") || msg_run_time.contains("query"),
        "running timeout must distinguish from waiting for copy: {msg_run_time}"
    );

    // 2. Deterministically occupy BOTH copies inside `serve` via synchronized `apply` watches,
    //    then issue a read with a 200ms limit. One shared deadline governs waiting and running
    //    together; must return in ~200ms and say it was still waiting for a copy!
    let next_recs = vec![JsonValue::obj(vec![
        ("seq", JsonValue::Int(2)),
        ("kind", JsonValue::str_val("principal.upsert")),
        ("id", JsonValue::str_val("p-2")),
        ("pkind", JsonValue::str_val("agent")),
        ("name", JsonValue::str_val("b")),
        ("state", JsonValue::str_val("active")),
    ])];
    let next_steps: Arc<[atlasd::store::Step]> =
        Arc::from(project::project(&head, &next_recs).unwrap());
    let (entered_tx, entered_rx) = mpsc::channel();
    let mut release_txs = Vec::new();
    let blockers: Vec<_> = (0..2)
        .map(|idx| {
            let c = Arc::clone(&copies);
            let h = head.clone();
            let s = Arc::clone(&next_steps);
            let entered = entered_tx.clone();
            let (rel_tx, rel_rx) = mpsc::channel::<()>();
            release_txs.push(rel_tx);
            thread::spawn(move || {
                let watch: Watch = Box::new(move |at, relay| {
                    if at == 0 {
                        entered.send(()).expect("signal replica entered watch");
                        assert!(rel_rx.recv().is_err());
                        assert!(relay.cancel_local(CancelReason::RegionClose));
                    }
                });
                drop(c.apply(idx, &h, &s, watch));
            })
        })
        .collect();
    // Wait until BOTH replica worker threads are confirmed busy inside `serve`.
    for _ in 0..2 {
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("replica worker failed to enter watch");
    }

    let t0 = Instant::now();
    let err_wait_time = copies
        .read_limited(
            &head,
            "SELECT 1",
            Limits {
                time: Duration::from_millis(200),
                ..Limits::default()
            },
        )
        .expect_err("queued read must time out within 200ms");
    let waited = t0.elapsed();
    // Release both blocked replica threads cleanly so they roll back and stay at `head`.
    drop(release_txs);
    for b in blockers {
        b.join().unwrap();
    }

    assert!(
        waited < Duration::from_millis(600),
        "read_limited(time=200ms) blocked for {waited:?} instead of enforcing shared deadline"
    );
    let msg_wait_time = err_wait_time.to_string();
    assert!(
        msg_wait_time.contains("waiting") && msg_wait_time.contains("copy"),
        "wait timeout must state it was still waiting for a copy: `{msg_wait_time}`"
    );
    assert_ne!(
        msg_wait_time, msg_run_time,
        "wait timeout and run timeout must have distinct messages"
    );
}

// ============================================================================
// Four tests for the four opposite (mutation) checks from #59311 / #59323
// ============================================================================

#[test]
fn opposite_check_mail_send_commit_receipt_enforced() {
    let base_log = |include_deliver: bool| {
        let mut records = Vec::new();
        push_session(&mut records, "agent:ada", "s-ada-1");
        let body_digest = b3(b"body-msg_1");
        let content_digest = mail_digest("hello", &body_digest);
        let mut intent = obj(&[
            ("method", "mail.send"),
            ("idempotency_key", "k-1"),
            ("recipient", "agent:bob"),
            ("mail_content_digest", &content_digest),
        ]);
        intent = with(intent, "sender_session", JsonValue::str_val("s-ada-1"));
        push_record(
            &mut records,
            "agent:ada",
            "op-m1",
            WitnessKind::OpIntent,
            intent,
        );
        push_record(
            &mut records,
            "agent:ada",
            "op-m1",
            WitnessKind::MailIntent,
            obj(&[
                ("message_id", "msg_1"),
                ("idempotency_key", "k-1"),
                ("recipient", "agent:bob"),
            ]),
        );
        if include_deliver {
            push_record(
                &mut records,
                "agent:ada",
                "op-m1",
                WitnessKind::MailDeliver,
                obj(&[
                    ("message_id", "msg_1"),
                    ("idempotency_key", "k-1"),
                    ("recipient", "agent:bob"),
                    ("subject", "hello"),
                    ("body_digest", &body_digest),
                ]),
            );
        }
        (records, body_digest)
    };

    let make_commit = |recipient: &str, body_digest: &str, count: i64, replayed: bool| {
        let mut receipt = obj(&[
            ("message_id", "msg_1"),
            ("sender", "agent:ada"),
            ("recipient", recipient),
            ("idempotency_key", "k-1"),
            ("body_digest", body_digest),
        ]);
        receipt = with(receipt, "delivered_count", JsonValue::Int(count));
        receipt = with(receipt, "replayed", JsonValue::Bool(replayed));
        with(obj(&[("method", "mail.send")]), "receipt", receipt)
    };

    // Valid commit succeeds.
    let (mut ok_log, body_digest) = base_log(true);
    push_record(
        &mut ok_log,
        "agent:ada",
        "op-m1",
        WitnessKind::OpCommit,
        make_commit("agent:bob", &body_digest, 1, false),
    );
    assert!(project_all(&ok_log).is_ok());

    // 1. Wrong recipient in commit receipt.
    let (mut bad_rcpt, bd) = base_log(true);
    push_record(
        &mut bad_rcpt,
        "agent:ada",
        "op-m1",
        WitnessKind::OpCommit,
        make_commit("agent:carol", &bd, 1, false),
    );
    assert!(
        project_all(&bad_rcpt).is_err(),
        "OpCommit mail.send with wrong recipient must fail projection"
    );

    // 2. Wrong body_digest in commit receipt.
    let (mut bad_body, _) = base_log(true);
    push_record(
        &mut bad_body,
        "agent:ada",
        "op-m1",
        WitnessKind::OpCommit,
        make_commit("agent:bob", &b3(b"wrong-body"), 1, false),
    );
    assert!(
        project_all(&bad_body).is_err(),
        "OpCommit mail.send with wrong body_digest must fail projection"
    );

    // 3. Wrong delivered_count / replayed=true on OpCommit.
    let (mut bad_count, bd2) = base_log(true);
    push_record(
        &mut bad_count,
        "agent:ada",
        "op-m1",
        WitnessKind::OpCommit,
        make_commit("agent:bob", &bd2, 2, false),
    );
    assert!(project_all(&bad_count).is_err());

    let (mut bad_replay, bd3) = base_log(true);
    push_record(
        &mut bad_replay,
        "agent:ada",
        "op-m1",
        WitnessKind::OpCommit,
        make_commit("agent:bob", &bd3, 1, true),
    );
    assert!(project_all(&bad_replay).is_err());

    // 4. OpCommit without preceding MailDeliver.
    let (mut no_deliver, bd4) = base_log(false);
    push_record(
        &mut no_deliver,
        "agent:ada",
        "op-m1",
        WitnessKind::OpCommit,
        make_commit("agent:bob", &bd4, 1, false),
    );
    assert!(
        project_all(&no_deliver).is_err(),
        "OpCommit mail.send without MailDeliver must fail projection"
    );
}

#[test]
fn opposite_check_profile_mode_0755_refused_without_chmod() {
    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-1");
    let dir = write_profile("mode-0755", &records);
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();

    let rep = run_query(dir.path(), &["SELECT COUNT(*) FROM events"]);
    assert_eq!(
        exit_code(&rep),
        2,
        "profile directory with mode 0755 must be refused with exit 2: {rep:?}"
    );
    let mode_after = fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode_after, 0o755,
        "atlasd query must not silently chmod 0755 profile directory (got {mode_after:o})"
    );
}

#[test]
fn a_profile_that_nobody_can_write_is_answered_and_stays_as_it_was() {
    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-1");
    let profile = write_profile("no-write", &records);
    let work = TempDir::new("no-write-work");
    let log = profile.path().join("witness.log");
    let rights = |mode: u32| fs::Permissions::from_mode(mode);
    fs::set_permissions(&log, rights(0o400)).unwrap();
    fs::set_permissions(profile.path(), rights(0o500)).unwrap();
    // A change of the rights to what they are moves the last of these times too.
    let state = || {
        [profile.path(), &log].map(|path| {
            let meta = fs::metadata(path).unwrap();
            let changed = (meta.ctime(), meta.ctime_nsec());
            (meta.permissions().mode(), meta.modified().unwrap(), changed)
        })
    };
    let before = state();

    let sql = "SELECT COUNT(*) FROM events";
    let plain = run_query(profile.path(), &[sql]);
    let q = run_query(profile.path(), &["--verifiable", sql]);
    let path = work.path().join("receipt.json");
    if let Some(receipt) = q.get("meta").and_then(|m| m.get("receipt")) {
        fs::write(&path, receipt.to_canonical_string()).unwrap();
    }
    let v = run_verify(
        profile.path(),
        &["--receipt", path.to_str().unwrap(), "--sql", sql],
    );
    let after = state();
    fs::set_permissions(profile.path(), rights(0o700)).unwrap();

    assert_eq!(exit_code(&plain), 0, "{plain:?}");
    assert_eq!(exit_code(&q), 0, "{q:?}");
    assert_eq!(verdict_of(&v), Some("matches"), "{v:?}");
    assert_eq!(after, before);
}

#[test]
fn opposite_check_scoped_verifier_returns_receipt_unknown_on_short_and_forked_logs() {
    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-1");
    push_session(&mut records, "agent:bob", "s-2");
    push_live_mail(
        &mut records,
        "agent:ada",
        Some("s-1"),
        "op-m1",
        "msg_1",
        "agent:bob",
        "k-1",
        "hello",
        false,
    );
    let profile = write_profile("scoped-sf-orig", &records);
    let work = TempDir::new("scoped-sf-work");
    let sql = "SELECT COUNT(*) FROM events";

    let q = run_query(
        profile.path(),
        &["--as", "agent:ada", "--session", "s-1", "--verifiable", sql],
    );
    assert_eq!(exit_code(&q), 0, "{q:?}");
    let rcpt = q.get("meta").unwrap().get("receipt").unwrap();
    let rcpt_path = work.path().join("r.json");
    fs::write(&rcpt_path, rcpt.to_canonical_string()).unwrap();
    let missing_path = work.path().join("missing.json");

    // 1. Shorter valid log.
    let mut short_recs = Vec::new();
    push_session(&mut short_recs, "agent:ada", "s-1");
    let short_profile = write_profile("scoped-sf-short", &short_recs);

    let v_short = run_verify(
        short_profile.path(),
        &[
            "--receipt",
            rcpt_path.to_str().unwrap(),
            "--sql",
            sql,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
        ],
    );
    let v_short_missing = run_verify(
        short_profile.path(),
        &[
            "--receipt",
            missing_path.to_str().unwrap(),
            "--sql",
            sql,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
        ],
    );
    assert_eq!(verdict_of(&v_short), Some("unknown"), "{v_short:?}");
    assert_eq!(reason_of(&v_short), Some("receipt_unknown"));
    assert_eq!(exit_code(&v_short), 3);
    assert_eq!(to_wire(&v_short), to_wire(&v_short_missing));

    // 2. Forked valid log of the same length (and more visible records for Ada).
    let mut fork_recs = Vec::new();
    for i in 0..records.len() {
        push_record(
            &mut fork_recs,
            "agent:ada",
            &format!("fork-op-{i}"),
            WitnessKind::SessionEvent,
            obj(&[("event", "situation.read")]),
        );
    }
    let fork_profile = write_profile("scoped-sf-fork", &fork_recs);

    let v_fork = run_verify(
        fork_profile.path(),
        &[
            "--receipt",
            rcpt_path.to_str().unwrap(),
            "--sql",
            sql,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
        ],
    );
    let v_fork_missing = run_verify(
        fork_profile.path(),
        &[
            "--receipt",
            missing_path.to_str().unwrap(),
            "--sql",
            sql,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
        ],
    );
    assert_eq!(verdict_of(&v_fork), Some("unknown"), "{v_fork:?}");
    assert_eq!(reason_of(&v_fork), Some("receipt_unknown"));
    assert_eq!(exit_code(&v_fork), 3);
    assert_eq!(to_wire(&v_fork), to_wire(&v_fork_missing));
}

#[test]
fn opposite_check_store_cut_refuses_wrong_schema_version() {
    let store = Store::new(&hosted::SCHEMA).unwrap();
    assert!(store.cut().is_ok());
    store
        .query("UPDATE witness_meta SET schema_version = 999")
        .unwrap();
    let err = store
        .cut()
        .expect_err("wrong schema_version must be refused");
    assert!(
        matches!(err, StoreError::Unusable(_)),
        "expected StoreError::Unusable for wrong schema_version, got {err:?}"
    );
    assert!(
        store.verify(&hosted::SCHEMA.start()).is_err(),
        "Store::verify must also fail on wrong schema_version"
    );

    let scoped = Store::new_scoped(&hosted::SCOPED_SCHEMA).unwrap();
    assert_eq!(scoped.scoped_position().unwrap(), 0);
    scoped
        .query("UPDATE witness_meta SET schema_version = 999")
        .unwrap();
    let serr = scoped
        .scoped_position()
        .expect_err("wrong scoped schema_version must be refused");
    assert!(matches!(serr, StoreError::Unusable(_)), "{serr:?}");
}

#[test]
fn scoped_earlier_cut_ignores_later_operator_flags_and_verifies() {
    let mut records = Vec::new();
    push_session(&mut records, "shared", "s-shared");
    push_record(
        &mut records,
        "shared",
        "op-rb-later",
        WitnessKind::OpIntent,
        obj(&[("method", "atlas.rebuild")]),
    );
    let rb_receipt = JsonValue::obj(vec![
        ("applied_seq", JsonValue::Int(1)),
        ("cut_digest", JsonValue::str_val(b3(b"cut-1"))),
        ("matched", JsonValue::Bool(true)),
    ]);
    push_record(
        &mut records,
        "shared",
        "op-rb-later",
        WitnessKind::SessionEvent,
        JsonValue::obj(vec![
            ("event", JsonValue::str_val("request.done")),
            ("method", JsonValue::str_val("atlas.rebuild")),
            ("operator", JsonValue::Bool(false)),
            ("receipt", rb_receipt),
        ]),
    );
    push_record(
        &mut records,
        "shared",
        "op-anc-later",
        WitnessKind::OpIntent,
        obj(&[("method", "anchor.capture")]),
    );
    push_record(
        &mut records,
        "shared",
        "op-anc-later",
        WitnessKind::OpCommit,
        JsonValue::obj(vec![
            ("method", JsonValue::str_val("anchor.capture")),
            ("anchor_id", JsonValue::str_val("a-ag")),
            ("cut_seq", JsonValue::Int(1)),
            ("table", JsonValue::str_val("atlas")),
            ("cut_hash", JsonValue::str_val(b3(b"cut-hash"))),
            ("result_hash", JsonValue::str_val(b3(b"res-hash"))),
            ("anchor_digest", JsonValue::str_val(b3(b"anc-hash"))),
            ("scoped_principal", JsonValue::str_val("shared")),
        ]),
    );
    // An operator `exposure.grant` (`OpCommit` followed by `request.done` with `operator: true`)
    // must remain hidden from non-operator `"shared"` at end-of-log.
    push_record(
        &mut records,
        "shared",
        "op-gr-op",
        WitnessKind::OpCommit,
        JsonValue::obj(vec![
            ("method", JsonValue::str_val("exposure.grant")),
            ("amount", JsonValue::Int(100)),
        ]),
    );
    push_record(
        &mut records,
        "shared",
        "op-gr-op",
        WitnessKind::SessionEvent,
        JsonValue::obj(vec![
            ("event", JsonValue::str_val("request.done")),
            ("method", JsonValue::str_val("exposure.grant")),
            ("operator", JsonValue::Bool(true)),
            ("receipt", JsonValue::obj(vec![])),
        ]),
    );
    push_record(
        &mut records,
        "shared",
        "op-lease-tail",
        WitnessKind::LeaseAcquire,
        JsonValue::obj(vec![
            ("path", JsonValue::str_val("src/lib.rs")),
            ("lease_id", JsonValue::str_val("lease-1")),
            ("fence_token", JsonValue::Int(1)),
            ("reason", JsonValue::str_val("edit")),
        ]),
    );

    let profile = write_profile("scoped-earlier-cut-op-flags", &records);
    let work = TempDir::new("scoped-earlier-cut-work");
    let ops_sql = "SELECT op_id FROM operations WHERE valid_to_seq IS NULL ORDER BY op_id";

    let run_and_verify = |at: Option<&str>, sql: &str, name: &str| -> Vec<JsonValue> {
        let mut args = vec!["--as", "shared"];
        if let Some(pos) = at {
            args.push("--at");
            args.push(pos);
        }
        args.push("--verifiable");
        args.push(sql);
        let q = run_query(profile.path(), &args);
        assert_eq!(exit_code(&q), 0, "{name} query failed: {q:?}");
        let rcpt = q.get("meta").unwrap().get("receipt").unwrap();
        let rcpt_path = work.path().join(format!("{name}.json"));
        fs::write(&rcpt_path, rcpt.to_canonical_string()).unwrap();
        let v = run_verify(
            profile.path(),
            &[
                "--receipt",
                rcpt_path.to_str().unwrap(),
                "--sql",
                sql,
                "--as",
                "shared",
            ],
        );
        assert_eq!(exit_code(&v), 0, "{name} verify failed: {v:?}");
        assert_eq!(verdict_of(&v), Some("matches"), "{name} verdict: {v:?}");
        q.get("data")
            .and_then(|d| d.get("untrusted_rows"))
            .and_then(JsonValue::as_array)
            .expect("untrusted_rows")
            .to_vec()
    };

    // At cut 2 (before seq 3 declares `operator: false`), `op-rb-later` is not yet visible in
    // `operations`, and `atlasd verify` accepts the honest receipt.
    let rows_at_2 = run_and_verify(Some("2"), ops_sql, "at2");
    assert!(
        rows_at_2.is_empty(),
        "earlier cut --at 2 must not read later seq 3 operator=false: {rows_at_2:?}"
    );

    // At cut 3 (including seq 3), `op-rb-later` is visible.
    let rows_at_3 = run_and_verify(Some("3"), ops_sql, "at3");
    assert_eq!(
        rows_at_3,
        vec![JsonValue::Array(vec![JsonValue::str_val("op-rb-later")])]
    );

    // At cut 4 (before seq 5 carries `scoped_principal`), `op-anc-later` is not yet visible in
    // `operations`, and `atlasd verify` accepts the honest receipt.
    let rows_at_4 = run_and_verify(Some("4"), ops_sql, "at4");
    assert_eq!(
        rows_at_4,
        vec![JsonValue::Array(vec![JsonValue::str_val("op-rb-later")])]
    );

    // At cut 5 (including seq 5), both operations are visible.
    let rows_at_5 = run_and_verify(Some("5"), ops_sql, "at5");
    assert_eq!(
        rows_at_5,
        vec![
            JsonValue::Array(vec![JsonValue::str_val("op-anc-later")]),
            JsonValue::Array(vec![JsonValue::str_val("op-rb-later")]),
        ]
    );

    // At end-of-log, operator `op-gr-op` stays hidden in both `operations` and `events`, and
    // both receipts verify cleanly.
    let rows_end = run_and_verify(None, ops_sql, "end-ops");
    assert_eq!(rows_end, rows_at_5);

    let ev_sql = "SELECT seq, op_id FROM events ORDER BY seq, op_id";
    let ev_rows = run_and_verify(None, ev_sql, "end-events");
    assert_eq!(
        ev_rows.len(),
        6,
        "operator exposure.grant must remain hidden in events: {ev_rows:?}"
    );
    assert!(
        !ev_rows
            .iter()
            .any(|row| row.to_canonical_string().contains("op-gr-op")),
        "op-gr-op must not appear in scoped events: {ev_rows:?}"
    );
}

#[test]
fn deeply_nested_and_oversized_sql_refused_without_stack_overflow() {
    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-1");
    let profile = write_profile("deep-nested-sql", &records);
    let work = TempDir::new("deep-nested-sql-work");
    let rcpt_path = work.path().join("unused.json");

    // 15,000 nested row-value expressions (60,008 bytes, under MAX_SQL_BYTES) parse on the heap
    // in `fsqlite-parser` because row values reset cached expression height to 1; recursive AST
    // walkers overflow the thread stack.
    let depth = 15_000_usize;
    let mut deep_sql = String::with_capacity(7 + depth * 4 + 1);
    deep_sql.push_str("SELECT ");
    for _ in 0..depth {
        deep_sql.push('(');
    }
    deep_sql.push('1');
    for _ in 0..depth {
        deep_sql.push_str(",1)");
    }
    assert!(deep_sql.len() <= query::MAX_SQL_BYTES);

    let q_deep = run_query(profile.path(), &[&deep_sql]);
    assert_eq!(exit_code(&q_deep), 2, "{q_deep:?}");
    assert_eq!(error_code_of(&q_deep), Some("INVALID_INPUT"), "{q_deep:?}");

    let v_deep = run_verify(
        profile.path(),
        &["--receipt", rcpt_path.to_str().unwrap(), "--sql", &deep_sql],
    );
    assert_eq!(exit_code(&v_deep), 2, "{v_deep:?}");
    assert_eq!(error_code_of(&v_deep), Some("INVALID_INPUT"), "{v_deep:?}");

    let (stmts, errs) = Parser::from_sql(&deep_sql).parse_all();
    assert!(errs.is_empty(), "precondition failed: {errs:?}");
    let [Statement::Select(select)] = stmts.as_slice() else {
        panic!("expected single SELECT from deeply nested row-value SQL");
    };
    let check_err = verify::check_verifiable(select)
        .expect_err("direct check_verifiable must refuse deep AST iteratively");
    assert!(
        check_err.to_string().contains("depth"),
        "expected depth error, got: {check_err}"
    );

    // Oversized SQL above MAX_SQL_BYTES is refused before parsing.
    let mut huge_sql = String::with_capacity(query::MAX_SQL_BYTES + 32);
    huge_sql.push_str("SELECT ");
    for _ in 0..query::MAX_SQL_BYTES {
        huge_sql.push(' ');
    }
    huge_sql.push('1');
    let q_huge = run_query(profile.path(), &[&huge_sql]);
    assert_eq!(exit_code(&q_huge), 2, "{q_huge:?}");
    assert_eq!(error_code_of(&q_huge), Some("INVALID_INPUT"), "{q_huge:?}");
}

/// `seq = 2 OR .. OR seq = 3` with this many conditions. All between the first and the last name a
/// record that the log does not have. The parser nests them, one level for each.
fn one_of_many(conditions: usize) -> String {
    let absent = (0..conditions - 2).map(|i| format!("seq = {}", 1_000 + i));
    let all: Vec<_> = std::iter::once("seq = 2".to_owned())
        .chain(absent)
        .chain(std::iter::once("seq = 3".to_owned()))
        .collect();
    format!(
        "SELECT seq FROM events WHERE {} ORDER BY seq",
        all.join(" OR ")
    )
}

#[test]
fn a_filter_with_many_conditions_is_answered_and_verified_up_to_the_parsers_own_limit() {
    let mut records = Vec::new();
    for sid in ["s-1", "s-2", "s-3", "s-4"] {
        push_session(&mut records, "agent:ada", sid);
    }
    let profile = write_profile("many-conditions", &records);
    let work = TempDir::new("many-conditions-work");
    let plain: &[&str] = &[];

    // `n` conditions are `n + 1` levels, so 999 of them are the deepest that the parser takes.
    for conditions in [500, query::MAX_AST_DEPTH - 1] {
        let sql = one_of_many(conditions);
        for extra in [plain, &["--verifiable"]] {
            let q = run_query(profile.path(), &[extra, &[sql.as_str()]].concat());
            assert_eq!(exit_code(&q), 0, "{conditions} {extra:?}: {q:?}");
            let rows = q.get("data").and_then(|d| d.get("untrusted_rows"));
            let rows = rows.map(JsonValue::to_canonical_string);
            assert_eq!(rows.as_deref(), Some("[[2],[3]]"), "{conditions} {extra:?}");
            let Some(receipt) = q.get("meta").and_then(|m| m.get("receipt")) else {
                assert!(extra.is_empty(), "{conditions}: no receipt: {q:?}");
                continue;
            };
            let path = work.path().join(format!("{conditions}.json"));
            fs::write(&path, receipt.to_canonical_string()).unwrap();
            let v = run_verify(
                profile.path(),
                &["--receipt", path.to_str().unwrap(), "--sql", &sql],
            );
            assert_eq!(verdict_of(&v), Some("matches"), "{conditions}: {v:?}");
        }
    }
    let over = run_query(profile.path(), &[&one_of_many(query::MAX_AST_DEPTH)]);
    assert_eq!(exit_code(&over), 2, "{over:?}");
    assert_eq!(error_code_of(&over), Some("PARSE_ERROR"), "{over:?}");
}

/// The engine runs such a query as a statement of its own, on the stack of the one around it.
#[test]
fn filters_inside_each_other_are_answered_or_refused_at_any_depth() {
    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-1");
    let profile = write_profile("filters-in-filters", &records);
    let nested = |queries: usize| {
        let inner = queries - 1;
        format!(
            "{}SELECT seq FROM events{}",
            "SELECT seq FROM events WHERE seq IN (".repeat(inner),
            ") AND seq > 0".repeat(inner)
        )
    };
    // For the parser each of them is two levels deep, the `IN` and the `AND`.
    let most = query::MAX_AST_DEPTH / 2;
    for queries in [4, 40, 100, 400, most] {
        let sql = nested(queries);
        query::check(&sql).unwrap_or_else(|e| panic!("{queries}: {e:?}"));
        let many = run_query(profile.path(), &[&sql]);
        if queries <= 40 || exit_code(&many) == 0 {
            assert_eq!(exit_code(&many), 0, "{queries}: {many:?}");
        } else {
            let code = error_code_of(&many);
            assert!(
                matches!(code, Some("PARSE_ERROR" | "BUDGET_EXCEEDED")),
                "{queries}: {many:?}"
            );
        }
    }
    let over = run_query(profile.path(), &[&nested(most + 1)]);
    assert_eq!(error_code_of(&over), Some("PARSE_ERROR"), "{over:?}");
}

#[test]
fn queries_inside_each_other_have_a_limit_although_the_parser_has_none() {
    let nested = |queries: usize| {
        let inner = queries - 1;
        format!(
            "{}SELECT 1{}",
            "SELECT 1 FROM (".repeat(inner),
            ")".repeat(inner)
        )
    };
    query::check(&nested(query::MAX_AST_DEPTH)).expect("the deepest allowed");

    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-1");
    let profile = write_profile("queries-in-queries", &records);
    let plain: &[&str] = &[];
    for queries in [query::MAX_AST_DEPTH + 1, 4_000] {
        let sql = nested(queries);
        assert!(sql.len() <= query::MAX_SQL_BYTES);
        let (_, errors) = Parser::from_sql(&sql).parse_all();
        assert!(
            errors.is_empty(),
            "the parser refuses {queries} itself: {errors:?}"
        );
        for extra in [plain, &["--verifiable"]] {
            let q = run_query(profile.path(), &[extra, &[sql.as_str()]].concat());
            assert_eq!(exit_code(&q), 2, "{queries} {extra:?}: {q:?}");
            assert_eq!(error_code_of(&q), Some("INVALID_INPUT"), "{q:?}");
        }
    }
}

#[test]
fn damaged_log_projection_errors_report_witness_chain_tampered() {
    // 1. Healthy profile to mint a genuine scoped receipt whose anchor hash will not appear in
    //    the damaged logs below.
    let mut healthy = Vec::new();
    push_session(&mut healthy, "agent:ada", "s-ok");
    let healthy_profile = write_profile("dmg-proj-healthy", &healthy);
    let work = TempDir::new("dmg-proj-work");
    let count_sql = "SELECT COUNT(*) FROM events";

    let q_ok = run_query(
        healthy_profile.path(),
        &["--as", "agent:ada", "--verifiable", count_sql],
    );
    assert_eq!(exit_code(&q_ok), 0, "{q_ok:?}");
    let rcpt = q_ok.get("meta").unwrap().get("receipt").unwrap();
    let rcpt_path = work.path().join("scoped.json");
    fs::write(&rcpt_path, rcpt.to_canonical_string()).unwrap();

    // A genuine client SQL error on a healthy log still maps to PARSE_ERROR (exit 2).
    let q_bad_sql = run_query(
        healthy_profile.path(),
        &["SELECT no_such_column FROM events"],
    );
    assert_eq!(exit_code(&q_bad_sql), 2, "{q_bad_sql:?}");
    assert_eq!(
        error_code_of(&q_bad_sql),
        Some("PARSE_ERROR"),
        "{q_bad_sql:?}"
    );

    // 2. Hash-chain-valid log that trips a SQL UNIQUE constraint during `project_records`
    //    (duplicate `mail_admissions` key for the same session and method).
    let mut dup_mail = Vec::new();
    push_session(&mut dup_mail, "agent:ada", "s-1");
    let digest = mail_digest("hi", &b3(b"body"));
    for op in ["op-m1", "op-m2"] {
        let mut intent = obj(&[
            ("method", "mail.send"),
            ("idempotency_key", "k-dup"),
            ("recipient", "agent:bob"),
            ("mail_content_digest", &digest),
        ]);
        intent = with(intent, "sender_session", JsonValue::str_val("s-1"));
        push_record(
            &mut dup_mail,
            "agent:ada",
            op,
            WitnessKind::OpIntent,
            intent,
        );
    }
    let dup_profile = write_profile("dmg-proj-unique", &dup_mail);

    let q_dup = run_query(dup_profile.path(), &[count_sql]);
    assert_eq!(exit_code(&q_dup), 14, "{q_dup:?}");
    assert_eq!(
        error_code_of(&q_dup),
        Some("WITNESS_CHAIN_TAMPERED"),
        "UNIQUE violation during log projection must not be misclassified as PARSE_ERROR: {q_dup:?}"
    );

    let v_dup = run_verify(
        dup_profile.path(),
        &["--receipt", rcpt_path.to_str().unwrap(), "--sql", count_sql],
    );
    assert_eq!(exit_code(&v_dup), 14, "{v_dup:?}");
    assert_eq!(verdict_of(&v_dup), Some("unknown"), "{v_dup:?}");
    assert_eq!(
        reason_of(&v_dup),
        Some("witness_chain_tampered"),
        "damaged log must not be swallowed into anchor_not_reached: {v_dup:?}"
    );
    assert_eq!(
        error_code_of(&v_dup),
        Some("WITNESS_CHAIN_TAMPERED"),
        "{v_dup:?}"
    );

    // 3. Hash-chain-valid logs with a record that contradicts the ones before it: the
    //    projector stops at a `lease.renew` on a lease nobody holds, and a `mail.ack` for a
    //    letter nobody got trips `StoreError::Missed` during `project_records`.
    let renewal = JsonValue::obj(vec![
        ("event", JsonValue::str_val("lease.renew")),
        ("path", JsonValue::str_val("src/none.rs")),
        ("lease_id", JsonValue::str_val("lease-99")),
        ("fence_token", JsonValue::Int(99)),
        ("expires_at_ms", JsonValue::Int(5_000)),
    ]);
    let ack = obj(&[("message_id", "msg_1")]);
    for (tag, kind, payload) in [
        ("dmg-proj-lease", WitnessKind::SessionEvent, renewal),
        ("dmg-proj-missed", WitnessKind::MailAck, ack),
    ] {
        let mut missed = Vec::new();
        push_session(&mut missed, "agent:ada", "s-1");
        push_record(&mut missed, "agent:ada", "op-lr-1", kind, payload);
        let missed_profile = write_profile(tag, &missed);

        let q_missed = run_query(missed_profile.path(), &[count_sql]);
        assert_eq!(exit_code(&q_missed), 14, "{q_missed:?}");
        assert_eq!(
            error_code_of(&q_missed),
            Some("WITNESS_CHAIN_TAMPERED"),
            "Missed row during log projection must report WITNESS_CHAIN_TAMPERED: {q_missed:?}"
        );

        let v_missed = run_verify(
            missed_profile.path(),
            &["--receipt", rcpt_path.to_str().unwrap(), "--sql", count_sql],
        );
        assert_eq!(exit_code(&v_missed), 14, "{v_missed:?}");
        assert_eq!(verdict_of(&v_missed), Some("unknown"), "{v_missed:?}");
        assert_eq!(
            reason_of(&v_missed),
            Some("witness_chain_tampered"),
            "{v_missed:?}"
        );
        assert_eq!(
            error_code_of(&v_missed),
            Some("WITNESS_CHAIN_TAMPERED"),
            "{v_missed:?}"
        );
    }
}

#[test]
fn duplicate_non_mail_op_intent_does_not_overwrite_mail_admission_cut() {
    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-1");
    push_live_mail(
        &mut records,
        "agent:ada",
        Some("s-1"),
        "op-m1",
        "msg_1",
        "agent:bob",
        "k-1",
        "hello",
        false,
    );
    // A later public non-mail `OpIntent` reusing `"op-m1"` must not overwrite the opening
    // sequence of Ada's mail admission at seq 2.
    push_record(
        &mut records,
        "agent:bob",
        "op-m1",
        WitnessKind::OpIntent,
        obj(&[("method", "workspace.edit")]),
    );
    let profile = write_profile("dup-mail-op-intent", &records);
    let work = TempDir::new("dup-mail-op-intent-work");
    let sql = "SELECT op_id FROM mail_admissions ORDER BY op_id";

    let q = run_query(
        profile.path(),
        &[
            "--as",
            "agent:ada",
            "--session",
            "s-1",
            "--at",
            "5",
            "--verifiable",
            sql,
        ],
    );
    assert_eq!(exit_code(&q), 0, "{q:?}");
    let rows = q
        .get("data")
        .and_then(|d| d.get("untrusted_rows"))
        .and_then(JsonValue::as_array)
        .expect("untrusted_rows");
    assert_eq!(
        rows,
        &vec![JsonValue::Array(vec![JsonValue::str_val("op-m1")])],
        "mail admission opened at seq 2 must remain present at cut 5: {rows:?}"
    );

    let rcpt = q.get("meta").unwrap().get("receipt").unwrap();
    let rcpt_path = work.path().join("mail.json");
    fs::write(&rcpt_path, rcpt.to_canonical_string()).unwrap();
    let v = run_verify(
        profile.path(),
        &[
            "--receipt",
            rcpt_path.to_str().unwrap(),
            "--sql",
            sql,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
        ],
    );
    assert_eq!(exit_code(&v), 0, "{v:?}");
    assert_eq!(verdict_of(&v), Some("matches"), "{v:?}");
}

#[test]
fn zero_timeout_select_cancels_deterministically_and_oversized_min_anchor_refused() {
    let mut store = Store::new(&hosted::SCHEMA).unwrap();
    for i in 0..32 {
        let err = store
            .select("SELECT 1", Duration::ZERO, |_| true)
            .expect_err("Duration::ZERO must cancel deterministically");
        assert!(
            matches!(err, StoreError::Cancelled),
            "iteration {i}: expected Cancelled, got {err:?}"
        );
    }

    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-1");
    let profile = write_profile("min-anchor-overflow", &records);
    let too_big = format!("w1_{}_blake3:{}", (i64::MAX as u64) + 1, "0".repeat(25));
    let rep = run_query(
        profile.path(),
        &["--min-anchor", &too_big, "SELECT COUNT(*) FROM events"],
    );
    assert_eq!(exit_code(&rep), 2, "{rep:?}");
    assert_eq!(error_code_of(&rep), Some("INVALID_INPUT"), "{rep:?}");
}

#[test]
fn operator_flag_cannot_be_downgraded_by_later_false_request_done() {
    use hosted_plane::atlas::HostedAtlas;
    use hosted_plane::session::Caller;

    let mut records = Vec::new();
    push_session(&mut records, "shared", "s-shared");

    // 1. Operator `anchor.capture` (`OpIntent` + `OpCommit` without `scoped_principal`),
    //    followed by a later `request.done` claiming `operator: false`.
    push_record(
        &mut records,
        "shared",
        "op-anc-op",
        WitnessKind::OpIntent,
        obj(&[("method", "anchor.capture")]),
    );
    push_record(
        &mut records,
        "shared",
        "op-anc-op",
        WitnessKind::OpCommit,
        JsonValue::obj(vec![
            ("method", JsonValue::str_val("anchor.capture")),
            ("anchor_id", JsonValue::str_val("a-op")),
            ("cut_seq", JsonValue::Int(1)),
            ("table", JsonValue::str_val("atlas")),
            ("cut_hash", JsonValue::str_val(b3(b"cut-op"))),
            ("result_hash", JsonValue::str_val(b3(b"res-op"))),
            ("anchor_digest", JsonValue::str_val(b3(b"anc-op"))),
        ]),
    );
    push_record(
        &mut records,
        "shared",
        "op-anc-op",
        WitnessKind::SessionEvent,
        JsonValue::obj(vec![
            ("event", JsonValue::str_val("request.done")),
            ("method", JsonValue::str_val("anchor.capture")),
            ("operator", JsonValue::Bool(false)),
            (
                "receipt",
                JsonValue::obj(vec![("anchor_id", JsonValue::str_val("a-op"))]),
            ),
        ]),
    );

    // 2. Operator `exposure.grant` (`OpCommit` + `request.done(operator: true)`),
    //    followed by a later `request.done` claiming `operator: false`.
    push_record(
        &mut records,
        "shared",
        "op-gr-op",
        WitnessKind::OpCommit,
        JsonValue::obj(vec![
            ("method", JsonValue::str_val("exposure.grant")),
            ("amount", JsonValue::Int(100)),
        ]),
    );
    push_record(
        &mut records,
        "shared",
        "op-gr-op",
        WitnessKind::SessionEvent,
        JsonValue::obj(vec![
            ("event", JsonValue::str_val("request.done")),
            ("method", JsonValue::str_val("exposure.grant")),
            ("operator", JsonValue::Bool(true)),
            ("receipt", JsonValue::obj(vec![])),
        ]),
    );
    push_record(
        &mut records,
        "shared",
        "op-gr-op",
        WitnessKind::SessionEvent,
        JsonValue::obj(vec![
            ("event", JsonValue::str_val("request.done")),
            ("method", JsonValue::str_val("exposure.grant")),
            ("operator", JsonValue::Bool(false)),
            ("receipt", JsonValue::obj(vec![])),
        ]),
    );

    // 3. Legacy `atlas.rebuild` (`OpIntent` + `request.done` without `"operator"`).
    let rb_receipt = JsonValue::obj(vec![
        ("applied_seq", JsonValue::Int(1)),
        ("cut_digest", JsonValue::str_val(b3(b"cut-legacy"))),
        ("matched", JsonValue::Bool(true)),
    ]);
    push_record(
        &mut records,
        "shared",
        "op-rb-legacy",
        WitnessKind::OpIntent,
        obj(&[("method", "atlas.rebuild")]),
    );
    push_record(
        &mut records,
        "shared",
        "op-rb-legacy",
        WitnessKind::SessionEvent,
        JsonValue::obj(vec![
            ("event", JsonValue::str_val("request.done")),
            ("method", JsonValue::str_val("atlas.rebuild")),
            ("receipt", rb_receipt),
        ]),
    );

    // 4. Agent-owned `exposure.grant` (positive control: stays visible).
    push_record(
        &mut records,
        "shared",
        "op-gr-agent",
        WitnessKind::OpCommit,
        JsonValue::obj(vec![
            ("method", JsonValue::str_val("exposure.grant")),
            ("amount", JsonValue::Int(50)),
        ]),
    );
    push_record(
        &mut records,
        "shared",
        "op-gr-agent",
        WitnessKind::SessionEvent,
        JsonValue::obj(vec![
            ("event", JsonValue::str_val("request.done")),
            ("method", JsonValue::str_val("exposure.grant")),
            ("operator", JsonValue::Bool(false)),
            ("receipt", JsonValue::obj(vec![])),
        ]),
    );

    let profile = write_profile("op-flag-latch", &records);
    let work = TempDir::new("op-flag-latch-work");

    for (name, sql) in [
        (
            "ops",
            "SELECT DISTINCT op_id FROM operations ORDER BY op_id",
        ),
        (
            "events",
            "SELECT DISTINCT op_id FROM events WHERE kind != 'SessionRegister' ORDER BY op_id",
        ),
    ] {
        let q = run_query(profile.path(), &["--as", "shared", "--verifiable", sql]);
        assert_eq!(exit_code(&q), 0, "{name}: {q:?}");
        let rows = q
            .get("data")
            .and_then(|d| d.get("untrusted_rows"))
            .and_then(JsonValue::as_array)
            .expect("untrusted_rows");
        assert_eq!(
            rows,
            &vec![JsonValue::Array(vec![JsonValue::str_val("op-gr-agent")])],
            "{name} must keep operator operations latched hidden: {rows:?}"
        );
        let rcpt = q.get("meta").unwrap().get("receipt").unwrap();
        let rcpt_path = work.path().join(format!("{name}.json"));
        fs::write(&rcpt_path, rcpt.to_canonical_string()).unwrap();
        let v = run_verify(
            profile.path(),
            &[
                "--receipt",
                rcpt_path.to_str().unwrap(),
                "--sql",
                sql,
                "--as",
                "shared",
            ],
        );
        assert_eq!(exit_code(&v), 0, "{name} verify: {v:?}");
        assert_eq!(verdict_of(&v), Some("matches"), "{name} verify: {v:?}");
    }

    // `HostedAtlas::query_for` must agree with `atlasd`.
    let atlas = HostedAtlas::rebuild_from_records(&records).unwrap();
    let mut caller = Caller::local("shared");
    caller.operator = false;
    let oracle_ops: Vec<String> = atlas
        .query_for(&caller)
        .get("operations")
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(|o| {
            o.get("op_id")
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(
        oracle_ops,
        vec!["op-gr-agent".to_owned()],
        "HostedAtlas::query_for must keep operator operations latched hidden"
    );
}

#[test]
fn scoped_query_refusals_redact_raw_witness_seqs_and_hashes() {
    let msg_of = |rep: &JsonValue| -> String {
        rep.get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonValue::as_str)
            .expect("error.message")
            .to_owned()
    };

    // 1. Tampered record hash: scoped query must refuse with WITNESS_CHAIN_TAMPERED (exit 14)
    //    without disclosing BLAKE3 hashes or raw Witness sequence numbers.
    let mut base = Vec::new();
    push_session(&mut base, "agent:ada", "s-ada");
    push_session(&mut base, "agent:bob", "s-bob");
    let bad_hash = b3(b"tampered-hash-secret");
    let mut tampered_json = base[1].to_json();
    if let JsonValue::Object(ref mut map) = tampered_json {
        map.insert(
            "record_hash".to_owned(),
            JsonValue::str_val(bad_hash.as_str()),
        );
    }
    let dir_chain = TempDir::new("scoped-redact-chain");
    let raw = format!(
        "{}\n{}\n",
        base[0].to_json().to_canonical_string(),
        tampered_json.to_canonical_string()
    );
    fs::write(dir_chain.path().join("witness.log"), raw).unwrap();

    let rep_chain_scoped = run_query(
        dir_chain.path(),
        &["--as", "agent:ada", "SELECT COUNT(*) FROM events"],
    );
    assert_eq!(exit_code(&rep_chain_scoped), 14, "{rep_chain_scoped:?}");
    assert_eq!(
        error_code_of(&rep_chain_scoped),
        Some("WITNESS_CHAIN_TAMPERED"),
        "{rep_chain_scoped:?}"
    );
    let chain_msg = msg_of(&rep_chain_scoped);
    assert_eq!(chain_msg, "witness log integrity check failed");
    assert!(!chain_msg.contains("blake3:"));
    assert!(!chain_msg.contains(&bad_hash));

    // Unscoped caller still receives the integrity refusal.
    let rep_chain_full = run_query(dir_chain.path(), &["SELECT COUNT(*) FROM events"]);
    assert_eq!(exit_code(&rep_chain_full), 14, "{rep_chain_full:?}");
    assert_eq!(
        error_code_of(&rep_chain_full),
        Some("WITNESS_CHAIN_TAMPERED"),
        "{rep_chain_full:?}"
    );

    // 2. Semantically damaged log preceded by different counts of hidden Bob mail records:
    //    scoped refusals must redact the raw sequence number and payload path and match
    //    byte-for-byte regardless of how many hidden records precede the failure.
    let build_damaged = |hidden_mails: usize| {
        let mut recs = Vec::new();
        push_session(&mut recs, "agent:ada", "s-ada");
        for i in 0..hidden_mails {
            push_live_mail(
                &mut recs,
                "agent:bob",
                Some("s-bob"),
                &format!("op-bob-m-{i}"),
                &format!("msg_bob_{i}"),
                "agent:carl",
                &format!("k-bob-{i}"),
                "hidden subject",
                false,
            );
        }
        push_record(
            &mut recs,
            "agent:bob",
            "op-bad-renew",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("lease.renew")),
                ("path", JsonValue::str_val("src/hidden-secret-path.rs")),
                ("lease_id", JsonValue::str_val("lease-missing")),
                ("fence_token", JsonValue::Int(77)),
                ("expires_at_ms", JsonValue::Int(5_000)),
            ]),
        );
        recs
    };
    let dir_a = write_profile("scoped-redact-dmg-a", &build_damaged(1));
    let dir_b = write_profile("scoped-redact-dmg-b", &build_damaged(3));

    let rep_a = run_query(
        dir_a.path(),
        &["--as", "agent:ada", "SELECT COUNT(*) FROM events"],
    );
    let rep_b = run_query(
        dir_b.path(),
        &["--as", "agent:ada", "SELECT COUNT(*) FROM events"],
    );
    assert_eq!(exit_code(&rep_a), 14, "{rep_a:?}");
    assert_eq!(
        error_code_of(&rep_a),
        Some("WITNESS_CHAIN_TAMPERED"),
        "{rep_a:?}"
    );
    let dmg_msg = msg_of(&rep_a);
    assert_eq!(dmg_msg, "witness log integrity check failed");
    assert!(!dmg_msg.contains("hidden-secret-path"));
    assert_eq!(
        to_wire(&rep_a),
        to_wire(&rep_b),
        "scoped failure must not disclose how many hidden records preceded the error"
    );

    // 3. Positive control: client SQL syntax/column errors on a healthy scoped copy still
    //    return PARSE_ERROR (exit 2) with the query diagnostic.
    let mut healthy = Vec::new();
    push_session(&mut healthy, "agent:ada", "s-ada");
    let dir_ok = write_profile("scoped-redact-ok", &healthy);
    let rep_sql = run_query(
        dir_ok.path(),
        &["--as", "agent:ada", "SELECT no_such_col FROM events"],
    );
    assert_eq!(exit_code(&rep_sql), 2, "{rep_sql:?}");
    assert_eq!(error_code_of(&rep_sql), Some("PARSE_ERROR"), "{rep_sql:?}");
    assert!(
        msg_of(&rep_sql).contains("no_such_col"),
        "client SQL error should keep column name: {rep_sql:?}"
    );
}

#[test]
fn alive_guard_drop_releases_pool_lock_before_dropping_queued_watch() {
    struct ReenterOnDrop {
        copies: Option<Arc<Replicas>>,
        cut: atlasd::store::Cut,
        dropped: Option<mpsc::Sender<Option<String>>>,
    }

    impl ReenterOnDrop {
        fn touch(&self) {}
    }

    impl Drop for ReenterOnDrop {
        fn drop(&mut self) {
            if let Some(copies) = self.copies.take() {
                let err = copies.read(&self.cut, "SELECT 1");
                assert!(err.is_err(), "dead replica must refuse read: {err:?}");
                // Release our `Arc<Replicas>` before signalling main so the worker thread
                // can never become the last owner and self-join in `Replica::drop`.
                drop(copies);
            }
            if let Some(tx) = self.dropped.take() {
                drop(tx.send(thread::current().name().map(str::to_owned)));
            }
        }
    }

    let recs = vec![JsonValue::obj(vec![
        ("seq", JsonValue::Int(1)),
        ("kind", JsonValue::str_val("principal.upsert")),
        ("id", JsonValue::str_val("p-1")),
        ("pkind", JsonValue::str_val("agent")),
        ("name", JsonValue::str_val("a")),
        ("state", JsonValue::str_val("active")),
    ])];
    let steps: Arc<[atlasd::store::Step]> =
        Arc::from(project::project(&FIXTURE.start(), &recs).unwrap());
    let start = FIXTURE.start();

    let mut ran_on_worker = false;
    for attempt in 0..=7_u32 {
        let copies = Arc::new(Replicas::start(&FIXTURE, 1).unwrap());
        let (in_job1_tx, in_job1_rx) = mpsc::channel();
        let (panic_now_tx, panic_now_rx) = mpsc::channel();
        let (t2_ready_tx, t2_ready_rx) = mpsc::channel();
        let (dropped_tx, dropped_rx) = mpsc::channel();

        let copies_1 = Arc::clone(&copies);
        let steps_1 = Arc::clone(&steps);
        let start_1 = start.clone();
        let t1 = thread::spawn(move || {
            let watch: Watch = Box::new(move |_, _| {
                in_job1_tx.send(()).expect("the test waits for job 1");
                panic_now_rx.recv().expect("the test says when to panic");
                panic!("simulated watch panic");
            });
            copies_1.apply(0, &start_1, &steps_1, watch)
        });

        in_job1_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("job 1 watch did not start");

        let copies_2 = Arc::clone(&copies);
        let copies_drop = Arc::clone(&copies);
        let steps_2 = Arc::clone(&steps);
        let start_2 = start.clone();
        let t2 = thread::spawn(move || {
            let guard = ReenterOnDrop {
                copies: Some(copies_drop),
                cut: start_2.clone(),
                dropped: Some(dropped_tx),
            };
            t2_ready_tx.send(()).expect("the test waits for job 2");
            let watch: Watch = Box::new(move |_, _| {
                guard.touch();
            });
            copies_2.apply(0, &start_2, &steps_2, watch)
        });

        t2_ready_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("job 2 thread did not start");
        thread::sleep(Duration::from_millis(50_u64 << attempt));
        panic_now_tx.send(()).expect("job 1 waits for this");

        let drop_thread = match dropped_rx.recv_timeout(Duration::from_secs(30)) {
            Ok(name) => name,
            Err(_) => {
                // Avoid hanging in `Replica::drop` if the worker thread deadlocked while
                // holding `pool.state`.
                std::mem::forget(copies);
                panic!("AliveGuard::drop deadlocked while dropping a queued Watch");
            }
        };

        let r1 = t1.join().expect("t1 thread must not panic");
        let r2 = t2.join().expect("t2 thread must not panic");
        assert!(matches!(r1, Err(StoreError::Unusable(_))), "{r1:?}");
        assert!(matches!(r2, Err(StoreError::Unusable(_))), "{r2:?}");
        drop(copies);

        if drop_thread.as_deref() == Some("atlas-copy-0") {
            ran_on_worker = true;
            break;
        }
    }
    assert!(
        ran_on_worker,
        "queued Watch was never dropped by atlas-copy-0 during worker unwind"
    );
}

#[test]
fn checkpoint_refuses_non_wal_in_memory_store() {
    let mem = Store::new(&hosted::SCHEMA).unwrap();
    let err = mem
        .checkpoint()
        .expect_err("checkpoint on an in-memory non-WAL store must fail");
    assert!(
        matches!(err, StoreError::Unusable(_)),
        "expected StoreError::Unusable for non-WAL checkpoint, got {err:?}"
    );

    let disk = atlasd::simdisk::SimDisk::default();
    let wal = Store::open_on(&hosted::SCHEMA, disk, "wal-checkpoint.db").unwrap();
    wal.checkpoint()
        .expect("checkpoint on a WAL-backed store must succeed");
}

#[test]
fn query_command_accepts_double_dash_separator_and_leading_sql_comments() {
    let mut records = Vec::new();
    push_session(&mut records, "agent:ada", "s-ada");
    let profile = write_profile("cli-double-dash-comments", &records);

    for (args, expected) in [
        (&["-- leading comment\nSELECT 1"][..], 1_i64),
        (&["--nospace\nSELECT 2"][..], 2_i64),
        (&["--", "-- comment\nSELECT 3"][..], 3_i64),
    ] {
        let rep = run_query(profile.path(), args);
        assert_eq!(exit_code(&rep), 0, "{args:?}: {rep:?}");
        let rows = rep
            .get("data")
            .and_then(|d| d.get("untrusted_rows"))
            .and_then(JsonValue::as_array)
            .expect("untrusted_rows");
        assert_eq!(
            rows,
            &vec![JsonValue::Array(vec![JsonValue::Int(expected)])],
            "{args:?}: {rows:?}"
        );
    }

    // Non-SELECT SQL beginning with `--` must be refused by the SQL parser, not as a CLI flag.
    let rep_explain = run_query(profile.path(), &["-- c\nEXPLAIN QUERY PLAN SELECT 1"]);
    assert_eq!(exit_code(&rep_explain), 2, "{rep_explain:?}");
    assert_eq!(
        error_code_of(&rep_explain),
        Some("INVALID_INPUT"),
        "{rep_explain:?}"
    );
    let explain_msg = rep_explain
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(JsonValue::as_str)
        .expect("error.message");
    assert!(
        explain_msg.contains("Atlas answers one SELECT"),
        "expected SQL statement refusal, got: {explain_msg}"
    );
    assert!(
        !explain_msg.contains("has no value"),
        "leading SQL comment must not be parsed as an option: {explain_msg}"
    );

    // Unknown options without `--` are still refused as usage errors.
    let rep_unknown = run_query(profile.path(), &["--write", "yes", "SELECT 1"]);
    assert_eq!(exit_code(&rep_unknown), 2, "{rep_unknown:?}");
    assert_eq!(
        error_code_of(&rep_unknown),
        Some("INVALID_INPUT"),
        "{rep_unknown:?}"
    );
    let unknown_msg = rep_unknown
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(JsonValue::as_str)
        .expect("error.message");
    assert!(
        unknown_msg.contains("--write is unknown"),
        "expected unknown flag refusal, got: {unknown_msg}"
    );
}
