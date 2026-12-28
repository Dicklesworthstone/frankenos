//! The projector for the log of the hosted plane (`STA.03`).
//!
//! A change closes the row that held before and adds the one that holds from this record on, so a
//! copy answers for every earlier prefix too. `hosted_plane::atlas` reads the same log without SQL,
//! and the tests compare the two after every record.

use std::collections::{BTreeSet, HashMap};

use fsqlite::SqliteValue;
use hosted_plane::approvals::{receipt_of_request, receipt_of_vote};
use hosted_plane::atlas::{
    HOSTED_SCHEMA_VER, OpLifecycle, VisibilityPolicy, event_visibility_policy_with_operator,
    is_admitted_mail_method, is_authority_kind, is_import_delivery_shape, is_mailbox_method,
    is_valid_live_mail_id, mail_delivery_content_digest, method_visibility_policy,
    request_done_visibility_policy, validate_imported_mail_delivery, workspace_path,
};
use hosted_plane::json::{JsonValue, parse_json};
pub use hosted_plane::migration::ARCHIVE_IMPORTER_PRINCIPAL;
use hosted_plane::migration::imported_transcript_record_id;
use hosted_plane::witness::{GENESIS_HASH, WitnessKind, WitnessRecord, parse_blake3_hex};

use crate::project::ProjectError;
use crate::store::{Change, Cut, Row, Schema, Step, Store, StoreError};

pub const SCHEMA: Schema = Schema {
    sql: include_str!("hosted.sql"),
    version: 2,
    tables: &[
        ("witness_meta", "singleton"),
        ("events", "seq"),
        ("sessions", "session_id, valid_from_seq"),
        ("leases", "path, valid_from_seq"),
        ("mail", "message_id, valid_from_seq"),
        ("mail_admissions", "op_id"),
        ("depot_roots", "domain, root_name, valid_from_seq"),
        ("operations", "op_id, valid_from_seq"),
        (
            "imported_transcripts",
            "program, session_id, valid_from_seq",
        ),
    ],
    genesis: GENESIS_HASH,
};

pub const SCOPED_SCHEMA: Schema = Schema {
    sql: include_str!("hosted_scoped.sql"),
    version: 2,
    tables: &[
        ("witness_meta", "singleton"),
        ("events", "seq"),
        ("sessions", "session_id, valid_from_seq"),
        ("leases", "path, valid_from_seq"),
        ("mail", "message_id, valid_from_seq"),
        ("mail_admissions", "op_id"),
        ("depot_roots", "domain, root_name, valid_from_seq"),
        ("operations", "op_id, valid_from_seq"),
    ],
    genesis: GENESIS_HASH,
};

/// Caller visibility scope for `atlasd query --as PRINCIPAL [--session ID]` (`FOS-INV-32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub principal: String,
    pub session: Option<String>,
}

impl Scope {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("principal", JsonValue::str_val(&self.principal)),
            (
                "session",
                self.session
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::str_val),
            ),
        ])
    }
}

/// Failure while assembling a fresh scoped copy from a verified full copy.
#[derive(Debug)]
pub enum AssembleError {
    NoSuchCut {
        wanted: usize,
        held: usize,
    },
    AtBeforeAnchor {
        at: usize,
        min_pos: usize,
    },
    /// The requested `--min-anchor` points to a raw Witness record hidden from this scope.
    AnchorHidden,
    Store(StoreError),
}

impl From<StoreError> for AssembleError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

// In every statement `?1` is the record's sequence number.

const EVENT: &str = "INSERT INTO events \
     (seq, kind, principal, op_id, event, path, payload, record_hash) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)";

const END_SESSION: &str =
    "UPDATE sessions SET valid_to_seq = ?1 WHERE session_id = ?2 AND valid_to_seq IS NULL";
const SESSION: &str = "INSERT INTO sessions \
     (session_id, principal, alias, zone_id, posture, valid_from_seq, valid_to_seq) \
     VALUES (?2, ?3, ?4, ?5, ?6, ?1, NULL)";

const END_LEASE: &str =
    "UPDATE leases SET valid_to_seq = ?1 WHERE path = ?2 AND valid_to_seq IS NULL";
const END_THIS_LEASE: &str = "UPDATE leases SET valid_to_seq = ?1 \
     WHERE path = ?2 AND lease_id = ?3 AND fence_token = ?4 AND valid_to_seq IS NULL";
/// A holder who asks again for the same lease changes nothing.
const END_OTHER_LEASE: &str = "UPDATE leases SET valid_to_seq = ?1 \
     WHERE path = ?2 AND valid_to_seq IS NULL \
     AND NOT (lease_id = ?3 AND fence_token = ?4 AND holder = ?5)";
const LEASE: &str = "INSERT INTO leases \
     (path, lease_id, holder, fence_token, reason, expires_at_ms, conflicts, \
      valid_from_seq, valid_to_seq) \
     SELECT ?2, ?3, ?5, ?4, ?6, ?7, \
            COALESCE((SELECT conflicts FROM leases WHERE path = ?2 AND valid_to_seq = ?1), 0), \
            ?1, NULL \
     WHERE NOT EXISTS (SELECT 1 FROM leases WHERE path = ?2 AND valid_to_seq IS NULL)";
const RENEWED_LEASE: &str = "INSERT INTO leases \
     (path, lease_id, holder, fence_token, reason, expires_at_ms, conflicts, \
      valid_from_seq, valid_to_seq) \
     SELECT path, lease_id, holder, fence_token, reason, ?3, conflicts, ?1, NULL \
     FROM leases WHERE path = ?2 AND valid_to_seq = ?1";
const CONTESTED_LEASE: &str = "INSERT INTO leases \
     (path, lease_id, holder, fence_token, reason, expires_at_ms, conflicts, \
      valid_from_seq, valid_to_seq) \
     SELECT path, lease_id, holder, fence_token, reason, expires_at_ms, conflicts + 1, ?1, NULL \
     FROM leases WHERE path = ?2 AND valid_to_seq = ?1";

/// Mail admission, allocation, delivery, receipt, and acknowledgement rules mirror
/// `hosted_plane::atlas::HostedAtlas` so SQL and in-memory projections admit the exact same logs.
const MAIL_ADMIT: &str = "INSERT INTO mail_admissions \
     (op_id, principal, has_session, sender_session, idempotency_key, recipient, content_digest, \
      message_id, method) \
     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8 \
     WHERE NOT EXISTS (SELECT 1 FROM operations WHERE op_id = ?1) \
       AND (?3 = 0 OR EXISTS ( \
           SELECT 1 FROM sessions \
           WHERE session_id = ?4 AND principal = ?2 AND valid_to_seq IS NULL \
       ))";
const MAIL_ALLOCATE: &str = "UPDATE mail_admissions \
     SET message_id = ?4 \
     WHERE op_id = ?1 AND principal = ?2 AND recipient = ?3 AND idempotency_key = ?5 \
       AND message_id IS NULL";
const MAIL_DELIVER_ADMITTED: &str = "INSERT INTO mail \
     (message_id, event_seq, sender, recipient, idempotency_key, subject, body_digest, \
      deliveries, acked, imported, valid_from_seq, valid_to_seq) \
     SELECT ?2, \
            COALESCE((SELECT MAX(event_seq) FROM mail WHERE recipient = ?4), 0) + 1, \
            ?3, ?4, ?5, ?6, ?7, 1, 0, NULL, ?1, NULL \
     WHERE NOT EXISTS (SELECT 1 FROM mail WHERE message_id = ?2) \
       AND EXISTS ( \
           SELECT 1 FROM mail_admissions \
           WHERE op_id = ?8 AND principal = ?3 AND recipient = ?4 AND idempotency_key = ?5 \
             AND message_id = ?2 AND (content_digest IS NULL OR content_digest = ?9) \
       )";
const MAIL_DELIVER_IMPORT: &str = "INSERT INTO mail \
     (message_id, event_seq, sender, recipient, idempotency_key, subject, body_digest, \
      deliveries, acked, imported, valid_from_seq, valid_to_seq) \
     SELECT ?2, NULL, ?3, ?4, ?5, ?6, ?7, 1, 0, ?9, ?1, NULL \
     WHERE NOT EXISTS (SELECT 1 FROM mail WHERE message_id = ?2) \
       AND NOT EXISTS (SELECT 1 FROM mail_admissions WHERE op_id = ?8)";
const CHECK_MAIL_COMMIT: &str = "UPDATE mail_admissions \
     SET message_id = message_id \
     WHERE message_id = ?1 AND op_id = ?2 AND principal = ?3 AND method = ?8 \
       AND EXISTS ( \
           SELECT 1 FROM mail \
           WHERE message_id = ?1 AND sender = ?3 AND recipient = ?4 \
             AND idempotency_key = ?5 AND body_digest = ?6 AND valid_to_seq IS NULL \
       ) \
       AND EXISTS ( \
           SELECT 1 FROM operations \
           WHERE op_id = ?2 AND principal = ?3 AND method = ?8 \
             AND state = ?7 AND valid_to_seq IS NULL \
       )";
const CHECK_MAIL_REPLAY: &str = "UPDATE mail_admissions \
     SET message_id = message_id \
     WHERE message_id = ?1 AND op_id <> ?2 AND principal = ?3 AND method = ?8 \
       AND EXISTS ( \
           SELECT 1 FROM mail \
           WHERE message_id = ?1 AND sender = ?3 AND recipient = ?4 \
             AND idempotency_key = ?5 AND body_digest = ?6 AND acked = 1 AND valid_to_seq IS NULL \
       ) \
       AND EXISTS ( \
           SELECT 1 FROM operations \
           WHERE op_id = mail_admissions.op_id AND principal = ?3 \
             AND method = ?8 AND state = ?7 AND valid_to_seq IS NULL \
       )";
const CHECK_MAIL_ACK: &str = "UPDATE mail_admissions \
     SET message_id = message_id \
     WHERE message_id = ?1 AND principal = ?2 \
       AND EXISTS ( \
           SELECT 1 FROM operations \
           WHERE op_id = mail_admissions.op_id AND principal = ?2 \
             AND state = ?4 AND valid_to_seq IS NULL \
       ) \
       AND (mail_admissions.op_id = ?3 \
            OR NOT EXISTS (SELECT 1 FROM operations WHERE op_id = ?3)) \
       AND EXISTS (SELECT 1 FROM mail WHERE message_id = ?1 AND valid_to_seq IS NULL)";
/// Only the recipient settles a letter, and an imported one is in no mailbox.
const CHECK_MAILBOX_COMMIT: &str = "UPDATE mail SET message_id = message_id \
     WHERE message_id = ?1 AND recipient = ?2 AND event_seq IS NOT NULL AND valid_to_seq IS NULL";
const END_UNREAD_MAIL: &str = "UPDATE mail SET valid_to_seq = ?1 \
     WHERE message_id = ?2 AND acked = 0 AND valid_to_seq IS NULL";
const READ_MAIL: &str = "INSERT INTO mail \
     (message_id, event_seq, sender, recipient, idempotency_key, subject, body_digest, \
      deliveries, acked, imported, valid_from_seq, valid_to_seq) \
     SELECT message_id, event_seq, sender, recipient, idempotency_key, subject, body_digest, \
            deliveries, 1, imported, ?1, NULL \
     FROM mail WHERE message_id = ?2 AND valid_to_seq = ?1";

const END_ROOT: &str = "UPDATE depot_roots SET valid_to_seq = ?1 \
     WHERE domain = ?2 AND root_name = ?3 AND valid_to_seq IS NULL";
const ROOT: &str = "INSERT INTO depot_roots \
     (domain, root_name, digest, generation, owner, valid_from_seq, valid_to_seq) \
     VALUES (?2, ?3, ?4, ?5, ?6, ?1, NULL)";

const INTENT: &str = "INSERT INTO operations \
     (op_id, principal, method, state, intent_seq, commit_seq, executions, receipt, \
      valid_from_seq, valid_to_seq) \
     SELECT ?2, ?3, ?4, ?5, ?1, ?6, ?7, ?8, ?1, NULL \
     WHERE NOT EXISTS (SELECT 1 FROM operations WHERE op_id = ?2)";
/// The request that an operation belongs to is open from its first operation on. If the name is
/// that of another operation, `one_operation` refuses this row.
const REQUEST: &str = "INSERT INTO operations \
     (op_id, principal, method, state, intent_seq, commit_seq, executions, receipt, \
      valid_from_seq, valid_to_seq) \
     SELECT ?2, ?3, ?4, ?5, ?1, NULL, 0, NULL, ?1, NULL \
     WHERE NOT EXISTS (SELECT 1 FROM operations \
                       WHERE op_id = ?2 AND principal = ?3 AND method = ?4)";
const END_OPERATION: &str = "UPDATE operations SET valid_to_seq = ?1 \
     WHERE op_id = ?2 AND principal = ?3 AND method = ?4 AND valid_to_seq IS NULL";
const COMMIT: &str = "INSERT INTO operations \
     (op_id, principal, method, state, intent_seq, commit_seq, executions, receipt, \
      valid_from_seq, valid_to_seq) \
     SELECT op_id, principal, method, ?3, intent_seq, ?1, executions + 1, ?4, ?1, NULL \
     FROM operations WHERE op_id = ?2 AND valid_to_seq = ?1";
/// The answer to a request. Its own commit, if it has one, was the same execution.
const ANSWER: &str = "INSERT INTO operations \
     (op_id, principal, method, state, intent_seq, commit_seq, executions, receipt, \
      valid_from_seq, valid_to_seq) \
     SELECT op_id, principal, method, ?3, intent_seq, ?1, 1, ?4, ?1, NULL \
     FROM operations WHERE op_id = ?2 AND valid_to_seq = ?1";
/// A commit or an answer without an intent. If the operation has a current row, it is of another
/// principal or method, and `one_operation` refuses this one.
const COMMIT_ALONE: &str = "INSERT INTO operations \
     (op_id, principal, method, state, intent_seq, commit_seq, executions, receipt, \
      valid_from_seq, valid_to_seq) \
     SELECT ?2, ?3, ?4, ?5, ?1, ?1, 1, ?6, ?1, NULL \
     WHERE NOT EXISTS (SELECT 1 FROM operations WHERE op_id = ?2 AND valid_to_seq = ?1)";

const INSERT_IMPORTED_TRANSCRIPT_FIRST: &str = "INSERT INTO imported_transcripts \
     (record_id, program, session_id, first_time, last_time, line_counts, \
      bytes, file_digest, posture, previous, valid_from_seq, valid_to_seq) \
     SELECT ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?1, NULL \
     WHERE NOT EXISTS ( \
         SELECT 1 FROM imported_transcripts WHERE program = ?3 AND session_id = ?4 \
     )";
const END_IMPORTED_TRANSCRIPT: &str = "UPDATE imported_transcripts SET valid_to_seq = ?1 \
     WHERE program = ?2 AND session_id = ?3 AND valid_to_seq IS NULL \
       AND record_id = ?4 AND bytes = ?5 AND file_digest = ?6 AND ?7 > bytes";
const INSERT_IMPORTED_TRANSCRIPT_NEXT: &str = "INSERT INTO imported_transcripts \
     (record_id, program, session_id, first_time, last_time, line_counts, \
      bytes, file_digest, posture, previous, valid_from_seq, valid_to_seq) \
     VALUES (?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?1, NULL)";

/// Projects the records that follow `from`.
pub fn project(from: &Cut, records: &[WitnessRecord]) -> Result<Vec<Step>, ProjectError> {
    let mut steps: Vec<Step> = Vec::with_capacity(records.len());
    for record in records {
        let last = steps.last().map_or(from, |step| &step.cut);
        steps.push(step(last, record)?);
    }
    Ok(steps)
}

/// The fields of one record, as values for a statement.
struct Fields<'a> {
    seq: i64,
    payload: &'a JsonValue,
}

impl Fields<'_> {
    fn text_str(&self, name: &'static str) -> Result<&str, ProjectError> {
        self.payload
            .get(name)
            .and_then(JsonValue::as_str)
            .ok_or_else(|| self.lacks(name))
    }

    fn text(&self, name: &'static str) -> Result<SqliteValue, ProjectError> {
        self.text_str(name).map(Into::into)
    }

    fn optional_str(&self, name: &'static str) -> Result<Option<&str>, ProjectError> {
        match self.payload.get(name) {
            None => Ok(None),
            Some(value) => value.as_str().map(Some).ok_or_else(|| self.lacks(name)),
        }
    }

    fn number(&self, name: &'static str) -> Result<SqliteValue, ProjectError> {
        let value = self.payload.get(name).and_then(JsonValue::as_i64);
        let value = value.filter(|n| *n >= 0);
        value.map(Into::into).ok_or(self.lacks(name))
    }

    fn number_or_null(&self, name: &'static str) -> Result<SqliteValue, ProjectError> {
        match self.payload.get(name) {
            None | Some(JsonValue::Null) => Ok(SqliteValue::Null),
            Some(_) => self.number(name),
        }
    }

    /// The path that a lease is on. A refusal names it apart from the path that was asked for.
    fn leased_path(&self) -> Result<SqliteValue, ProjectError> {
        let text = |name| self.payload.get(name).and_then(JsonValue::as_str);
        let path = text("leased_path").or_else(|| text("path"));
        let path = path.ok_or(self.lacks("path"))?;
        // Older logs hold a path the way its caller wrote it.
        Ok(workspace_path(path).map_or_else(|_| path.into(), |path| path.as_str().into()))
    }

    fn lacks(&self, name: &'static str) -> ProjectError {
        let seq = self.seq;
        ProjectError::Field { seq, name }
    }
}

fn change(sql: &'static str, params: Vec<SqliteValue>) -> Change {
    let one = false;
    Change { sql, params, one }
}

fn require_one(sql: &'static str, params: Vec<SqliteValue>) -> Change {
    Change {
        sql,
        params,
        one: true,
    }
}

fn is_valid_transcript_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 160
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'\\'))
}

fn is_valid_line_type(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validate a `transcript.import` `SessionEvent` identically to
/// `hosted_plane::atlas::HostedAtlas::import_transcript` and emit its SQL updates.
fn project_transcript_import(
    seq: i64,
    record: &WitnessRecord,
) -> Result<Vec<Change>, ProjectError> {
    let bad = |name: &'static str| ProjectError::Field { seq, name };
    if record.principal != ARCHIVE_IMPORTER_PRINCIPAL {
        return Err(bad("principal"));
    }
    let Some(obj) = record.payload.as_object() else {
        return Err(bad("transcript.import"));
    };
    // Exact 11-key allowlist prevents prompt/answer/tool/folder text fields from sneaking in.
    if obj.len() != 11 {
        return Err(bad("transcript.import"));
    }
    let req = |key: &'static str| {
        record
            .payload
            .get(key)
            .and_then(JsonValue::as_str)
            .ok_or_else(|| bad(key))
    };
    if req("event")? != "transcript.import" {
        return Err(bad("event"));
    }
    let posture = req("posture")?;
    if posture != "OBSERVE_ONLY" {
        return Err(bad("posture"));
    }
    let program = req("program")?;
    if !matches!(program, "claude-code" | "codex") {
        return Err(bad("program"));
    }
    let session_id = req("session_id")?;
    if !is_valid_transcript_session_id(session_id) {
        return Err(bad("session_id"));
    }
    let bytes = record
        .payload
        .get("bytes")
        .and_then(JsonValue::as_i64)
        .filter(|&n| n >= 1)
        .ok_or_else(|| bad("bytes"))?;
    let file_digest = req("file_digest")?;
    if parse_blake3_hex(file_digest).is_err() {
        return Err(bad("file_digest"));
    }
    let record_id = req("record_id")?;
    let expected_id = imported_transcript_record_id(program, session_id, bytes as u64, file_digest);
    if record_id != expected_id || record.op_id != format!("op-{record_id}") {
        return Err(bad("record_id"));
    }
    let parse_opt_time = |key: &'static str| -> Result<Option<(u64, &str)>, ProjectError> {
        match record.payload.get(key) {
            Some(JsonValue::Null) => Ok(None),
            Some(JsonValue::Str(s)) => {
                let us = hosted_plane::shadow::micros(s).ok_or_else(|| bad(key))?;
                Ok(Some((us, s.as_str())))
            }
            _ => Err(bad(key)),
        }
    };
    let first = parse_opt_time("first_time")?;
    let last = parse_opt_time("last_time")?;
    if let (Some((f_us, _)), Some((l_us, _))) = (first, last)
        && f_us > l_us
    {
        return Err(bad("first_time"));
    }
    let Some(counts_obj) = record
        .payload
        .get("line_counts")
        .and_then(JsonValue::as_object)
        .filter(|m| !m.is_empty())
    else {
        return Err(bad("line_counts"));
    };
    let mut canonical_counts = Vec::with_capacity(counts_obj.len());
    for (kind, count_val) in counts_obj {
        if !is_valid_line_type(kind) {
            return Err(bad("line_counts"));
        }
        let count = count_val
            .as_i64()
            .filter(|&n| n >= 1)
            .ok_or_else(|| bad("line_counts"))?;
        canonical_counts.push((kind.as_str(), JsonValue::Int(count)));
    }
    let line_counts_json = JsonValue::obj(canonical_counts).to_canonical_string();

    let previous = match record.payload.get("previous") {
        Some(JsonValue::Null) => None,
        Some(prev_val) => {
            let Some(pobj) = prev_val.as_object() else {
                return Err(bad("previous"));
            };
            if pobj.len() != 3 {
                return Err(bad("previous"));
            }
            let prev_id = prev_val
                .get("record_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| bad("previous"))?;
            let prev_bytes = prev_val
                .get("bytes")
                .and_then(JsonValue::as_i64)
                .filter(|&n| n >= 1)
                .ok_or_else(|| bad("previous"))?;
            let prev_digest = prev_val
                .get("file_digest")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| bad("previous"))?;
            if parse_blake3_hex(prev_digest).is_err() {
                return Err(bad("previous"));
            }
            let prev_json = JsonValue::obj(vec![
                ("record_id", JsonValue::str_val(prev_id)),
                ("bytes", JsonValue::Int(prev_bytes)),
                ("file_digest", JsonValue::str_val(prev_digest)),
            ])
            .to_canonical_string();
            Some((prev_id, prev_bytes, prev_digest, prev_json))
        }
        None => return Err(bad("previous")),
    };

    let at = SqliteValue::Integer(seq);
    let first_val = first.map_or(SqliteValue::Null, |(_, s)| SqliteValue::from(s));
    let last_val = last.map_or(SqliteValue::Null, |(_, s)| SqliteValue::from(s));
    match previous {
        None => Ok(vec![require_one(
            INSERT_IMPORTED_TRANSCRIPT_FIRST,
            vec![
                at,
                record_id.into(),
                program.into(),
                session_id.into(),
                first_val,
                last_val,
                line_counts_json.as_str().into(),
                SqliteValue::Integer(bytes),
                file_digest.into(),
                posture.into(),
            ],
        )]),
        Some((prev_id, prev_bytes, prev_digest, prev_json)) => Ok(vec![
            require_one(
                END_IMPORTED_TRANSCRIPT,
                vec![
                    at.clone(),
                    program.into(),
                    session_id.into(),
                    prev_id.into(),
                    SqliteValue::Integer(prev_bytes),
                    prev_digest.into(),
                    SqliteValue::Integer(bytes),
                ],
            ),
            require_one(
                INSERT_IMPORTED_TRANSCRIPT_NEXT,
                vec![
                    at,
                    record_id.into(),
                    program.into(),
                    session_id.into(),
                    first_val,
                    last_val,
                    line_counts_json.as_str().into(),
                    SqliteValue::Integer(bytes),
                    file_digest.into(),
                    posture.into(),
                    prev_json.as_str().into(),
                ],
            ),
        ]),
    }
}

fn check_mail_receipt_change(
    seq: i64,
    record: &WitnessRecord,
    method: &str,
    replay: bool,
) -> Result<Change, ProjectError> {
    let receipt = record.payload.get("receipt").ok_or(ProjectError::Field {
        seq,
        name: "receipt",
    })?;
    let field = |name: &'static str| {
        receipt
            .get(name)
            .and_then(JsonValue::as_str)
            .ok_or(ProjectError::Field { seq, name })
    };
    let message_id = field("message_id")?;
    let sender = field("sender")?;
    let recipient = field("recipient")?;
    let idempotency_key = field("idempotency_key")?;
    let body_digest = field("body_digest")?;
    if sender != record.principal
        || receipt.get("delivered_count").and_then(JsonValue::as_u64) != Some(1)
        || receipt.get("replayed").and_then(JsonValue::as_bool) != Some(replay)
    {
        return Err(ProjectError::Field {
            seq,
            name: "receipt",
        });
    }
    let (sql, state) = if replay {
        (CHECK_MAIL_REPLAY, OpLifecycle::Committed.as_str())
    } else {
        (CHECK_MAIL_COMMIT, OpLifecycle::IntentOnly.as_str())
    };
    Ok(require_one(
        sql,
        vec![
            message_id.into(),
            record.op_id.as_str().into(),
            record.principal.as_str().into(),
            recipient.into(),
            idempotency_key.into(),
            body_digest.into(),
            state.into(),
            method.into(),
        ],
    ))
}

/// The request that an operation with a name of its own belongs to: its name, principal and
/// method.
fn request_of(record: &WitnessRecord) -> Option<[SqliteValue; 3]> {
    let request = record.payload.get("of_request")?;
    let text = |name| request.get(name)?.as_str().map(SqliteValue::from);
    text("digest")?;
    Some([text("op_id")?, text("principal")?, text("method")?])
}

/// The end of the operation `[seq, op_id, principal, method]`. `next` is the statement for one
/// that the log knows already.
fn end(next: &'static str, this: Vec<SqliteValue>, receipt: Option<JsonValue>) -> [Change; 3] {
    let ended: [SqliteValue; 2] = [OpLifecycle::Committed.as_str().into(), text_of(receipt)];
    let mut row = this[..2].to_vec();
    row.extend(ended.clone());
    let mut alone = this.clone();
    alone.extend(ended);
    [
        change(END_OPERATION, this),
        change(next, row),
        change(COMMIT_ALONE, alone),
    ]
}

fn text_of(value: Option<JsonValue>) -> SqliteValue {
    value.map_or(SqliteValue::Null, |value| {
        value.to_canonical_string().as_str().into()
    })
}

fn step(last: &Cut, record: &WitnessRecord) -> Result<Step, ProjectError> {
    let Some(seq) = last.seq.checked_add(1) else {
        return Err(ProjectError::SequenceOverflow { last: last.seq });
    };
    if seq <= 0 {
        return Err(ProjectError::OutOfOrder {
            wanted: 1,
            got: Some(last.seq),
        });
    }
    let got = i64::try_from(record.seq).ok();
    if got != Some(seq) {
        return Err(ProjectError::OutOfOrder { wanted: seq, got });
    }
    if record.prev_hash != last.chain {
        return Err(ProjectError::Unchained { seq });
    }
    // Verify record_hash matches the canonical record even when `hosted::project`
    // is invoked directly without `HostedWitness::verify_and_read_all`.
    if WitnessRecord::from_json(&record.to_json()).is_err() {
        return Err(ProjectError::Unchained { seq });
    }
    let payload = &record.payload;
    if is_authority_kind(record.kind)
        && let Some(ver) = payload.get("schema_ver")
    {
        match ver.as_i64() {
            Some(v) if v == HOSTED_SCHEMA_VER => {}
            Some(v) => {
                return Err(ProjectError::Unknown {
                    seq,
                    kind: format!("schema_ver:{v}"),
                });
            }
            None => {
                return Err(ProjectError::Field {
                    seq,
                    name: "schema_ver",
                });
            }
        }
    }
    let fields = Fields { seq, payload };
    let (at, null) = (SqliteValue::Integer(seq), SqliteValue::Null);
    let principal: SqliteValue = record.principal.as_str().into();
    let op_id: SqliteValue = record.op_id.as_str().into();
    let optional = |name| payload.get(name).and_then(JsonValue::as_str);
    let mut changes = vec![change(
        EVENT,
        vec![
            at.clone(),
            record.kind.as_str().into(),
            principal.clone(),
            op_id.clone(),
            optional("event").map_or(null.clone(), Into::into),
            optional("path").map_or(null, Into::into),
            payload.to_canonical_string().as_str().into(),
            record.record_hash.as_str().into(),
        ],
    )];
    if record.kind == WitnessKind::OpIntent
        && let Some(method) = optional("method")
        && is_admitted_mail_method(method)
    {
        let key = fields.text_str("idempotency_key")?;
        let recipient = fields.text_str("recipient")?;
        if key.is_empty() {
            return Err(fields.lacks("idempotency_key"));
        }
        if recipient.is_empty() {
            return Err(fields.lacks("recipient"));
        }
        let session = fields.optional_str("sender_session")?;
        let content_digest = fields.optional_str("mail_content_digest")?;
        if session.is_some() && content_digest.is_none() {
            return Err(fields.lacks("mail_content_digest"));
        }
        let (has_session, session_val) = match session {
            Some(sid) => (SqliteValue::Integer(1), SqliteValue::from(sid)),
            None => (SqliteValue::Integer(0), SqliteValue::from("")),
        };
        let digest_val = content_digest.map_or(SqliteValue::Null, SqliteValue::from);
        changes.push(require_one(
            MAIL_ADMIT,
            vec![
                op_id.clone(),
                principal.clone(),
                has_session,
                session_val,
                key.into(),
                recipient.into(),
                digest_val,
                method.into(),
            ],
        ));
    }
    if record.kind == WitnessKind::OpCommit
        && let Some(method) = optional("method")
        && is_admitted_mail_method(method)
    {
        changes.push(check_mail_receipt_change(seq, record, method, false)?);
    }
    if record.kind == WitnessKind::OpCommit && optional("method").is_some_and(is_mailbox_method) {
        let this = vec![fields.text("message_id")?, principal.clone()];
        changes.push(require_one(CHECK_MAILBOX_COMMIT, this));
    }
    if matches!(record.kind, WitnessKind::OpIntent | WitnessKind::OpCommit)
        && let Some([op_id, principal, method]) = request_of(record)
    {
        let state = OpLifecycle::IntentOnly.as_str().into();
        let row = vec![at.clone(), op_id, principal, method, state];
        changes.push(change(REQUEST, row));
    }
    match record.kind {
        WitnessKind::SessionRegister => {
            let id = fields.text("session_id")?;
            changes.push(change(END_SESSION, vec![at.clone(), id.clone()]));
            let (alias, zone) = (fields.text("alias")?, fields.text("zone_id")?);
            let row = vec![at, id, principal, alias, zone, fields.text("posture")?];
            changes.push(change(SESSION, row));
        }
        WitnessKind::DepotPublish => {
            let (domain, name) = (fields.text("domain")?, fields.text("root_name")?);
            let key = vec![at.clone(), domain.clone(), name.clone()];
            changes.push(change(END_ROOT, key));
            let (digest, generation) = (fields.text("digest")?, fields.number("generation")?);
            let row = vec![at, domain, name, digest, generation, principal];
            changes.push(change(ROOT, row));
        }
        WitnessKind::LeaseAcquire => {
            let path = fields.leased_path()?;
            let (id, token) = (fields.text("lease_id")?, fields.number("fence_token")?);
            let this = vec![at, path, id, token, principal];
            let mut row = this.clone();
            row.push(optional("reason").unwrap_or("").into());
            row.push(fields.number_or_null("expires_at_ms")?);
            changes.push(change(END_OTHER_LEASE, this));
            changes.push(change(LEASE, row));
        }
        WitnessKind::LeaseConflict => {
            let key = vec![at, fields.leased_path()?];
            changes.push(change(END_LEASE, key.clone()));
            changes.push(change(CONTESTED_LEASE, key));
        }
        WitnessKind::SessionEvent => match optional("event") {
            Some("lease.release") => {
                changes.push(change(END_LEASE, vec![at, fields.leased_path()?]));
            }
            Some(event @ ("lease.renew" | "lease.expire")) => {
                let path = fields.leased_path()?;
                let (id, token) = (fields.text("lease_id")?, fields.number("fence_token")?);
                let until = fields.number_or_null("expires_at_ms")?;
                changes.push(Change {
                    sql: END_THIS_LEASE,
                    params: vec![at.clone(), path.clone(), id, token],
                    one: true,
                });
                if event == "lease.renew" {
                    changes.push(change(RENEWED_LEASE, vec![at, path, until]));
                }
            }
            Some("request.done") => {
                let method = fields.text_str("method")?;
                if let Some(op_flag) = payload.get("operator")
                    && op_flag.as_bool().is_none()
                {
                    return Err(fields.lacks("operator"));
                }
                if is_admitted_mail_method(method) {
                    changes.push(check_mail_receipt_change(seq, record, method, true)?);
                }
                let this = vec![at, op_id, principal, method.into()];
                changes.extend(end(ANSWER, this, payload.get("receipt").cloned()));
            }
            Some("transcript.import") => {
                changes.extend(project_transcript_import(seq, record)?);
            }
            Some(
                "session.end"
                | "approval.spend"
                | "approval.return"
                | "crash.vault_opened"
                | "crash.vault_closed"
                | "log.cut"
                | "log.gap"
                | "workspace.epoch.advance"
                | "workspace.idem.compact"
                | "edit.refused"
                | "workspace.serve.ready"
                | "workspace.serve.stopped"
                | "vault.resealed"
                | "situation.read",
            ) => {}
            Some(unknown) => {
                return Err(ProjectError::Unknown {
                    seq,
                    kind: format!("session_event:{unknown}"),
                });
            }
            None => {
                return Err(fields.lacks("event"));
            }
        },
        WitnessKind::MailIntent => {
            let message_id = fields.text_str("message_id")?;
            if !is_valid_live_mail_id(message_id, &record.principal, &record.op_id) {
                return Err(fields.lacks("message_id"));
            }
            let recipient = fields.text("recipient")?;
            let key = fields.text("idempotency_key")?;
            changes.push(require_one(
                MAIL_ALLOCATE,
                vec![op_id, principal, recipient, message_id.into(), key],
            ));
        }
        WitnessKind::MailDeliver => {
            let message_id = fields.text_str("message_id")?;
            let recipient = fields.text_str("recipient")?;
            if recipient.is_empty() {
                return Err(fields.lacks("recipient"));
            }
            let key = fields.text_str("idempotency_key")?;
            let subject = fields.text_str("subject")?;
            let body_digest = fields.text_str("body_digest")?;
            let imported = validate_imported_mail_delivery(
                record,
                message_id,
                recipient,
                subject,
                body_digest,
            )
            .map_err(|_| fields.lacks("imported"))?
            .map(|origin| origin.to_json());
            let has_origin = imported.is_some();
            if is_import_delivery_shape(record, message_id, key, has_origin) {
                changes.push(require_one(
                    MAIL_DELIVER_IMPORT,
                    vec![
                        at,
                        message_id.into(),
                        principal,
                        recipient.into(),
                        key.into(),
                        subject.into(),
                        body_digest.into(),
                        op_id,
                        text_of(imported),
                    ],
                ));
            } else {
                if has_origin {
                    return Err(fields.lacks("imported"));
                }
                let digest =
                    mail_delivery_content_digest(optional("reply_to"), subject, body_digest);
                changes.push(require_one(
                    MAIL_DELIVER_ADMITTED,
                    vec![
                        at,
                        message_id.into(),
                        principal,
                        recipient.into(),
                        key.into(),
                        subject.into(),
                        body_digest.into(),
                        op_id,
                        digest.into(),
                    ],
                ));
            }
        }
        WitnessKind::MailAck => {
            let message_id = fields.text("message_id")?;
            changes.push(require_one(
                CHECK_MAIL_ACK,
                vec![
                    message_id.clone(),
                    principal,
                    op_id,
                    OpLifecycle::Committed.as_str().into(),
                ],
            ));
            let key = vec![at, message_id];
            changes.push(change(END_UNREAD_MAIL, key.clone()));
            changes.push(change(READ_MAIL, key));
        }
        WitnessKind::OpIntent => {
            // Nothing follows the record of a request for an approval.
            let receipt = receipt_of_request(record);
            let (state, commit, executions) = match receipt {
                Some(_) => (OpLifecycle::Committed, at.clone(), 1),
                None => (OpLifecycle::IntentOnly, SqliteValue::Null, 0),
            };
            let state = state.as_str().into();
            let mut row = vec![at, op_id, principal, fields.text("method")?, state];
            row.extend([commit, SqliteValue::Integer(executions), text_of(receipt)]);
            changes.push(change(INTENT, row));
        }
        WitnessKind::OpCommit => {
            let this = vec![at, op_id, principal, fields.text("method")?];
            let receipt = payload.get("receipt").cloned();
            let receipt = receipt.or_else(|| receipt_of_vote(record));
            changes.extend(end(COMMIT, this, receipt));
        }
    }
    let chain = record.record_hash.clone();
    let cut = Cut { seq, chain };
    Ok(Step { cut, changes })
}

const INSERT_SCOPED_EVENT: &str = "INSERT INTO events \
     (seq, kind, principal, op_id, event, path, payload) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";
const INSERT_SCOPED_SESSION: &str = "INSERT INTO sessions \
     (session_id, principal, alias, zone_id, posture, valid_from_seq, valid_to_seq) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";
const INSERT_SCOPED_LEASE: &str = "INSERT INTO leases \
     (path, lease_id, holder, fence_token, reason, expires_at_ms, conflicts, \
      valid_from_seq, valid_to_seq) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";
const INSERT_SCOPED_MAIL: &str = "INSERT INTO mail \
     (message_id, event_seq, sender, recipient, idempotency_key, subject, body_digest, \
      deliveries, acked, imported, valid_from_seq, valid_to_seq) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)";
const INSERT_SCOPED_ADMISSION: &str = "INSERT INTO mail_admissions \
     (op_id, principal, has_session, sender_session, idempotency_key, recipient, \
      content_digest, message_id, method) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";
const INSERT_SCOPED_ROOT: &str = "INSERT INTO depot_roots \
     (domain, root_name, digest, generation, owner, valid_from_seq, valid_to_seq) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";
const INSERT_SCOPED_OPERATION: &str = "INSERT INTO operations \
     (op_id, principal, method, state, intent_seq, commit_seq, executions, receipt, \
      valid_from_seq, valid_to_seq) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)";

fn col_str<'a>(val: &'a SqliteValue, name: &str) -> Result<&'a str, StoreError> {
    match val {
        SqliteValue::Text(s) => Ok(s),
        other => Err(StoreError::Unusable(format!(
            "expected text for `{name}`, got {other:?}"
        ))),
    }
}

fn col_i64(val: &SqliteValue, name: &str) -> Result<i64, StoreError> {
    match val {
        SqliteValue::Integer(n) => Ok(*n),
        other => Err(StoreError::Unusable(format!(
            "expected integer for `{name}`, got {other:?}"
        ))),
    }
}

fn json_str_field(raw: &str, field: &str) -> Option<String> {
    parse_json(raw)
        .ok()?
        .get(field)?
        .as_str()
        .map(str::to_owned)
}

fn json_receipt_message_id(raw: &str) -> Option<String> {
    parse_json(raw)
        .ok()?
        .get("receipt")?
        .get("message_id")?
        .as_str()
        .map(str::to_owned)
}

fn json_bool_field(raw: &str, field: &str) -> Option<bool> {
    parse_json(raw).ok()?.get(field)?.as_bool()
}

fn remap_seq(
    seq_to_pos: &HashMap<i64, i64>,
    val: &SqliteValue,
    label: &str,
) -> Result<SqliteValue, StoreError> {
    let raw = col_i64(val, label)?;
    seq_to_pos
        .get(&raw)
        .copied()
        .map(SqliteValue::Integer)
        .ok_or_else(|| {
            StoreError::Unusable(format!(
                "visible {label} references hidden record seq {raw}"
            ))
        })
}

fn remap_opt_seq(
    seq_to_pos: &HashMap<i64, i64>,
    val: &SqliteValue,
    label: &str,
) -> Result<SqliteValue, StoreError> {
    match val {
        SqliteValue::Null => Ok(SqliteValue::Null),
        other => remap_seq(seq_to_pos, other, label),
    }
}

fn remap_end_seq(
    seq_to_pos: &HashMap<i64, i64>,
    val: &SqliteValue,
    cut_raw_seq: i64,
    label: &str,
) -> Result<SqliteValue, StoreError> {
    match val {
        SqliteValue::Null => Ok(SqliteValue::Null),
        SqliteValue::Integer(raw) if *raw > cut_raw_seq => Ok(SqliteValue::Null),
        other => remap_seq(seq_to_pos, other, label),
    }
}

/// Assemble a fresh, physically isolated in-memory FrankenSQLite copy containing only the rows
/// visible to `scope`, with every sequence column densely renumbered to visible positions
/// (`1, 2, 3, ...`) and no Witness record/chain hashes (`FOS-INV-32`, `docs/spec/atlas.md`).
///
/// The visibility rule is implemented directly here via trusted parameterized scans on `full`
/// (never calling `hosted_plane::atlas::{can_read_record, can_read_operation, query_for}`).
/// When `at` is `Some(pos)`, the scoped copy holds the prefix of the first `pos` visible records.
pub fn assemble_scoped(
    full: &Store,
    scope: &Scope,
    at: Option<usize>,
) -> Result<Store, AssembleError> {
    assemble_scoped_at_anchor(full, scope, at, None)
}

/// Same as [`assemble_scoped`], additionally verifying that when `at` is requested alongside a
/// `--min-anchor` at raw Witness sequence `min_anchor_seq`, the chosen visible prefix is not
/// earlier than the visible position reached by `min_anchor_seq`.
pub fn assemble_scoped_at_anchor(
    full: &Store,
    scope: &Scope,
    at: Option<usize>,
    min_anchor_seq: Option<usize>,
) -> Result<Store, AssembleError> {
    assemble_scoped_with_cut(full, scope, at, min_anchor_seq).map(|(store, _)| store)
}

/// Same as [`assemble_scoped_at_anchor`], also returning the raw Witness sequence number of the
/// chosen visible prefix (`0` when empty) so `--verifiable` can pin its receipt anchor.
pub fn assemble_scoped_with_cut(
    full: &Store,
    scope: &Scope,
    at: Option<usize>,
    min_anchor_seq: Option<usize>,
) -> Result<(Store, usize), AssembleError> {
    // 1. Caller's visible `mail_admissions` via indexed lookup on
    //    `UNIQUE (principal, has_session, sender_session, idempotency_key, method)`.
    //    Without `--session`, no mail admission is visible (fail closed).
    //    Records written by `system/archive-importer` are operator-only.
    let mut visible_admissions: Vec<Row> = Vec::new();
    let mut visible_mail_ops: BTreeSet<String> = BTreeSet::new();
    let mut visible_mail_ids: BTreeSet<String> = BTreeSet::new();
    if scope.principal != ARCHIVE_IMPORTER_PRINCIPAL
        && let Some(sid) = &scope.session
    {
        visible_admissions = full.query_params(
            "SELECT op_id, principal, has_session, sender_session, idempotency_key, \
                    recipient, content_digest, message_id, method \
             FROM mail_admissions \
             WHERE principal = ?1 AND has_session = 1 AND sender_session = ?2 \
             ORDER BY op_id",
            &[scope.principal.as_str().into(), sid.as_str().into()],
        )?;
        for row in &visible_admissions {
            visible_mail_ops.insert(col_str(&row[0], "mail_admissions.op_id")?.to_owned());
            if let SqliteValue::Text(mid) = &row[7] {
                visible_mail_ids.insert(mid.to_string());
            }
        }
    }

    // 2. Collect per-operation operator flags from `request.done` and `anchor.capture`
    //    events so operator receipts (and legacy `atlas.rebuild` records without `"operator"`)
    //    stay hidden even when an agent shares the operator's principal name (`#59697` point 6).
    let mut op_operator: HashMap<String, Option<bool>> = HashMap::new();
    full.stream(
        "SELECT op_id, kind, payload FROM events \
         WHERE (kind = 'SessionEvent' AND event = 'request.done') OR kind = 'OpCommit' \
         ORDER BY seq",
        &[],
        |row| {
            let op_id = col_str(&row[0], "events.op_id")?;
            let kind = col_str(&row[1], "events.kind")?;
            let payload = col_str(&row[2], "events.payload")?;
            if kind == "SessionEvent" {
                if let Some(flag) = json_bool_field(payload, "operator") {
                    op_operator.insert(op_id.to_owned(), Some(flag));
                } else {
                    op_operator.entry(op_id.to_owned()).or_insert(None);
                }
            } else if kind == "OpCommit"
                && json_str_field(payload, "method").as_deref() == Some("anchor.capture")
            {
                let is_op = json_str_field(payload, "scoped_principal").is_none();
                op_operator.insert(op_id.to_owned(), Some(is_op));
            }
            Ok(())
        },
    )?;

    // 3. Stream `operations` once; consult the plane's shared `request_done_visibility_policy`
    //    table (excluding operator-only `system/archive-importer`, `OperatorOnly`, foreign
    //    `PrincipalOnly`, operator-owned `PrincipalOnly` receipts, and foreign `MailSession`
    //    rows) without buffering hidden rows.
    let mut visible_ops: Vec<Row> = Vec::new();
    full.stream(
        "SELECT op_id, principal, method, state, intent_seq, commit_seq, executions, receipt, \
                valid_from_seq, valid_to_seq \
         FROM operations ORDER BY op_id, valid_from_seq",
        &[],
        |row| {
            let principal = col_str(&row[1], "operations.principal")?;
            if principal == ARCHIVE_IMPORTER_PRINCIPAL {
                return Ok(());
            }
            let op_id = col_str(&row[0], "operations.op_id")?;
            let method = col_str(&row[2], "operations.method")?;
            let operator = op_operator.get(op_id).copied().flatten();
            match request_done_visibility_policy(method, operator) {
                VisibilityPolicy::Public => {}
                VisibilityPolicy::OperatorOnly => return Ok(()),
                VisibilityPolicy::PrincipalOnly => {
                    if principal != scope.principal {
                        return Ok(());
                    }
                }
                VisibilityPolicy::MailSession => {
                    if visible_mail_ops.is_empty() && visible_mail_ids.is_empty() {
                        return Ok(());
                    }
                    let owns = match &row[7] {
                        SqliteValue::Text(receipt) => json_str_field(receipt, "message_id")
                            .is_some_and(|mid| visible_mail_ids.contains(&mid)),
                        SqliteValue::Null => visible_mail_ops.contains(op_id),
                        _ => false,
                    };
                    if !owns {
                        return Ok(());
                    }
                }
            }
            visible_ops.push(row.to_vec());
            Ok(())
        },
    )?;

    // 4. Stream `events` once in `seq` order; consult the plane's shared
    //    `method_visibility_policy` and `event_visibility_policy_with_operator` tables, keep
    //    only visible records, and assign dense visible positions `1, 2, 3, ...` without
    //    buffering hidden rows.
    let mut visible_raw_seqs: Vec<i64> = Vec::new();
    let mut seq_to_pos: HashMap<i64, i64> = HashMap::new();
    let mut visible_events: Vec<Row> = Vec::new();
    let mut admission_intent_seq: HashMap<String, i64> = HashMap::new();
    let mut admission_alloc_seq: HashMap<String, i64> = HashMap::new();
    full.stream(
        "SELECT seq, kind, principal, op_id, event, path, payload FROM events ORDER BY seq",
        &[],
        |row| {
            let raw_seq = col_i64(&row[0], "events.seq")?;
            let kind = col_str(&row[1], "events.kind")?;
            let principal = col_str(&row[2], "events.principal")?;
            if principal == ARCHIVE_IMPORTER_PRINCIPAL {
                return Ok(());
            }
            let Some(wkind) = WitnessKind::parse(kind) else {
                return Ok(());
            };
            let op_id = col_str(&row[3], "events.op_id")?;
            let payload = col_str(&row[6], "events.payload")?;
            let policy = match wkind {
                WitnessKind::SessionRegister
                | WitnessKind::DepotPublish
                | WitnessKind::LeaseAcquire
                | WitnessKind::LeaseConflict => VisibilityPolicy::Public,
                WitnessKind::MailIntent | WitnessKind::MailDeliver | WitnessKind::MailAck => {
                    VisibilityPolicy::MailSession
                }
                WitnessKind::OpIntent | WitnessKind::OpCommit => {
                    match json_str_field(payload, "method").as_deref() {
                        None => VisibilityPolicy::OperatorOnly,
                        Some("anchor.capture")
                            if wkind == WitnessKind::OpCommit
                                && json_str_field(payload, "scoped_principal").is_none() =>
                        {
                            VisibilityPolicy::OperatorOnly
                        }
                        Some(m) => method_visibility_policy(m),
                    }
                }
                WitnessKind::SessionEvent => {
                    let ev_name: Option<&str> = match &row[4] {
                        SqliteValue::Text(ev) => Some(ev),
                        _ => None,
                    };
                    let method = if payload.contains("\"method\"") {
                        json_str_field(payload, "method")
                    } else {
                        None
                    };
                    let operator = if payload.contains("\"operator\"") {
                        json_bool_field(payload, "operator")
                    } else {
                        None
                    };
                    // As in `record_policy`: without a word of its own, a finished request is
                    // what the earlier records of its operation say.
                    let operator = operator.or(op_operator.get(op_id).copied().flatten());
                    ev_name.map_or(VisibilityPolicy::OperatorOnly, |ev| {
                        event_visibility_policy_with_operator(ev, method.as_deref(), operator)
                    })
                }
            };
            let visible = match policy {
                VisibilityPolicy::Public => true,
                VisibilityPolicy::OperatorOnly => false,
                VisibilityPolicy::PrincipalOnly => principal == scope.principal,
                VisibilityPolicy::MailSession => match wkind {
                    WitnessKind::MailIntent | WitnessKind::MailDeliver | WitnessKind::MailAck => {
                        !visible_mail_ids.is_empty()
                            && principal == scope.principal
                            && json_str_field(payload, "message_id")
                                .is_some_and(|mid| visible_mail_ids.contains(&mid))
                    }
                    WitnessKind::SessionEvent => {
                        !visible_mail_ids.is_empty()
                            && principal == scope.principal
                            && json_receipt_message_id(payload)
                                .is_some_and(|mid| visible_mail_ids.contains(&mid))
                    }
                    _ => visible_mail_ops.contains(op_id),
                },
            };
            if !visible {
                return Ok(());
            }
            let pos = (visible_raw_seqs.len() as i64) + 1;
            visible_raw_seqs.push(raw_seq);
            seq_to_pos.insert(raw_seq, pos);
            if wkind == WitnessKind::OpIntent && visible_mail_ops.contains(op_id) {
                admission_intent_seq.insert(op_id.to_owned(), raw_seq);
            } else if wkind == WitnessKind::MailIntent && visible_mail_ops.contains(op_id) {
                admission_alloc_seq.insert(op_id.to_owned(), raw_seq);
            }
            if at.is_none_or(|wanted| (pos as usize) <= wanted) {
                let mut ev = Vec::with_capacity(7);
                ev.push(SqliteValue::Integer(pos));
                ev.extend_from_slice(&row[1..7]);
                visible_events.push(ev);
            }
            Ok(())
        },
    )?;

    // Check anchor visibility before `NoSuchCut`/`AtBeforeAnchor` so a matching hash of a
    // hidden record is indistinguishable from an unreached or mismatched anchor (`FOS-INV-32`).
    if let Some(anchor_seq) = min_anchor_seq
        && anchor_seq > 0
        && !seq_to_pos.contains_key(&(anchor_seq as i64))
    {
        return Err(AssembleError::AnchorHidden);
    }

    let total_visible = visible_raw_seqs.len();
    let wanted = at.unwrap_or(total_visible);
    if wanted > total_visible {
        return Err(AssembleError::NoSuchCut {
            wanted,
            held: total_visible,
        });
    }
    if let Some(anchor_seq) = min_anchor_seq {
        let min_pos = visible_raw_seqs.partition_point(|&s| s <= anchor_seq as i64);
        if wanted < min_pos {
            return Err(AssembleError::AtBeforeAnchor {
                at: wanted,
                min_pos,
            });
        }
    }
    let cut_raw_seq = if wanted == 0 {
        0
    } else {
        visible_raw_seqs[wanted - 1]
    };

    // 4. Fetch remaining visible tables clipped to `cut_raw_seq`, using primary-key lookups for
    //    `mail` so hidden rows of other sessions are never scanned.
    let mut scoped_sessions: Vec<Row> = Vec::new();
    let mut scoped_leases: Vec<Row> = Vec::new();
    let mut scoped_mail: Vec<Row> = Vec::new();
    let mut scoped_roots: Vec<Row> = Vec::new();
    let mut scoped_admissions: Vec<Row> = Vec::new();
    let mut scoped_ops: Vec<Row> = Vec::new();

    if wanted > 0 {
        for mut row in full.query_params(
            "SELECT session_id, principal, alias, zone_id, posture, valid_from_seq, valid_to_seq \
             FROM sessions WHERE valid_from_seq <= ?1 AND principal <> ?2 \
             ORDER BY session_id, valid_from_seq",
            &[
                SqliteValue::Integer(cut_raw_seq),
                ARCHIVE_IMPORTER_PRINCIPAL.into(),
            ],
        )? {
            row[5] = remap_seq(&seq_to_pos, &row[5], "sessions.valid_from_seq")?;
            row[6] = remap_end_seq(&seq_to_pos, &row[6], cut_raw_seq, "sessions.valid_to_seq")?;
            scoped_sessions.push(row);
        }
        for mut row in full.query_params(
            "SELECT path, lease_id, holder, fence_token, reason, expires_at_ms, conflicts, \
                    valid_from_seq, valid_to_seq \
             FROM leases WHERE valid_from_seq <= ?1 AND holder <> ?2 \
             ORDER BY path, valid_from_seq",
            &[
                SqliteValue::Integer(cut_raw_seq),
                ARCHIVE_IMPORTER_PRINCIPAL.into(),
            ],
        )? {
            row[7] = remap_seq(&seq_to_pos, &row[7], "leases.valid_from_seq")?;
            row[8] = remap_end_seq(&seq_to_pos, &row[8], cut_raw_seq, "leases.valid_to_seq")?;
            scoped_leases.push(row);
        }
        let mut first_delivery_by_msg: Vec<(i64, String, String)> = Vec::new();
        for mid in &visible_mail_ids {
            let mut recorded_first = false;
            for mut row in full.query_params(
                "SELECT message_id, event_seq, sender, recipient, idempotency_key, subject, \
                        body_digest, deliveries, acked, imported, valid_from_seq, valid_to_seq \
                 FROM mail WHERE message_id = ?1 AND valid_from_seq <= ?2 ORDER BY valid_from_seq",
                &[mid.as_str().into(), SqliteValue::Integer(cut_raw_seq)],
            )? {
                row[10] = remap_seq(&seq_to_pos, &row[10], "mail.valid_from_seq")?;
                row[11] = remap_end_seq(&seq_to_pos, &row[11], cut_raw_seq, "mail.valid_to_seq")?;
                if !recorded_first && !matches!(row[1], SqliteValue::Null) {
                    let pos = col_i64(&row[10], "mail.valid_from_seq")?;
                    let recipient = col_str(&row[3], "mail.recipient")?.to_owned();
                    first_delivery_by_msg.push((pos, recipient, mid.clone()));
                    recorded_first = true;
                }
                scoped_mail.push(row);
            }
        }
        first_delivery_by_msg.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
        let mut scoped_recipient_seq: HashMap<String, i64> = HashMap::new();
        let mut msg_scoped_event_seq: HashMap<String, i64> = HashMap::new();
        for (_, recipient, mid) in first_delivery_by_msg {
            let next = scoped_recipient_seq
                .entry(recipient)
                .and_modify(|n| *n += 1)
                .or_insert(1);
            msg_scoped_event_seq.insert(mid, *next);
        }
        for row in &mut scoped_mail {
            if !matches!(row[1], SqliteValue::Null) {
                let mid = col_str(&row[0], "mail.message_id")?;
                if let Some(&pos) = msg_scoped_event_seq.get(mid) {
                    row[1] = SqliteValue::Integer(pos);
                }
            }
        }
        for mut row in full.query_params(
            "SELECT domain, root_name, digest, generation, owner, valid_from_seq, valid_to_seq \
             FROM depot_roots WHERE valid_from_seq <= ?1 AND owner <> ?2 \
             ORDER BY domain, root_name, valid_from_seq",
            &[
                SqliteValue::Integer(cut_raw_seq),
                ARCHIVE_IMPORTER_PRINCIPAL.into(),
            ],
        )? {
            row[5] = remap_seq(&seq_to_pos, &row[5], "depot_roots.valid_from_seq")?;
            row[6] = remap_end_seq(
                &seq_to_pos,
                &row[6],
                cut_raw_seq,
                "depot_roots.valid_to_seq",
            )?;
            scoped_roots.push(row);
        }
        for mut row in visible_admissions {
            let op_id = col_str(&row[0], "mail_admissions.op_id")?;
            let Some(&intent_seq) = admission_intent_seq.get(op_id) else {
                return Err(StoreError::Unusable(format!(
                    "visible mail_admission `{op_id}` lacks a visible OpIntent event"
                ))
                .into());
            };
            if intent_seq > cut_raw_seq {
                continue;
            }
            if admission_alloc_seq
                .get(op_id)
                .is_none_or(|&alloc_seq| alloc_seq > cut_raw_seq)
            {
                row[7] = SqliteValue::Null;
            }
            scoped_admissions.push(row);
        }
        for mut row in visible_ops {
            let valid_from = col_i64(&row[8], "operations.valid_from_seq")?;
            if valid_from > cut_raw_seq {
                continue;
            }
            row[4] = remap_seq(&seq_to_pos, &row[4], "operations.intent_seq")?;
            row[5] = remap_opt_seq(&seq_to_pos, &row[5], "operations.commit_seq")?;
            row[8] = remap_seq(&seq_to_pos, &row[8], "operations.valid_from_seq")?;
            row[9] = remap_end_seq(&seq_to_pos, &row[9], cut_raw_seq, "operations.valid_to_seq")?;
            scoped_ops.push(row);
        }
    }

    // 5. Materialize a brand-new scoped copy in one transaction; hidden rows never touch it.
    let mut scoped = Store::new_scoped(&SCOPED_SCHEMA)?;
    scoped.populate_scoped(wanted as i64, |w| {
        for row in &visible_events {
            w.insert(INSERT_SCOPED_EVENT, row)?;
        }
        for row in &scoped_sessions {
            w.insert(INSERT_SCOPED_SESSION, row)?;
        }
        for row in &scoped_leases {
            w.insert(INSERT_SCOPED_LEASE, row)?;
        }
        for row in &scoped_mail {
            w.insert(INSERT_SCOPED_MAIL, row)?;
        }
        for row in &scoped_admissions {
            w.insert(INSERT_SCOPED_ADMISSION, row)?;
        }
        for row in &scoped_roots {
            w.insert(INSERT_SCOPED_ROOT, row)?;
        }
        for row in &scoped_ops {
            w.insert(INSERT_SCOPED_OPERATION, row)?;
        }
        Ok(())
    })?;
    Ok((scoped, cut_raw_seq as usize))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::store::{Row, Store};
    use hosted_plane::atlas::HostedAtlas;
    use std::collections::BTreeMap;

    /// Records as the plane writes them, each checked by the plane's own reader.
    pub(crate) struct Log {
        pub records: Vec<WitnessRecord>,
        atlas: HostedAtlas,
    }

    impl Log {
        pub(crate) fn new() -> Self {
            Self {
                records: Vec::new(),
                atlas: HostedAtlas::empty(),
            }
        }

        /// The next record, which is not yet part of the log.
        fn next(
            &self,
            who: &str,
            op: &str,
            kind: WitnessKind,
            payload: JsonValue,
        ) -> WitnessRecord {
            let seq = self.records.len() as u64 + 1;
            let prev = self
                .records
                .last()
                .map(|record| record.record_hash.as_str());
            let prev = prev.unwrap_or(GENESIS_HASH);
            let text = payload.to_canonical_string();
            let hashed = format!(
                "FOS-WITNESS-V1\0{seq}\0{prev}\0{op}\0{who}\0{}\0{text}",
                kind.as_str()
            );
            let record_hash = format!("blake3:{}", blake3::hash(hashed.as_bytes()).to_hex());
            let record = WitnessRecord {
                seq,
                prev_hash: prev.to_owned(),
                op_id: op.to_owned(),
                principal: who.to_owned(),
                kind,
                payload,
                record_hash,
            };
            WitnessRecord::from_json(&record.to_json()).expect("the plane reads the record")
        }

        /// Adds a record that the plane accepts.
        pub(crate) fn add(&mut self, who: &str, op: &str, kind: WitnessKind, payload: JsonValue) {
            let record = self.next(who, op, kind, payload);
            self.atlas
                .apply(&record)
                .expect("the plane applies the record");
            self.records.push(record);
        }
    }

    fn object(fields: &[(&str, &str)]) -> JsonValue {
        let text = |(name, value): &(_, &str)| (*name, JsonValue::str_val(*value));
        JsonValue::obj(fields.iter().map(text).collect())
    }

    fn mail_content_digest(subject: &str, body_digest: &str) -> String {
        mail_delivery_content_digest(None, subject, body_digest)
    }

    fn with(mut of: JsonValue, name: &str, value: JsonValue) -> JsonValue {
        let JsonValue::Object(fields) = &mut of else {
            panic!("not an object")
        };
        fields.insert(name.to_owned(), value);
        of
    }

    /// The same numbers for the same seed, on every machine.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005);
            self.0 = self.0.wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % sides
        }

        fn pick<'a>(&mut self, of: &[&'a str]) -> &'a str {
            of[self.roll(of.len() as u64) as usize]
        }
    }

    const AGENTS: [&str; 3] = ["agent:ada", "agent:bob", "agent:cy"];
    /// `./src//a.rs` is `src/a.rs`, and `../x` stays as its caller wrote it.
    const PATHS: [&str; 5] = ["src/a.rs", "./src//a.rs", "docs", "src/ü'b.rs", "../x"];

    /// What the plane records when a recipient acknowledges a letter or marks it as read.
    fn settled(method: &str, message_id: &str) -> JsonValue {
        with(
            object(&[("method", method), ("message_id", message_id)]),
            "receipt",
            object(&[("message_id", message_id)]),
        )
    }

    /// `count` records of every kind, in an order that the plane accepts.
    pub(crate) fn generated(seed: u64, count: usize) -> Log {
        let mut dice = Dice(seed);
        let mut log = Log::new();
        let mut next_msg = 1u64;
        while log.records.len() < count {
            let n = log.records.len();
            let who = dice.pick(&AGENTS);
            let path = dice.pick(&PATHS);
            let own = format!("op-{n}");
            match dice.roll(19) {
                0 => {
                    let id = format!("s-{}", dice.roll(4));
                    let payload = object(&[
                        ("session_id", &id),
                        ("alias", dice.pick(&["", "a 'b' \"c\"", "zed"])),
                        ("zone_id", "zone:0"),
                        ("posture", "COOPERATIVE_GATE"),
                    ]);
                    log.add(who, &own, WitnessKind::SessionRegister, payload);
                }
                1 => {
                    let payload = object(&[
                        ("domain", dice.pick(&["oci", "workspace"])),
                        ("root_name", dice.pick(&["r1", "r2"])),
                        ("digest", &format!("blake3:{n}")),
                    ]);
                    let payload = with(payload, "generation", JsonValue::Int(n as i64));
                    log.add(who, &own, WitnessKind::DepotPublish, payload);
                }
                2 | 3 => {
                    let held = log.atlas.leases.on(&canonical(path)).cloned();
                    let again = held.filter(|lease| lease.holder == who && dice.roll(2) == 0);
                    let (id, token) = match again {
                        Some(lease) => (lease.lease_id, lease.fence_token),
                        None => log.atlas.leases.next_numbers().unwrap(),
                    };
                    let mut payload = object(&[("path", path), ("lease_id", &id)]);
                    payload = with(payload, "fence_token", JsonValue::Int(token as i64));
                    if dice.roll(3) > 0 {
                        payload = with(payload, "reason", JsonValue::str_val("bead 7"));
                        let end = JsonValue::Int(1_000 + n as i64);
                        payload = with(payload, "expires_at_ms", end);
                    }
                    log.add(who, &own, WitnessKind::LeaseAcquire, payload);
                }
                4 => {
                    let mut payload = object(&[("path", path)]);
                    if dice.roll(2) == 0 {
                        payload = with(payload, "leased_path", JsonValue::str_val("docs"));
                    }
                    log.add(who, &own, WitnessKind::LeaseConflict, payload);
                }
                5 => {
                    let payload = object(&[("event", "lease.release"), ("path", path)]);
                    log.add(who, &own, WitnessKind::SessionEvent, payload);
                }
                6 => {
                    let Some(lease) = log.atlas.leases.on(&canonical(path)).cloned() else {
                        continue;
                    };
                    let mut payload = lease.renewal(5_000 + n as u64);
                    if dice.roll(3) == 0 {
                        payload = with(payload, "event", JsonValue::str_val("lease.expire"));
                    }
                    log.add(who, &own, WitnessKind::SessionEvent, payload);
                }
                7 => {
                    let payload = object(&[("event", "situation.read")]);
                    log.add(who, &own, WitnessKind::SessionEvent, payload);
                }
                8 => {
                    let msg_id = format!("msg_{next_msg}");
                    let key = format!("k-{next_msg}");
                    next_msg += 1;
                    let subject = "; DROP TABLE mail";
                    let body_digest = "blake3:0";
                    let recipient = "agent:bob";
                    let content_digest = mail_content_digest(subject, body_digest);
                    let owned_session: Option<String> = log
                        .atlas
                        .sessions
                        .values()
                        .find(|s| s.principal == who)
                        .map(|s| s.session_id.clone());
                    let mut intent_payload = object(&[
                        ("method", "mail.send"),
                        ("idempotency_key", &key),
                        ("recipient", recipient),
                        ("mail_content_digest", &content_digest),
                    ]);
                    if let Some(ref sid) = owned_session {
                        intent_payload =
                            with(intent_payload, "sender_session", JsonValue::str_val(sid));
                    }
                    log.add(who, &own, WitnessKind::OpIntent, intent_payload);
                    let alloc_payload = object(&[
                        ("message_id", &msg_id),
                        ("idempotency_key", &key),
                        ("recipient", recipient),
                    ]);
                    log.add(who, &own, WitnessKind::MailIntent, alloc_payload);
                    let deliver_payload = object(&[
                        ("message_id", &msg_id),
                        ("idempotency_key", &key),
                        ("recipient", recipient),
                        ("subject", subject),
                        ("body_digest", body_digest),
                    ]);
                    log.add(who, &own, WitnessKind::MailDeliver, deliver_payload);
                    let mut receipt = object(&[
                        ("message_id", &msg_id),
                        ("sender", who),
                        ("recipient", recipient),
                        ("idempotency_key", &key),
                        ("body_digest", body_digest),
                    ]);
                    receipt = with(receipt, "delivered_count", JsonValue::Int(1));
                    receipt = with(receipt, "replayed", JsonValue::Bool(false));
                    let commit_payload =
                        with(object(&[("method", "mail.send")]), "receipt", receipt);
                    log.add(who, &own, WitnessKind::OpCommit, commit_payload);
                }
                9 => {
                    let committed: Vec<_> = log.atlas.mail.values().cloned().collect();
                    if committed.is_empty() {
                        continue;
                    }
                    let msg = &committed[dice.roll(committed.len() as u64) as usize];
                    if msg.acked && dice.roll(2) == 0 {
                        let mut receipt = object(&[
                            ("message_id", &msg.message_id),
                            ("sender", &msg.sender),
                            ("recipient", &msg.recipient),
                            ("idempotency_key", &msg.idempotency_key),
                            ("body_digest", &msg.body_digest),
                        ]);
                        receipt = with(receipt, "delivered_count", JsonValue::Int(1));
                        receipt = with(receipt, "replayed", JsonValue::Bool(true));
                        let mut done =
                            object(&[("event", "request.done"), ("method", "mail.send")]);
                        done = with(done, "receipt", receipt);
                        log.add(&msg.sender, &own, WitnessKind::SessionEvent, done);
                    } else {
                        let payload = object(&[("message_id", &msg.message_id)]);
                        log.add(&msg.sender, &own, WitnessKind::MailAck, payload);
                    }
                }
                10 => {
                    // Operations with names of their own, and what their request was told.
                    let request = format!("{who}/request-{}", dice.roll(4));
                    let method = object(&[("method", "workspace.fork")]);
                    let mut of = with(method.clone(), "op_id", JsonValue::str_val(&request));
                    of = with(of, "principal", JsonValue::str_val(who));
                    of = with(of, "digest", JsonValue::str_val("blake3:0"));
                    let part = with(method.clone(), "of_request", of);
                    let done = with(method.clone(), "event", JsonValue::str_val("request.done"));
                    let done = with(done, "receipt", object(&[("told", &own)]));
                    match dice.roll(4) {
                        0 => log.add(who, &own, WitnessKind::OpIntent, part),
                        1 => log.add(who, &own, WitnessKind::OpCommit, part),
                        2 => log.add(who, &request, WitnessKind::OpCommit, method),
                        _ => log.add(who, &request, WitnessKind::SessionEvent, done),
                    }
                }
                11 => {
                    // A request for an approval. The record of an older plane has no effect.
                    let op = format!("{who}/ask-{}", dice.roll(4));
                    let mut payload = object(&[
                        ("method", "approval.challenge"),
                        ("operation_id", &op),
                        ("proposer_id", who),
                        ("effect_identity", "blake3:1"),
                        ("target_summary", "docs"),
                        ("compensation_summary", "none"),
                        ("presence_nonce", "7"),
                        ("canonical_digest", "blake3:2"),
                    ]);
                    payload = with(payload, "issued_at_ms", JsonValue::Int(n as i64));
                    payload = with(payload, "expires_at_ms", JsonValue::Int(9_000));
                    if dice.roll(2) == 0 {
                        let effect = object(&[("method", "workspace.promote")]);
                        payload = with(payload, "effect", effect);
                    }
                    log.add(who, &op, WitnessKind::OpIntent, payload);
                }
                12 => {
                    let mut payload = object(&[
                        ("method", "approval.vote"),
                        ("operation_id", "ask"),
                        ("reviewer_id", who),
                    ]);
                    payload = with(payload, "approved", JsonValue::Bool(true));
                    if dice.roll(2) == 0 {
                        payload = with(payload, "admitted_count", JsonValue::Int(1));
                    }
                    log.add(who, &own, WitnessKind::OpCommit, payload);
                }
                roll @ (13 | 14) => {
                    // Few names, so that an operation comes back after its intent or its commit.
                    let op = format!("{who}/{}", dice.roll(8));
                    let payload = object(&[("method", "lease.acquire")]);
                    let kind = match roll {
                        13 => WitnessKind::OpIntent,
                        _ => WitnessKind::OpCommit,
                    };
                    let payload = match dice.roll(2) {
                        0 => payload,
                        _ => with(
                            payload,
                            "receipt",
                            JsonValue::obj(vec![("n", JsonValue::Null)]),
                        ),
                    };
                    log.add(who, &op, kind, payload);
                }
                15 => {
                    // Principal-only swarm run (`workspace.swarm.run`): hidden from strangers,
                    // visible to `who` and operators.
                    log.add(
                        who,
                        &own,
                        WitnessKind::OpIntent,
                        object(&[("method", "workspace.swarm.run")]),
                    );
                    let commit = with(
                        object(&[("method", "workspace.swarm.run")]),
                        "receipt",
                        object(&[("run_id", &own)]),
                    );
                    log.add(who, &own, WitnessKind::OpCommit, commit);
                }
                16 => {
                    // Principal-only `SessionEvent` (both `request.done` for a principal-only
                    // method and a direct principal-only event).
                    if n.is_multiple_of(2) {
                        let done = with(
                            object(&[("event", "request.done"), ("method", "secret.revoke")]),
                            "receipt",
                            object(&[("secret", &own)]),
                        );
                        log.add(who, &own, WitnessKind::SessionEvent, done);
                    } else {
                        log.add(
                            who,
                            &own,
                            WitnessKind::SessionEvent,
                            object(&[("event", "crash.vault_opened")]),
                        );
                    }
                }
                17 => {
                    // A recipient settles a letter of its mailbox, also a second time.
                    let mail: Vec<_> = log.atlas.mail.values().cloned().collect();
                    if mail.is_empty() {
                        continue;
                    }
                    let letter = &mail[dice.roll(mail.len() as u64) as usize];
                    let method = dice.pick(&["mail.ack", "mail.mark_read"]);
                    let commit = settled(method, &letter.message_id);
                    log.add(&letter.recipient, &own, WitnessKind::OpCommit, commit);
                }
                _ => {
                    // Unlisted method fails closed to OperatorOnly for every principal.
                    log.add(
                        who,
                        &own,
                        WitnessKind::OpIntent,
                        object(&[("method", "custom.unlisted")]),
                    );
                    let commit = with(
                        object(&[("method", "custom.unlisted")]),
                        "receipt",
                        object(&[("tag", &own)]),
                    );
                    log.add(who, &own, WitnessKind::OpCommit, commit);
                }
            }
        }
        log
    }

    fn canonical(path: &str) -> String {
        workspace_path(path).unwrap_or_else(|_| path.to_owned())
    }

    /// A copy that holds the whole log.
    pub(crate) fn copy(records: &[WitnessRecord], batch: usize) -> Store {
        let mut store = Store::new(&SCHEMA).unwrap();
        for records in records.chunks(batch) {
            let from = store.cut().unwrap();
            let steps = project(&from, records).unwrap();
            store.apply(&from, &steps, |_, _| {}).unwrap();
        }
        store
    }

    fn json(value: &SqliteValue) -> JsonValue {
        match value {
            SqliteValue::Null => JsonValue::Null,
            SqliteValue::Integer(n) => JsonValue::Int(*n),
            SqliteValue::Text(text) => JsonValue::str_val(text.to_string()),
            other => panic!("no table holds {other:?}"),
        }
    }

    /// The rows that held at the prefix `seq`, under the names that `HostedAtlas` uses.
    fn rows(
        store: &Store,
        seq: u64,
        table: &str,
        key: &str,
        names: &[(&str, &str)],
    ) -> Vec<JsonValue> {
        let columns: Vec<&str> = names.iter().map(|(_, column)| *column).collect();
        let sql = format!(
            "SELECT {} FROM {table} WHERE valid_from_seq <= {seq} \
             AND (valid_to_seq IS NULL OR {seq} < valid_to_seq) ORDER BY {key}",
            columns.join(", ")
        );
        let object = |row: &Row| {
            let fields = names.iter().zip(row).map(|((name, _), value)| {
                let value = match (*name, json(value)) {
                    ("acked", JsonValue::Int(n)) => JsonValue::Bool(n == 1),
                    (_, value) => value,
                };
                ((*name).to_owned(), value)
            });
            JsonValue::Object(fields.collect::<BTreeMap<_, _>>())
        };
        store.query(&sql).unwrap().iter().map(object).collect()
    }

    /// The whole state at the prefix `seq`, as `HostedAtlas` prints it.
    pub(crate) fn state(store: &Store, seq: u64) -> JsonValue {
        let same = |names: &[&'static str]| -> Vec<(&'static str, &'static str)> {
            names.iter().map(|name| (*name, *name)).collect()
        };
        let mut names = same(&["session_id", "principal", "alias", "zone_id", "posture"]);
        names.push(("since", "valid_from_seq"));
        let sessions = rows(store, seq, "sessions", "session_id", &names);
        let sessions = sessions.into_iter().map(|session| {
            let JsonValue::Object(mut session) = session else {
                unreachable!()
            };
            // A session's events are those of its principal, except new sessions and roots.
            let since = session.remove("since").and_then(|n| n.as_i64()).unwrap();
            let principal = session["principal"].as_str().unwrap().replace('\'', "''");
            let sql = format!(
                "SELECT seq FROM events WHERE principal = '{principal}' AND seq > {since} \
                 AND seq <= {seq} AND kind NOT IN ('SessionRegister', 'DepotPublish') ORDER BY seq"
            );
            let mut seqs = vec![JsonValue::Int(since)];
            seqs.extend(store.query(&sql).unwrap().iter().map(|row| json(&row[0])));
            session.insert("event_seqs".into(), JsonValue::Array(seqs));
            JsonValue::Object(session)
        });
        let sessions: Vec<JsonValue> = sessions.collect();
        let mut names = same(&["path", "lease_id", "holder", "fence_token"]);
        names.extend(same(&["expires_at_ms", "conflicts"]));
        let leases = rows(store, seq, "leases", "path", &names);
        let mut names = same(&[
            "message_id",
            "event_seq",
            "sender",
            "recipient",
            "idempotency_key",
        ]);
        names.extend(same(&["subject", "body_digest", "acked", "imported"]));
        names.push(("delivered_count", "deliveries"));
        let mail: Vec<JsonValue> = rows(store, seq, "mail", "message_id", &names)
            .into_iter()
            .map(|row| {
                let JsonValue::Object(mut fields) = row else {
                    unreachable!()
                };
                match fields.remove("imported") {
                    Some(JsonValue::Str(raw)) => {
                        fields.insert("imported".into(), parse_json(&raw).unwrap());
                    }
                    Some(JsonValue::Null) | None => {}
                    other => panic!("unexpected mail.imported value: {other:?}"),
                }
                JsonValue::Object(fields)
            })
            .collect();
        let names = same(&["domain", "root_name", "digest", "generation", "owner"]);
        let roots = rows(store, seq, "depot_roots", "domain, root_name", &names);
        let mut names = same(&["op_id", "principal", "method", "state"]);
        names.extend(same(&["intent_seq", "commit_seq", "receipt"]));
        names.push(("execution_count", "executions"));
        let operations = rows(store, seq, "operations", "op_id", &names);
        JsonValue::obj(vec![
            ("sessions", JsonValue::Array(sessions)),
            ("leases", JsonValue::Array(leases)),
            ("mail", JsonValue::Array(mail)),
            ("depot_roots", JsonValue::Array(roots)),
            ("operations", JsonValue::Array(operations)),
        ])
    }

    /// The same parts of what the plane says without SQL.
    pub(crate) fn oracle(records: &[WitnessRecord]) -> JsonValue {
        let atlas = HostedAtlas::rebuild_from_records(records).unwrap();
        let JsonValue::Object(mut all) = atlas.to_query_json() else {
            unreachable!()
        };
        for name in ["applied_seq", "witness_head_hash", "cut_digest"] {
            assert!(all.remove(name).is_some(), "{name}");
        }
        // The plane does not print a letter's place in its mailbox. An imported letter has none.
        let Some(JsonValue::Array(mail_rows)) = all.get_mut("mail") else {
            unreachable!()
        };
        for (row, mail) in mail_rows.iter_mut().zip(atlas.mail.values()) {
            let ev_seq = mail
                .event_seq
                .map_or(JsonValue::Null, |n| JsonValue::Int(n as i64));
            *row = with(row.clone(), "event_seq", ev_seq);
        }
        // The plane does not print what a request was told.
        let Some(JsonValue::Array(rows)) = all.get_mut("operations") else {
            unreachable!()
        };
        for (row, operation) in rows.iter_mut().zip(atlas.operations.values()) {
            let receipt = operation.receipt.as_ref();
            let receipt = receipt.map_or(JsonValue::Null, |receipt| {
                JsonValue::str_val(receipt.to_canonical_string())
            });
            *row = with(row.clone(), "receipt", receipt);
        }
        JsonValue::Object(all)
    }

    #[test]
    fn a_copy_of_the_whole_log_answers_for_every_prefix_as_the_plane_does() {
        for seed in 1..=3 {
            let log = generated(seed, 240);
            let store = copy(&log.records, 50);
            let mut kinds: Vec<&str> = log.records.iter().map(|r| r.kind.as_str()).collect();
            kinds.sort_unstable();
            kinds.dedup();
            assert_eq!(kinds.len(), 10, "seed {seed} makes only {kinds:?}");
            for n in 0..=log.records.len() {
                let (got, want) = (state(&store, n as u64), oracle(&log.records[..n]));
                assert_eq!(got, want, "seed {seed}, prefix {n}");
            }
        }
    }

    #[test]
    fn the_comparison_notices_one_changed_row() {
        let log = generated(1, 240);
        let want = oracle(&log.records);
        let head = log.records.len() as u64;
        for sql in [
            "UPDATE leases SET conflicts = conflicts + 1 WHERE valid_to_seq IS NULL",
            "UPDATE mail SET acked = 1 - acked WHERE valid_to_seq IS NULL",
            "UPDATE mail SET event_seq = event_seq + 1 WHERE valid_to_seq IS NULL AND event_seq IS NOT NULL",
            "UPDATE sessions SET valid_from_seq = valid_from_seq - 1",
            "UPDATE operations SET valid_to_seq = valid_from_seq",
            "UPDATE operations SET receipt = 'other' WHERE receipt IS NOT NULL",
            "DELETE FROM depot_roots",
        ] {
            let store = copy(&log.records, 240);
            assert_eq!(state(&store, head), want);
            assert!(store.query(sql).unwrap().is_empty());
            assert_ne!(state(&store, head), want, "{sql}");
        }
    }

    #[test]
    fn batching_does_not_matter() {
        let log = generated(7, 120);
        let digests = [1, 7, 120].map(|batch| copy(&log.records, batch).digest().unwrap());
        assert_eq!(digests[0], digests[1]);
        assert_eq!(digests[0], digests[2]);
    }

    #[test]
    fn a_record_that_contradicts_the_log_changes_nothing() {
        let mut log = Log::new();
        let method = |name| object(&[("method", name)]);
        log.add("agent:ada", "op-1", WitnessKind::OpIntent, method("a"));
        let mut store = copy(&log.records, 1);
        let before = store.digest().unwrap();
        let from = store.cut().unwrap();
        let lease = [("path", "docs"), ("lease_id", "lease-1")];
        let ended = with(object(&lease), "event", JsonValue::str_val("lease.expire"));
        let ended = with(ended, "fence_token", JsonValue::Int(1));
        let done = with(method("a"), "event", JsonValue::str_val("request.done"));
        let request = [("op_id", "op-1"), ("principal", "agent:bob")];
        let request = with(object(&request), "method", JsonValue::str_val("a"));
        let request = with(request, "digest", JsonValue::str_val("blake3:0"));
        let part = with(method("b"), "of_request", request);
        for (who, op, kind, payload, want) in [
            // The end of a lease that no one holds.
            (
                "agent:ada",
                "op-2",
                WitnessKind::SessionEvent,
                ended,
                "missed",
            ),
            // The commit of another agent, and of another method.
            (
                "agent:bob",
                "op-1",
                WitnessKind::OpCommit,
                method("a"),
                "engine",
            ),
            (
                "agent:ada",
                "op-1",
                WitnessKind::OpCommit,
                method("b"),
                "engine",
            ),
            // The answer to a request of another agent, and an operation that belongs to it.
            (
                "agent:bob",
                "op-1",
                WitnessKind::SessionEvent,
                done,
                "engine",
            ),
            ("agent:bob", "op-3", WitnessKind::OpIntent, part, "engine"),
        ] {
            let record = log.next(who, op, kind, payload);
            assert!(
                log.atlas.clone().apply(&record).is_err(),
                "the plane takes {record:?}"
            );
            let steps = project(&from, &[record]).unwrap();
            let error = store.apply(&from, &steps, |_, _| {}).unwrap_err();
            assert_eq!(error.kind(), want, "{error}");
            assert_eq!(store.digest().unwrap(), before);
        }
    }

    #[test]
    fn a_gap_a_broken_chain_and_a_missing_field_stop_the_projector() {
        let log = generated(2, 6);
        let start = SCHEMA.start();
        let gap = project(&start, &log.records[1..]).unwrap_err();
        assert!(matches!(gap, ProjectError::OutOfOrder { wanted: 1, .. }));
        let other = Cut {
            seq: 0,
            chain: "blake3:1".to_owned(),
        };
        let chain = project(&other, &log.records).unwrap_err();
        assert!(matches!(chain, ProjectError::Unchained { seq: 1 }));
        let empty = Log::new().next("a", "o", WitnessKind::MailAck, JsonValue::obj(vec![]));
        let field = project(&start, &[empty]).unwrap_err();
        let name = "message_id";
        assert_eq!(field, ProjectError::Field { seq: 1, name });
    }

    #[test]
    fn tampered_record_hash_unknown_schema_ver_and_max_seq_overflow_are_refused() {
        let start = SCHEMA.start();
        let clean = Log::new().next(
            "agent:ada",
            "op-1",
            WitnessKind::SessionEvent,
            object(&[("event", "situation.read")]),
        );

        // Mutating payload without updating record_hash MUST fail in `hosted::project`.
        let mut tampered = clean.clone();
        tampered.payload = object(&[("event", "forged")]);
        assert_eq!(
            project(&start, &[tampered]).unwrap_err(),
            ProjectError::Unchained { seq: 1 }
        );

        // An unknown `schema_ver` on an authority record MUST halt projection even with `optional_hint: true`.
        let mut future_payload = object(&[("method", "lease.acquire")]);
        future_payload = with(future_payload, "schema_ver", JsonValue::Int(2));
        future_payload = with(future_payload, "optional_hint", JsonValue::Bool(true));
        let future_rec =
            Log::new().next("agent:ada", "op-1", WitnessKind::OpIntent, future_payload);
        assert_eq!(
            project(&start, &[future_rec]).unwrap_err(),
            ProjectError::Unknown {
                seq: 1,
                kind: "schema_ver:2".to_owned(),
            }
        );

        // Advancing past i64::MAX MUST fail with SequenceOverflow rather than wrapping.
        let at_max = Cut {
            seq: i64::MAX,
            chain: GENESIS_HASH.to_owned(),
        };
        assert_eq!(
            project(&at_max, &[clean]).unwrap_err(),
            ProjectError::SequenceOverflow { last: i64::MAX }
        );
    }

    fn mail_send_receipt(
        msg_id: &str,
        sender: &str,
        recipient: &str,
        key: &str,
        body_digest: &str,
        replayed: bool,
    ) -> JsonValue {
        let mut receipt = object(&[
            ("message_id", msg_id),
            ("sender", sender),
            ("recipient", recipient),
            ("idempotency_key", key),
            ("body_digest", body_digest),
        ]);
        receipt = with(receipt, "delivered_count", JsonValue::Int(1));
        with(receipt, "replayed", JsonValue::Bool(replayed))
    }

    fn register_session(log: &mut Log, who: &str, sid: &str) {
        let sess = object(&[
            ("session_id", sid),
            ("alias", sid),
            ("zone_id", "zone:0"),
            ("posture", "COOPERATIVE_GATE"),
        ]);
        log.add(
            who,
            &format!("reg-{who}-{sid}"),
            WitnessKind::SessionRegister,
            sess,
        );
    }

    fn add_committed_mail(
        log: &mut Log,
        who: &str,
        sid: Option<&str>,
        op: &str,
        msg_id: &str,
        key: &str,
        body: (&str, &str, &str),
    ) {
        let (recipient, subject, body_digest) = body;
        let digest = mail_content_digest(subject, body_digest);
        let mut intent = object(&[
            ("method", "mail.send"),
            ("idempotency_key", key),
            ("recipient", recipient),
            ("mail_content_digest", &digest),
        ]);
        if let Some(sid) = sid {
            intent = with(intent, "sender_session", JsonValue::str_val(sid));
        }
        log.add(who, op, WitnessKind::OpIntent, intent);
        log.add(
            who,
            op,
            WitnessKind::MailIntent,
            object(&[
                ("message_id", msg_id),
                ("idempotency_key", key),
                ("recipient", recipient),
            ]),
        );
        log.add(
            who,
            op,
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", msg_id),
                ("idempotency_key", key),
                ("recipient", recipient),
                ("subject", subject),
                ("body_digest", body_digest),
            ]),
        );
        let receipt = mail_send_receipt(msg_id, who, recipient, key, body_digest, false);
        log.add(
            who,
            op,
            WitnessKind::OpCommit,
            with(object(&[("method", "mail.send")]), "receipt", receipt),
        );
    }

    fn assert_all_refused_without_change(
        log: &Log,
        store: &mut Store,
        cases: &[(&str, &str, &str, WitnessKind, JsonValue)],
    ) {
        let before = store.digest().unwrap();
        let from = store.cut().unwrap();
        let mut accepted = Vec::new();
        for (label, who, op, kind, payload) in cases {
            let rec = log.next(who, op, *kind, payload.clone());
            assert!(
                log.atlas.clone().apply(&rec).is_err(),
                "plane accepted {label}: {rec:?}"
            );
            let sql_accepted = match project(&from, &[rec]) {
                Ok(steps) => store.apply(&from, &steps, |_, _| {}).is_ok(),
                Err(_) => false,
            };
            if sql_accepted {
                accepted.push(*label);
                // Re-anchor on a fresh copy so subsequent cases still check refusal cleanly.
                *store = copy(&log.records, 4);
            } else {
                assert_eq!(store.digest().unwrap(), before, "digest moved on {label}");
            }
        }
        assert!(
            accepted.is_empty(),
            "SQL projector accepted invalid mail records: {accepted:?}"
        );
    }

    #[test]
    fn mail_sessions_with_same_key_stay_separate() {
        let mut log = Log::new();
        register_session(&mut log, "agent:ada", "s-1");
        register_session(&mut log, "agent:ada", "s-2");

        // Two distinct sessions of the same sender may reuse the same idempotency_key
        // and produce two distinct mail rows without colliding or merging.
        add_committed_mail(
            &mut log,
            "agent:ada",
            Some("s-1"),
            "send-1",
            "msg_1",
            "shared-key",
            ("agent:bob", "hi-1", "blake3:aa"),
        );
        add_committed_mail(
            &mut log,
            "agent:ada",
            Some("s-2"),
            "send-2",
            "msg_2",
            "shared-key",
            ("agent:bob", "hi-2", "blake3:ab"),
        );

        // HST.04 imported mail without an admission is accepted cleanly.
        let imp_id = "imp_mail_0123456789abcdef";
        log.add(
            "agent:ada",
            &format!("op-{imp_id}"),
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", imp_id),
                ("idempotency_key", imp_id),
                ("recipient", "agent:bob"),
                ("subject", "imported"),
                ("body_digest", "blake3:bb"),
            ]),
        );

        let store = copy(&log.records, 4);
        assert_eq!(
            state(&store, log.records.len() as u64),
            oracle(&log.records)
        );
        assert_eq!(
            store
                .query("SELECT COUNT(*) FROM mail WHERE valid_to_seq IS NULL")
                .unwrap(),
            vec![vec![SqliteValue::Integer(3)]]
        );
    }

    #[test]
    fn refuses_mail_delivery_without_intent() {
        let mut log = Log::new();
        register_session(&mut log, "agent:ada", "s-1");
        let mut store = copy(&log.records, 4);

        assert_all_refused_without_change(
            &log,
            &mut store,
            &[
                (
                    "unadmitted_mail_intent",
                    "agent:ada",
                    "orphan-intent",
                    WitnessKind::MailIntent,
                    object(&[
                        ("message_id", "msg_99"),
                        ("idempotency_key", "k99"),
                        ("recipient", "agent:bob"),
                    ]),
                ),
                (
                    "delivery_without_intent",
                    "agent:ada",
                    "orphan-deliver",
                    WitnessKind::MailDeliver,
                    object(&[
                        ("message_id", "msg_99"),
                        ("idempotency_key", "k99"),
                        ("recipient", "agent:bob"),
                        ("subject", "hi"),
                        ("body_digest", "blake3:aa"),
                    ]),
                ),
            ],
        );
    }

    #[test]
    fn refuses_mail_delivery_differing_from_intent() {
        let mut log = Log::new();
        register_session(&mut log, "agent:ada", "s-1");
        let digest = mail_content_digest("expected-subject", "blake3:aa");
        log.add(
            "agent:ada",
            "send-open",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.send"),
                ("idempotency_key", "open-key"),
                ("recipient", "agent:bob"),
                ("sender_session", "s-1"),
                ("mail_content_digest", &digest),
            ]),
        );
        log.add(
            "agent:ada",
            "send-open",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", "msg_1"),
                ("idempotency_key", "open-key"),
                ("recipient", "agent:bob"),
            ]),
        );
        let mut store = copy(&log.records, 4);

        assert_all_refused_without_change(
            &log,
            &mut store,
            &[
                (
                    "delivery_wrong_body_digest",
                    "agent:ada",
                    "send-open",
                    WitnessKind::MailDeliver,
                    object(&[
                        ("message_id", "msg_1"),
                        ("idempotency_key", "open-key"),
                        ("recipient", "agent:bob"),
                        ("subject", "expected-subject"),
                        ("body_digest", "blake3:ff"),
                    ]),
                ),
                (
                    "delivery_wrong_subject",
                    "agent:ada",
                    "send-open",
                    WitnessKind::MailDeliver,
                    object(&[
                        ("message_id", "msg_1"),
                        ("idempotency_key", "open-key"),
                        ("recipient", "agent:bob"),
                        ("subject", "tampered-subject"),
                        ("body_digest", "blake3:aa"),
                    ]),
                ),
                (
                    "delivery_wrong_recipient",
                    "agent:ada",
                    "send-open",
                    WitnessKind::MailDeliver,
                    object(&[
                        ("message_id", "msg_1"),
                        ("idempotency_key", "open-key"),
                        ("recipient", "agent:cy"),
                        ("subject", "expected-subject"),
                        ("body_digest", "blake3:aa"),
                    ]),
                ),
                (
                    "delivery_wrong_key",
                    "agent:ada",
                    "send-open",
                    WitnessKind::MailDeliver,
                    object(&[
                        ("message_id", "msg_1"),
                        ("idempotency_key", "other-key"),
                        ("recipient", "agent:bob"),
                        ("subject", "expected-subject"),
                        ("body_digest", "blake3:aa"),
                    ]),
                ),
                (
                    "delivery_wrong_message_id",
                    "agent:ada",
                    "send-open",
                    WitnessKind::MailDeliver,
                    object(&[
                        ("message_id", "msg_2"),
                        ("idempotency_key", "open-key"),
                        ("recipient", "agent:bob"),
                        ("subject", "expected-subject"),
                        ("body_digest", "blake3:aa"),
                    ]),
                ),
            ],
        );

        // The matching delivery still succeeds cleanly after all refusals.
        let valid = log.next(
            "agent:ada",
            "send-open",
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", "msg_1"),
                ("idempotency_key", "open-key"),
                ("recipient", "agent:bob"),
                ("subject", "expected-subject"),
                ("body_digest", "blake3:aa"),
            ]),
        );
        log.atlas.apply(&valid).unwrap();
        let from = store.cut().unwrap();
        let steps = project(&from, std::slice::from_ref(&valid)).unwrap();
        store.apply(&from, &steps, |_, _| {}).unwrap();
        log.records.push(valid);
        assert_eq!(
            state(&store, log.records.len() as u64),
            oracle(&log.records)
        );
    }

    #[test]
    fn refuses_mail_ack_without_committed_send() {
        let mut log = Log::new();
        register_session(&mut log, "agent:ada", "s-1");
        let digest = mail_content_digest("pending", "blake3:cc");
        log.add(
            "agent:ada",
            "send-uncommitted",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.send"),
                ("idempotency_key", "pending-key"),
                ("recipient", "agent:bob"),
                ("sender_session", "s-1"),
                ("mail_content_digest", &digest),
            ]),
        );
        log.add(
            "agent:ada",
            "send-uncommitted",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", "msg_1"),
                ("idempotency_key", "pending-key"),
                ("recipient", "agent:bob"),
            ]),
        );
        log.add(
            "agent:ada",
            "send-uncommitted",
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", "msg_1"),
                ("idempotency_key", "pending-key"),
                ("recipient", "agent:bob"),
                ("subject", "pending"),
                ("body_digest", "blake3:cc"),
            ]),
        );
        let imp_id = "imp_mail_fedcba9876543210";
        log.add(
            "agent:ada",
            &format!("op-{imp_id}"),
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", imp_id),
                ("idempotency_key", imp_id),
                ("recipient", "agent:bob"),
                ("subject", "imported"),
                ("body_digest", "blake3:dd"),
            ]),
        );
        let mut store = copy(&log.records, 4);

        assert_all_refused_without_change(
            &log,
            &mut store,
            &[
                (
                    "ack_before_commit",
                    "agent:ada",
                    "ack-early",
                    WitnessKind::MailAck,
                    object(&[("message_id", "msg_1")]),
                ),
                (
                    "ack_unknown_message",
                    "agent:ada",
                    "ack-missing",
                    WitnessKind::MailAck,
                    object(&[("message_id", "msg_404")]),
                ),
                (
                    "ack_imported_without_commit",
                    "agent:ada",
                    "ack-import",
                    WitnessKind::MailAck,
                    object(&[("message_id", imp_id)]),
                ),
            ],
        );

        // Once committed, sender acknowledgement succeeds and matches the plane.
        let receipt = mail_send_receipt(
            "msg_1",
            "agent:ada",
            "agent:bob",
            "pending-key",
            "blake3:cc",
            false,
        );
        log.add(
            "agent:ada",
            "send-uncommitted",
            WitnessKind::OpCommit,
            with(object(&[("method", "mail.send")]), "receipt", receipt),
        );
        log.add(
            "agent:ada",
            "ack-after-commit",
            WitnessKind::MailAck,
            object(&[("message_id", "msg_1")]),
        );
        let from = store.cut().unwrap();
        let tail = &log.records[from.seq as usize..];
        let steps = project(&from, tail).unwrap();
        store.apply(&from, &steps, |_, _| {}).unwrap();
        assert_eq!(
            state(&store, log.records.len() as u64),
            oracle(&log.records)
        );
    }

    #[test]
    fn refuses_foreign_mail_ack_and_invalid_mail_admission() {
        let mut log = Log::new();
        register_session(&mut log, "agent:ada", "s-1");
        add_committed_mail(
            &mut log,
            "agent:ada",
            Some("s-1"),
            "send-1",
            "msg_1",
            "k-1",
            ("agent:bob", "hi", "blake3:aa"),
        );
        add_committed_mail(
            &mut log,
            "agent:ada",
            Some("s-1"),
            "send-2",
            "msg_2",
            "k-2",
            ("agent:bob", "hi2", "blake3:ab"),
        );
        let digest = mail_content_digest("hi", "blake3:aa");
        let mut store = copy(&log.records, 4);

        let replay_before_ack =
            mail_send_receipt("msg_1", "agent:ada", "agent:bob", "k-1", "blake3:aa", true);
        assert_all_refused_without_change(
            &log,
            &mut store,
            &[
                // In hosted-plane::atlas, MailAck is owned by the sending principal (`op.principal`).
                // Both the recipient and an unrelated third party must be refused.
                (
                    "ack_by_recipient_not_sender",
                    "agent:bob",
                    "foreign-ack-recipient",
                    WitnessKind::MailAck,
                    object(&[("message_id", "msg_1")]),
                ),
                (
                    "ack_by_unrelated_third_party",
                    "agent:cy",
                    "foreign-ack-third-party",
                    WitnessKind::MailAck,
                    object(&[("message_id", "msg_1")]),
                ),
                (
                    "ack_reusing_other_op_id",
                    "agent:ada",
                    "send-2",
                    WitnessKind::MailAck,
                    object(&[("message_id", "msg_1")]),
                ),
                (
                    "duplicate_session_key_admission",
                    "agent:ada",
                    "dup-send",
                    WitnessKind::OpIntent,
                    object(&[
                        ("method", "mail.send"),
                        ("idempotency_key", "k-1"),
                        ("recipient", "agent:bob"),
                        ("sender_session", "s-1"),
                        ("mail_content_digest", &digest),
                    ]),
                ),
                (
                    "unowned_session_admission",
                    "agent:bob",
                    "stolen-sess",
                    WitnessKind::OpIntent,
                    object(&[
                        ("method", "mail.send"),
                        ("idempotency_key", "k-bob"),
                        ("recipient", "agent:ada"),
                        ("sender_session", "s-1"),
                        ("mail_content_digest", &digest),
                    ]),
                ),
                (
                    "replay_receipt_before_ack",
                    "agent:ada",
                    "early-replay",
                    WitnessKind::SessionEvent,
                    with(
                        object(&[("event", "request.done"), ("method", "mail.send")]),
                        "receipt",
                        replay_before_ack,
                    ),
                ),
            ],
        );
    }

    /// `mail.ack` and `mail.mark_read` belong to the mailbox of the recipient. A log in which
    /// somebody else settles a letter was changed, and both readers stop there.
    #[test]
    fn fos_c0vum_1_only_the_recipient_settles_a_letter() {
        let mut log = Log::new();
        register_session(&mut log, "agent:ada", "s-1");
        add_committed_mail(
            &mut log,
            "agent:ada",
            Some("s-1"),
            "send-1",
            "msg_1",
            "k-1",
            ("agent:bob", "hi", "blake3:aa"),
        );
        let old = "imp_mail_0123456789abcdef";
        log.add(
            "agent:ada",
            &format!("op-{old}"),
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", old),
                ("idempotency_key", old),
                ("recipient", "agent:bob"),
                ("subject", "imported"),
                ("body_digest", "blake3:bb"),
            ]),
        );
        let mut store = copy(&log.records, 4);
        let commit = WitnessKind::OpCommit;
        for method in ["mail.ack", "mail.mark_read"] {
            assert_all_refused_without_change(
                &log,
                &mut store,
                &[
                    (
                        "the sender",
                        "agent:ada",
                        "x-1",
                        commit,
                        settled(method, "msg_1"),
                    ),
                    (
                        "a stranger",
                        "agent:cy",
                        "x-2",
                        commit,
                        settled(method, "msg_1"),
                    ),
                    (
                        "no such letter",
                        "agent:bob",
                        "x-3",
                        commit,
                        settled(method, "msg_9"),
                    ),
                    (
                        "an imported letter",
                        "agent:bob",
                        "x-4",
                        commit,
                        settled(method, old),
                    ),
                    (
                        "no letter named",
                        "agent:bob",
                        "x-5",
                        commit,
                        object(&[("method", method)]),
                    ),
                ],
            );
        }

        for (op, method) in [
            ("read-1", "mail.mark_read"),
            ("ack-1", "mail.ack"),
            ("ack-2", "mail.ack"),
        ] {
            log.add("agent:bob", op, commit, settled(method, "msg_1"));
        }
        let store = copy(&log.records, 4);
        for n in 0..=log.records.len() {
            assert_eq!(
                state(&store, n as u64),
                oracle(&log.records[..n]),
                "prefix {n}"
            );
        }
    }

    #[test]
    fn every_kind_schema_ver_parity() {
        let mut log = Log::new();
        register_session(&mut log, "agent:ada", "s-1");
        add_committed_mail(
            &mut log,
            "agent:ada",
            Some("s-1"),
            "send-1",
            "msg_1",
            "k-1",
            ("agent:bob", "hi", "blake3:aa"),
        );
        // Open admission waiting for MailIntent (`msg_2`).
        let d2 = mail_content_digest("alloc-subj", "blake3:bb");
        log.add(
            "agent:ada",
            "send-alloc",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.send"),
                ("idempotency_key", "k-alloc"),
                ("recipient", "agent:bob"),
                ("sender_session", "s-1"),
                ("mail_content_digest", &d2),
            ]),
        );
        // Open allocated admission waiting for MailDeliver (`msg_3`).
        let d3 = mail_content_digest("deliv-subj", "blake3:cc");
        log.add(
            "agent:ada",
            "send-deliv",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.send"),
                ("idempotency_key", "k-deliv"),
                ("recipient", "agent:bob"),
                ("sender_session", "s-1"),
                ("mail_content_digest", &d3),
            ]),
        );
        log.add(
            "agent:ada",
            "send-deliv",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", "msg_3"),
                ("idempotency_key", "k-deliv"),
                ("recipient", "agent:bob"),
            ]),
        );
        // Existing lease for LeaseConflict.
        let mut lease_base = object(&[("path", "docs"), ("lease_id", "lease-1")]);
        lease_base = with(lease_base, "fence_token", JsonValue::Int(1));
        log.add(
            "agent:ada",
            "lease-base",
            WitnessKind::LeaseAcquire,
            lease_base,
        );

        let base_store = copy(&log.records, 4);
        let base_digest = base_store.digest().unwrap();
        let from = base_store.cut().unwrap();

        let mut depot_payload = object(&[
            ("domain", "oci"),
            ("root_name", "r1"),
            ("digest", "blake3:11"),
        ]);
        depot_payload = with(depot_payload, "generation", JsonValue::Int(1));

        let mut lease_payload = object(&[("path", "src/a.rs"), ("lease_id", "lease-2")]);
        lease_payload = with(lease_payload, "fence_token", JsonValue::Int(2));

        let cases: Vec<(&str, bool, &str, &str, WitnessKind, JsonValue)> = vec![
            (
                "SessionRegister",
                true,
                "agent:bob",
                "sv-sess",
                WitnessKind::SessionRegister,
                object(&[
                    ("session_id", "s-new"),
                    ("alias", "bob"),
                    ("zone_id", "zone:0"),
                    ("posture", "COOPERATIVE_GATE"),
                ]),
            ),
            (
                "DepotPublish",
                true,
                "agent:ada",
                "sv-depot",
                WitnessKind::DepotPublish,
                depot_payload,
            ),
            (
                "LeaseAcquire",
                true,
                "agent:ada",
                "sv-lease-acq",
                WitnessKind::LeaseAcquire,
                lease_payload,
            ),
            (
                "LeaseConflict",
                true,
                "agent:bob",
                "sv-lease-conf",
                WitnessKind::LeaseConflict,
                object(&[("path", "docs")]),
            ),
            (
                "MailIntent",
                true,
                "agent:ada",
                "send-alloc",
                WitnessKind::MailIntent,
                object(&[
                    ("message_id", "msg_2"),
                    ("idempotency_key", "k-alloc"),
                    ("recipient", "agent:bob"),
                ]),
            ),
            (
                "MailDeliver",
                true,
                "agent:ada",
                "send-deliv",
                WitnessKind::MailDeliver,
                object(&[
                    ("message_id", "msg_3"),
                    ("idempotency_key", "k-deliv"),
                    ("recipient", "agent:bob"),
                    ("subject", "deliv-subj"),
                    ("body_digest", "blake3:cc"),
                ]),
            ),
            (
                "MailAck",
                true,
                "agent:ada",
                "sv-ack",
                WitnessKind::MailAck,
                object(&[("message_id", "msg_1")]),
            ),
            (
                "OpIntent",
                true,
                "agent:ada",
                "sv-intent",
                WitnessKind::OpIntent,
                object(&[("method", "lease.acquire")]),
            ),
            (
                "OpCommit",
                true,
                "agent:ada",
                "sv-commit",
                WitnessKind::OpCommit,
                object(&[("method", "lease.acquire")]),
            ),
            (
                "SessionEvent",
                false,
                "agent:ada",
                "sv-event",
                WitnessKind::SessionEvent,
                object(&[("event", "situation.read")]),
            ),
        ];

        let mut mismatches = Vec::new();
        for (name, is_authority, who, op, kind, base_payload) in cases {
            assert_eq!(
                is_authority_kind(kind),
                is_authority,
                "authority list for {name}"
            );
            for (vlabel, ver, should_accept) in [
                ("v1", JsonValue::Int(1), true),
                ("v2", JsonValue::Int(2), !is_authority),
                ("text", JsonValue::str_val("1"), !is_authority),
                ("null", JsonValue::Null, !is_authority),
            ] {
                let mut payload = with(base_payload.clone(), "schema_ver", ver);
                if vlabel == "v2" {
                    payload = with(payload, "optional_hint", JsonValue::Bool(true));
                }
                let rec = log.next(who, op, kind, payload);
                let mut plane_clone = log.atlas.clone();
                let plane_before = plane_clone.clone();
                let plane_ok = plane_clone.apply(&rec).is_ok();
                if !plane_ok {
                    assert_eq!(
                        plane_clone, plane_before,
                        "plane mutated on refused {name}/{vlabel}"
                    );
                }

                let mut sql_store = copy(&log.records, 4);
                let sql_ok = match project(&from, std::slice::from_ref(&rec)) {
                    Ok(steps) => sql_store.apply(&from, &steps, |_, _| {}).is_ok(),
                    Err(_) => false,
                };
                if !sql_ok {
                    assert_eq!(
                        sql_store.digest().unwrap(),
                        base_digest,
                        "sql mutated on refused {name}/{vlabel}"
                    );
                }

                if plane_ok != should_accept || sql_ok != should_accept {
                    mismatches.push(format!(
                        "{name}/{vlabel}: want={should_accept} plane={plane_ok} sql={sql_ok}"
                    ));
                } else if should_accept {
                    let mut all = log.records.clone();
                    all.push(rec);
                    assert_eq!(
                        state(&sql_store, all.len() as u64),
                        oracle(&all),
                        "state diverged on accepted {name}/{vlabel}"
                    );
                }
            }
        }
        assert!(
            mismatches.is_empty(),
            "schema_ver mismatches: {mismatches:?}"
        );
    }

    #[test]
    fn u64_fields_above_i64_max_agree_between_plane_and_sql() {
        let mut log = Log::new();
        let mut base_lease = object(&[("path", "docs"), ("lease_id", "lease-1")]);
        base_lease = with(base_lease, "fence_token", JsonValue::Int(1));
        base_lease = with(base_lease, "expires_at_ms", JsonValue::Int(1000));
        log.add(
            "agent:ada",
            "base-lease",
            WitnessKind::LeaseAcquire,
            base_lease,
        );

        let base_store = copy(&log.records, 4);
        let base_digest = base_store.digest().unwrap();
        let from = base_store.cut().unwrap();
        let over_max = (i64::MAX as u64) + 1;

        let check_values: [(&str, JsonValue, bool); 4] = [
            ("i64_max", JsonValue::Int(i64::MAX), true),
            ("i64_max_plus_1", JsonValue::Wide(over_max), false),
            ("u64_max", JsonValue::Wide(u64::MAX), false),
            ("neg_one", JsonValue::Int(-1), false),
        ];

        let mut mismatches = Vec::new();
        for (vlabel, val, should_accept) in check_values {
            let cases: [(&str, WitnessKind, JsonValue); 4] = [
                (
                    "DepotPublish.generation",
                    WitnessKind::DepotPublish,
                    with(
                        object(&[
                            ("domain", "oci"),
                            ("root_name", "r1"),
                            ("digest", "blake3:11"),
                        ]),
                        "generation",
                        val.clone(),
                    ),
                ),
                (
                    "LeaseAcquire.fence_token",
                    WitnessKind::LeaseAcquire,
                    with(
                        object(&[("path", "src/a.rs"), ("lease_id", "lease-2")]),
                        "fence_token",
                        val.clone(),
                    ),
                ),
                (
                    "LeaseAcquire.expires_at_ms",
                    WitnessKind::LeaseAcquire,
                    with(
                        with(
                            object(&[("path", "src/b.rs"), ("lease_id", "lease-3")]),
                            "fence_token",
                            JsonValue::Int(3),
                        ),
                        "expires_at_ms",
                        val.clone(),
                    ),
                ),
                (
                    "LeaseRenew.expires_at_ms",
                    WitnessKind::SessionEvent,
                    with(
                        with(
                            object(&[
                                ("event", "lease.renew"),
                                ("path", "docs"),
                                ("lease_id", "lease-1"),
                            ]),
                            "fence_token",
                            JsonValue::Int(1),
                        ),
                        "expires_at_ms",
                        val,
                    ),
                ),
            ];
            for (field, kind, payload) in cases {
                let rec = log.next("agent:ada", "lim-op", kind, payload);
                let mut plane_clone = log.atlas.clone();
                let plane_ok = plane_clone.apply(&rec).is_ok();
                let mut sql_store = copy(&log.records, 4);
                let sql_ok = match project(&from, std::slice::from_ref(&rec)) {
                    Ok(steps) => sql_store.apply(&from, &steps, |_, _| {}).is_ok(),
                    Err(_) => false,
                };
                if !sql_ok {
                    assert_eq!(sql_store.digest().unwrap(), base_digest);
                }
                if plane_ok != should_accept || sql_ok != should_accept {
                    mismatches.push(format!(
                        "{field}/{vlabel}: want={should_accept} plane={plane_ok} sql={sql_ok}"
                    ));
                } else if should_accept {
                    let mut all = log.records.clone();
                    all.push(rec);
                    assert_eq!(state(&sql_store, all.len() as u64), oracle(&all));
                }
            }
        }
        assert!(
            mismatches.is_empty(),
            "i64 limit mismatches: {mismatches:?}"
        );
    }

    fn sample_imported_origin(archive_message_id: i64, with_optionals: bool) -> JsonValue {
        let file_digest = format!(
            "blake3:{}",
            blake3::hash(format!("archive-file-{archive_message_id}").as_bytes()).to_hex()
        );
        JsonValue::obj(vec![
            (
                "archive_kind",
                JsonValue::str_val(hosted_plane::migration::MAIL_ARCHIVE_KIND),
            ),
            ("project_slug", JsonValue::str_val("frankenos")),
            ("archive_message_id", JsonValue::Int(archive_message_id)),
            ("created", JsonValue::str_val("2026-12-26T12:00:00Z")),
            (
                "path",
                JsonValue::str_val(format!("messages/2026/12/{archive_message_id}.md")),
            ),
            ("file_digest", JsonValue::str_val(file_digest)),
            ("claimed_sender", JsonValue::str_val("AmberGlen")),
            ("recipient_kind", JsonValue::str_val("to")),
            (
                "thread_id",
                if with_optionals {
                    JsonValue::str_val("fos-u8ad")
                } else {
                    JsonValue::Null
                },
            ),
            (
                "topic",
                if with_optionals {
                    JsonValue::str_val("import")
                } else {
                    JsonValue::Null
                },
            ),
            ("importance", JsonValue::str_val("normal")),
            ("ack_required", JsonValue::Bool(with_optionals)),
        ])
    }

    #[test]
    fn imported_mail_origin_and_null_inbox_number() {
        use hosted_plane::migration::{MAIL_ARCHIVE_KIND, imported_mail_stable_id};

        let mut log = Log::new();
        register_session(&mut log, "agent:ada", "s-1");
        register_session(&mut log, "agent:bob", "s-2");

        // 1. Old import (`imp_mail_` + 16 hex, no `imported`) to agent:bob.
        let old_id = "imp_mail_0123456789abcdef";
        log.add(
            "agent:ada",
            &format!("op-{old_id}"),
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", old_id),
                ("idempotency_key", old_id),
                ("recipient", "agent:bob"),
                ("subject", "legacy import"),
                ("body_digest", "blake3:11"),
            ]),
        );

        // 2. Live letter `msg_1` to agent:bob (later acked), plus live `msg_2` to agent:bob.
        add_committed_mail(
            &mut log,
            "agent:ada",
            Some("s-1"),
            "send-live-1",
            "msg_1",
            "k-live-1",
            ("agent:bob", "live one", "blake3:22"),
        );
        log.add(
            "agent:ada",
            "ack-live-1",
            WitnessKind::MailAck,
            object(&[("message_id", "msg_1")]),
        );

        // Compare old-import + live-letter prefix directly with hosted-plane's view.
        let old_and_live_store = copy(&log.records, 4);
        assert_eq!(
            state(&old_and_live_store, log.records.len() as u64),
            oracle(&log.records)
        );

        // 3. New import (`imp_mail_` + canonical 32 hex WITH true `imported` origin) to agent:bob.
        let new_id = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "frankenos", 42, "agent:bob");
        let new_body_digest = format!("blake3:{}", blake3::hash(b"archive-body-42").to_hex());
        let origin = sample_imported_origin(42, true);
        let new_import_payload = with(
            object(&[
                ("message_id", &new_id),
                ("idempotency_key", &new_id),
                ("recipient", "agent:bob"),
                ("subject", "archive import"),
                ("body_digest", &new_body_digest),
            ]),
            "imported",
            origin.clone(),
        );
        let mut records = log.records.clone();
        let next_record = |records: &[WitnessRecord],
                           who: &str,
                           op: &str,
                           kind: WitnessKind,
                           payload: JsonValue| {
            let seq = records.len() as u64 + 1;
            let prev = records
                .last()
                .map_or(GENESIS_HASH, |r| r.record_hash.as_str());
            let text = payload.to_canonical_string();
            let hashed = format!(
                "FOS-WITNESS-V1\0{seq}\0{prev}\0{op}\0{who}\0{}\0{text}",
                kind.as_str()
            );
            let record_hash = format!("blake3:{}", blake3::hash(hashed.as_bytes()).to_hex());
            let rec = WitnessRecord {
                seq,
                prev_hash: prev.to_owned(),
                op_id: op.to_owned(),
                principal: who.to_owned(),
                kind,
                payload,
                record_hash,
            };
            WitnessRecord::from_json(&rec.to_json()).unwrap()
        };
        records.push(next_record(
            &records,
            ARCHIVE_IMPORTER_PRINCIPAL,
            &format!("op-{new_id}"),
            WitnessKind::MailDeliver,
            new_import_payload,
        ));

        // 4. Second live letter `msg_2` to agent:bob after both imports.
        let d2 = mail_content_digest("live two", "blake3:44");
        records.push(next_record(
            &records,
            "agent:ada",
            "send-live-2",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.send"),
                ("idempotency_key", "k-live-2"),
                ("recipient", "agent:bob"),
                ("sender_session", "s-1"),
                ("mail_content_digest", &d2),
            ]),
        ));
        records.push(next_record(
            &records,
            "agent:ada",
            "send-live-2",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", "msg_2"),
                ("idempotency_key", "k-live-2"),
                ("recipient", "agent:bob"),
            ]),
        ));
        records.push(next_record(
            &records,
            "agent:ada",
            "send-live-2",
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", "msg_2"),
                ("idempotency_key", "k-live-2"),
                ("recipient", "agent:bob"),
                ("subject", "live two"),
                ("body_digest", "blake3:44"),
            ]),
        ));
        records.push(next_record(
            &records,
            "agent:ada",
            "send-live-2",
            WitnessKind::OpCommit,
            with(
                object(&[("method", "mail.send")]),
                "receipt",
                mail_send_receipt(
                    "msg_2",
                    "agent:ada",
                    "agent:bob",
                    "k-live-2",
                    "blake3:44",
                    false,
                ),
            ),
        ));

        // 5. Hidden live letter `msg_3` from agent:bob to agent:bob (tests scoped `event_seq`).
        let d3 = mail_content_digest("hidden bob", "blake3:55");
        records.push(next_record(
            &records,
            "agent:bob",
            "send-bob-1",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.send"),
                ("idempotency_key", "k-bob-1"),
                ("recipient", "agent:bob"),
                ("sender_session", "s-2"),
                ("mail_content_digest", &d3),
            ]),
        ));
        records.push(next_record(
            &records,
            "agent:bob",
            "send-bob-1",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", "msg_3"),
                ("idempotency_key", "k-bob-1"),
                ("recipient", "agent:bob"),
            ]),
        ));
        records.push(next_record(
            &records,
            "agent:bob",
            "send-bob-1",
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", "msg_3"),
                ("idempotency_key", "k-bob-1"),
                ("recipient", "agent:bob"),
                ("subject", "hidden bob"),
                ("body_digest", "blake3:55"),
            ]),
        ));
        records.push(next_record(
            &records,
            "agent:bob",
            "send-bob-1",
            WitnessKind::OpCommit,
            with(
                object(&[("method", "mail.send")]),
                "receipt",
                mail_send_receipt(
                    "msg_3",
                    "agent:bob",
                    "agent:bob",
                    "k-bob-1",
                    "blake3:55",
                    false,
                ),
            ),
        ));

        let mut store = copy(&records, 4);
        assert_eq!(state(&store, records.len() as u64), oracle(&records));
        let rows = store
            .query(
                "SELECT message_id, event_seq, imported, acked \
                 FROM mail WHERE valid_to_seq IS NULL ORDER BY message_id",
            )
            .unwrap();
        let mut expected_rows = vec![
            vec![
                SqliteValue::from(old_id),
                SqliteValue::Null,
                SqliteValue::Null,
                SqliteValue::Integer(0),
            ],
            vec![
                SqliteValue::from(new_id.as_str()),
                SqliteValue::Null,
                SqliteValue::from(origin.to_canonical_string().as_str()),
                SqliteValue::Integer(0),
            ],
            vec![
                SqliteValue::from("msg_1"),
                SqliteValue::Integer(1),
                SqliteValue::Null,
                SqliteValue::Integer(1),
            ],
            vec![
                SqliteValue::from("msg_2"),
                SqliteValue::Integer(2),
                SqliteValue::Null,
                SqliteValue::Integer(0),
            ],
            vec![
                SqliteValue::from("msg_3"),
                SqliteValue::Integer(3),
                SqliteValue::Null,
                SqliteValue::Integer(0),
            ],
        ];
        expected_rows.sort_by_key(|row| match &row[0] {
            SqliteValue::Text(id) => id.to_string(),
            other => panic!("a message id that is no text: {other:?}"),
        });
        assert_eq!(rows, expected_rows);
        // Both version rows of acked `msg_1` keep `event_seq = 1`.
        let msg1_versions = store
            .query("SELECT event_seq, acked FROM mail WHERE message_id = 'msg_1' ORDER BY valid_from_seq")
            .unwrap();
        assert_eq!(
            msg1_versions,
            vec![
                vec![SqliteValue::Integer(1), SqliteValue::Integer(0)],
                vec![SqliteValue::Integer(1), SqliteValue::Integer(1)],
            ]
        );

        // `state()` includes `imported` on the new import and omits it on old import + live rows.
        let view = state(&store, records.len() as u64);
        let mail_rows = view.get("mail").and_then(JsonValue::as_array).unwrap();
        let by_id = |id: &str| {
            mail_rows
                .iter()
                .find(|m| m.get("message_id").and_then(JsonValue::as_str) == Some(id))
                .unwrap()
        };
        assert_eq!(by_id(old_id).get("imported"), None);
        assert_eq!(by_id("msg_1").get("imported"), None);
        assert_eq!(by_id(&new_id).get("imported"), Some(&origin));

        // Scoped copy for `(agent:bob, s-2)` hides both imports and `agent:ada`'s mails,
        // and renumbers `msg_3`'s visible `event_seq` densely to `1` (never leaking `3`).
        let scoped_bob = assemble_scoped(
            &store,
            &Scope {
                principal: "agent:bob".into(),
                session: Some("s-2".into()),
            },
            None,
        )
        .unwrap();
        assert_eq!(
            scoped_bob
                .query(
                    "SELECT message_id, event_seq, imported FROM mail WHERE valid_to_seq IS NULL"
                )
                .unwrap(),
            vec![vec![
                SqliteValue::from("msg_3"),
                SqliteValue::Integer(1),
                SqliteValue::Null,
            ]]
        );

        // Every invalid mix must be refused by both plane and SQL without moving the store digest.
        let before = store.digest().unwrap();
        let from = store.cut().unwrap();
        let id32_b = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "frankenos", 43, "agent:bob");
        let origin_b = sample_imported_origin(43, false);
        let body_b = format!("blake3:{}", blake3::hash(b"archive-body-43").to_hex());
        let id16_b = "imp_mail_fedcba9876543210";
        let mut missing_field_origin = origin_b.clone();
        if let JsonValue::Object(ref mut m) = missing_field_origin {
            m.remove("file_digest");
        }
        let invalid_cases: Vec<(&str, WitnessRecord)> = vec![
            (
                "32hex_wrong_principal",
                next_record(
                    &records,
                    "agent:ada",
                    &format!("op-{id32_b}"),
                    WitnessKind::MailDeliver,
                    with(
                        object(&[
                            ("message_id", &id32_b),
                            ("idempotency_key", &id32_b),
                            ("recipient", "agent:bob"),
                            ("subject", "forged"),
                            ("body_digest", &body_b),
                        ]),
                        "imported",
                        origin_b.clone(),
                    ),
                ),
            ),
            (
                "32hex_without_imported",
                next_record(
                    &records,
                    ARCHIVE_IMPORTER_PRINCIPAL,
                    &format!("op-{id32_b}"),
                    WitnessKind::MailDeliver,
                    object(&[
                        ("message_id", &id32_b),
                        ("idempotency_key", &id32_b),
                        ("recipient", "agent:bob"),
                        ("subject", "bad"),
                        ("body_digest", &body_b),
                    ]),
                ),
            ),
            (
                "16hex_with_imported",
                next_record(
                    &records,
                    ARCHIVE_IMPORTER_PRINCIPAL,
                    &format!("op-{id16_b}"),
                    WitnessKind::MailDeliver,
                    with(
                        object(&[
                            ("message_id", id16_b),
                            ("idempotency_key", id16_b),
                            ("recipient", "agent:bob"),
                            ("subject", "bad"),
                            ("body_digest", &body_b),
                        ]),
                        "imported",
                        origin_b.clone(),
                    ),
                ),
            ),
            (
                "32hex_with_null_imported",
                next_record(
                    &records,
                    ARCHIVE_IMPORTER_PRINCIPAL,
                    &format!("op-{id32_b}"),
                    WitnessKind::MailDeliver,
                    with(
                        object(&[
                            ("message_id", &id32_b),
                            ("idempotency_key", &id32_b),
                            ("recipient", "agent:bob"),
                            ("subject", "bad"),
                            ("body_digest", &body_b),
                        ]),
                        "imported",
                        JsonValue::Null,
                    ),
                ),
            ),
            (
                "32hex_with_incomplete_imported",
                next_record(
                    &records,
                    ARCHIVE_IMPORTER_PRINCIPAL,
                    &format!("op-{id32_b}"),
                    WitnessKind::MailDeliver,
                    with(
                        object(&[
                            ("message_id", &id32_b),
                            ("idempotency_key", &id32_b),
                            ("recipient", "agent:bob"),
                            ("subject", "bad"),
                            ("body_digest", &body_b),
                        ]),
                        "imported",
                        missing_field_origin,
                    ),
                ),
            ),
            (
                "32hex_with_wrong_op_id",
                next_record(
                    &records,
                    ARCHIVE_IMPORTER_PRINCIPAL,
                    "op-wrong",
                    WitnessKind::MailDeliver,
                    with(
                        object(&[
                            ("message_id", &id32_b),
                            ("idempotency_key", &id32_b),
                            ("recipient", "agent:bob"),
                            ("subject", "bad"),
                            ("body_digest", &body_b),
                        ]),
                        "imported",
                        origin_b,
                    ),
                ),
            ),
        ];
        let base_plane = HostedAtlas::rebuild_from_records(&records).unwrap();
        for (label, rec) in invalid_cases {
            assert!(
                base_plane.clone().apply(&rec).is_err(),
                "HostedAtlas accepted invalid import mix: {label}"
            );
            let ok = match project(&from, &[rec]) {
                Ok(steps) => store.apply(&from, &steps, |_, _| {}).is_ok(),
                Err(_) => false,
            };
            assert!(!ok, "SQL projector accepted invalid import mix: {label}");
            assert_eq!(store.digest().unwrap(), before, "digest moved on {label}");
        }

        // A live admitted delivery (`msg_4`) carrying `imported` MUST be refused too.
        let d4 = mail_content_digest("live-with-imported", "blake3:66");
        let mut live_recs = records.clone();
        live_recs.push(next_record(
            &live_recs,
            "agent:ada",
            "send-live-4",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.send"),
                ("idempotency_key", "k-live-4"),
                ("recipient", "agent:bob"),
                ("sender_session", "s-1"),
                ("mail_content_digest", &d4),
            ]),
        ));
        live_recs.push(next_record(
            &live_recs,
            "agent:ada",
            "send-live-4",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", "msg_4"),
                ("idempotency_key", "k-live-4"),
                ("recipient", "agent:bob"),
            ]),
        ));
        let mut live_store = copy(&live_recs, 4);
        let live_before = live_store.digest().unwrap();
        let live_from = live_store.cut().unwrap();
        let live_with_imported = next_record(
            &live_recs,
            "agent:ada",
            "send-live-4",
            WitnessKind::MailDeliver,
            with(
                object(&[
                    ("message_id", "msg_4"),
                    ("idempotency_key", "k-live-4"),
                    ("recipient", "agent:bob"),
                    ("subject", "live-with-imported"),
                    ("body_digest", "blake3:66"),
                ]),
                "imported",
                origin,
            ),
        );
        let live_ok = match project(&live_from, &[live_with_imported]) {
            Ok(steps) => live_store.apply(&live_from, &steps, |_, _| {}).is_ok(),
            Err(_) => false,
        };
        assert!(
            !live_ok,
            "SQL projector accepted live delivery msg_4 carrying imported origin"
        );
        assert_eq!(live_store.digest().unwrap(), live_before);
    }

    #[test]
    fn assemble_scoped_refuses_public_operation_pointing_at_hidden_record() {
        let mut log = Log::new();
        register_session(&mut log, "agent:ann", "s-ann");
        let req = JsonValue::obj(vec![
            ("op_id", JsonValue::str_val("req-public-fork")),
            ("principal", JsonValue::str_val("agent:ann")),
            ("method", JsonValue::str_val("workspace.fork")),
            ("digest", JsonValue::str_val("blake3:0")),
        ]);
        let child = with(object(&[("method", "custom.unlisted")]), "of_request", req);
        log.add("agent:ann", "op-hidden-child", WitnessKind::OpIntent, child);
        // Without a visible record after it, bob's view would end before the hidden one.
        register_session(&mut log, "agent:bob", "s-bob");

        let full = copy(&log.records, 4);
        let err = assemble_scoped(
            &full,
            &Scope {
                principal: "agent:bob".into(),
                session: None,
            },
            None,
        )
        .err()
        .expect("visible public operation referencing hidden record must be refused");
        assert!(
            matches!(err, AssembleError::Store(StoreError::Unusable(ref msg)) if msg.contains("references hidden record")),
            "expected StoreError::Unusable referencing hidden record, got {err:?}"
        );
    }

    #[test]
    fn fos_lvb12_1_mail_reply_receipt_and_digest_refusals_match_plane() {
        let mut log = Log::new();
        register_session(&mut log, "agent:ada", "s-1");
        register_session(&mut log, "agent:bob", "s-2");

        // 1. Send `msg_1` via `mail.send` under key `k-shared`, then ack it.
        add_committed_mail(
            &mut log,
            "agent:ada",
            Some("s-1"),
            "send-1",
            "msg_1",
            "k-shared",
            ("agent:bob", "hello", "blake3:11"),
        );
        log.add(
            "agent:ada",
            "send-1",
            WitnessKind::MailAck,
            object(&[("message_id", "msg_1")]),
        );

        // 2. Reply `msg_2` via `mail.reply` by the SAME `(agent:ada, s-1)` reusing the
        //    exact same idempotency key `k-shared`. Plane keys admissions by
        //    `(method, principal, session, key)`, so SQL must accept this and match every prefix.
        let reply_digest_1 = mail_delivery_content_digest(Some("msg_1"), "Re: hello", "blake3:22");
        log.add(
            "agent:ada",
            "reply-1",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.reply"),
                ("idempotency_key", "k-shared"),
                ("recipient", "agent:bob"),
                ("reply_to", "msg_1"),
                ("sender_session", "s-1"),
                ("mail_content_digest", &reply_digest_1),
            ]),
        );
        log.add(
            "agent:ada",
            "reply-1",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", "msg_2"),
                ("idempotency_key", "k-shared"),
                ("recipient", "agent:bob"),
            ]),
        );
        log.add(
            "agent:ada",
            "reply-1",
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", "msg_2"),
                ("idempotency_key", "k-shared"),
                ("recipient", "agent:bob"),
                ("reply_to", "msg_1"),
                ("subject", "Re: hello"),
                ("body_digest", "blake3:22"),
            ]),
        );
        let reply_receipt_1 = with(
            mail_send_receipt(
                "msg_2",
                "agent:ada",
                "agent:bob",
                "k-shared",
                "blake3:22",
                false,
            ),
            "reply_to",
            JsonValue::str_val("msg_1"),
        );
        log.add(
            "agent:ada",
            "reply-1",
            WitnessKind::OpCommit,
            with(
                object(&[("method", "mail.reply")]),
                "receipt",
                reply_receipt_1,
            ),
        );
        log.add(
            "agent:ada",
            "reply-1",
            WitnessKind::MailAck,
            object(&[("message_id", "msg_2")]),
        );
        let reply_replay_1 = with(
            mail_send_receipt(
                "msg_2",
                "agent:ada",
                "agent:bob",
                "k-shared",
                "blake3:22",
                true,
            ),
            "reply_to",
            JsonValue::str_val("msg_1"),
        );
        log.add(
            "agent:ada",
            "reply-1-replay",
            WitnessKind::SessionEvent,
            with(
                object(&[("event", "request.done"), ("method", "mail.reply")]),
                "receipt",
                reply_replay_1,
            ),
        );

        let full_prefix_store = copy(&log.records, 4);
        for n in 0..=log.records.len() {
            assert_eq!(
                state(&full_prefix_store, n as u64),
                oracle(&log.records[..n]),
                "mail.send + mail.reply parity failed at prefix {n}"
            );
        }

        // 3. Open and allocate a second reply `msg_3` to test delivery digest refusals.
        let reply_digest_2 = mail_delivery_content_digest(Some("msg_1"), "Re: check", "blake3:33");
        log.add(
            "agent:ada",
            "reply-2",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.reply"),
                ("idempotency_key", "k-reply-2"),
                ("recipient", "agent:bob"),
                ("reply_to", "msg_1"),
                ("sender_session", "s-1"),
                ("mail_content_digest", &reply_digest_2),
            ]),
        );
        log.add(
            "agent:ada",
            "reply-2",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", "msg_3"),
                ("idempotency_key", "k-reply-2"),
                ("recipient", "agent:bob"),
            ]),
        );
        let mut store = copy(&log.records, 4);
        assert_all_refused_without_change(
            &log,
            &mut store,
            &[
                (
                    "reply_deliver_without_reply_to",
                    "agent:ada",
                    "reply-2",
                    WitnessKind::MailDeliver,
                    object(&[
                        ("message_id", "msg_3"),
                        ("idempotency_key", "k-reply-2"),
                        ("recipient", "agent:bob"),
                        ("subject", "Re: check"),
                        ("body_digest", "blake3:33"),
                    ]),
                ),
                (
                    "reply_deliver_wrong_reply_to",
                    "agent:ada",
                    "reply-2",
                    WitnessKind::MailDeliver,
                    object(&[
                        ("message_id", "msg_3"),
                        ("idempotency_key", "k-reply-2"),
                        ("recipient", "agent:bob"),
                        ("reply_to", "msg_999"),
                        ("subject", "Re: check"),
                        ("body_digest", "blake3:33"),
                    ]),
                ),
                (
                    "reply_deliver_wrong_subject",
                    "agent:ada",
                    "reply-2",
                    WitnessKind::MailDeliver,
                    object(&[
                        ("message_id", "msg_3"),
                        ("idempotency_key", "k-reply-2"),
                        ("recipient", "agent:bob"),
                        ("reply_to", "msg_1"),
                        ("subject", "tampered"),
                        ("body_digest", "blake3:33"),
                    ]),
                ),
                (
                    "reply_deliver_wrong_body_digest",
                    "agent:ada",
                    "reply-2",
                    WitnessKind::MailDeliver,
                    object(&[
                        ("message_id", "msg_3"),
                        ("idempotency_key", "k-reply-2"),
                        ("recipient", "agent:bob"),
                        ("reply_to", "msg_1"),
                        ("subject", "Re: check"),
                        ("body_digest", "blake3:99"),
                    ]),
                ),
                (
                    "duplicate_reply_session_key",
                    "agent:ada",
                    "reply-2-dup",
                    WitnessKind::OpIntent,
                    object(&[
                        ("method", "mail.reply"),
                        ("idempotency_key", "k-reply-2"),
                        ("recipient", "agent:bob"),
                        ("reply_to", "msg_1"),
                        ("sender_session", "s-1"),
                        ("mail_content_digest", &reply_digest_2),
                    ]),
                ),
            ],
        );

        // 4. Deliver `msg_3` cleanly, then test `OpCommit` receipt refusals for `mail.reply`.
        log.add(
            "agent:ada",
            "reply-2",
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", "msg_3"),
                ("idempotency_key", "k-reply-2"),
                ("recipient", "agent:bob"),
                ("reply_to", "msg_1"),
                ("subject", "Re: check"),
                ("body_digest", "blake3:33"),
            ]),
        );
        let mut store = copy(&log.records, 4);
        let wrong_recipient = mail_send_receipt(
            "msg_3",
            "agent:ada",
            "agent:cy",
            "k-reply-2",
            "blake3:33",
            false,
        );
        let wrong_digest = mail_send_receipt(
            "msg_3",
            "agent:ada",
            "agent:bob",
            "k-reply-2",
            "blake3:ff",
            false,
        );
        let wrong_replayed = mail_send_receipt(
            "msg_3",
            "agent:ada",
            "agent:bob",
            "k-reply-2",
            "blake3:33",
            true,
        );
        let wrong_count = with(
            mail_send_receipt(
                "msg_3",
                "agent:ada",
                "agent:bob",
                "k-reply-2",
                "blake3:33",
                false,
            ),
            "delivered_count",
            JsonValue::Int(2),
        );
        let valid_commit_rcpt = with(
            mail_send_receipt(
                "msg_3",
                "agent:ada",
                "agent:bob",
                "k-reply-2",
                "blake3:33",
                false,
            ),
            "reply_to",
            JsonValue::str_val("msg_1"),
        );
        assert_all_refused_without_change(
            &log,
            &mut store,
            &[
                (
                    "reply_commit_missing_receipt",
                    "agent:ada",
                    "reply-2",
                    WitnessKind::OpCommit,
                    object(&[("method", "mail.reply")]),
                ),
                (
                    "reply_commit_wrong_recipient",
                    "agent:ada",
                    "reply-2",
                    WitnessKind::OpCommit,
                    with(
                        object(&[("method", "mail.reply")]),
                        "receipt",
                        wrong_recipient,
                    ),
                ),
                (
                    "reply_commit_wrong_body_digest",
                    "agent:ada",
                    "reply-2",
                    WitnessKind::OpCommit,
                    with(object(&[("method", "mail.reply")]), "receipt", wrong_digest),
                ),
                (
                    "reply_commit_replayed_true",
                    "agent:ada",
                    "reply-2",
                    WitnessKind::OpCommit,
                    with(
                        object(&[("method", "mail.reply")]),
                        "receipt",
                        wrong_replayed,
                    ),
                ),
                (
                    "reply_commit_wrong_delivered_count",
                    "agent:ada",
                    "reply-2",
                    WitnessKind::OpCommit,
                    with(object(&[("method", "mail.reply")]), "receipt", wrong_count),
                ),
                (
                    "reply_commit_cross_method_as_send",
                    "agent:ada",
                    "reply-2",
                    WitnessKind::OpCommit,
                    with(
                        object(&[("method", "mail.send")]),
                        "receipt",
                        valid_commit_rcpt.clone(),
                    ),
                ),
            ],
        );

        // 5. Commit `msg_3` (before ack), verify `request.done` before ack is refused.
        log.add(
            "agent:ada",
            "reply-2",
            WitnessKind::OpCommit,
            with(
                object(&[("method", "mail.reply")]),
                "receipt",
                valid_commit_rcpt,
            ),
        );
        let mut store = copy(&log.records, 4);
        let valid_replay_rcpt = with(
            mail_send_receipt(
                "msg_3",
                "agent:ada",
                "agent:bob",
                "k-reply-2",
                "blake3:33",
                true,
            ),
            "reply_to",
            JsonValue::str_val("msg_1"),
        );
        assert_all_refused_without_change(
            &log,
            &mut store,
            &[(
                "reply_replay_before_ack",
                "agent:ada",
                "reply-2-early-replay",
                WitnessKind::SessionEvent,
                with(
                    object(&[("event", "request.done"), ("method", "mail.reply")]),
                    "receipt",
                    valid_replay_rcpt.clone(),
                ),
            )],
        );

        // 6. Ack `msg_3`, then verify malformed and cross-method `request.done` replays fail.
        log.add(
            "agent:ada",
            "reply-2",
            WitnessKind::MailAck,
            object(&[("message_id", "msg_3")]),
        );
        let mut store = copy(&log.records, 4);
        let replay_wrong_digest = mail_send_receipt(
            "msg_3",
            "agent:ada",
            "agent:bob",
            "k-reply-2",
            "blake3:00",
            true,
        );
        let replay_wrong_flag = mail_send_receipt(
            "msg_3",
            "agent:ada",
            "agent:bob",
            "k-reply-2",
            "blake3:33",
            false,
        );
        let replay_wrong_recipient = mail_send_receipt(
            "msg_3",
            "agent:ada",
            "agent:cy",
            "k-reply-2",
            "blake3:33",
            true,
        );
        let send_msg1_replay = mail_send_receipt(
            "msg_1",
            "agent:ada",
            "agent:bob",
            "k-shared",
            "blake3:11",
            true,
        );
        assert_all_refused_without_change(
            &log,
            &mut store,
            &[
                (
                    "reply_replay_wrong_body_digest",
                    "agent:ada",
                    "reply-2-bad-1",
                    WitnessKind::SessionEvent,
                    with(
                        object(&[("event", "request.done"), ("method", "mail.reply")]),
                        "receipt",
                        replay_wrong_digest,
                    ),
                ),
                (
                    "reply_replay_replayed_false",
                    "agent:ada",
                    "reply-2-bad-2",
                    WitnessKind::SessionEvent,
                    with(
                        object(&[("event", "request.done"), ("method", "mail.reply")]),
                        "receipt",
                        replay_wrong_flag,
                    ),
                ),
                (
                    "reply_replay_wrong_recipient",
                    "agent:ada",
                    "reply-2-bad-3",
                    WitnessKind::SessionEvent,
                    with(
                        object(&[("event", "request.done"), ("method", "mail.reply")]),
                        "receipt",
                        replay_wrong_recipient,
                    ),
                ),
                (
                    "reply_replay_reusing_original_op_id",
                    "agent:ada",
                    "reply-2",
                    WitnessKind::SessionEvent,
                    with(
                        object(&[("event", "request.done"), ("method", "mail.reply")]),
                        "receipt",
                        valid_replay_rcpt.clone(),
                    ),
                ),
                (
                    "reply_replay_cross_method_as_send",
                    "agent:ada",
                    "reply-2-cross-send",
                    WitnessKind::SessionEvent,
                    with(
                        object(&[("event", "request.done"), ("method", "mail.send")]),
                        "receipt",
                        valid_replay_rcpt.clone(),
                    ),
                ),
                (
                    "send_replay_cross_method_as_reply",
                    "agent:ada",
                    "send-1-cross-reply",
                    WitnessKind::SessionEvent,
                    with(
                        object(&[("event", "request.done"), ("method", "mail.reply")]),
                        "receipt",
                        send_msg1_replay,
                    ),
                ),
            ],
        );

        // 7. Valid `mail.reply` replay succeeds and matches the plane.
        log.add(
            "agent:ada",
            "reply-2-replay",
            WitnessKind::SessionEvent,
            with(
                object(&[("event", "request.done"), ("method", "mail.reply")]),
                "receipt",
                valid_replay_rcpt,
            ),
        );
        let final_store = copy(&log.records, 4);
        assert_eq!(
            state(&final_store, log.records.len() as u64),
            oracle(&log.records)
        );
    }

    #[test]
    fn v1_file_opened_as_v2_is_refused_before_reading() {
        use crate::simdisk::SimDisk;

        const V1_HOSTED_SQL: &str = "CREATE TABLE witness_meta (\
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),\
            applied_seq INTEGER NOT NULL,\
            chain_hash TEXT NOT NULL,\
            schema_version INTEGER NOT NULL\
        );\
        CREATE TABLE mail_admissions (\
            op_id TEXT PRIMARY KEY,\
            principal TEXT NOT NULL,\
            has_session INTEGER NOT NULL CHECK (has_session IN (0, 1)),\
            sender_session TEXT NOT NULL,\
            idempotency_key TEXT NOT NULL,\
            recipient TEXT NOT NULL,\
            content_digest TEXT,\
            message_id TEXT,\
            UNIQUE (principal, has_session, sender_session, idempotency_key)\
        );";
        static V1_HOSTED_SCHEMA: Schema = Schema {
            sql: V1_HOSTED_SQL,
            version: 1,
            tables: &[("witness_meta", "singleton"), ("mail_admissions", "op_id")],
            genesis: GENESIS_HASH,
        };

        assert_eq!(SCHEMA.version, 2);
        assert_eq!(SCOPED_SCHEMA.version, 2);

        // Write a real version-1 file on `SimDisk` with a v1 `mail_admissions` row (no `method`).
        let disk = SimDisk::default();
        {
            let v1_store = Store::open_on(&V1_HOSTED_SCHEMA, disk.clone(), "hosted-v1.db").unwrap();
            assert_eq!(v1_store.cut().unwrap().seq, 0);
            assert!(
                v1_store
                    .query(
                        "INSERT INTO mail_admissions \
                         (op_id, principal, has_session, sender_session, idempotency_key, recipient, content_digest, message_id) \
                         VALUES ('op-v1', 'agent:ada', 1, 's-1', 'k-1', 'agent:bob', NULL, 'msg_1')",
                    )
                    .unwrap()
                    .is_empty()
            );
            v1_store.checkpoint().unwrap();
        }

        // Opening that v1 file under current `SCHEMA` (version 2) MUST refuse immediately inside
        // `Store::open_on` with "has to be rebuilt" before returning a handle or reading any table.
        let err = Store::open_on(&SCHEMA, disk, "hosted-v1.db")
            .err()
            .expect("v1 file must be refused when opened under v2 SCHEMA");
        assert!(
            matches!(err, StoreError::Unusable(_)),
            "expected StoreError::Unusable for v1 file, got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("has to be rebuilt"),
            "refusal message must say \"has to be rebuilt\", got: {msg}"
        );

        // Scoped copies likewise refuse version 1 with "has to be rebuilt".
        let scoped = Store::new_scoped(&SCOPED_SCHEMA).unwrap();
        assert!(
            scoped
                .query("UPDATE witness_meta SET schema_version = 1")
                .unwrap()
                .is_empty()
        );
        let serr = scoped
            .scoped_position()
            .expect_err("scoped copy with schema_version 1 must be refused");
        assert!(matches!(serr, StoreError::Unusable(_)), "{serr:?}");
        assert!(
            serr.to_string().contains("has to be rebuilt"),
            "scoped refusal must say \"has to be rebuilt\", got: {serr}"
        );
    }

    #[test]
    fn scoped_request_done_of_other_session_under_same_op_id_never_leaks() {
        use hosted_plane::session::Caller;

        // Hand-crafted log: today's server cannot write two `request.done` records under one
        // `op_id` (one id belongs to one request, `docs/spec/hosted-plane.md:57`). Even on a
        // hand-crafted log, `atlasd` must decide visibility from each `request.done` record's own
        // `receipt.message_id`, matching `HostedAtlas`, and never leak another session's receipt.
        let mut log = Log::new();
        register_session(&mut log, "agent:ada", "s-1");
        register_session(&mut log, "agent:ada", "s-2");
        add_committed_mail(
            &mut log,
            "agent:ada",
            Some("s-1"),
            "send-s1",
            "msg_1",
            "k-s1-secret",
            ("agent:bob", "subj-s1", "blake3:11"),
        );
        log.add(
            "agent:ada",
            "send-s1",
            WitnessKind::MailAck,
            object(&[("message_id", "msg_1")]),
        );
        add_committed_mail(
            &mut log,
            "agent:ada",
            Some("s-2"),
            "send-s2",
            "msg_2",
            "k-s2-secret",
            ("agent:cy", "subj-s2", "blake3:22"),
        );
        log.add(
            "agent:ada",
            "send-s2",
            WitnessKind::MailAck,
            object(&[("message_id", "msg_2")]),
        );

        let r1 = mail_send_receipt(
            "msg_1",
            "agent:ada",
            "agent:bob",
            "k-s1-secret",
            "blake3:11",
            true,
        );
        let r2 = mail_send_receipt(
            "msg_2",
            "agent:ada",
            "agent:cy",
            "k-s2-secret",
            "blake3:22",
            true,
        );
        // Two `request.done` records sharing one `op_id`: seq 13 for `s-1` (`msg_1`),
        // seq 14 for `s-2` (`msg_2`).
        log.add(
            "agent:ada",
            "op-shared-replay",
            WitnessKind::SessionEvent,
            with(
                object(&[("event", "request.done"), ("method", "mail.send")]),
                "receipt",
                r1,
            ),
        );
        log.add(
            "agent:ada",
            "op-shared-replay",
            WitnessKind::SessionEvent,
            with(
                object(&[("event", "request.done"), ("method", "mail.send")]),
                "receipt",
                r2,
            ),
        );

        let full = copy(&log.records, 4);
        let plane = HostedAtlas::rebuild_from_records(&log.records).unwrap();
        let mut caller_s1 = Caller::local("agent:ada");
        caller_s1.operator = false;
        caller_s1.session = Some("s-1".to_owned());
        let plane_s1 = plane.query_for(&caller_s1);
        let scope_s1 = Scope {
            principal: "agent:ada".to_owned(),
            session: Some("s-1".to_owned()),
        };
        let scope_s2 = Scope {
            principal: "agent:ada".to_owned(),
            session: Some("s-2".to_owned()),
        };

        // `s-1` sees its own `request.done` (seq 13, `msg_1`) and NEVER sees `s-2`'s (seq 14, `msg_2`).
        let scoped_s1 = assemble_scoped(&full, &scope_s1, None).unwrap();
        assert_eq!(
            scoped_s1.scoped_position().unwrap(),
            plane_s1
                .get("applied_seq")
                .and_then(JsonValue::as_i64)
                .unwrap(),
            "s-1 visible count must match HostedAtlas (exclude s-2's request.done)"
        );
        let done_events_s1 = scoped_s1
            .query("SELECT op_id, payload FROM events WHERE event = 'request.done' ORDER BY seq")
            .unwrap();
        assert_eq!(
            done_events_s1.len(),
            1,
            "s-1 must see only its own request.done event, got {done_events_s1:?}"
        );
        let s1_payload = format!("{done_events_s1:?}");
        assert!(s1_payload.contains("msg_1") && s1_payload.contains("k-s1-secret"));
        assert!(
            !s1_payload.contains("msg_2") && !s1_payload.contains("k-s2-secret"),
            "s-1 events leaked s-2's request.done receipt: {s1_payload}"
        );
        let ops_s1 = scoped_s1
            .query("SELECT op_id, receipt FROM operations WHERE op_id = 'op-shared-replay'")
            .unwrap();
        let ops_s1_text = format!("{ops_s1:?}");
        assert!(
            !ops_s1_text.contains("msg_2") && !ops_s1_text.contains("k-s2-secret"),
            "s-1 operations leaked s-2's receipt: {ops_s1_text}"
        );

        // `s-2` cannot see seq 13 (`msg_1`), and because its `op-shared-replay` operation row's
        // `intent_seq` points to hidden seq 13, assembly fails closed rather than leaking `msg_1`.
        let err_s2 = assemble_scoped(&full, &scope_s2, None)
            .err()
            .expect("s-2 must fail closed when op-shared-replay references hidden seq 13");
        assert!(
            matches!(err_s2, AssembleError::Store(StoreError::Unusable(ref msg)) if msg.contains("references hidden record")),
            "expected fail-closed hidden-record error for s-2, got {err_s2:?}"
        );

        // Once a later visible record appears after seq 14, `s-1`'s `op-shared-replay` row has
        // `valid_to_seq = 14` (hidden), so `s-1` likewise fails closed rather than leaking seq 14.
        register_session(&mut log, "agent:bob", "s-3");
        let full_after = copy(&log.records, 4);
        let err_s1_after = assemble_scoped(&full_after, &scope_s1, None)
            .err()
            .expect("s-1 must fail closed when valid_to_seq points to hidden seq 14");
        assert!(
            matches!(err_s1_after, AssembleError::Store(StoreError::Unusable(ref msg)) if msg.contains("references hidden record")),
            "expected fail-closed hidden-record error for s-1 after seq 15, got {err_s1_after:?}"
        );

        // Same cross-session `request.done` check for `mail.reply` under one shared `op_id`.
        let mut rlog = Log::new();
        register_session(&mut rlog, "agent:ada", "s-1");
        register_session(&mut rlog, "agent:ada", "s-2");
        let rd1 = mail_delivery_content_digest(Some("msg_0"), "Re: s1", "blake3:a1");
        rlog.add(
            "agent:ada",
            "reply-s1",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.reply"),
                ("idempotency_key", "rk-s1"),
                ("recipient", "agent:bob"),
                ("reply_to", "msg_0"),
                ("sender_session", "s-1"),
                ("mail_content_digest", &rd1),
            ]),
        );
        rlog.add(
            "agent:ada",
            "reply-s1",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", "msg_1"),
                ("idempotency_key", "rk-s1"),
                ("recipient", "agent:bob"),
            ]),
        );
        rlog.add(
            "agent:ada",
            "reply-s1",
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", "msg_1"),
                ("idempotency_key", "rk-s1"),
                ("recipient", "agent:bob"),
                ("reply_to", "msg_0"),
                ("subject", "Re: s1"),
                ("body_digest", "blake3:a1"),
            ]),
        );
        rlog.add(
            "agent:ada",
            "reply-s1",
            WitnessKind::OpCommit,
            with(
                object(&[("method", "mail.reply")]),
                "receipt",
                with(
                    mail_send_receipt(
                        "msg_1",
                        "agent:ada",
                        "agent:bob",
                        "rk-s1",
                        "blake3:a1",
                        false,
                    ),
                    "reply_to",
                    JsonValue::str_val("msg_0"),
                ),
            ),
        );
        rlog.add(
            "agent:ada",
            "reply-s1",
            WitnessKind::MailAck,
            object(&[("message_id", "msg_1")]),
        );
        let rd2 = mail_delivery_content_digest(Some("msg_0"), "Re: s2", "blake3:a2");
        rlog.add(
            "agent:ada",
            "reply-s2",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.reply"),
                ("idempotency_key", "rk-s2"),
                ("recipient", "agent:cy"),
                ("reply_to", "msg_0"),
                ("sender_session", "s-2"),
                ("mail_content_digest", &rd2),
            ]),
        );
        rlog.add(
            "agent:ada",
            "reply-s2",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", "msg_2"),
                ("idempotency_key", "rk-s2"),
                ("recipient", "agent:cy"),
            ]),
        );
        rlog.add(
            "agent:ada",
            "reply-s2",
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", "msg_2"),
                ("idempotency_key", "rk-s2"),
                ("recipient", "agent:cy"),
                ("reply_to", "msg_0"),
                ("subject", "Re: s2"),
                ("body_digest", "blake3:a2"),
            ]),
        );
        rlog.add(
            "agent:ada",
            "reply-s2",
            WitnessKind::OpCommit,
            with(
                object(&[("method", "mail.reply")]),
                "receipt",
                with(
                    mail_send_receipt(
                        "msg_2",
                        "agent:ada",
                        "agent:cy",
                        "rk-s2",
                        "blake3:a2",
                        false,
                    ),
                    "reply_to",
                    JsonValue::str_val("msg_0"),
                ),
            ),
        );
        rlog.add(
            "agent:ada",
            "reply-s2",
            WitnessKind::MailAck,
            object(&[("message_id", "msg_2")]),
        );
        rlog.add(
            "agent:ada",
            "op-shared-reply-replay",
            WitnessKind::SessionEvent,
            with(
                object(&[("event", "request.done"), ("method", "mail.reply")]),
                "receipt",
                with(
                    mail_send_receipt(
                        "msg_1",
                        "agent:ada",
                        "agent:bob",
                        "rk-s1",
                        "blake3:a1",
                        true,
                    ),
                    "reply_to",
                    JsonValue::str_val("msg_0"),
                ),
            ),
        );
        rlog.add(
            "agent:ada",
            "op-shared-reply-replay",
            WitnessKind::SessionEvent,
            with(
                object(&[("event", "request.done"), ("method", "mail.reply")]),
                "receipt",
                with(
                    mail_send_receipt("msg_2", "agent:ada", "agent:cy", "rk-s2", "blake3:a2", true),
                    "reply_to",
                    JsonValue::str_val("msg_0"),
                ),
            ),
        );
        let rfull = copy(&rlog.records, 4);
        let rscoped_s1 = assemble_scoped(&rfull, &scope_s1, None).unwrap();
        let rdone_s1 = rscoped_s1
            .query("SELECT op_id, payload FROM events WHERE event = 'request.done' ORDER BY seq")
            .unwrap();
        assert_eq!(rdone_s1.len(), 1, "mail.reply s-1 leaked s-2: {rdone_s1:?}");
        assert!(!format!("{rdone_s1:?}").contains("msg_2"));
    }

    #[test]
    fn imported_mail_and_transcript_validation_table_matches_plane() {
        use hosted_plane::migration::{MAIL_ARCHIVE_KIND, imported_mail_stable_id};

        let b3 = |tag: &str| format!("blake3:{}", blake3::hash(tag.as_bytes()).to_hex());
        let valid_file_digest = b3("table-file-77");
        let valid_body_digest = b3("table-body-77");
        let base_origin = || {
            JsonValue::obj(vec![
                ("archive_kind", JsonValue::str_val(MAIL_ARCHIVE_KIND)),
                ("project_slug", JsonValue::str_val("frankenos")),
                ("archive_message_id", JsonValue::Int(77)),
                ("created", JsonValue::str_val("2026-12-26T12:00:00Z")),
                ("path", JsonValue::str_val("messages/2026/12/77.md")),
                (
                    "file_digest",
                    JsonValue::str_val(valid_file_digest.as_str()),
                ),
                ("claimed_sender", JsonValue::str_val("agent:ada")),
                ("recipient_kind", JsonValue::str_val("to")),
                ("thread_id", JsonValue::str_val("fos-lvb12.1")),
                ("topic", JsonValue::str_val("atlas")),
                ("importance", JsonValue::str_val("normal")),
                ("ack_required", JsonValue::Bool(false)),
            ])
        };

        struct MailSpec<'a> {
            archive_kind: &'a str,
            project_slug: &'a str,
            recipient: &'a str,
            subject: &'a str,
            body_digest: &'a str,
            override_id: Option<&'a str>,
        }
        let default_spec = || MailSpec {
            archive_kind: MAIL_ARCHIVE_KIND,
            project_slug: "frankenos",
            recipient: "agent:bob",
            subject: "subj",
            body_digest: valid_body_digest.as_str(),
            override_id: None,
        };
        let build_mail = |spec: MailSpec<'_>,
                          origin_edit: &dyn Fn(&mut BTreeMap<String, JsonValue>),
                          outer_edit: &dyn Fn(&mut BTreeMap<String, JsonValue>)|
         -> WitnessRecord {
            let mut origin = base_origin();
            if let JsonValue::Object(ref mut m) = origin {
                m.insert("archive_kind".into(), JsonValue::str_val(spec.archive_kind));
                m.insert("project_slug".into(), JsonValue::str_val(spec.project_slug));
                origin_edit(m);
            }
            let msg_id = match spec.override_id {
                Some(id) => id.to_owned(),
                None => imported_mail_stable_id(
                    spec.archive_kind,
                    spec.project_slug,
                    77,
                    spec.recipient,
                ),
            };
            let mut payload = with(
                object(&[
                    ("message_id", &msg_id),
                    ("idempotency_key", &msg_id),
                    ("recipient", spec.recipient),
                    ("subject", spec.subject),
                    ("body_digest", spec.body_digest),
                ]),
                "imported",
                origin,
            );
            if let JsonValue::Object(ref mut m) = payload {
                outer_edit(m);
            }
            Log::new().next(
                ARCHIVE_IMPORTER_PRINCIPAL,
                &format!("op-{msg_id}"),
                WitnessKind::MailDeliver,
                payload,
            )
        };

        let build_transcript = |first_time: &str, last_time: &str| -> WitnessRecord {
            let fd = b3("table-tr-file");
            let rec_id = imported_transcript_record_id("claude-code", "sess-1", 128, &fd);
            let payload = JsonValue::obj(vec![
                ("event", JsonValue::str_val("transcript.import")),
                ("record_id", JsonValue::str_val(rec_id.as_str())),
                ("program", JsonValue::str_val("claude-code")),
                ("session_id", JsonValue::str_val("sess-1")),
                ("first_time", JsonValue::str_val(first_time)),
                ("last_time", JsonValue::str_val(last_time)),
                (
                    "line_counts",
                    JsonValue::obj(vec![("user", JsonValue::Int(1))]),
                ),
                ("bytes", JsonValue::Int(128)),
                ("file_digest", JsonValue::str_val(fd.as_str())),
                ("posture", JsonValue::str_val("OBSERVE_ONLY")),
                ("previous", JsonValue::Null),
            ]);
            Log::new().next(
                ARCHIVE_IMPORTER_PRINCIPAL,
                &format!("op-{rec_id}"),
                WitnessKind::SessionEvent,
                payload,
            )
        };

        let noop = |_: &mut BTreeMap<String, JsonValue>| {};
        let canonical_id = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "frankenos", 77, "agent:bob");
        let upper_id = format!(
            "imp_mail_{}",
            canonical_id
                .strip_prefix("imp_mail_")
                .unwrap()
                .to_ascii_uppercase()
        );
        assert_ne!(upper_id, canonical_id);
        let upper_file_digest = format!("blake3:{}", "A".repeat(64));
        let upper_body_digest = format!("blake3:{}", "B".repeat(64));

        // One row per previously missing check (plus valid baselines): both plane and atlasd must
        // produce the exact same verdict on every row.
        let cases: Vec<(&str, bool, WitnessRecord)> = vec![
            (
                "valid_imported_mail",
                true,
                build_mail(
                    MailSpec {
                        subject: "valid subject",
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "wrong_archive_kind",
                false,
                build_mail(
                    MailSpec {
                        archive_kind: "agent-mail",
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "empty_archive_kind",
                false,
                build_mail(
                    MailSpec {
                        archive_kind: "",
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "empty_project_slug",
                false,
                build_mail(
                    MailSpec {
                        project_slug: "",
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "dot_project_slug",
                false,
                build_mail(
                    MailSpec {
                        project_slug: ".",
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "dotdot_project_slug",
                false,
                build_mail(
                    MailSpec {
                        project_slug: "..",
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "slash_project_slug",
                false,
                build_mail(
                    MailSpec {
                        project_slug: "a/b",
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "backslash_project_slug",
                false,
                build_mail(
                    MailSpec {
                        project_slug: "a\\b",
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "non_padded_created_timestamp",
                false,
                build_mail(
                    default_spec(),
                    &|m| {
                        m.insert("created".into(), JsonValue::str_val("2026-1-2T3:4:5Z"));
                    },
                    &noop,
                ),
            ),
            (
                "signed_year_created_timestamp",
                false,
                build_mail(
                    default_spec(),
                    &|m| {
                        m.insert(
                            "created".into(),
                            JsonValue::str_val("+2026-01-02T03:04:05Z"),
                        );
                    },
                    &noop,
                ),
            ),
            (
                "empty_path",
                false,
                build_mail(
                    default_spec(),
                    &|m| {
                        m.insert("path".into(), JsonValue::str_val(""));
                    },
                    &noop,
                ),
            ),
            (
                "nul_in_path",
                false,
                build_mail(
                    default_spec(),
                    &|m| {
                        m.insert("path".into(), JsonValue::str_val("messages/\0a.md"));
                    },
                    &noop,
                ),
            ),
            (
                "short_file_digest",
                false,
                build_mail(
                    default_spec(),
                    &|m| {
                        m.insert("file_digest".into(), JsonValue::str_val("blake3:deadbeef"));
                    },
                    &noop,
                ),
            ),
            (
                "uppercase_file_digest",
                false,
                build_mail(
                    default_spec(),
                    &|m| {
                        m.insert(
                            "file_digest".into(),
                            JsonValue::str_val(upper_file_digest.as_str()),
                        );
                    },
                    &noop,
                ),
            ),
            (
                "empty_claimed_sender",
                false,
                build_mail(
                    default_spec(),
                    &|m| {
                        m.insert("claimed_sender".into(), JsonValue::str_val(""));
                    },
                    &noop,
                ),
            ),
            (
                "nul_in_claimed_sender",
                false,
                build_mail(
                    default_spec(),
                    &|m| {
                        m.insert("claimed_sender".into(), JsonValue::str_val("a\0b"));
                    },
                    &noop,
                ),
            ),
            (
                "invalid_recipient_kind",
                false,
                build_mail(
                    default_spec(),
                    &|m| {
                        m.insert("recipient_kind".into(), JsonValue::str_val("forward"));
                    },
                    &noop,
                ),
            ),
            (
                "nul_in_thread_id",
                false,
                build_mail(
                    default_spec(),
                    &|m| {
                        m.insert("thread_id".into(), JsonValue::str_val("th\0id"));
                    },
                    &noop,
                ),
            ),
            (
                "nul_in_topic",
                false,
                build_mail(
                    default_spec(),
                    &|m| {
                        m.insert("topic".into(), JsonValue::str_val("top\0ic"));
                    },
                    &noop,
                ),
            ),
            (
                "empty_importance",
                false,
                build_mail(
                    default_spec(),
                    &|m| {
                        m.insert("importance".into(), JsonValue::str_val(""));
                    },
                    &noop,
                ),
            ),
            (
                "extra_outer_payload_field",
                false,
                build_mail(default_spec(), &noop, &|m| {
                    m.insert("body".into(), JsonValue::str_val("smuggled"));
                }),
            ),
            (
                "nul_in_recipient",
                false,
                build_mail(
                    MailSpec {
                        recipient: "agent:b\0ob",
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "nul_in_subject",
                false,
                build_mail(
                    MailSpec {
                        subject: "sub\0ject",
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "short_body_digest",
                false,
                build_mail(
                    MailSpec {
                        body_digest: "blake3:33",
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "uppercase_body_digest",
                false,
                build_mail(
                    MailSpec {
                        body_digest: upper_body_digest.as_str(),
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "non_canonical_stable_message_id",
                false,
                build_mail(
                    MailSpec {
                        override_id: Some("imp_mail_0123456789abcdef0123456789abcdef"),
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "uppercase_stable_message_id",
                false,
                build_mail(
                    MailSpec {
                        override_id: Some(upper_id.as_str()),
                        ..default_spec()
                    },
                    &noop,
                    &noop,
                ),
            ),
            (
                "valid_transcript_import",
                true,
                build_transcript("2026-12-26T10:00:00Z", "2026-12-26T10:05:00Z"),
            ),
            (
                "transcript_non_padded_first_time",
                false,
                build_transcript("2026-1-2T3:4:5Z", "2026-12-26T10:05:00Z"),
            ),
            (
                "transcript_signed_year_last_time",
                false,
                build_transcript("2026-12-26T10:00:00Z", "+2026-12-26T10:05:00Z"),
            ),
        ];

        let empty_digest = Store::new(&SCHEMA).unwrap().digest().unwrap();
        let start = SCHEMA.start();
        let mut mismatches = Vec::new();
        for (label, want_ok, rec) in cases {
            let plane_ok = HostedAtlas::rebuild_from_records(std::slice::from_ref(&rec)).is_ok();
            let mut store = Store::new(&SCHEMA).unwrap();
            let sql_ok = match project(&start, std::slice::from_ref(&rec)) {
                Ok(steps) => store.apply(&start, &steps, |_, _| {}).is_ok(),
                Err(_) => false,
            };
            if !sql_ok {
                assert_eq!(
                    store.digest().unwrap(),
                    empty_digest,
                    "store digest moved on refused case `{label}`"
                );
            }
            if plane_ok != want_ok || sql_ok != want_ok || plane_ok != sql_ok {
                mismatches.push(format!(
                    "{label}: want={want_ok} plane={plane_ok} sql={sql_ok}"
                ));
            }
        }
        assert!(
            mismatches.is_empty(),
            "imported validation table mismatches between HostedAtlas and atlasd: {mismatches:?}"
        );
    }

    #[test]
    fn schema_tables_match_sqlite_schema_and_digest_covers_imported_transcripts() {
        let schemas: [(&str, &Schema, Store); 3] = [
            ("hosted::SCHEMA", &SCHEMA, Store::new(&SCHEMA).unwrap()),
            (
                "hosted::SCOPED_SCHEMA",
                &SCOPED_SCHEMA,
                Store::new_scoped(&SCOPED_SCHEMA).unwrap(),
            ),
            (
                "project::FIXTURE",
                &crate::project::FIXTURE,
                Store::new(&crate::project::FIXTURE).unwrap(),
            ),
        ];
        for (label, schema, store) in schemas {
            let mut actual: Vec<String> = store
                .query(
                    "SELECT name FROM sqlite_schema \
                     WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
                )
                .unwrap()
                .into_iter()
                .map(|row| match row.first() {
                    Some(SqliteValue::Text(name)) => name.to_string(),
                    other => panic!("{label}: unexpected sqlite_schema row {other:?}"),
                })
                .collect();
            actual.sort();

            let mut listed: Vec<String> = schema
                .tables
                .iter()
                .map(|(table, _)| (*table).to_owned())
                .collect();
            let unique: BTreeSet<&str> = listed.iter().map(String::as_str).collect();
            assert_eq!(
                unique.len(),
                listed.len(),
                "{label}: duplicate table in Schema.tables: {listed:?}"
            );
            listed.sort();
            assert_eq!(
                listed, actual,
                "{label}: Schema.tables must match sqlite_schema tables"
            );
            let _digest = store.digest().expect("Store::digest must read every table");
        }

        // Prove `Store::digest()` actually detects a change in `imported_transcripts`.
        let file_digest = format!("blake3:{}", blake3::hash(b"tr-digest-check").to_hex());
        let rec_id = imported_transcript_record_id("claude-code", "sess-digest", 512, &file_digest);
        let mut log = Log::new();
        log.add(
            ARCHIVE_IMPORTER_PRINCIPAL,
            &format!("op-{rec_id}"),
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("transcript.import")),
                ("record_id", JsonValue::str_val(rec_id.as_str())),
                ("program", JsonValue::str_val("claude-code")),
                ("session_id", JsonValue::str_val("sess-digest")),
                ("first_time", JsonValue::str_val("2026-12-26T10:00:00Z")),
                ("last_time", JsonValue::str_val("2026-12-26T10:05:00Z")),
                (
                    "line_counts",
                    JsonValue::obj(vec![("user", JsonValue::Int(1))]),
                ),
                ("bytes", JsonValue::Int(512)),
                ("file_digest", JsonValue::str_val(file_digest.as_str())),
                ("posture", JsonValue::str_val("OBSERVE_ONLY")),
                ("previous", JsonValue::Null),
            ]),
        );
        let store = copy(&log.records, 4);
        let before = store.digest().unwrap();
        assert!(
            store
                .query(
                    "UPDATE imported_transcripts SET bytes = bytes + 1 WHERE valid_to_seq IS NULL"
                )
                .unwrap()
                .is_empty()
        );
        assert_ne!(
            store.digest().unwrap(),
            before,
            "Store::digest() must change when a row in imported_transcripts changes"
        );
    }

    #[test]
    fn fos_59697_p1_p6_atlasd_live_mail_id_and_operator_atlas_rebuild_hiding() {
        use hosted_plane::atlas::live_mail_message_id;
        use hosted_plane::session::Caller;

        // Point 1: SQL projector accepts both legacy `msg_1` and new `msg_<32hex>` derived
        // from `(principal, op_id)`, and refuses a mismatched `msg_<32hex>`.
        let mut log = Log::new();
        register_session(&mut log, "agent:ada", "s-ada");
        let d1 = mail_content_digest("legacy", "blake3:11");
        log.add(
            "agent:ada",
            "op-leg",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.send"),
                ("idempotency_key", "k-leg"),
                ("recipient", "agent:bob"),
                ("sender_session", "s-ada"),
                ("mail_content_digest", &d1),
            ]),
        );
        log.add(
            "agent:ada",
            "op-leg",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", "msg_1"),
                ("idempotency_key", "k-leg"),
                ("recipient", "agent:bob"),
            ]),
        );
        log.add(
            "agent:ada",
            "op-leg",
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", "msg_1"),
                ("idempotency_key", "k-leg"),
                ("recipient", "agent:bob"),
                ("subject", "legacy"),
                ("body_digest", "blake3:11"),
            ]),
        );
        let derived_id = live_mail_message_id("agent:ada", "op-new-hex");
        let d2 = mail_content_digest("derived", "blake3:22");
        log.add(
            "agent:ada",
            "op-new-hex",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.send"),
                ("idempotency_key", "k-new"),
                ("recipient", "agent:bob"),
                ("sender_session", "s-ada"),
                ("mail_content_digest", &d2),
            ]),
        );
        log.add(
            "agent:ada",
            "op-new-hex",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", &derived_id),
                ("idempotency_key", "k-new"),
                ("recipient", "agent:bob"),
            ]),
        );
        log.add(
            "agent:ada",
            "op-new-hex",
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", &derived_id),
                ("idempotency_key", "k-new"),
                ("recipient", "agent:bob"),
                ("subject", "derived"),
                ("body_digest", "blake3:22"),
            ]),
        );

        let store = copy(&log.records, 4);
        assert_eq!(
            state(&store, log.records.len() as u64),
            oracle(&log.records)
        );

        // Mismatched `msg_<32hex>` on MailIntent must fail projection.
        let wrong_hex = live_mail_message_id("agent:ada", "op-other");
        let bad_rec = log.next(
            "agent:ada",
            "op-bad-hex",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", &wrong_hex),
                ("idempotency_key", "k-bad"),
                ("recipient", "agent:bob"),
            ]),
        );
        assert_eq!(
            project(&store.cut().unwrap(), &[bad_rec]).unwrap_err(),
            ProjectError::Field {
                seq: log.records.len() as i64 + 1,
                name: "message_id",
            }
        );

        // Point 6: operator `"shared"` (`"operator": true`), legacy `"shared"` (no `"operator"`),
        // and operator `anchor.capture` (no `scoped_principal`, even followed by a legacy
        // `request.done` lacking `"operator"`) stay hidden from non-operator `"shared"`, while
        // agent `"shared"` (`"operator": false` / `scoped_principal`) stays visible to `"shared"`
        // and hidden from `"bob"`.
        let mut p6 = Log::new();
        register_session(&mut p6, "shared", "s-shared");
        let rb_receipt = JsonValue::obj(vec![
            ("applied_seq", JsonValue::Int(1)),
            ("cut_digest", JsonValue::str_val("blake3:0")),
            ("matched", JsonValue::Bool(true)),
        ]);
        p6.add(
            "shared",
            "op-rb-op",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("request.done")),
                ("method", JsonValue::str_val("atlas.rebuild")),
                ("operator", JsonValue::Bool(true)),
                ("receipt", rb_receipt.clone()),
            ]),
        );
        p6.add(
            "shared",
            "op-rb-legacy",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("request.done")),
                ("method", JsonValue::str_val("atlas.rebuild")),
                ("receipt", rb_receipt.clone()),
            ]),
        );
        p6.add(
            "shared",
            "op-rb-agent",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("request.done")),
                ("method", JsonValue::str_val("atlas.rebuild")),
                ("operator", JsonValue::Bool(false)),
                ("receipt", rb_receipt),
            ]),
        );
        let anchor_fields = |scoped: bool| {
            let mut f = vec![
                ("method", JsonValue::str_val("anchor.capture")),
                (
                    "anchor_id",
                    JsonValue::str_val(if scoped { "a-ag" } else { "a-op" }),
                ),
                ("cut_seq", JsonValue::Int(1)),
                ("table", JsonValue::str_val("atlas")),
                ("cut_hash", JsonValue::str_val("blake3:aa")),
                ("result_hash", JsonValue::str_val("blake3:bb")),
                ("anchor_digest", JsonValue::str_val("blake3:cc")),
            ];
            if scoped {
                f.push(("scoped_principal", JsonValue::str_val("shared")));
            }
            JsonValue::obj(f)
        };
        p6.add(
            "shared",
            "op-anc-op",
            WitnessKind::OpCommit,
            anchor_fields(false),
        );
        p6.add(
            "shared",
            "op-anc-op",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("request.done")),
                ("method", JsonValue::str_val("anchor.capture")),
                (
                    "receipt",
                    JsonValue::obj(vec![("anchor_id", JsonValue::str_val("a-op"))]),
                ),
            ]),
        );
        p6.add(
            "shared",
            "op-anc-agent",
            WitnessKind::OpCommit,
            anchor_fields(true),
        );
        p6.add(
            "shared",
            "op-anc-agent",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("request.done")),
                ("method", JsonValue::str_val("anchor.capture")),
                ("operator", JsonValue::Bool(false)),
                (
                    "receipt",
                    JsonValue::obj(vec![("anchor_id", JsonValue::str_val("a-ag"))]),
                ),
            ]),
        );

        // A `scoped_principal` that names nobody leaves the anchor with the operator.
        let JsonValue::Object(mut nobody) = anchor_fields(false) else {
            unreachable!()
        };
        nobody.insert("scoped_principal".into(), JsonValue::Null);
        p6.add(
            "shared",
            "op-anc-null",
            WitnessKind::OpCommit,
            JsonValue::Object(nobody),
        );
        // A `request.done` without `operator` takes what its operation said before.
        p6.add(
            "shared",
            "op-anc-agent",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("request.done")),
                ("method", JsonValue::str_val("anchor.capture")),
                (
                    "receipt",
                    JsonValue::obj(vec![("anchor_id", JsonValue::str_val("a-ag"))]),
                ),
            ]),
        );

        let full = copy(&p6.records, 4);
        let shared_scoped = assemble_scoped(
            &full,
            &Scope {
                principal: "shared".into(),
                session: None,
            },
            None,
        )
        .unwrap();
        let ops_shared: Vec<String> = shared_scoped
            .query("SELECT DISTINCT op_id FROM operations ORDER BY op_id")
            .unwrap()
            .into_iter()
            .map(|r| match &r[0] {
                SqliteValue::Text(s) => s.to_string(),
                other => panic!("unexpected op_id {other:?}"),
            })
            .collect();
        assert_eq!(
            ops_shared,
            vec!["op-anc-agent".to_owned(), "op-rb-agent".to_owned()],
            "non-operator shared must hide operator/legacy atlas.rebuild and operator anchor.capture"
        );
        let ev_ops_shared: Vec<String> = shared_scoped
            .query(
                "SELECT DISTINCT op_id FROM events WHERE kind != 'SessionRegister' ORDER BY op_id",
            )
            .unwrap()
            .into_iter()
            .map(|r| match &r[0] {
                SqliteValue::Text(s) => s.to_string(),
                other => panic!("unexpected event op_id {other:?}"),
            })
            .collect();
        assert_eq!(
            ev_ops_shared,
            vec!["op-anc-agent".to_owned(), "op-rb-agent".to_owned()],
            "non-operator shared events must match visible operations"
        );
        assert_eq!(
            shared_scoped
                .query("SELECT count(*) FROM events WHERE op_id = 'op-anc-agent'")
                .unwrap(),
            vec![vec![SqliteValue::Integer(3)]],
            "the last request.done says nothing of who asked, and its operation does"
        );

        // Agreement with `HostedAtlas::query_for` oracle.
        let atlas = HostedAtlas::rebuild_from_records(&p6.records).unwrap();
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
        assert_eq!(ops_shared, oracle_ops);

        // Bob sees none of shared's PrincipalOnly / OperatorOnly operations.
        let bob_scoped = assemble_scoped(
            &full,
            &Scope {
                principal: "bob".into(),
                session: None,
            },
            None,
        )
        .unwrap();
        assert!(
            bob_scoped
                .query("SELECT op_id FROM operations")
                .unwrap()
                .is_empty(),
            "bob must see no shared atlas.rebuild or anchor.capture operations"
        );
    }
}
