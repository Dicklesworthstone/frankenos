//! The projector for the log of the hosted plane (`STA.03`).
//!
//! A change closes the row that held before and adds the one that holds from this record on, so a
//! copy answers for every earlier prefix too. `hosted_plane::atlas` reads the same log without SQL,
//! and the tests compare the two after every record.

use std::collections::{BTreeSet, HashMap};

use fsqlite::SqliteValue;
use hosted_plane::approvals::{ApprovalBroker, receipt_of_request, receipt_of_vote};
use hosted_plane::atlas::{
    HOSTED_SCHEMA_VER, LeaseTable, OpLifecycle, VisibilityPolicy, contact_pair_participants,
    event_visibility_policy_with_operator, is_admitted_mail_method, is_authority_kind,
    is_import_delivery_shape, is_known_session_event, is_mailbox_method, is_valid_live_mail_id,
    mail_delivery_content_digest, may_hold_request_fields, method_visibility_policy,
    request_done_visibility_policy, scoped_operation_receipt, scoped_record_payload,
    validate_imported_mail_delivery, workspace_path,
};
use hosted_plane::bus::Recorded;
use hosted_plane::config::ConfigTransactor;
use hosted_plane::contacts::ContactStore;
use hosted_plane::json::{JsonValue, parse_json};
pub use hosted_plane::migration::ARCHIVE_IMPORTER_PRINCIPAL;
use hosted_plane::migration::imported_transcript_record_id;
use hosted_plane::session::Sessions;
use hosted_plane::slots::{SlotChange, SlotGrant, SlotTable};
use hosted_plane::witness::{
    GENESIS_HASH, PlaneError, WitnessKind, WitnessRecord, parse_blake3_hex,
};

use crate::project::ProjectError;
use crate::store::{Change, Cut, Row, Schema, Step, Store, StoreError};

pub const SCHEMA: Schema = Schema {
    sql: include_str!("hosted.sql"),
    version: 3,
    tables: &[
        ("witness_meta", "singleton"),
        ("events", "seq"),
        ("sessions", "session_id, valid_from_seq"),
        ("leases", "path, valid_from_seq"),
        ("slots", "slot_id, valid_from_seq"),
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
    version: 3,
    tables: &[
        ("witness_meta", "singleton"),
        ("events", "seq"),
        ("sessions", "session_id, valid_from_seq"),
        ("leases", "path, valid_from_seq"),
        ("slots", "slot_id, valid_from_seq"),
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
const END_REVOKED_LEASE: &str = "UPDATE leases SET valid_to_seq = ?1 \
     WHERE path = ?2 AND lease_id = ?3 AND fence_token = ?4 AND holder = ?5 \
       AND valid_to_seq IS NULL";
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

const END_SLOT: &str =
    "UPDATE slots SET valid_to_seq = ?1 WHERE slot_id = ?2 AND valid_to_seq IS NULL";
const SLOT: &str = "INSERT INTO slots \
     (slot_id, pool, holder, session_id, fence_token, expires_at_ms, \
      valid_from_seq, valid_to_seq) \
     VALUES (?2, ?3, ?4, ?5, ?6, ?7, ?1, NULL)";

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

/// Projects the log of the hosted plane record by record (`STA.03`, `fos-lvb12`).
///
/// It keeps the [`Cut`] and what later records are checked against, so each batch goes on where
/// the last one ended, by the rules of the hosted plane itself.
#[derive(Clone, Debug)]
pub struct Projector {
    cut: Cut,
    known: Known,
}

/// What the plane itself keeps of a log to judge the next record. A log that one of these
/// refuses is one that no hosted plane opens.
#[derive(Clone, Debug)]
struct Known {
    sessions: Sessions,
    leases: LeaseTable,
    slots: SlotTable,
    contacts: ContactStore,
    approvals: ApprovalBroker,
    config: ConfigTransactor,
    recorded: Recorded,
}

impl Default for Known {
    fn default() -> Self {
        Self {
            sessions: Sessions::default(),
            leases: LeaseTable::default(),
            slots: SlotTable::default(),
            contacts: ContactStore::default(),
            approvals: ApprovalBroker::for_hosted(),
            config: ConfigTransactor::new(ConfigTransactor::default_system_schema()),
            recorded: Recorded::new(),
        }
    }
}

impl Default for Projector {
    fn default() -> Self {
        Self::new()
    }
}

impl Projector {
    /// A projector before the first record of a log.
    pub fn new() -> Self {
        Self {
            cut: SCHEMA.start(),
            known: Known::default(),
        }
    }

    /// The cut from which the next call to [`Self::project`] continues.
    pub fn cut(&self) -> &Cut {
        &self.cut
    }

    /// Projects the records that follow [`Self::cut`]. An error leaves the projector as it was.
    /// One whose steps `Store::apply` refused must not be used again.
    pub fn project(&mut self, records: &[WitnessRecord]) -> Result<Vec<Step>, ProjectError> {
        let mut after = self.clone();
        let mut steps: Vec<Step> = Vec::with_capacity(records.len());
        for record in records {
            let next = step(&after.cut, record, &mut after.known)?;
            after.cut = next.cut.clone();
            steps.push(next);
        }
        *self = after;
        Ok(steps)
    }
}

/// Projects a log from its first record. For more than one batch use a [`Projector`].
pub fn project(records: &[WitnessRecord]) -> Result<Vec<Step>, ProjectError> {
    Projector::new().project(records)
}

fn slot_row(seq: i64, grant: &SlotGrant) -> Vec<SqliteValue> {
    vec![
        SqliteValue::Integer(seq),
        grant.slot_id.as_str().into(),
        grant.pool.as_str().into(),
        grant.holder.as_str().into(),
        grant
            .session_id
            .as_deref()
            .map_or(SqliteValue::Null, Into::into),
        SqliteValue::Integer(grant.fence_token as i64),
        SqliteValue::Integer(grant.expires_at_ms as i64),
    ]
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

fn step(last: &Cut, record: &WitnessRecord, known: &mut Known) -> Result<Step, ProjectError> {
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
    let contact_change = known
        .contacts
        .check(record)
        .map_err(|_| fields.lacks("contact"))?;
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
            Some("lease.revoke") => {
                if payload.get("leased_path").is_some() {
                    return Err(fields.lacks("leased_path"));
                }
                let norm_path =
                    workspace_path(fields.text_str("path")?).map_err(|_| fields.lacks("path"))?;
                let id_str = fields.text_str("lease_id")?;
                let (token, holder) = (fields.number("fence_token")?, fields.text("holder")?);
                // Who may end it is the rule of `known.approvals`.
                changes.push(require_one(
                    END_REVOKED_LEASE,
                    vec![at, norm_path.as_str().into(), id_str.into(), token, holder],
                ));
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
            Some("session.end") => {
                for lease in known.leases.ended_with_session(record) {
                    changes.push(require_one(
                        END_THIS_LEASE,
                        vec![
                            at.clone(),
                            lease.path.as_str().into(),
                            lease.lease_id.as_str().into(),
                            SqliteValue::Integer(lease.fence_token as i64),
                        ],
                    ));
                }
            }
            Some(event) if is_known_session_event(event) => {}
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
    let refused = |e: PlaneError| ProjectError::Invalid {
        seq,
        why: e.to_string(),
    };
    known.sessions.apply(record).map_err(refused)?;
    known.leases.apply(record).map_err(refused)?;
    let approved = known.approvals.apply_for_revoke_check(record);
    approved.map_err(refused)?;
    known.config.apply(record).map_err(refused)?;
    known.recorded.apply(record).map_err(refused)?;
    match known.slots.apply_change(record).map_err(refused)? {
        SlotChange::None => {}
        SlotChange::Acquired(grant) => {
            changes.push(change(SLOT, slot_row(seq, &grant)));
        }
        SlotChange::Renewed(grant) => {
            changes.push(require_one(
                END_SLOT,
                vec![SqliteValue::Integer(seq), grant.slot_id.as_str().into()],
            ));
            changes.push(change(SLOT, slot_row(seq, &grant)));
        }
        SlotChange::Ended { slot_id } => {
            changes.push(require_one(
                END_SLOT,
                vec![SqliteValue::Integer(seq), slot_id.as_str().into()],
            ));
        }
    }
    known.contacts.take(contact_change);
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
const INSERT_SCOPED_SLOT: &str = "INSERT INTO slots \
     (slot_id, pool, holder, session_id, fence_token, expires_at_ms, \
      valid_from_seq, valid_to_seq) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)";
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

    // 2. Stream `events` once in `seq` order; update per-operation operator flags strictly
    //    online as `request.done` and `anchor.capture` records arrive, keep only visible
    //    records without buffering hidden rows, and retroactively hide earlier `PrincipalOnly`
    //    records of an operation once a later record declares it operator-owned.
    let mut op_operator: HashMap<String, bool> = HashMap::new();
    let mut op_operator_events: Vec<(i64, String, bool)> = Vec::new();
    let mut tentative_by_op: HashMap<String, Vec<i64>> = HashMap::new();
    let mut retroactively_hidden_ops: BTreeSet<String> = BTreeSet::new();
    let mut visible_raw_seqs: Vec<i64> = Vec::new();
    let mut visible_events: Vec<(i64, Row)> = Vec::new();
    let mut permanent_buffered: usize = 0;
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
                        Some("anchor.capture") if wkind == WitnessKind::OpCommit => {
                            let prior_op = op_operator.get(op_id).copied() == Some(true);
                            let is_op =
                                prior_op || json_str_field(payload, "scoped_principal").is_none();
                            if !prior_op {
                                op_operator.insert(op_id.to_owned(), is_op);
                                op_operator_events.push((raw_seq, op_id.to_owned(), is_op));
                            }
                            if is_op {
                                if let Some(hidden_seqs) = tentative_by_op.remove(op_id) {
                                    visible_raw_seqs.retain(|s| !hidden_seqs.contains(s));
                                    visible_events.retain(|(s, _)| !hidden_seqs.contains(s));
                                    retroactively_hidden_ops.insert(op_id.to_owned());
                                }
                                VisibilityPolicy::OperatorOnly
                            } else {
                                if let Some(confirmed_seqs) = tentative_by_op.remove(op_id)
                                    && let Some(&(last_buf, _)) = visible_events.last()
                                {
                                    permanent_buffered += confirmed_seqs
                                        .iter()
                                        .filter(|&&s| s <= last_buf)
                                        .count();
                                }
                                VisibilityPolicy::PrincipalOnly
                            }
                        }
                        Some(m) => match method_visibility_policy(m) {
                            VisibilityPolicy::PrincipalOnly
                                if op_operator.get(op_id).copied() == Some(true) =>
                            {
                                VisibilityPolicy::OperatorOnly
                            }
                            policy => policy,
                        },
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
                    let explicit_operator = if payload.contains("\"operator\"") {
                        json_bool_field(payload, "operator")
                    } else {
                        None
                    };
                    // As in `record_policy`: without a word of its own, a finished request is
                    // what the earlier records of its operation say. Once an operation is marked
                    // operator-owned (`true`), a later `false` cannot downgrade it.
                    let prior_operator = op_operator.get(op_id).copied();
                    let operator = if prior_operator == Some(true) {
                        Some(true)
                    } else {
                        explicit_operator.or(prior_operator)
                    };
                    let ev_policy = ev_name.map_or(VisibilityPolicy::OperatorOnly, |ev| {
                        event_visibility_policy_with_operator(ev, method.as_deref(), operator)
                    });
                    if ev_name == Some("request.done") {
                        if let Some(flag) = explicit_operator
                            && prior_operator != Some(true)
                        {
                            op_operator.insert(op_id.to_owned(), flag);
                            op_operator_events.push((raw_seq, op_id.to_owned(), flag));
                            if flag {
                                if let Some(hidden_seqs) = tentative_by_op.remove(op_id) {
                                    visible_raw_seqs.retain(|s| !hidden_seqs.contains(s));
                                    visible_events.retain(|(s, _)| !hidden_seqs.contains(s));
                                    retroactively_hidden_ops.insert(op_id.to_owned());
                                }
                            } else if let Some(confirmed_seqs) = tentative_by_op.remove(op_id)
                                && let Some(&(last_buf, _)) = visible_events.last()
                            {
                                permanent_buffered += confirmed_seqs
                                    .iter()
                                    .filter(|&&s| s <= last_buf)
                                    .count();
                            }
                        } else if ev_policy == VisibilityPolicy::OperatorOnly
                            && let Some(hidden_seqs) = tentative_by_op.remove(op_id)
                        {
                            visible_raw_seqs.retain(|s| !hidden_seqs.contains(s));
                            visible_events.retain(|(s, _)| !hidden_seqs.contains(s));
                            retroactively_hidden_ops.insert(op_id.to_owned());
                        }
                    }
                    ev_policy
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
                VisibilityPolicy::ContactPair => parse_json(payload)
                    .ok()
                    .as_ref()
                    .and_then(|val| {
                        contact_pair_participants(val)
                            .or_else(|| val.get("receipt").and_then(contact_pair_participants))
                    })
                    .is_some_and(|(from, to)| scope.principal == from || scope.principal == to),
            };
            if !visible {
                return Ok(());
            }
            let is_tentative = policy == VisibilityPolicy::PrincipalOnly
                && op_operator.get(op_id).copied() != Some(false)
                && (matches!(wkind, WitnessKind::OpIntent | WitnessKind::OpCommit)
                    || (wkind == WitnessKind::SessionEvent
                        && matches!(&row[4], SqliteValue::Text(ev) if **ev == *"request.done")));
            visible_raw_seqs.push(raw_seq);
            if is_tentative {
                tentative_by_op
                    .entry(op_id.to_owned())
                    .or_default()
                    .push(raw_seq);
            }
            if policy == VisibilityPolicy::MailSession && visible_mail_ops.contains(op_id) {
                if wkind == WitnessKind::OpIntent {
                    admission_intent_seq
                        .entry(op_id.to_owned())
                        .or_insert(raw_seq);
                } else if wkind == WitnessKind::MailIntent {
                    admission_alloc_seq
                        .entry(op_id.to_owned())
                        .or_insert(raw_seq);
                }
            }
            if at.is_none_or(|wanted| permanent_buffered < wanted) {
                let mut ev = Vec::with_capacity(7);
                ev.push(SqliteValue::Integer(0));
                ev.extend_from_slice(&row[1..6]);
                let may_strip = (principal != scope.principal
                    && (wkind == WitnessKind::LeaseAcquire
                        || (wkind == WitnessKind::SessionEvent
                            && matches!(&row[4], SqliteValue::Text(ev_name) if **ev_name == *"lease.revoke"))
                        || may_hold_request_fields(payload)))
                    || payload.contains("\"of_request\"");
                let scoped_payload: SqliteValue = if may_strip {
                    let parsed = parse_json(payload).map_err(|e| {
                        StoreError::Unusable(format!(
                            "invalid event payload JSON at seq {raw_seq}: {e}"
                        ))
                    })?;
                    let shortened =
                        scoped_record_payload(wkind, principal, &parsed, &scope.principal);
                    shortened.to_canonical_string().as_str().into()
                } else {
                    row[6].clone()
                };
                ev.push(scoped_payload);
                visible_events.push((raw_seq, ev));
                if !is_tentative {
                    permanent_buffered += 1;
                }
            }
            Ok(())
        },
    )?;

    let mut seq_to_pos: HashMap<i64, i64> = HashMap::with_capacity(visible_raw_seqs.len());
    for (idx, &raw_seq) in visible_raw_seqs.iter().enumerate() {
        seq_to_pos.insert(raw_seq, (idx as i64) + 1);
    }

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
    visible_events.truncate(wanted);
    for (idx, (_, ev)) in visible_events.iter_mut().enumerate() {
        ev[0] = SqliteValue::Integer((idx as i64) + 1);
    }

    // 4. Fetch remaining visible tables clipped to `cut_raw_seq`, using primary-key lookups for
    //    `mail` so hidden rows of other sessions are never scanned.
    let mut scoped_sessions: Vec<Row> = Vec::new();
    let mut scoped_leases: Vec<Row> = Vec::new();
    let mut scoped_slots: Vec<Row> = Vec::new();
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
            let holder = col_str(&row[2], "leases.holder")?;
            let reason = col_str(&row[4], "leases.reason")?;
            let shortened = scoped_record_payload(
                WitnessKind::LeaseAcquire,
                holder,
                &JsonValue::obj(vec![("reason", JsonValue::str_val(reason))]),
                &scope.principal,
            );
            let shown: SqliteValue = shortened
                .get("reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .into();
            row[4] = shown;
            row[7] = remap_seq(&seq_to_pos, &row[7], "leases.valid_from_seq")?;
            row[8] = remap_end_seq(&seq_to_pos, &row[8], cut_raw_seq, "leases.valid_to_seq")?;
            scoped_leases.push(row);
        }
        for mut row in full.query_params(
            "SELECT slot_id, pool, holder, session_id, fence_token, expires_at_ms, \
                    valid_from_seq, valid_to_seq \
             FROM slots WHERE valid_from_seq <= ?1 \
             ORDER BY slot_id, valid_from_seq",
            &[SqliteValue::Integer(cut_raw_seq)],
        )? {
            row[6] = remap_seq(&seq_to_pos, &row[6], "slots.valid_from_seq")?;
            row[7] = remap_end_seq(&seq_to_pos, &row[7], cut_raw_seq, "slots.valid_to_seq")?;
            scoped_slots.push(row);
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
        // Stream `operations` clipped to `cut_raw_seq`, resolving operator flags strictly from
        // records up to `cut_raw_seq` (plus any operation whose earlier events were retroactively
        // hidden as operator-owned) so earlier `--at` cuts never read future records.
        let mut op_operator_at_cut: HashMap<&str, bool> = HashMap::new();
        for (seq, op_id, is_op) in &op_operator_events {
            if *seq <= cut_raw_seq {
                let entry = op_operator_at_cut.entry(op_id.as_str()).or_insert(*is_op);
                if *is_op {
                    *entry = true;
                }
            }
        }
        for op_id in &retroactively_hidden_ops {
            op_operator_at_cut.insert(op_id.as_str(), true);
        }
        full.stream(
            "SELECT op_id, principal, method, state, intent_seq, commit_seq, executions, receipt, \
                    valid_from_seq, valid_to_seq \
             FROM operations WHERE valid_from_seq <= ?1 \
             ORDER BY op_id, valid_from_seq",
            &[SqliteValue::Integer(cut_raw_seq)],
            |row| {
                let op_principal = col_str(&row[1], "operations.principal")?;
                if op_principal == ARCHIVE_IMPORTER_PRINCIPAL {
                    return Ok(());
                }
                let op_id = col_str(&row[0], "operations.op_id")?;
                let method = col_str(&row[2], "operations.method")?;
                let operator = op_operator_at_cut.get(op_id).copied();
                match request_done_visibility_policy(method, operator) {
                    VisibilityPolicy::Public => {}
                    VisibilityPolicy::OperatorOnly => return Ok(()),
                    VisibilityPolicy::PrincipalOnly => {
                        if op_principal != scope.principal {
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
                    VisibilityPolicy::ContactPair => {
                        let allowed = match &row[7] {
                            SqliteValue::Text(receipt) => parse_json(receipt)
                                .ok()
                                .as_ref()
                                .and_then(contact_pair_participants)
                                .is_some_and(|(from, to)| {
                                    scope.principal == from || scope.principal == to
                                }),
                            _ => false,
                        };
                        if !allowed {
                            return Ok(());
                        }
                    }
                }
                let mut row = row.to_vec();
                let replacement: Option<SqliteValue> = if let SqliteValue::Text(receipt_text) =
                    &row[7]
                    && ((op_principal != scope.principal && may_hold_request_fields(receipt_text))
                        || receipt_text.contains("\"of_request\""))
                {
                    let parsed = parse_json(receipt_text).map_err(|e| {
                        StoreError::Unusable(format!(
                            "invalid operation receipt JSON for `{op_id}`: {e}"
                        ))
                    })?;
                    let shortened =
                        scoped_operation_receipt(op_principal, &parsed, &scope.principal);
                    Some(shortened.to_canonical_string().as_str().into())
                } else {
                    None
                };
                if let Some(val) = replacement {
                    row[7] = val;
                }
                row[4] = remap_seq(&seq_to_pos, &row[4], "operations.intent_seq")?;
                row[5] = remap_opt_seq(&seq_to_pos, &row[5], "operations.commit_seq")?;
                row[8] = remap_seq(&seq_to_pos, &row[8], "operations.valid_from_seq")?;
                row[9] =
                    remap_end_seq(&seq_to_pos, &row[9], cut_raw_seq, "operations.valid_to_seq")?;
                scoped_ops.push(row);
                Ok(())
            },
        )?;
    }

    // 5. Materialize a brand-new scoped copy in one transaction; hidden rows never touch it.
    let mut scoped = Store::new_scoped(&SCOPED_SCHEMA)?;
    scoped.populate_scoped(wanted as i64, |w| {
        for (_, row) in &visible_events {
            w.insert(INSERT_SCOPED_EVENT, row)?;
        }
        for row in &scoped_sessions {
            w.insert(INSERT_SCOPED_SESSION, row)?;
        }
        for row in &scoped_leases {
            w.insert(INSERT_SCOPED_LEASE, row)?;
        }
        for row in &scoped_slots {
            w.insert(INSERT_SCOPED_SLOT, row)?;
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
    use hosted_plane::atlas::{HostedAtlas, LeaseSession};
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
            sealed(seq, prev.unwrap_or(GENESIS_HASH), who, op, kind, payload)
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

    /// The record with its right hash, read by the plane's own reader.
    fn sealed(
        seq: u64,
        prev: &str,
        who: &str,
        op: &str,
        kind: WitnessKind,
        payload: JsonValue,
    ) -> WitnessRecord {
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
        use hosted_plane::approvals::{ApprovalChallenge, Effect};
        use hosted_plane::slots::{SLOT_ACQUIRE_METHOD, SLOT_RELEASE_METHOD, SLOT_RENEW_METHOD};
        const SLOT_POOLS: [&str; 2] = ["build", "test"];
        const SLOT_CAP: u64 = 4;

        let mut dice = Dice(seed);
        let mut log = Log::new();
        let mut next_msg = 1u64;
        while log.records.len() < count {
            let n = log.records.len();
            let who = dice.pick(&AGENTS);
            let path = dice.pick(&PATHS);
            let own = format!("op-{n}");
            match dice.roll(23) {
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
                    if dice.roll(2) == 0 {
                        let session = JsonValue::str_val(format!("s-{}", dice.roll(4)));
                        payload = with(payload, "session_id", session);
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
                    let id = format!("s-{}", dice.roll(4));
                    let expires_ms = 4_000 + dice.roll(3_000);
                    let session = LeaseSession {
                        id: &id,
                        expires_ms,
                    };
                    let session = (dice.roll(2) == 0).then_some(session);
                    let mut payload = lease.renewed(5_000 + n as u64, session).renew_event();
                    if dice.roll(3) == 0 {
                        payload = with(payload, "event", JsonValue::str_val("lease.expire"));
                    }
                    log.add(who, &own, WitnessKind::SessionEvent, payload);
                }
                7 => {
                    let session = format!("s-{}", dice.roll(4));
                    let payload = match dice.roll(2) {
                        0 => object(&[("event", "session.end"), ("session_id", &session)]),
                        _ => object(&[("event", "situation.read")]),
                    };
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
                    // A request for an approval: pre-fos-zckc7.3 summary-only, pre-fos-9is0m.2
                    // without `effect`, or current with a whole `effect`.
                    let op = format!("{who}/ask-{}", dice.roll(4));
                    let issued_at_ms = n as u64;
                    let expires_at_ms = issued_at_ms + 9_000;
                    let payload = match dice.roll(3) {
                        0 => {
                            let mut payload = object(&[
                                ("method", "approval.challenge"),
                                ("operation_id", &op),
                                ("proposer_id", who),
                                ("target_summary", "docs"),
                                ("compensation_summary", "none"),
                            ]);
                            payload =
                                with(payload, "expires_at_ms", JsonValue::from(expires_at_ms));
                            payload
                        }
                        1 => {
                            let digest = ApprovalChallenge::compute_digest(
                                &op,
                                who,
                                "blake3:1",
                                "docs",
                                "none",
                                "7",
                                expires_at_ms,
                            );
                            ApprovalChallenge {
                                operation_id: op.clone(),
                                proposer_id: who.into(),
                                effect: None,
                                effect_identity: "blake3:1".into(),
                                target_summary: "docs".into(),
                                compensation_summary: "none".into(),
                                presence_nonce: "7".into(),
                                issued_at_ms,
                                expires_at_ms,
                                canonical_digest: digest,
                            }
                            .to_record()
                        }
                        _ => {
                            let effect = Effect {
                                method: "workspace.promote".into(),
                                target: "b1".into(),
                                details: object(&[("branch", "b1")]),
                            };
                            let effect_identity = effect.identity();
                            let target_summary = effect.summary();
                            let digest = ApprovalChallenge::compute_digest(
                                &op,
                                who,
                                &effect_identity,
                                &target_summary,
                                "none",
                                "7",
                                expires_at_ms,
                            );
                            ApprovalChallenge {
                                operation_id: op.clone(),
                                proposer_id: who.into(),
                                effect: Some(effect),
                                effect_identity,
                                target_summary,
                                compensation_summary: "none".into(),
                                presence_nonce: "7".into(),
                                issued_at_ms,
                                expires_at_ms,
                                canonical_digest: digest,
                            }
                            .to_record()
                        }
                    };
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
                18 => {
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
                19 => {
                    let pool = dice.pick(&SLOT_POOLS);
                    let owned_session: Option<String> = log
                        .atlas
                        .sessions
                        .values()
                        .find(|s| s.principal == who)
                        .map(|s| s.session_id.clone());
                    let sid = owned_session.filter(|_| dice.roll(2) == 0);
                    let active_in_pool = log.atlas.slots.in_pool(pool).count() as u64;
                    if log
                        .atlas
                        .slots
                        .held_by_caller(pool, who, sid.as_deref())
                        .is_some()
                        || active_in_pool >= SLOT_CAP
                    {
                        continue;
                    }
                    let (slot_id, fence_token) = log.atlas.slots.next_numbers().unwrap();
                    let in_use = active_in_pool + 1;
                    let expires_at_ms = 5_000 + (n as u64) * 10;
                    log.add(
                        who,
                        &own,
                        WitnessKind::OpIntent,
                        object(&[("method", SLOT_ACQUIRE_METHOD), ("pool", pool)]),
                    );
                    let receipt = JsonValue::obj(vec![
                        ("slot_id", JsonValue::str_val(&slot_id)),
                        ("pool", JsonValue::str_val(pool)),
                        ("holder", JsonValue::str_val(who)),
                        ("fence_token", JsonValue::from(fence_token)),
                        ("expires_at_ms", JsonValue::from(expires_at_ms)),
                        ("capacity", JsonValue::from(SLOT_CAP)),
                        ("in_use", JsonValue::from(in_use)),
                        ("advisory_only", JsonValue::Bool(true)),
                        ("budget_charged", JsonValue::Bool(false)),
                    ]);
                    let commit = JsonValue::obj(vec![
                        ("method", JsonValue::str_val(SLOT_ACQUIRE_METHOD)),
                        ("pool", JsonValue::str_val(pool)),
                        ("slot_id", JsonValue::str_val(&slot_id)),
                        ("fence_token", JsonValue::from(fence_token)),
                        (
                            "session_id",
                            sid.as_deref().map_or(JsonValue::Null, JsonValue::str_val),
                        ),
                        ("expires_at_ms", JsonValue::from(expires_at_ms)),
                        ("capacity", JsonValue::from(SLOT_CAP)),
                        ("receipt", receipt),
                    ]);
                    log.add(who, &own, WitnessKind::OpCommit, commit);
                }
                20 => {
                    let active: Vec<SlotGrant> = log.atlas.slots.all().cloned().collect();
                    if active.is_empty() {
                        continue;
                    }
                    let grant = &active[dice.roll(active.len() as u64) as usize];
                    let in_use = log.atlas.slots.in_pool(&grant.pool).count() as u64;
                    let new_end = grant.expires_at_ms + 1_000;
                    let receipt = JsonValue::obj(vec![
                        ("slot_id", JsonValue::str_val(&grant.slot_id)),
                        ("pool", JsonValue::str_val(&grant.pool)),
                        ("holder", JsonValue::str_val(&grant.holder)),
                        ("fence_token", JsonValue::from(grant.fence_token)),
                        ("expires_at_ms", JsonValue::from(new_end)),
                        ("capacity", JsonValue::from(SLOT_CAP)),
                        ("in_use", JsonValue::from(in_use)),
                        ("advisory_only", JsonValue::Bool(true)),
                        ("budget_charged", JsonValue::Bool(false)),
                    ]);
                    let commit = JsonValue::obj(vec![
                        ("method", JsonValue::str_val(SLOT_RENEW_METHOD)),
                        ("pool", JsonValue::str_val(&grant.pool)),
                        ("slot_id", JsonValue::str_val(&grant.slot_id)),
                        ("fence_token", JsonValue::from(grant.fence_token)),
                        (
                            "session_id",
                            grant
                                .session_id
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::str_val),
                        ),
                        ("expires_at_ms", JsonValue::from(new_end)),
                        ("capacity", JsonValue::from(SLOT_CAP)),
                        ("receipt", receipt),
                    ]);
                    log.add(&grant.holder, &own, WitnessKind::OpCommit, commit);
                }
                21 => {
                    let active: Vec<SlotGrant> = log.atlas.slots.all().cloned().collect();
                    if active.is_empty() {
                        continue;
                    }
                    let grant = &active[dice.roll(active.len() as u64) as usize];
                    let remaining = (log.atlas.slots.in_pool(&grant.pool).count() as u64) - 1;
                    let receipt = JsonValue::obj(vec![
                        ("slot_id", JsonValue::str_val(&grant.slot_id)),
                        ("pool", JsonValue::str_val(&grant.pool)),
                        ("holder", JsonValue::str_val(&grant.holder)),
                        ("fence_token", JsonValue::from(grant.fence_token)),
                        ("released", JsonValue::Bool(true)),
                        ("in_use", JsonValue::from(remaining)),
                        ("advisory_only", JsonValue::Bool(true)),
                        ("budget_charged", JsonValue::Bool(false)),
                    ]);
                    let commit = JsonValue::obj(vec![
                        ("method", JsonValue::str_val(SLOT_RELEASE_METHOD)),
                        ("pool", JsonValue::str_val(&grant.pool)),
                        ("slot_id", JsonValue::str_val(&grant.slot_id)),
                        ("fence_token", JsonValue::from(grant.fence_token)),
                        (
                            "session_id",
                            grant
                                .session_id
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::str_val),
                        ),
                        ("receipt", receipt),
                    ]);
                    log.add(&grant.holder, &own, WitnessKind::OpCommit, commit);
                }
                _ => {
                    let active: Vec<SlotGrant> = log.atlas.slots.all().cloned().collect();
                    if active.is_empty() {
                        continue;
                    }
                    let grant = &active[dice.roll(active.len() as u64) as usize];
                    let reason = dice.pick(&["ttl_expired", "session_ended", "session_expired"]);
                    let end_op = format!("op-slot-end-h{n:032x}");
                    log.add(
                        "hosted-plane",
                        &end_op,
                        WitnessKind::SessionEvent,
                        grant.expire_event(reason),
                    );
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
        let mut projector = Projector::new();
        for records in records.chunks(batch) {
            let from = projector.cut().clone();
            let steps = projector.project(records).unwrap();
            store.apply(&from, &steps, |_, _| {}).unwrap();
        }
        store
    }

    fn projector_after(records: &[WitnessRecord]) -> Projector {
        let mut projector = Projector::new();
        projector.project(records).unwrap();
        projector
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
        let names = same(&[
            "slot_id",
            "pool",
            "holder",
            "session_id",
            "fence_token",
            "expires_at_ms",
        ]);
        let slots = rows(store, seq, "slots", "slot_id", &names);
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
            ("slots", JsonValue::Array(slots)),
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
        // `atlasd`'s SQL schema keeps no contact tables; leave the store unchanged and omit them here.
        all.remove("contact_policies");
        all.remove("contact_links");
        assert_eq!(
            all.contains_key("slots"),
            atlas.slots.all().next().is_some(),
            "hashed Atlas view must include `slots` if and only if at least one slot is active"
        );
        all.entry("slots".into())
            .or_insert_with(|| JsonValue::Array(Vec::new()));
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
        use hosted_plane::slots::{
            SLOT_ACQUIRE_METHOD, SLOT_EXPIRE_EVENT, SLOT_RELEASE_METHOD, SLOT_RENEW_METHOD,
        };
        let (mut slot_acq, mut slot_ren, mut slot_rel, mut slot_exp) = (0usize, 0, 0, 0);
        let mut ended_leases = 0;
        for seed in 1..=3 {
            let log = generated(seed, 240);
            let mut leases = LeaseTable::default();
            for rec in &log.records {
                ended_leases += leases.ended_with_session(rec).len();
                leases.apply(rec).unwrap();
                if rec.kind == WitnessKind::OpCommit {
                    match rec.payload.get("method").and_then(JsonValue::as_str) {
                        Some(SLOT_ACQUIRE_METHOD) => slot_acq += 1,
                        Some(SLOT_RENEW_METHOD) => slot_ren += 1,
                        Some(SLOT_RELEASE_METHOD) => slot_rel += 1,
                        _ => {}
                    }
                } else if rec.kind == WitnessKind::SessionEvent
                    && rec.payload.get("event").and_then(JsonValue::as_str)
                        == Some(SLOT_EXPIRE_EVENT)
                {
                    slot_exp += 1;
                }
            }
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
        assert!(
            slot_acq > 0 && slot_ren > 0 && slot_rel > 0 && slot_exp > 0,
            "generated logs must cover all slot transitions: acq={slot_acq} ren={slot_ren} rel={slot_rel} exp={slot_exp}"
        );
        assert!(ended_leases > 0, "no session of these logs ends a lease");
    }

    #[test]
    fn the_comparison_notices_one_changed_row() {
        // At the end of the log somebody must still hold a lease, and somebody a slot.
        let held = |log: &Log| {
            let view = oracle(&log.records);
            let rows = |table| view.get(table).and_then(JsonValue::as_array);
            ["leases", "slots"]
                .map(rows)
                .iter()
                .all(|rows| rows.is_some_and(|rows| !rows.is_empty()))
        };
        let log = (1..100).map(|seed| generated(seed, 240)).find(held);
        let log = log.expect("a log with a lease and a slot at its end");
        let want = oracle(&log.records);
        let head = log.records.len() as u64;
        for sql in [
            "UPDATE leases SET conflicts = conflicts + 1 WHERE valid_to_seq IS NULL",
            "UPDATE slots SET expires_at_ms = expires_at_ms + 1 WHERE valid_to_seq IS NULL",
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
        let base_proj = projector_after(&log.records);
        let before = store.digest().unwrap();
        let from = store.cut().unwrap();
        let lease = [("path", "docs"), ("lease_id", "lease-1")];
        let ended = with(object(&lease), "event", JsonValue::str_val("lease.expire"));
        let ended = with(ended, "fence_token", JsonValue::Int(1));
        // The projector knows the leases as the plane does: it stops at the end of one that no
        // one holds.
        let record = log.next("agent:ada", "op-2", WitnessKind::SessionEvent, ended);
        let plane = log.atlas.clone().apply(&record).unwrap_err().to_string();
        let error = base_proj.clone().project(&[record]).unwrap_err();
        assert_eq!(error, ProjectError::Invalid { seq: 2, why: plane });
        let done = with(method("a"), "event", JsonValue::str_val("request.done"));
        let request = [("op_id", "op-1"), ("principal", "agent:bob")];
        let request = with(object(&request), "method", JsonValue::str_val("a"));
        let request = with(request, "digest", JsonValue::str_val("blake3:0"));
        let part = with(method("b"), "of_request", request);
        for (who, op, kind, payload, want) in [
            // The acknowledgement of a letter that no one got.
            (
                "agent:ada",
                "op-2",
                WitnessKind::MailAck,
                object(&[("message_id", "msg_1")]),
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
            let steps = base_proj.clone().project(&[record]).unwrap();
            let error = store.apply(&from, &steps, |_, _| {}).unwrap_err();
            assert_eq!(error.kind(), want, "{error}");
            assert_eq!(store.digest().unwrap(), before);
        }
    }

    #[test]
    fn a_gap_a_broken_chain_and_a_missing_field_stop_the_projector() {
        let log = generated(2, 6);
        let gap = project(&log.records[1..]).unwrap_err();
        assert!(matches!(gap, ProjectError::OutOfOrder { wanted: 1, .. }));
        let other = Cut {
            seq: 0,
            chain: "blake3:1".to_owned(),
        };
        let chain = step(&other, &log.records[0], &mut Known::default()).unwrap_err();
        assert!(matches!(chain, ProjectError::Unchained { seq: 1 }));
        let empty = Log::new().next("a", "o", WitnessKind::MailAck, JsonValue::obj(vec![]));
        let field = project(&[empty]).unwrap_err();
        let name = "message_id";
        assert_eq!(field, ProjectError::Field { seq: 1, name });
    }

    #[test]
    fn tampered_record_hash_unknown_schema_ver_and_max_seq_overflow_are_refused() {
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
            project(&[tampered]).unwrap_err(),
            ProjectError::Unchained { seq: 1 }
        );

        // An unknown `schema_ver` on an authority record MUST halt projection even with `optional_hint: true`.
        let mut future_payload = object(&[("method", "lease.acquire")]);
        future_payload = with(future_payload, "schema_ver", JsonValue::Int(2));
        future_payload = with(future_payload, "optional_hint", JsonValue::Bool(true));
        let future_rec =
            Log::new().next("agent:ada", "op-1", WitnessKind::OpIntent, future_payload);
        assert_eq!(
            project(&[future_rec]).unwrap_err(),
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
            step(&at_max, &clean, &mut Known::default()).unwrap_err(),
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

    /// What the plane records of a session that introduced a secret.
    fn introduced(
        sid: &str,
        channel: &str,
        spawner: Option<&str>,
        (issued_at_ms, expires_ms): (i64, i64),
    ) -> JsonValue {
        let mut payload = object(&[
            ("session_id", sid),
            ("alias", sid),
            ("zone_id", "zone:0"),
            ("posture", "COOPERATIVE_GATE"),
            ("secret_digest", &format!("blake3:of-{sid}")),
            ("channel", channel),
        ]);
        let spawner = spawner.map_or(JsonValue::Null, JsonValue::str_val);
        payload = with(payload, "spawner", spawner);
        payload = with(payload, "issued_at_ms", JsonValue::Int(issued_at_ms));
        with(payload, "expires_ms", JsonValue::Int(expires_ms))
    }

    fn renewed(sid: &str, issued_at_ms: i64, expires_ms: i64) -> JsonValue {
        let payload = object(&[("event", "session.renew"), ("session_id", sid)]);
        let payload = with(payload, "issued_at_ms", JsonValue::Int(issued_at_ms));
        with(payload, "expires_ms", JsonValue::Int(expires_ms))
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
        let base_proj = projector_after(&log.records);
        let before = store.digest().unwrap();
        let from = store.cut().unwrap();
        let mut accepted = Vec::new();
        for (label, who, op, kind, payload) in cases {
            let rec = log.next(who, op, *kind, payload.clone());
            assert!(
                log.atlas.clone().apply(&rec).is_err(),
                "plane accepted {label}: {rec:?}"
            );
            let sql_accepted = match base_proj.clone().project(&[rec]) {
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
        let mut proj = projector_after(&log.records);
        let steps = proj.project(std::slice::from_ref(&valid)).unwrap();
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
        let mut proj = projector_after(&log.records[..from.seq as usize]);
        let tail = &log.records[from.seq as usize..];
        let steps = proj.project(tail).unwrap();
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
                let mut sql_proj = projector_after(&log.records);
                let sql_ok = match sql_proj.project(std::slice::from_ref(&rec)) {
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
                let mut sql_proj = projector_after(&log.records);
                let sql_ok = match sql_proj.project(std::slice::from_ref(&rec)) {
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
        let base_proj = projector_after(&records);
        for (label, rec) in invalid_cases {
            assert!(
                base_plane.clone().apply(&rec).is_err(),
                "HostedAtlas accepted invalid import mix: {label}"
            );
            let ok = match base_proj.clone().project(&[rec]) {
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
        let mut live_proj = projector_after(&live_recs);
        let live_ok = match live_proj.project(&[live_with_imported]) {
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

        assert_eq!(SCHEMA.version, 3);
        assert_eq!(SCOPED_SCHEMA.version, 3);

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

        // Scoped copies likewise refuse older schema versions with "has to be rebuilt".
        for old_ver in [1, 2] {
            let scoped = Store::new_scoped(&SCOPED_SCHEMA).unwrap();
            assert!(
                scoped
                    .query(&format!(
                        "UPDATE witness_meta SET schema_version = {old_ver}"
                    ))
                    .unwrap()
                    .is_empty()
            );
            let serr = scoped
                .scoped_position()
                .expect_err("scoped copy with older schema_version must be refused");
            assert!(matches!(serr, StoreError::Unusable(_)), "{serr:?}");
            assert!(
                serr.to_string().contains("has to be rebuilt"),
                "scoped refusal for v{old_ver} must say \"has to be rebuilt\", got: {serr}"
            );
        }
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
            let sql_ok = match project(std::slice::from_ref(&rec)) {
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
        let mut bad_proj = projector_after(&log.records);
        assert_eq!(
            bad_proj.project(&[bad_rec]).unwrap_err(),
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

        // The change of a person is in the log before the word that a person made it.
        for (op_id, person) in [("op-gr-op", true), ("op-gr-agent", false)] {
            p6.add(
                "shared",
                op_id,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("exposure.grant")),
                    ("amount", JsonValue::Int(100)),
                ]),
            );
            p6.add(
                "shared",
                op_id,
                WitnessKind::SessionEvent,
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val("request.done")),
                    ("method", JsonValue::str_val("exposure.grant")),
                    ("operator", JsonValue::Bool(person)),
                    ("receipt", JsonValue::obj(vec![])),
                ]),
            );
        }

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
            ["op-anc-agent", "op-gr-agent", "op-rb-agent"],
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
            ["op-anc-agent", "op-gr-agent", "op-rb-agent"],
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

    /// `fos-lvb12`: catches `atlasd::hosted::project` rejecting a genuine `lease.revoke`
    /// (self or approved foreign), diverging from `HostedAtlas::rebuild_from_records` or
    /// `assemble_scoped`, or accepting a forged `lease.revoke` (unknown lease, wrong
    /// fence token, wrong holder, or missing `approval.spend`).
    #[test]
    fn fos_lvb12_atlasd_projects_lease_revoke_and_refuses_forged_events() {
        use hosted_plane::approvals::{
            ApprovalChallenge, ApprovalVote, ReviewerIdentity, Spend, lease_revoke_effect,
        };

        let append_rec = |records: &mut Vec<WitnessRecord>,
                          who: &str,
                          op_id: &str,
                          kind: WitnessKind,
                          payload: JsonValue| {
            let seq = (records.len() as u64) + 1;
            let prev = records
                .last()
                .map_or_else(|| GENESIS_HASH.to_owned(), |r| r.record_hash.clone());
            records.push(sealed(seq, &prev, who, op_id, kind, payload));
        };

        // 1. Genuine foreign revoke (with challenge, vote, spend, intent, event, commit)
        //    plus a self-revoke without approval.
        let mut records = Vec::new();
        append_rec(
            &mut records,
            "ann",
            "op-acq-1",
            WitnessKind::LeaseAcquire,
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/a")),
                ("lease_id", JsonValue::str_val("lease-1")),
                ("fence_token", JsonValue::Int(1)),
                ("reason", JsonValue::str_val("private")),
            ]),
        );
        let eff = lease_revoke_effect("src/a", "lease-1", 1, "ann");
        let digest = ApprovalChallenge::compute_digest(
            "ap-1",
            "bob",
            &eff.identity(),
            &eff.summary(),
            "re-acquire when free",
            "nonce-1",
            9_000_000,
        );
        let ch = ApprovalChallenge {
            operation_id: "ap-1".into(),
            proposer_id: "bob".into(),
            effect: Some(eff),
            effect_identity: lease_revoke_effect("src/a", "lease-1", 1, "ann").identity(),
            target_summary: lease_revoke_effect("src/a", "lease-1", 1, "ann").summary(),
            compensation_summary: "re-acquire when free".into(),
            presence_nonce: "nonce-1".into(),
            issued_at_ms: 1_000,
            expires_at_ms: 9_000_000,
            canonical_digest: digest.clone(),
        };
        append_rec(
            &mut records,
            "bob",
            "op-ch-1",
            WitnessKind::OpIntent,
            ch.to_record(),
        );
        let vote = ApprovalVote {
            operation_id: "ap-1".into(),
            presented_compensation_summary: "re-acquire when free".into(),
            signed_challenge_digest: digest,
            presence_nonce: "nonce-1".into(),
            reviewer: ReviewerIdentity {
                principal_id: "pat".into(),
                controller_chain: vec![],
                spawner_id: "init.supervisor".into(),
            },
            approved: true,
            cast_at_ms: 2_000,
        };
        append_rec(
            &mut records,
            "pat",
            "op-vote-1",
            WitnessKind::OpCommit,
            vote.to_record("bob", 1),
        );
        append_rec(
            &mut records,
            "bob",
            "op-rev-1",
            WitnessKind::SessionEvent,
            Spend::to_record("ap-1", "lease.revoke", "src/a"),
        );
        append_rec(
            &mut records,
            "bob",
            "op-rev-1",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("lease.revoke")),
                ("path", JsonValue::str_val("src/a")),
                ("lease_id", JsonValue::str_val("lease-1")),
                ("fence_token", JsonValue::Int(1)),
                ("holder", JsonValue::str_val("ann")),
            ]),
        );
        append_rec(
            &mut records,
            "bob",
            "op-rev-1",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("lease.revoke")),
                ("path", JsonValue::str_val("src/a")),
                ("lease_id", JsonValue::str_val("lease-1")),
                ("fence_token", JsonValue::Int(1)),
                ("holder", JsonValue::str_val("ann")),
                ("revoked_by", JsonValue::str_val("bob")),
                ("approval_op_id", JsonValue::str_val("ap-1")),
            ]),
        );
        append_rec(
            &mut records,
            "bob",
            "op-rev-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("lease.revoke")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("lease_id", JsonValue::str_val("lease-1")),
                        ("path", JsonValue::str_val("src/a")),
                        ("holder", JsonValue::str_val("ann")),
                        ("revoked_by", JsonValue::str_val("bob")),
                        ("fence_token", JsonValue::Int(1)),
                        ("revoked", JsonValue::Bool(true)),
                        ("undo", JsonValue::str_val("acquire again if free")),
                    ]),
                ),
            ]),
        );
        // Self-revoke of ann's second lease without an approval.
        append_rec(
            &mut records,
            "ann",
            "op-acq-2",
            WitnessKind::LeaseAcquire,
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("src/b")),
                ("lease_id", JsonValue::str_val("lease-2")),
                ("fence_token", JsonValue::Int(2)),
            ]),
        );
        append_rec(
            &mut records,
            "ann",
            "op-rev-self",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("lease.revoke")),
                ("path", JsonValue::str_val("src/b")),
                ("lease_id", JsonValue::str_val("lease-2")),
                ("fence_token", JsonValue::Int(2)),
                ("holder", JsonValue::str_val("ann")),
                ("revoked_by", JsonValue::str_val("ann")),
            ]),
        );

        let atlas = HostedAtlas::rebuild_from_records(&records).unwrap();
        assert!(atlas.leases.on("src/a").is_none());
        assert!(atlas.leases.on("src/b").is_none());

        let mut store = Store::new(&SCHEMA).unwrap();
        let from = store.cut().unwrap();
        let steps = project(&records).unwrap();
        store.apply(&from, &steps, |_, _| {}).unwrap();
        assert_eq!(state(&store, records.len() as u64), oracle(&records));
        assert!(
            store
                .query("SELECT path FROM leases WHERE valid_to_seq IS NULL")
                .unwrap()
                .is_empty(),
            "both revoked leases must be closed in SQL leases table"
        );
        let eve_scoped = assemble_scoped(
            &store,
            &Scope {
                principal: "eve".into(),
                session: None,
            },
            None,
        )
        .unwrap();
        assert!(
            eve_scoped
                .query("SELECT path FROM leases WHERE valid_to_seq IS NULL")
                .unwrap()
                .is_empty(),
            "scoped SQL leases table must remap lease.revoke valid_to_seq cleanly"
        );

        // Scoped redaction (`scoped_record_payload`): other agents see who ended which
        // lease in `events`, never a foreign lease `reason` or `approval_op_id`, and
        // `leases.reason` is empty for foreign rows. Each writer keeps its own fields, and
        // the unscoped operator store stays whole.
        let join_col = |db: &Store, sql: &str| -> String {
            db.query(sql)
                .unwrap()
                .into_iter()
                .map(|r| match &r[0] {
                    SqliteValue::Text(s) => s.to_string(),
                    other => format!("{other:?}"),
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let eve_events = join_col(&eve_scoped, "SELECT payload FROM events ORDER BY seq");
        assert!(
            eve_events.contains("\"revoked_by\":\"bob\""),
            "eve must still see public lease.revoke event: {eve_events}"
        );
        assert!(
            !eve_events.contains("private") && !eve_events.contains("ap-1"),
            "eve events must hide foreign reason and approval_op_id: {eve_events}"
        );
        for row in eve_scoped
            .query("SELECT reason FROM leases ORDER BY path")
            .unwrap()
        {
            assert_eq!(
                row,
                vec![SqliteValue::Text(String::new().into())],
                "eve leases.reason must be empty for foreign leases"
            );
        }
        let ann_scoped = assemble_scoped(
            &store,
            &Scope {
                principal: "ann".into(),
                session: None,
            },
            None,
        )
        .unwrap();
        let ann_events = join_col(&ann_scoped, "SELECT payload FROM events ORDER BY seq");
        assert!(
            ann_events.contains("private") && !ann_events.contains("ap-1"),
            "ann keeps own LeaseAcquire reason and hides bob's approval_op_id: {ann_events}"
        );
        let ann_reasons = join_col(&ann_scoped, "SELECT reason FROM leases ORDER BY path");
        assert!(
            ann_reasons.contains("private"),
            "ann keeps own leases.reason: {ann_reasons}"
        );
        let bob_scoped = assemble_scoped(
            &store,
            &Scope {
                principal: "bob".into(),
                session: None,
            },
            None,
        )
        .unwrap();
        let bob_events = join_col(&bob_scoped, "SELECT payload FROM events ORDER BY seq");
        assert!(
            bob_events.contains("ap-1") && !bob_events.contains("private"),
            "bob keeps own lease.revoke approval_op_id and hides ann's reason: {bob_events}"
        );
        for row in bob_scoped
            .query("SELECT reason FROM leases ORDER BY path")
            .unwrap()
        {
            assert_eq!(
                row,
                vec![SqliteValue::Text(String::new().into())],
                "bob leases.reason must be empty for ann's leases"
            );
        }
        let full_events = join_col(&store, "SELECT payload FROM events ORDER BY seq");
        assert!(
            full_events.contains("private") && full_events.contains("ap-1"),
            "unscoped operator store stays whole: {full_events}"
        );
        let full_reasons = join_col(&store, "SELECT reason FROM leases ORDER BY path");
        assert!(full_reasons.contains("private"));

        // 2. Forged `lease.revoke` events must fail in `atlasd` (unknown lease, wrong token,
        //    no approval, or spent approval lacking challenge/vote).
        let run_forged = |label: &str, extra_records: Vec<(&str, &str, WitnessKind, JsonValue)>| {
            let mut log = Vec::new();
            append_rec(
                &mut log,
                "ann",
                "op-acq",
                WitnessKind::LeaseAcquire,
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val("src/a")),
                    ("lease_id", JsonValue::str_val("lease-1")),
                    ("fence_token", JsonValue::Int(1)),
                ]),
            );
            for (who, op, kind, payload) in extra_records {
                append_rec(&mut log, who, op, kind, payload);
            }
            assert!(
                HostedAtlas::rebuild_from_records(&log).is_err(),
                "{label}: HostedAtlas must reject forged lease.revoke"
            );
            let mut st = Store::new(&SCHEMA).unwrap();
            let from = st.cut().unwrap();
            let res = project(&log)
                .map_err(|e| format!("{e:?}"))
                .and_then(|s| st.apply(&from, &s, |_, _| {}).map_err(|e| format!("{e:?}")));
            assert!(
                res.is_err(),
                "{label}: atlasd must reject forged lease.revoke"
            );
        };

        run_forged(
            "unknown lease",
            vec![(
                "bob",
                "op-forged",
                WitnessKind::SessionEvent,
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val("lease.revoke")),
                    ("path", JsonValue::str_val("src/missing")),
                    ("lease_id", JsonValue::str_val("lease-9")),
                    ("fence_token", JsonValue::Int(9)),
                    ("holder", JsonValue::str_val("bob")),
                    ("revoked_by", JsonValue::str_val("bob")),
                ]),
            )],
        );
        run_forged(
            "wrong fence token",
            vec![(
                "bob",
                "op-forged",
                WitnessKind::SessionEvent,
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val("lease.revoke")),
                    ("path", JsonValue::str_val("src/a")),
                    ("lease_id", JsonValue::str_val("lease-1")),
                    ("fence_token", JsonValue::Int(99)),
                    ("holder", JsonValue::str_val("ann")),
                    ("revoked_by", JsonValue::str_val("bob")),
                    ("approval_op_id", JsonValue::str_val("ap-missing")),
                ]),
            )],
        );
        run_forged(
            "foreign without approval",
            vec![(
                "bob",
                "op-forged",
                WitnessKind::SessionEvent,
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val("lease.revoke")),
                    ("path", JsonValue::str_val("src/a")),
                    ("lease_id", JsonValue::str_val("lease-1")),
                    ("fence_token", JsonValue::Int(1)),
                    ("holder", JsonValue::str_val("ann")),
                    ("revoked_by", JsonValue::str_val("bob")),
                ]),
            )],
        );
        run_forged(
            "foreign with unspent approval_op_id",
            vec![(
                "bob",
                "op-forged",
                WitnessKind::SessionEvent,
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val("lease.revoke")),
                    ("path", JsonValue::str_val("src/a")),
                    ("lease_id", JsonValue::str_val("lease-1")),
                    ("fence_token", JsonValue::Int(1)),
                    ("holder", JsonValue::str_val("ann")),
                    ("revoked_by", JsonValue::str_val("bob")),
                    ("approval_op_id", JsonValue::str_val("ap-never-spent")),
                ]),
            )],
        );
        run_forged(
            "foreign with forged spend lacking challenge and vote",
            vec![
                (
                    "bob",
                    "op-forged",
                    WitnessKind::SessionEvent,
                    Spend::to_record("ap-no-vote", "lease.revoke", "src/a"),
                ),
                (
                    "bob",
                    "op-forged",
                    WitnessKind::SessionEvent,
                    JsonValue::obj(vec![
                        ("event", JsonValue::str_val("lease.revoke")),
                        ("path", JsonValue::str_val("src/a")),
                        ("lease_id", JsonValue::str_val("lease-1")),
                        ("fence_token", JsonValue::Int(1)),
                        ("holder", JsonValue::str_val("ann")),
                        ("revoked_by", JsonValue::str_val("bob")),
                        ("approval_op_id", JsonValue::str_val("ap-no-vote")),
                    ]),
                ),
            ],
        );
        // The request and the vote are those of `ap-1`, which ended this lease above.
        for other in ["AP-1", "ap_1", "%"] {
            run_forged(
                other,
                vec![
                    ("bob", "op-ch-1", WitnessKind::OpIntent, ch.to_record()),
                    (
                        "pat",
                        "op-vote-1",
                        WitnessKind::OpCommit,
                        vote.to_record("bob", 1),
                    ),
                    (
                        "bob",
                        "op-forged",
                        WitnessKind::SessionEvent,
                        Spend::to_record(other, "lease.revoke", "src/a"),
                    ),
                    (
                        "bob",
                        "op-forged",
                        WitnessKind::SessionEvent,
                        JsonValue::obj(vec![
                            ("event", JsonValue::str_val("lease.revoke")),
                            ("path", JsonValue::str_val("src/a")),
                            ("lease_id", JsonValue::str_val("lease-1")),
                            ("fence_token", JsonValue::Int(1)),
                            ("holder", JsonValue::str_val("ann")),
                            ("revoked_by", JsonValue::str_val("bob")),
                            ("approval_op_id", JsonValue::str_val(other)),
                        ]),
                    ),
                ],
            );
        }

        // 3. The five ways that bypassed the old SQL pattern, each paired with a one-field
        //    control accepted by both `HostedAtlas` and `atlasd`.
        let run_accepted =
            |label: &str, extra_records: Vec<(&str, &str, WitnessKind, JsonValue)>| {
                let mut log = Vec::new();
                append_rec(
                    &mut log,
                    "ann",
                    "op-acq",
                    WitnessKind::LeaseAcquire,
                    JsonValue::obj(vec![
                        ("path", JsonValue::str_val("src/a")),
                        ("lease_id", JsonValue::str_val("lease-1")),
                        ("fence_token", JsonValue::Int(1)),
                    ]),
                );
                for (who, op, kind, payload) in extra_records {
                    append_rec(&mut log, who, op, kind, payload);
                }
                let rebuilt = HostedAtlas::rebuild_from_records(&log)
                    .unwrap_or_else(|e| panic!("{label}: HostedAtlas refused control: {e:?}"));
                assert!(
                    rebuilt.leases.on("src/a").is_none(),
                    "{label}: control must close src/a in HostedAtlas"
                );
                let mut st = Store::new(&SCHEMA).unwrap();
                let from = st.cut().unwrap();
                let steps = project(&log)
                    .unwrap_or_else(|e| panic!("{label}: atlasd project refused control: {e:?}"));
                st.apply(&from, &steps, |_, _| {})
                    .unwrap_or_else(|e| panic!("{label}: atlasd apply refused control: {e:?}"));
                assert!(
                    st.query("SELECT path FROM leases WHERE valid_to_seq IS NULL")
                        .unwrap()
                        .is_empty(),
                    "{label}: control must close src/a in atlasd"
                );
            };

        let make_ch = |op_id: &str,
                       path: &str,
                       lease_id: &str,
                       token: u64,
                       comp: &str,
                       nonce: &str,
                       issued_at_ms: u64,
                       expires_at_ms: u64|
         -> ApprovalChallenge {
            let eff = lease_revoke_effect(path, lease_id, token, "ann");
            let effect_identity = eff.identity();
            let target_summary = eff.summary();
            let digest = ApprovalChallenge::compute_digest(
                op_id,
                "bob",
                &effect_identity,
                &target_summary,
                comp,
                nonce,
                expires_at_ms,
            );
            ApprovalChallenge {
                operation_id: op_id.into(),
                proposer_id: "bob".into(),
                effect: Some(eff),
                effect_identity,
                target_summary,
                compensation_summary: comp.into(),
                presence_nonce: nonce.into(),
                issued_at_ms,
                expires_at_ms,
                canonical_digest: digest,
            }
        };
        let make_vote = |target: &ApprovalChallenge,
                         digest: &str,
                         controller_chain: Vec<String>|
         -> ApprovalVote {
            ApprovalVote {
                operation_id: target.operation_id.clone(),
                presented_compensation_summary: target.compensation_summary.clone(),
                signed_challenge_digest: digest.into(),
                presence_nonce: target.presence_nonce.clone(),
                reviewer: ReviewerIdentity {
                    principal_id: "pat".into(),
                    controller_chain,
                    spawner_id: "init.supervisor".into(),
                },
                approved: true,
                cast_at_ms: 2_000,
            }
        };
        let rev_payload = |aid: &str| {
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("lease.revoke")),
                ("path", JsonValue::str_val("src/a")),
                ("lease_id", JsonValue::str_val("lease-1")),
                ("fence_token", JsonValue::Int(1)),
                ("holder", JsonValue::str_val("ann")),
                ("revoked_by", JsonValue::str_val("bob")),
                ("approval_op_id", JsonValue::str_val(aid)),
            ])
        };

        // Way 1: wildcard `%` in `approval_op_id` with an unrelated vote on `ap-other`
        // vs 1-field control where the vote targets `%`.
        let ch_other = make_ch(
            "ap-other",
            "src/z",
            "lease-9",
            9,
            "re-acquire when free",
            "nonce-other",
            1_000,
            9_000_000,
        );
        let ch_wild = make_ch(
            "%",
            "src/a",
            "lease-1",
            1,
            "re-acquire when free",
            "nonce-wild",
            1_000,
            9_000_000,
        );
        let vote_other = make_vote(&ch_other, &ch_other.canonical_digest, vec![]);
        let vote_wild = make_vote(&ch_wild, &ch_wild.canonical_digest, vec![]);
        run_forged(
            "way 1: wildcard % approval_op_id with unrelated vote",
            vec![
                (
                    "bob",
                    "op-ch-other",
                    WitnessKind::OpIntent,
                    ch_other.to_record(),
                ),
                (
                    "pat",
                    "op-vote-other",
                    WitnessKind::OpCommit,
                    vote_other.to_record("bob", 1),
                ),
                (
                    "bob",
                    "op-ch-wild",
                    WitnessKind::OpIntent,
                    ch_wild.to_record(),
                ),
                (
                    "bob",
                    "op-rev-wild",
                    WitnessKind::SessionEvent,
                    Spend::to_record("%", "lease.revoke", "src/a"),
                ),
                (
                    "bob",
                    "op-rev-wild",
                    WitnessKind::SessionEvent,
                    rev_payload("%"),
                ),
            ],
        );
        run_accepted(
            "way 1 control: vote actually targets %",
            vec![
                (
                    "bob",
                    "op-ch-other",
                    WitnessKind::OpIntent,
                    ch_other.to_record(),
                ),
                (
                    "bob",
                    "op-ch-wild",
                    WitnessKind::OpIntent,
                    ch_wild.to_record(),
                ),
                (
                    "pat",
                    "op-vote-wild",
                    WitnessKind::OpCommit,
                    vote_wild.to_record("bob", 1),
                ),
                (
                    "bob",
                    "op-rev-wild",
                    WitnessKind::SessionEvent,
                    Spend::to_record("%", "lease.revoke", "src/a"),
                ),
                (
                    "bob",
                    "op-rev-wild",
                    WitnessKind::SessionEvent,
                    rev_payload("%"),
                ),
            ],
        );

        // Way 2: approval reused across two `op_id`s (with and without post-revoke
        // `approval.return`) vs 1-field control naming a fresh approved `ap-2`.
        let ch2 = make_ch(
            "ap-2",
            "src/a",
            "lease-1",
            1,
            "re-acquire when free",
            "nonce-2",
            1_000,
            9_000_000,
        );
        let vote2 = make_vote(&ch2, &ch2.canonical_digest, vec![]);
        let way2_records = |second_aid: &str, with_return: bool| {
            let mut v = vec![
                ("bob", "op-ch-1", WitnessKind::OpIntent, ch.to_record()),
                (
                    "pat",
                    "op-vote-1",
                    WitnessKind::OpCommit,
                    vote.to_record("bob", 1),
                ),
                (
                    "bob",
                    "op-rev-1",
                    WitnessKind::SessionEvent,
                    Spend::to_record("ap-1", "lease.revoke", "src/a"),
                ),
                (
                    "bob",
                    "op-rev-1",
                    WitnessKind::SessionEvent,
                    rev_payload("ap-1"),
                ),
            ];
            if with_return {
                v.push((
                    "bob",
                    "op-ret-1",
                    WitnessKind::SessionEvent,
                    Spend::return_record("ap-1"),
                ));
            }
            v.extend([
                (
                    "ann",
                    "op-reacq",
                    WitnessKind::LeaseAcquire,
                    JsonValue::obj(vec![
                        ("path", JsonValue::str_val("src/a")),
                        ("lease_id", JsonValue::str_val("lease-1")),
                        ("fence_token", JsonValue::Int(1)),
                    ]),
                ),
                ("bob", "op-ch-2", WitnessKind::OpIntent, ch2.to_record()),
                (
                    "pat",
                    "op-vote-2",
                    WitnessKind::OpCommit,
                    vote2.to_record("bob", 1),
                ),
                (
                    "bob",
                    "op-rev-2",
                    WitnessKind::SessionEvent,
                    Spend::to_record(second_aid, "lease.revoke", "src/a"),
                ),
                (
                    "bob",
                    "op-rev-2",
                    WitnessKind::SessionEvent,
                    rev_payload(second_aid),
                ),
            ]);
            v
        };
        run_forged(
            "way 2: reuse ap-1 across op_ids",
            way2_records("ap-1", false),
        );
        run_forged(
            "way 2: reuse ap-1 after forged approval.return",
            way2_records("ap-1", true),
        );
        run_accepted(
            "way 2 control: fresh approved ap-2 on second op_id",
            way2_records("ap-2", false),
        );

        // Way 3: forged / dependent vote (`controller_chain`, bad `signed_challenge_digest`,
        // and nested-receipt non-vote `OpCommit`) vs 1-field independent valid vote controls.
        let dep_vote = make_vote(&ch, &ch.canonical_digest, vec!["bob".into()]);
        let bad_digest_vote = make_vote(&ch, "blake3:forged", vec![]);
        let way3_with_vote = |vote_payload: JsonValue| {
            vec![
                ("bob", "op-ch-1", WitnessKind::OpIntent, ch.to_record()),
                ("pat", "op-vote-1", WitnessKind::OpCommit, vote_payload),
                (
                    "bob",
                    "op-rev-1",
                    WitnessKind::SessionEvent,
                    Spend::to_record("ap-1", "lease.revoke", "src/a"),
                ),
                (
                    "bob",
                    "op-rev-1",
                    WitnessKind::SessionEvent,
                    rev_payload("ap-1"),
                ),
            ]
        };
        run_forged(
            "way 3a: dependent reviewer controller_chain includes proposer",
            way3_with_vote(dep_vote.to_record("bob", 1)),
        );
        run_forged(
            "way 3b: bad signed_challenge_digest",
            way3_with_vote(bad_digest_vote.to_record("bob", 1)),
        );
        run_forged(
            "way 3c: nested-receipt non-vote OpCommit spoofing approval.vote",
            way3_with_vote(JsonValue::obj(vec![
                ("method", JsonValue::str_val("lease.acquire")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("approved", JsonValue::Bool(true)),
                        ("method", JsonValue::str_val("approval.vote")),
                        ("operation_id", JsonValue::str_val("ap-1")),
                    ]),
                ),
            ])),
        );
        run_accepted(
            "way 3 control: independent valid approval.vote",
            way3_with_vote(vote.to_record("bob", 1)),
        );

        // Way 4: re-issued challenge with altered `compensation_summary` clearing prior vote
        // vs 1-field control keeping the same `compensation_summary`.
        let way4_records = |reissued_comp: &str| {
            let reissued = make_ch(
                "ap-1",
                "src/a",
                "lease-1",
                1,
                reissued_comp,
                "nonce-reissue",
                2_500,
                9_000_000,
            );
            vec![
                ("bob", "op-ch-1", WitnessKind::OpIntent, ch.to_record()),
                (
                    "pat",
                    "op-vote-1",
                    WitnessKind::OpCommit,
                    vote.to_record("bob", 1),
                ),
                (
                    "bob",
                    "op-ch-reissue",
                    WitnessKind::OpIntent,
                    reissued.to_record(),
                ),
                (
                    "bob",
                    "op-rev-1",
                    WitnessKind::SessionEvent,
                    Spend::to_record("ap-1", "lease.revoke", "src/a"),
                ),
                (
                    "bob",
                    "op-rev-1",
                    WitnessKind::SessionEvent,
                    rev_payload("ap-1"),
                ),
            ]
        };
        run_forged(
            "way 4: re-issued challenge alters compensation_summary and clears vote",
            way4_records("no undo"),
        );
        run_accepted(
            "way 4 control: re-issued challenge keeps identical compensation_summary",
            way4_records("re-acquire when free"),
        );

        // Way 5: out-of-order `approval.spend` before `approval.challenge` and `approval.vote`
        // vs control placing `approval.spend` after them.
        run_forged(
            "way 5: approval.spend before challenge and vote",
            vec![
                (
                    "bob",
                    "op-rev-1",
                    WitnessKind::SessionEvent,
                    Spend::to_record("ap-1", "lease.revoke", "src/a"),
                ),
                ("bob", "op-ch-1", WitnessKind::OpIntent, ch.to_record()),
                (
                    "pat",
                    "op-vote-1",
                    WitnessKind::OpCommit,
                    vote.to_record("bob", 1),
                ),
                (
                    "bob",
                    "op-rev-1",
                    WitnessKind::SessionEvent,
                    rev_payload("ap-1"),
                ),
            ],
        );
        run_accepted(
            "way 5 control: approval.spend after challenge and vote",
            vec![
                ("bob", "op-ch-1", WitnessKind::OpIntent, ch.to_record()),
                (
                    "pat",
                    "op-vote-1",
                    WitnessKind::OpCommit,
                    vote.to_record("bob", 1),
                ),
                (
                    "bob",
                    "op-rev-1",
                    WitnessKind::SessionEvent,
                    Spend::to_record("ap-1", "lease.revoke", "src/a"),
                ),
                (
                    "bob",
                    "op-rev-1",
                    WitnessKind::SessionEvent,
                    rev_payload("ap-1"),
                ),
            ],
        );

        // 4. `leased_path` on `lease.revoke` is refused and leaves a live `Projector`
        //    unchanged so the valid record at the same seq still projects cleanly.
        {
            let mut prefix = Vec::new();
            append_rec(
                &mut prefix,
                "ann",
                "op-acq-a",
                WitnessKind::LeaseAcquire,
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val("src/a")),
                    ("lease_id", JsonValue::str_val("lease-1")),
                    ("fence_token", JsonValue::Int(1)),
                ]),
            );
            append_rec(
                &mut prefix,
                "cat",
                "op-acq-other",
                WitnessKind::LeaseAcquire,
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val("src/other")),
                    ("lease_id", JsonValue::str_val("lease-2")),
                    ("fence_token", JsonValue::Int(2)),
                ]),
            );
            append_rec(
                &mut prefix,
                "bob",
                "op-ch-1",
                WitnessKind::OpIntent,
                ch.to_record(),
            );
            append_rec(
                &mut prefix,
                "pat",
                "op-vote-1",
                WitnessKind::OpCommit,
                vote.to_record("bob", 1),
            );
            append_rec(
                &mut prefix,
                "bob",
                "op-rev-1",
                WitnessKind::SessionEvent,
                Spend::to_record("ap-1", "lease.revoke", "src/a"),
            );
            let mut proj = Projector::new();
            let prefix_steps = proj.project(&prefix).unwrap();
            let prefix_seq = proj.cut().seq;
            for bad_lp in ["src/other", "../escape"] {
                let mut bad_log = prefix.clone();
                append_rec(
                    &mut bad_log,
                    "bob",
                    "op-rev-1",
                    WitnessKind::SessionEvent,
                    JsonValue::obj(vec![
                        ("event", JsonValue::str_val("lease.revoke")),
                        ("path", JsonValue::str_val("src/a")),
                        ("leased_path", JsonValue::str_val(bad_lp)),
                        ("lease_id", JsonValue::str_val("lease-1")),
                        ("fence_token", JsonValue::Int(1)),
                        ("holder", JsonValue::str_val("ann")),
                        ("revoked_by", JsonValue::str_val("bob")),
                        ("approval_op_id", JsonValue::str_val("ap-1")),
                    ]),
                );
                assert!(
                    HostedAtlas::rebuild_from_records(&bad_log).is_err(),
                    "HostedAtlas must refuse leased_path={bad_lp}"
                );
                let bad_tail = &bad_log[prefix.len()..];
                assert!(
                    proj.project(bad_tail).is_err(),
                    "Projector must refuse leased_path={bad_lp}"
                );
                assert_eq!(proj.cut().seq, prefix_seq);
            }
            let mut good_log = prefix.clone();
            append_rec(
                &mut good_log,
                "bob",
                "op-rev-1",
                WitnessKind::SessionEvent,
                rev_payload("ap-1"),
            );
            let tail_steps = proj.project(&good_log[prefix.len()..]).unwrap();
            let mut st = Store::new(&SCHEMA).unwrap();
            let from = st.cut().unwrap();
            st.apply(&from, &prefix_steps, |_, _| {}).unwrap();
            let mid = st.cut().unwrap();
            st.apply(&mid, &tail_steps, |_, _| {}).unwrap();
            assert_eq!(
                st.query("SELECT path FROM leases WHERE valid_to_seq IS NULL")
                    .unwrap(),
                vec![vec![SqliteValue::Text("src/other".into())]]
            );
        }

        // 5. Provably expired approval is refused by both `HostedAtlas` and `atlasd`, paired
        //    with an unexpired control differing only in `expires_at_ms`.
        let exp_records = |expires_at_ms: u64| {
            let ch_exp = make_ch(
                "ap-exp",
                "src/a",
                "lease-1",
                1,
                "re-acquire when free",
                "nonce-exp",
                1_000,
                expires_at_ms,
            );
            let vote_exp = make_vote(&ch_exp, &ch_exp.canonical_digest, vec![]);
            let ch_later = make_ch(
                "ap-later",
                "src/other",
                "lease-2",
                2,
                "re-acquire when free",
                "nonce-later",
                9_500_000,
                10_500_000,
            );
            vec![
                (
                    "bob",
                    "op-exp-ch",
                    WitnessKind::OpIntent,
                    ch_exp.to_record(),
                ),
                (
                    "pat",
                    "op-exp-vote",
                    WitnessKind::OpCommit,
                    vote_exp.to_record("bob", 1),
                ),
                (
                    "bob",
                    "op-later-ch",
                    WitnessKind::OpIntent,
                    ch_later.to_record(),
                ),
                (
                    "bob",
                    "op-exp-rev",
                    WitnessKind::SessionEvent,
                    Spend::to_record("ap-exp", "lease.revoke", "src/a"),
                ),
                (
                    "bob",
                    "op-exp-rev",
                    WitnessKind::SessionEvent,
                    rev_payload("ap-exp"),
                ),
            ]
        };
        run_forged(
            "expired approval (expires_at_ms=5_000 < 9_500_000)",
            exp_records(5_000),
        );
        run_accepted(
            "expired approval control (expires_at_ms=10_000_000 > 9_500_000)",
            exp_records(10_000_000),
        );
    }

    /// `fos-lvb12` / point 4: catches `ApprovalBroker::apply_for_revoke_check` ignoring errors
    /// from `take_in` (or mutating state / `applied_seq` on error): a challenge with a wrong
    /// `canonical_digest` is refused by the plane's replay (`HostedAtlas`, `ApprovalBroker`)
    /// and by the store (`atlasd::hosted::project` / `Projector`), leaving broker and
    /// projector unchanged so the control with the right digest at the same seq passes both.
    #[test]
    fn fos_lvb12_wrong_challenge_digest_refused_by_plane_and_store() {
        use hosted_plane::approvals::{ApprovalBroker, ApprovalChallenge, lease_revoke_effect};

        let eff = lease_revoke_effect("src/a", "lease-1", 1, "ann");
        let effect_identity = eff.identity();
        let target_summary = eff.summary();
        let good_digest = ApprovalChallenge::compute_digest(
            "ap-dig",
            "bob",
            &effect_identity,
            &target_summary,
            "re-acquire when free",
            "nonce-dig",
            9_000_000,
        );
        let make_challenge_rec = |digest: &str| {
            let ch = ApprovalChallenge {
                operation_id: "ap-dig".into(),
                proposer_id: "bob".into(),
                effect: Some(eff.clone()),
                effect_identity: effect_identity.clone(),
                target_summary: target_summary.clone(),
                compensation_summary: "re-acquire when free".into(),
                presence_nonce: "nonce-dig".into(),
                issued_at_ms: 1_000,
                expires_at_ms: 9_000_000,
                canonical_digest: digest.into(),
            };
            sealed(
                1,
                GENESIS_HASH,
                "bob",
                "op-ch-dig",
                WitnessKind::OpIntent,
                ch.to_record(),
            )
        };

        let bad = make_challenge_rec("blake3:wrong");
        let good = make_challenge_rec(&good_digest);

        assert!(HostedAtlas::rebuild_from_records(std::slice::from_ref(&bad)).is_err());
        assert!(ApprovalBroker::from_records(std::slice::from_ref(&bad)).is_err());
        assert!(project(std::slice::from_ref(&bad)).is_err());

        // Refusing the bad challenge leaves both broker (including `applied_seq`) and
        // `Projector` unchanged so the valid control at the same seq passes cleanly.
        let mut broker = ApprovalBroker::for_hosted();
        let before_broker = broker.clone();
        assert!(broker.apply_for_revoke_check(&bad).is_err());
        assert_eq!(broker, before_broker);
        broker.apply_for_revoke_check(&good).unwrap();

        let mut proj = Projector::new();
        assert!(proj.project(std::slice::from_ref(&bad)).is_err());
        assert_eq!(proj.cut().seq, 0);
        let steps = proj.project(std::slice::from_ref(&good)).unwrap();
        let mut st = Store::new(&SCHEMA).unwrap();
        let from = st.cut().unwrap();
        st.apply(&from, &steps, |_, _| {}).unwrap();
        assert_eq!(state(&st, 1), oracle(std::slice::from_ref(&good)));
    }

    /// `fos-lvb12`: Contact-policy `PrincipalOnly` and `ContactPair` visibility + tamper
    /// validation parity between `atlasd::hosted` and `hosted_plane::atlas::HostedAtlas`.
    #[test]
    fn fos_lvb12_contact_visibility_and_validation_parity_with_hosted_atlas() {
        use hosted_plane::session::Caller;

        let mut log = Log::new();
        register_session(&mut log, "alice", "s-alice");
        register_session(&mut log, "bob", "s-bob");
        register_session(&mut log, "carol", "s-carol");
        register_session(&mut log, "dave", "s-dave");

        // 1. Bob sets policy (`PrincipalOnly`).
        log.add(
            "bob",
            "op-pol-bob",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.contact.policy")),
                ("principal", JsonValue::str_val("bob")),
                ("policy", JsonValue::str_val("contacts_only")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("principal", JsonValue::str_val("bob")),
                        ("policy", JsonValue::str_val("contacts_only")),
                        ("previous_policy", JsonValue::str_val("open")),
                        ("changed", JsonValue::Bool(true)),
                    ]),
                ),
            ]),
        );

        // 2. Alice requests Bob (`ContactPair`: visible to alice & bob only).
        log.add(
            "alice",
            "op-req-ab",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.contact.request")),
                ("from", JsonValue::str_val("alice")),
                ("to", JsonValue::str_val("bob")),
                ("status", JsonValue::str_val("pending")),
                ("reason", JsonValue::str_val("work")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("from", JsonValue::str_val("alice")),
                        ("to", JsonValue::str_val("bob")),
                        ("status", JsonValue::str_val("pending")),
                        ("reason", JsonValue::str_val("work")),
                        ("changed", JsonValue::Bool(true)),
                    ]),
                ),
            ]),
        );

        // 3. Bob approves Alice (`ContactPair`: visible to alice & bob only).
        log.add(
            "bob",
            "op-resp-ab",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.contact.respond")),
                ("from", JsonValue::str_val("alice")),
                ("to", JsonValue::str_val("bob")),
                ("accept", JsonValue::Bool(true)),
                ("status", JsonValue::str_val("approved")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("from", JsonValue::str_val("alice")),
                        ("to", JsonValue::str_val("bob")),
                        ("status", JsonValue::str_val("approved")),
                        ("approved", JsonValue::Bool(true)),
                        ("changed", JsonValue::Bool(true)),
                    ]),
                ),
            ]),
        );

        // 4. Bob blocks Carol without a prior request (`ContactPair`: visible to carol & bob only).
        log.add(
            "bob",
            "op-blk-cb",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.contact.respond")),
                ("from", JsonValue::str_val("carol")),
                ("to", JsonValue::str_val("bob")),
                ("accept", JsonValue::Bool(false)),
                ("status", JsonValue::str_val("blocked")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("from", JsonValue::str_val("carol")),
                        ("to", JsonValue::str_val("bob")),
                        ("status", JsonValue::str_val("blocked")),
                        ("approved", JsonValue::Bool(false)),
                        ("changed", JsonValue::Bool(true)),
                    ]),
                ),
            ]),
        );

        let full = copy(&log.records, 4);
        assert_eq!(state(&full, log.records.len() as u64), oracle(&log.records));
        // Batch size 1 splits `request` and `respond` across separate batches; `Projector`
        // and `query::project_records` must carry `ContactStore` across every batch cleanly.
        let one_by_one = copy(&log.records, 1);
        assert_eq!(
            state(&one_by_one, log.records.len() as u64),
            oracle(&log.records)
        );
        let via_query = crate::query::project_records(&log.records).unwrap();
        assert_eq!(
            state(&via_query, log.records.len() as u64),
            oracle(&log.records)
        );
        let atlas = HostedAtlas::rebuild_from_records(&log.records).unwrap();

        let expected: [(&str, &[&str]); 4] = [
            ("alice", &["op-req-ab", "op-resp-ab"]),
            (
                "bob",
                &["op-blk-cb", "op-pol-bob", "op-req-ab", "op-resp-ab"],
            ),
            ("carol", &["op-blk-cb"]),
            ("dave", &[]),
        ];

        for (who, want_ops) in expected {
            let scoped = assemble_scoped(
                &full,
                &Scope {
                    principal: who.into(),
                    session: None,
                },
                None,
            )
            .unwrap();
            let got_ops: Vec<String> = scoped
                .query("SELECT DISTINCT op_id FROM operations ORDER BY op_id")
                .unwrap()
                .into_iter()
                .map(|r| match &r[0] {
                    SqliteValue::Text(s) => s.to_string(),
                    other => panic!("unexpected op_id {other:?}"),
                })
                .collect();
            let want_vec: Vec<String> = want_ops.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(got_ops, want_vec, "atlasd scoped operations for `{who}`");

            let got_ev_ops: Vec<String> = scoped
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
            assert_eq!(got_ev_ops, want_vec, "atlasd scoped events for `{who}`");

            // Dense sequence numbering 1..=N with zero gaps.
            let seqs: Vec<i64> = scoped
                .query("SELECT seq FROM events ORDER BY seq")
                .unwrap()
                .into_iter()
                .map(|r| match &r[0] {
                    SqliteValue::Integer(n) => *n,
                    other => panic!("unexpected seq {other:?}"),
                })
                .collect();
            let dense: Vec<i64> = (1..=seqs.len() as i64).collect();
            assert_eq!(seqs, dense, "scoped events for `{who}` must be dense");

            // Exact parity with `HostedAtlas::query_for`.
            let mut caller = Caller::local(who);
            caller.operator = false;
            let mut oracle_ops: Vec<String> = atlas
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
            oracle_ops.sort();
            assert_eq!(got_ops, oracle_ops, "HostedAtlas parity for `{who}`");
        }

        // Valid incremental continuation onto `base_proj` succeeds (`bob` transitions from
        // `contacts_only` -> `auto` with `previous_policy: "contacts_only"`), while a fresh
        // `Projector::new()` cannot jump into the middle of the log (`OutOfOrder`).
        let valid_next = log.next(
            "bob",
            "op-pol-bob-auto",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.contact.policy")),
                ("principal", JsonValue::str_val("bob")),
                ("policy", JsonValue::str_val("auto")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("principal", JsonValue::str_val("bob")),
                        ("policy", JsonValue::str_val("auto")),
                        ("previous_policy", JsonValue::str_val("contacts_only")),
                        ("changed", JsonValue::Bool(true)),
                    ]),
                ),
            ]),
        );
        let base_proj = projector_after(&log.records);
        assert_eq!(base_proj.cut(), &full.cut().unwrap());
        let mut inc_proj = base_proj.clone();
        assert!(
            inc_proj.project(std::slice::from_ref(&valid_next)).is_ok(),
            "Projector built from prior records must accept valid stateful continuation"
        );
        assert!(
            matches!(
                Projector::new().project(std::slice::from_ref(&valid_next)),
                Err(ProjectError::OutOfOrder { wanted: 1, .. })
            ),
            "fresh Projector must refuse mid-log record as OutOfOrder"
        );

        // One damaged log per rule of `ContactStore::check` (stateless AND stateful,
        // including forged top-level fields with an honest receipt below): every one must
        // be refused identically as `ChainTampered` by `HostedAtlas` AND refused by
        // `atlasd` (full `Projector`, `query::project_records`, and incremental `Projector`).
        let oversized = "x".repeat(hosted_plane::contacts::MAX_CONTACT_REASON_BYTES + 1);
        let tampered_cases: Vec<(&str, &str, WitnessKind, JsonValue)> = vec![
            // Forged top-level field with honest receipt below (6 cases).
            (
                "policy-forged-owner",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.policy")),
                    ("principal", JsonValue::str_val("bob")),
                    ("policy", JsonValue::str_val("block_all")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("principal", JsonValue::str_val("alice")),
                            ("policy", JsonValue::str_val("block_all")),
                            ("previous_policy", JsonValue::str_val("open")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-approved-on-new-link",
                "dave",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("dave")),
                    ("to", JsonValue::str_val("alice")),
                    ("status", JsonValue::str_val("approved")),
                    ("reason", JsonValue::str_val("")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("dave")),
                            ("to", JsonValue::str_val("alice")),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", JsonValue::str_val("")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-blocked-on-new-link",
                "dave",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("dave")),
                    ("to", JsonValue::str_val("alice")),
                    ("status", JsonValue::str_val("blocked")),
                    ("reason", JsonValue::str_val("")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("dave")),
                            ("to", JsonValue::str_val("alice")),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", JsonValue::str_val("")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-pending-on-approved-link",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("alice")),
                    ("to", JsonValue::str_val("bob")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val("work")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("alice")),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("approved")),
                            ("reason", JsonValue::str_val("work")),
                            ("changed", JsonValue::Bool(false)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-overwrites-reason-on-approved-link",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("alice")),
                    ("to", JsonValue::str_val("bob")),
                    ("status", JsonValue::str_val("approved")),
                    ("reason", JsonValue::str_val("forged-new-reason")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("alice")),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("approved")),
                            ("reason", JsonValue::str_val("work")),
                            ("changed", JsonValue::Bool(false)),
                        ]),
                    ),
                ]),
            ),
            (
                "respond-status-mismatch",
                "bob",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.respond")),
                    ("from", JsonValue::str_val("alice")),
                    ("to", JsonValue::str_val("bob")),
                    ("accept", JsonValue::Bool(true)),
                    ("status", JsonValue::str_val("blocked")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("alice")),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("approved")),
                            ("approved", JsonValue::Bool(true)),
                            ("changed", JsonValue::Bool(false)),
                        ]),
                    ),
                ]),
            ),
            // Policy validation rules.
            (
                "policy-archive-importer",
                ARCHIVE_IMPORTER_PRINCIPAL,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.policy")),
                    ("principal", JsonValue::str_val(ARCHIVE_IMPORTER_PRINCIPAL)),
                    ("policy", JsonValue::str_val("auto")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("principal", JsonValue::str_val(ARCHIVE_IMPORTER_PRINCIPAL)),
                            ("policy", JsonValue::str_val("auto")),
                            ("previous_policy", JsonValue::str_val("open")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "policy-invalid-principal",
                "bad name",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.policy")),
                    ("principal", JsonValue::str_val("bad name")),
                    ("policy", JsonValue::str_val("auto")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("principal", JsonValue::str_val("bad name")),
                            ("policy", JsonValue::str_val("auto")),
                            ("previous_policy", JsonValue::str_val("open")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "policy-unknown-value",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.policy")),
                    ("principal", JsonValue::str_val("alice")),
                    ("policy", JsonValue::str_val("bogus")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("principal", JsonValue::str_val("alice")),
                            ("policy", JsonValue::str_val("bogus")),
                            ("previous_policy", JsonValue::str_val("open")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "policy-wrong-previous-stateful",
                "bob",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.policy")),
                    ("principal", JsonValue::str_val("bob")),
                    ("policy", JsonValue::str_val("auto")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("principal", JsonValue::str_val("bob")),
                            ("policy", JsonValue::str_val("auto")),
                            ("previous_policy", JsonValue::str_val("open")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "policy-wrong-changed-stateful",
                "bob",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.policy")),
                    ("principal", JsonValue::str_val("bob")),
                    ("policy", JsonValue::str_val("contacts_only")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("principal", JsonValue::str_val("bob")),
                            ("policy", JsonValue::str_val("contacts_only")),
                            ("previous_policy", JsonValue::str_val("contacts_only")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "policy-extra-receipt-field",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.policy")),
                    ("principal", JsonValue::str_val("alice")),
                    ("policy", JsonValue::str_val("auto")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("principal", JsonValue::str_val("alice")),
                            ("policy", JsonValue::str_val("auto")),
                            ("previous_policy", JsonValue::str_val("open")),
                            ("changed", JsonValue::Bool(true)),
                            ("extra", JsonValue::Bool(false)),
                        ]),
                    ),
                ]),
            ),
            // Request validation rules.
            (
                "request-archive-importer",
                ARCHIVE_IMPORTER_PRINCIPAL,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val(ARCHIVE_IMPORTER_PRINCIPAL)),
                    ("to", JsonValue::str_val("bob")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val("")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val(ARCHIVE_IMPORTER_PRINCIPAL)),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", JsonValue::str_val("")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-invalid-principal",
                "bad name",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("bad name")),
                    ("to", JsonValue::str_val("bob")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val("")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("bad name")),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", JsonValue::str_val("")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-forged-from",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("bob")),
                    ("to", JsonValue::str_val("carol")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val("")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("bob")),
                            ("to", JsonValue::str_val("carol")),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", JsonValue::str_val("")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-invalid-to",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("alice")),
                    ("to", JsonValue::str_val("bad name")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val("")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("alice")),
                            ("to", JsonValue::str_val("bad name")),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", JsonValue::str_val("")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-self",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("alice")),
                    ("to", JsonValue::str_val("alice")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val("")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("alice")),
                            ("to", JsonValue::str_val("alice")),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", JsonValue::str_val("")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-oversized-reason",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("alice")),
                    ("to", JsonValue::str_val("dave")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val(oversized.as_str())),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("alice")),
                            ("to", JsonValue::str_val("dave")),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", JsonValue::str_val(oversized.as_str())),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-pending-on-blocked-link",
                "carol",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("carol")),
                    ("to", JsonValue::str_val("bob")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val("")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("carol")),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("blocked")),
                            ("reason", JsonValue::str_val("")),
                            ("changed", JsonValue::Bool(false)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-overwrites-reason-on-blocked-link",
                "carol",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("carol")),
                    ("to", JsonValue::str_val("bob")),
                    ("status", JsonValue::str_val("blocked")),
                    ("reason", JsonValue::str_val("forged")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("carol")),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("blocked")),
                            ("reason", JsonValue::str_val("")),
                            ("changed", JsonValue::Bool(false)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-wrong-changed-on-blocked-link",
                "carol",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("carol")),
                    ("to", JsonValue::str_val("bob")),
                    ("status", JsonValue::str_val("blocked")),
                    ("reason", JsonValue::str_val("")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("carol")),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("blocked")),
                            ("reason", JsonValue::str_val("")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-wrong-changed-on-new-link",
                "dave",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("dave")),
                    ("to", JsonValue::str_val("alice")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val("hi")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("dave")),
                            ("to", JsonValue::str_val("alice")),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", JsonValue::str_val("hi")),
                            ("changed", JsonValue::Bool(false)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-spoofed-receipt-reason-text",
                "dave",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("dave")),
                    ("to", JsonValue::str_val("alice")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val("real")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("dave")),
                            ("to", JsonValue::str_val("alice")),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", JsonValue::str_val("spoofed")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-marked-object-receipt-reason",
                "dave",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("dave")),
                    ("to", JsonValue::str_val("alice")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val("real")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("dave")),
                            ("to", JsonValue::str_val("alice")),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", hosted_plane::reply::untrusted("real", "dave")),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "request-empty-object-receipt-reason",
                "dave",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("dave")),
                    ("to", JsonValue::str_val("alice")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val("real")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("dave")),
                            ("to", JsonValue::str_val("alice")),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", JsonValue::obj(vec![])),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            // Respond validation rules.
            (
                "respond-archive-importer",
                ARCHIVE_IMPORTER_PRINCIPAL,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.respond")),
                    ("from", JsonValue::str_val("alice")),
                    ("to", JsonValue::str_val(ARCHIVE_IMPORTER_PRINCIPAL)),
                    ("accept", JsonValue::Bool(false)),
                    ("status", JsonValue::str_val("blocked")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("alice")),
                            ("to", JsonValue::str_val(ARCHIVE_IMPORTER_PRINCIPAL)),
                            ("status", JsonValue::str_val("blocked")),
                            ("approved", JsonValue::Bool(false)),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "respond-invalid-principal",
                "bad name",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.respond")),
                    ("from", JsonValue::str_val("alice")),
                    ("to", JsonValue::str_val("bad name")),
                    ("accept", JsonValue::Bool(false)),
                    ("status", JsonValue::str_val("blocked")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("alice")),
                            ("to", JsonValue::str_val("bad name")),
                            ("status", JsonValue::str_val("blocked")),
                            ("approved", JsonValue::Bool(false)),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "respond-invalid-from",
                "bob",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.respond")),
                    ("from", JsonValue::str_val("bad name")),
                    ("to", JsonValue::str_val("bob")),
                    ("accept", JsonValue::Bool(false)),
                    ("status", JsonValue::str_val("blocked")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("bad name")),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("blocked")),
                            ("approved", JsonValue::Bool(false)),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "respond-self",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.respond")),
                    ("from", JsonValue::str_val("alice")),
                    ("to", JsonValue::str_val("alice")),
                    ("accept", JsonValue::Bool(false)),
                    ("status", JsonValue::str_val("blocked")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("alice")),
                            ("to", JsonValue::str_val("alice")),
                            ("status", JsonValue::str_val("blocked")),
                            ("approved", JsonValue::Bool(false)),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "respond-accept-without-link",
                "bob",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.respond")),
                    ("from", JsonValue::str_val("dave")),
                    ("to", JsonValue::str_val("bob")),
                    ("accept", JsonValue::Bool(true)),
                    ("status", JsonValue::str_val("approved")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("dave")),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("approved")),
                            ("approved", JsonValue::Bool(true)),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "respond-forged-to",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.respond")),
                    ("from", JsonValue::str_val("dave")),
                    ("to", JsonValue::str_val("bob")),
                    ("accept", JsonValue::Bool(false)),
                    ("status", JsonValue::str_val("blocked")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("dave")),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("blocked")),
                            ("approved", JsonValue::Bool(false)),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "respond-wrong-changed-on-already-approved",
                "bob",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.respond")),
                    ("from", JsonValue::str_val("alice")),
                    ("to", JsonValue::str_val("bob")),
                    ("accept", JsonValue::Bool(true)),
                    ("status", JsonValue::str_val("approved")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("alice")),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("approved")),
                            ("approved", JsonValue::Bool(true)),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            (
                "respond-wrong-changed-on-already-blocked",
                "bob",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.respond")),
                    ("from", JsonValue::str_val("carol")),
                    ("to", JsonValue::str_val("bob")),
                    ("accept", JsonValue::Bool(false)),
                    ("status", JsonValue::str_val("blocked")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("carol")),
                            ("to", JsonValue::str_val("bob")),
                            ("status", JsonValue::str_val("blocked")),
                            ("approved", JsonValue::Bool(false)),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            ),
            // Forbidden record kinds for contact mutations.
            (
                "contact-op-intent",
                "alice",
                WitnessKind::OpIntent,
                JsonValue::obj(vec![("method", JsonValue::str_val("mail.contact.policy"))]),
            ),
            (
                "contact-request-done",
                "alice",
                WitnessKind::SessionEvent,
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val("request.done")),
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("operator", JsonValue::Bool(false)),
                    ("receipt", JsonValue::obj(vec![])),
                ]),
            ),
        ];

        let check_tampered =
            |log: &Log, base_proj: &Projector, cases: Vec<(&str, &str, WitnessKind, JsonValue)>| {
                for (label, who, kind, payload) in cases {
                    let bad_rec = log.next(who, &format!("op-bad-{label}"), kind, payload);
                    let mut probe_records = log.records.clone();
                    probe_records.push(bad_rec.clone());

                    assert!(
                        matches!(
                            HostedAtlas::rebuild_from_records(&probe_records),
                            Err(hosted_plane::witness::PlaneError::ChainTampered(_))
                        ),
                        "HostedAtlas must refuse `{label}` as ChainTampered"
                    );
                    assert!(
                        Projector::new().project(&probe_records).is_err(),
                        "atlasd full Projector must refuse `{label}`"
                    );
                    assert!(
                        crate::query::project_records(&probe_records).is_err(),
                        "atlasd query::project_records must refuse `{label}`"
                    );
                    let mut resumed = base_proj.clone();
                    assert!(
                        resumed.project(std::slice::from_ref(&bad_rec)).is_err(),
                        "atlasd incremental Projector must refuse `{label}`"
                    );
                    assert_eq!(
                        resumed.cut(),
                        base_proj.cut(),
                        "failed incremental Projector must leave cut unchanged for `{label}`"
                    );
                }
            };

        check_tampered(&log, &base_proj, tampered_cases);

        // Pending-link reason update with wrong `changed` (both directions).
        log.add(
            "dave",
            "op-req-da-pending",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.contact.request")),
                ("from", JsonValue::str_val("dave")),
                ("to", JsonValue::str_val("alice")),
                ("status", JsonValue::str_val("pending")),
                ("reason", JsonValue::str_val("first")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("from", JsonValue::str_val("dave")),
                        ("to", JsonValue::str_val("alice")),
                        ("status", JsonValue::str_val("pending")),
                        ("reason", JsonValue::str_val("first")),
                        ("changed", JsonValue::Bool(true)),
                    ]),
                ),
            ]),
        );
        let pending_proj = projector_after(&log.records);
        check_tampered(
            &log,
            &pending_proj,
            vec![
                (
                    "request-pending-reason-update-wrong-changed",
                    "dave",
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("mail.contact.request")),
                        ("from", JsonValue::str_val("dave")),
                        ("to", JsonValue::str_val("alice")),
                        ("status", JsonValue::str_val("pending")),
                        ("reason", JsonValue::str_val("second")),
                        (
                            "receipt",
                            JsonValue::obj(vec![
                                ("from", JsonValue::str_val("dave")),
                                ("to", JsonValue::str_val("alice")),
                                ("status", JsonValue::str_val("pending")),
                                ("reason", JsonValue::str_val("second")),
                                ("changed", JsonValue::Bool(false)),
                            ]),
                        ),
                    ]),
                ),
                (
                    "request-pending-same-reason-wrong-changed",
                    "dave",
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("mail.contact.request")),
                        ("from", JsonValue::str_val("dave")),
                        ("to", JsonValue::str_val("alice")),
                        ("status", JsonValue::str_val("pending")),
                        ("reason", JsonValue::str_val("first")),
                        (
                            "receipt",
                            JsonValue::obj(vec![
                                ("from", JsonValue::str_val("dave")),
                                ("to", JsonValue::str_val("alice")),
                                ("status", JsonValue::str_val("pending")),
                                ("reason", JsonValue::str_val("first")),
                                ("changed", JsonValue::Bool(true)),
                            ]),
                        ),
                    ]),
                ),
            ],
        );
        // Valid pending-link reason update (`"first"` -> `"second"`, `changed: true`) succeeds.
        let valid_pending_update = log.next(
            "dave",
            "op-req-da-second",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.contact.request")),
                ("from", JsonValue::str_val("dave")),
                ("to", JsonValue::str_val("alice")),
                ("status", JsonValue::str_val("pending")),
                ("reason", JsonValue::str_val("second")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("from", JsonValue::str_val("dave")),
                        ("to", JsonValue::str_val("alice")),
                        ("status", JsonValue::str_val("pending")),
                        ("reason", JsonValue::str_val("second")),
                        ("changed", JsonValue::Bool(true)),
                    ]),
                ),
            ]),
        );
        assert!(
            pending_proj
                .clone()
                .project(std::slice::from_ref(&valid_pending_update))
                .is_ok(),
            "valid pending-link reason update must succeed"
        );

        // Multi-record mid-batch failure: projecting `[valid_pending_update, bad_after_valid]`
        // must fail AND leave both `mid_proj.cut()` and `mid_proj`'s internal `ContactStore`
        // untouched, so projecting `valid_pending_update` alone afterward still succeeds
        // (it would fail as `changed: true` on an already-`"second"` reason if leaked).
        let bad_after_valid_payload = JsonValue::obj(vec![
            ("method", JsonValue::str_val("mail.contact.request")),
            ("from", JsonValue::str_val("dave")),
            ("to", JsonValue::str_val("alice")),
            ("status", JsonValue::str_val("pending")),
            ("reason", JsonValue::str_val("second")),
            (
                "receipt",
                JsonValue::obj(vec![
                    ("from", JsonValue::str_val("dave")),
                    ("to", JsonValue::str_val("alice")),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val("second")),
                    ("changed", JsonValue::Bool(true)),
                ]),
            ),
        ]);
        let bad_after_valid = sealed(
            valid_pending_update.seq + 1,
            &valid_pending_update.record_hash,
            "dave",
            "op-req-da-bad-second",
            WitnessKind::OpCommit,
            bad_after_valid_payload,
        );
        let mut mid_proj = pending_proj.clone();
        assert!(
            mid_proj
                .project(&[valid_pending_update.clone(), bad_after_valid])
                .is_err(),
            "mid-batch tampered contact record must fail Projector::project"
        );
        assert_eq!(
            mid_proj.cut(),
            pending_proj.cut(),
            "failed multi-record batch must leave Projector::cut unchanged"
        );
        assert!(
            mid_proj
                .project(std::slice::from_ref(&valid_pending_update))
                .is_ok(),
            "failed multi-record batch must leave Projector's ContactStore unchanged"
        );
    }

    /// `fos-s37n`: catches an `atlasd` projector that rejects `SessionEvent("session.renew")`
    /// as unknown, disagrees with `HostedAtlas` on full-log prefix projections or session
    /// `event_seqs`, diverges from `HostedAtlas::query_for` on scoped non-operator visibility
    /// (with hidden mail shifting dense positions), or stops failing closed on unknown
    /// `SessionEvent` names.
    #[test]
    fn session_renew_projects_and_matches_hosted_atlas_views() {
        let mut log = Log::new();
        log.add(
            "agent:ada",
            "op-ada-register",
            WitnessKind::SessionRegister,
            introduced("s-ada-1", "agent", None, (1_000_000, 87_400_000)),
        );
        register_session(&mut log, "agent:bob", "s-bob-1");

        // Hidden mail from ada (invisible to bob), shifting raw seq vs bob's scoped seq.
        add_committed_mail(
            &mut log,
            "agent:ada",
            Some("s-ada-1"),
            "op-ada-mail",
            "msg_1",
            "k-ada-1",
            ("agent:carol", "private", "blake3:aa"),
        );

        // Public `session.renew` for ada, followed by `session.end` for bob.
        log.add(
            "agent:ada",
            "op-ada-renew",
            WitnessKind::SessionEvent,
            renewed("s-ada-1", 10_000_000, 96_400_000),
        );
        log.add(
            "agent:bob",
            "op-bob-end",
            WitnessKind::SessionEvent,
            object(&[("event", "session.end"), ("session_id", "s-bob-1")]),
        );

        // 1. Full projection matches `HostedAtlas` at every prefix `0..=len`.
        let full = copy(&log.records, 2);
        for n in 0..=log.records.len() {
            assert_eq!(
                state(&full, n as u64),
                oracle(&log.records[..n]),
                "full SQL vs HostedAtlas diverged at prefix {n}"
            );
        }

        // 2. Scoped non-operator view for bob sees `session.renew` (Public) and hides
        //    ada's private mail, matching `HostedAtlas::query_for(&bob_caller)`.
        let bob_scoped = assemble_scoped(
            &full,
            &Scope {
                principal: "agent:bob".into(),
                session: Some("s-bob-1".into()),
            },
            None,
        )
        .unwrap();
        let scoped_events: Vec<(i64, String)> = bob_scoped
            .query("SELECT seq, COALESCE(event, kind) FROM events ORDER BY seq")
            .unwrap()
            .into_iter()
            .map(|r| match (&r[0], &r[1]) {
                (SqliteValue::Integer(s), SqliteValue::Text(ev)) => (*s, ev.to_string()),
                other => panic!("unexpected event row {other:?}"),
            })
            .collect();
        assert_eq!(
            scoped_events,
            vec![
                (1, "SessionRegister".to_owned()),
                (2, "SessionRegister".to_owned()),
                (3, "session.renew".to_owned()),
                (4, "session.end".to_owned()),
            ]
        );

        let atlas = HostedAtlas::rebuild_from_records(&log.records).unwrap();
        let mut bob_caller = hosted_plane::session::Caller::local("agent:bob");
        bob_caller.operator = false;
        bob_caller.session = Some("s-bob-1".into());
        let oracle_scoped = atlas.query_for(&bob_caller);
        assert_eq!(
            oracle_scoped.get("applied_seq").and_then(JsonValue::as_u64),
            Some(4),
            "HostedAtlas scoped applied_seq must match atlasd visible count: {oracle_scoped:?}"
        );
        let sql_scoped_state = state(&bob_scoped, 4);
        assert_eq!(
            sql_scoped_state.get("sessions"),
            oracle_scoped.get("sessions"),
            "scoped SQL sessions (including session.renew event_seqs) must match HostedAtlas::query_for"
        );
        assert_eq!(
            sql_scoped_state.get("mail"),
            oracle_scoped.get("mail"),
            "scoped SQL mail must hide ada's mail identically to HostedAtlas::query_for"
        );

        // 3. Negative control: an unknown `SessionEvent` name still fails closed.
        let unknown = log.next(
            "agent:ada",
            "op-unknown-ev",
            WitnessKind::SessionEvent,
            object(&[("event", "session.forged_unknown")]),
        );
        let mut seen = Projector::new();
        seen.project(&log.records).unwrap();
        let err = seen.project(&[unknown]).unwrap_err();
        assert!(
            matches!(err, ProjectError::Unknown { ref kind, .. } if kind == "session_event:session.forged_unknown"),
            "unknown SessionEvent must still fail closed: {err:?}"
        );
    }

    /// `fos-lvb12`: catches a projector that keeps a lease open whose session is over, closes
    /// one of another session, or reads an older log, whose leases name no session, in
    /// another way than the plane.
    #[test]
    fn fos_lvb12_the_end_of_a_session_closes_the_leases_that_the_plane_ends() {
        const REGISTER: WitnessKind = WitnessKind::SessionRegister;
        const ACQUIRE: WitnessKind = WitnessKind::LeaseAcquire;
        const EVENT: WitnessKind = WitnessKind::SessionEvent;
        const ALL: [&str; 7] = ["a", "b", "c", "k", "none", "t", "u"];
        let agent = |sid: &str, spawner| introduced(sid, "agent", spawner, (1_000, 86_401_000));
        let lease = |number: i64, path: &str, sid: Option<&str>| {
            let id = format!("lease-{number}");
            let mut lease = object(&[("path", path), ("lease_id", &id)]);
            lease = with(lease, "fence_token", JsonValue::Int(number));
            lease = with(lease, "expires_at_ms", JsonValue::Int(80_000_000));
            match sid {
                Some(sid) => with(lease, "session_id", JsonValue::str_val(sid)),
                None => lease,
            }
        };
        let renewal = |lease| with(lease, "event", JsonValue::str_val("lease.renew"));
        let end = |sid: &str| object(&[("event", "session.end"), ("session_id", sid)]);

        for older in [false, true] {
            let named = |sid: Option<&'static str>| sid.filter(|_| !older);
            let mut log = Log::new();
            let mut ops = 0;
            let mut add = |log: &mut Log, who: &str, kind, payload| {
                ops += 1;
                log.add(who, &format!("op-{ops}"), kind, payload);
            };
            for (who, sid, spawner) in [
                ("ann", "s-ann", None),
                ("kid", "s-kid", Some("s-ann")),
                ("tot", "s-tot", Some("s-kid")),
                ("cub", "s-cub", Some("s-kid")),
                ("bob", "s-bob", None),
            ] {
                add(&mut log, who, REGISTER, agent(sid, spawner));
            }
            // Two sessions of one name, which only an older server let live side by side.
            register_session(&mut log, "cy", "s-cy-1");
            register_session(&mut log, "cy", "s-cy-2");
            for (number, who, path, sid) in [
                (1, "ann", "a", Some("s-ann")),
                (2, "kid", "k", Some("s-kid")),
                (3, "tot", "t", Some("s-tot")),
                (4, "bob", "b", Some("s-bob")),
                (5, "cy", "c", Some("s-cy-1")),
                (6, "ann", "none", None),
                (7, "cub", "u", Some("s-cub")),
            ] {
                add(&mut log, who, ACQUIRE, lease(number, path, named(sid)));
            }
            // A renewal takes the lease over. If its record names no session, it has none.
            for (number, who, path, sid) in [(5, "cy", "c", Some("s-cy-2")), (4, "bob", "b", None)]
            {
                let renewal = renewal(lease(number, path, named(sid)));
                add(&mut log, who, EVENT, renewal);
            }
            for (who, sid, left) in [
                ("cub", "s-cub", &["a", "b", "c", "k", "none", "t"][..]),
                ("ann", "s-ann", &["b", "c", "none"]),
                ("cy", "s-cy-1", &["b", "c", "none"]),
                ("cy", "s-cy-2", &["b", "none"]),
                ("bob", "s-bob", &["b", "none"]),
            ] {
                add(&mut log, who, EVENT, end(sid));
                let held = log.atlas.leases.all().map(|lease| lease.path.as_str());
                let held: Vec<&str> = held.collect();
                assert_eq!(held, if older { &ALL[..] } else { left }, "{sid}");
            }

            let full = copy(&log.records, 3);
            for n in 0..=log.records.len() {
                let plane = oracle(&log.records[..n]);
                assert_eq!(state(&full, n as u64), plane, "older {older}, record {n}");
            }
            let scope = Scope {
                principal: "bob".into(),
                session: Some("s-bob".into()),
            };
            let scoped = assemble_scoped(&full, &scope, None).unwrap();
            let mut bob = hosted_plane::session::Caller::local("bob");
            bob.operator = false;
            bob.session = scope.session;
            let atlas = HostedAtlas::rebuild_from_records(&log.records).unwrap();
            let shown = atlas.query_for(&bob);
            let seq = shown.get("applied_seq").and_then(JsonValue::as_u64);
            let scoped = state(&scoped, seq.unwrap());
            assert_eq!(scoped.get("leases"), shown.get("leases"), "older {older}");

            // What names no session in the place for one stops both, for the same reason.
            for wrong in [JsonValue::str_val(""), JsonValue::Null, JsonValue::Int(1)] {
                let lease = with(lease(6, "none", None), "session_id", wrong);
                for (kind, payload) in [(ACQUIRE, lease.clone()), (EVENT, renewal(lease))] {
                    let mut records = log.records.clone();
                    records.push(log.next("ann", "op-wrong", kind, payload));
                    let plane = HostedAtlas::rebuild_from_records(&records).unwrap_err();
                    let here = Projector::new().project(&records).unwrap_err();
                    assert!(
                        matches!(&here, ProjectError::Invalid { why, .. } if *why == plane.to_string()),
                        "{here:?} but {plane}"
                    );
                    assert!(plane.to_string().contains("session_id"), "{plane}");
                }
            }
        }

        // No number of leases is too large for the one record that ends them.
        let mut log = Log::new();
        log.add("ann", "op-0", REGISTER, agent("s-ann", None));
        for number in 1..=600 {
            let lease = lease(number, &format!("p{number}"), Some("s-ann"));
            log.add("ann", &format!("op-{number}"), ACQUIRE, lease);
        }
        assert_eq!(log.atlas.leases.all().count(), 600);
        log.add("ann", "op-end", EVENT, end("s-ann"));
        assert_eq!(log.atlas.leases.all().count(), 0);
        let last = log.records.len();
        let full = copy(&log.records, 50);
        assert_eq!(state(&full, last as u64), oracle(&log.records));
        let closed = format!("SELECT COUNT(*) FROM leases WHERE valid_to_seq = {last}");
        let closed = full.query(&closed).unwrap();
        assert_eq!(closed[0][0], SqliteValue::Integer(600));

        // In a log from before session numbers were unique, two sessions can have started
        // each other.
        let (log, mut table) = (Log::new(), LeaseTable::default());
        let ends = |table: &LeaseTable, sid: &str| {
            let end = log.next("x", "op-end", EVENT, end(sid));
            table.ended_with_session(&end).len()
        };
        for (kind, payload) in [
            (REGISTER, agent("s-x", Some("s-y"))),
            (REGISTER, agent("s-y", Some("s-x"))),
            (ACQUIRE, lease(1, "p", Some("s-x"))),
        ] {
            table.apply(&log.next("x", "op-x", kind, payload)).unwrap();
        }
        let ends = ["s-x", "s-y", "s-z"].map(|sid| ends(&table, sid));
        assert_eq!(ends, [1, 1, 0]);
    }

    /// `fos-s37n`: catches a projector that takes a session record that the plane refuses to
    /// open a log with: every rule of a renewal, and those of a session with a secret. Each
    /// refusal must be the plane's own, word for word, at the record that breaks the rule.
    #[test]
    fn a_session_record_that_the_plane_refuses_stops_the_projector() {
        const REGISTER: WitnessKind = WitnessKind::SessionRegister;
        const EVENT: WitnessKind = WitnessKind::SessionEvent;
        let mut log = Log::new();
        for (who, payload) in [
            (
                "agent:ada",
                introduced("s-ada", "agent", None, (1_000_000, 87_400_000)),
            ),
            (
                "person:op",
                introduced("s-op", "operator", None, (1_000_000, 87_400_000)),
            ),
            (
                "agent:kid",
                introduced("s-kid", "agent", Some("s-ada"), (2_000_000, 87_400_000)),
            ),
            (
                "agent:bob",
                introduced("s-bob", "agent", None, (2_000_000, 88_400_000)),
            ),
            (
                "agent:eve",
                introduced("s-eve", "agent", None, (3_000_000, 3_500_000)),
            ),
            (
                "agent:ron",
                with(
                    introduced("s-ron", "agent", None, (3_000_000, 89_400_000)),
                    "read_only",
                    JsonValue::Bool(true),
                ),
            ),
        ] {
            log.add(who, &format!("op-{who}"), REGISTER, payload);
        }
        let end = object(&[("event", "session.end"), ("session_id", "s-bob")]);
        log.add("agent:bob", "op-bob-end", EVENT, end);

        let without = |of: JsonValue, name: &str| {
            let JsonValue::Object(mut fields) = of else {
                panic!("not an object")
            };
            assert!(fields.remove(name).is_some(), "{name}");
            JsonValue::Object(fields)
        };
        let good = || renewed("s-ada", 10_000_000, 96_400_000);
        let new = || introduced("s-new", "agent", None, (4_000_000, 90_400_000));
        let same_secret = with(
            new(),
            "secret_digest",
            JsonValue::str_val("blake3:of-s-ada"),
        );
        let cases = [
            (
                "agent:ada",
                EVENT,
                without(good(), "session_id"),
                "has no number",
            ),
            (
                "agent:ada",
                EVENT,
                without(good(), "issued_at_ms"),
                "has no start",
            ),
            (
                "agent:ada",
                EVENT,
                without(good(), "expires_ms"),
                "has no end",
            ),
            (
                "agent:ada",
                EVENT,
                renewed("s-none", 10_000_000, 96_400_000),
                "unknown session",
            ),
            (
                "person:op",
                EVENT,
                renewed("s-op", 10_000_000, 96_400_000),
                "operator session",
            ),
            ("agent:bob", EVENT, good(), "by wrong principal"),
            (
                "agent:bob",
                EVENT,
                renewed("s-bob", 10_000_000, 96_400_000),
                "of ended session",
            ),
            (
                "agent:ada",
                EVENT,
                renewed("s-ada", 2_999_999, 89_399_999),
                "predates proven",
            ),
            (
                "agent:eve",
                EVENT,
                renewed("s-eve", 10_000_000, 96_400_000),
                "of expired",
            ),
            (
                "agent:ada",
                EVENT,
                renewed("s-ada", 10_000_000, 87_399_999),
                "shortens expiry",
            ),
            (
                "agent:ada",
                EVENT,
                renewed("s-ada", 10_000_000, 90_999_999),
                "less than one hour",
            ),
            (
                "agent:ada",
                EVENT,
                renewed("s-ada", 10_000_000, 96_400_001),
                "maximum lifetime",
            ),
            (
                "agent:kid",
                EVENT,
                renewed("s-kid", 10_000_000, 96_400_000),
                "ancestor expiry",
            ),
            (
                "agent:new",
                REGISTER,
                same_secret,
                "duplicate session secret",
            ),
            (
                "agent:new",
                REGISTER,
                without(new(), "channel"),
                "missing `channel`",
            ),
            (
                "agent:new",
                REGISTER,
                introduced("s-new", "agent", Some("s-none"), (4_000_000, 90_400_000)),
                "unknown or cyclic spawner",
            ),
            // The limit of a session (`fos-j446s`): it is there or it is not, and a session
            // that can only read starts none that can do more.
            (
                "agent:new",
                REGISTER,
                with(new(), "read_only", JsonValue::Bool(false)),
                "invalid `read_only`",
            ),
            (
                "agent:new",
                REGISTER,
                introduced("s-new", "agent", Some("s-ron"), (4_000_000, 89_400_000)),
                "has more rights than",
            ),
        ];

        let mut seen = Projector::new();
        for part in log.records.chunks(2) {
            seen.project(part).unwrap();
        }
        let seq = log.records.len() as i64 + 1;
        for (who, kind, payload, rule) in cases {
            let bad = log.next(who, "op-bad", kind, payload);
            let mut all = log.records.clone();
            all.push(bad.clone());
            let why = Sessions::from_records(&all).expect_err(rule).to_string();
            assert!(why.contains(rule), "the plane refuses `{rule}` with: {why}");
            let refused = ProjectError::Invalid { seq, why };
            assert_eq!(
                project(&all).unwrap_err(),
                refused,
                "from the first record: {rule}"
            );
            let before = seen.cut().clone();
            assert_eq!(
                seen.project(&[bad]).unwrap_err(),
                refused,
                "from {seq}: {rule}"
            );
            assert_eq!(seen.cut(), &before, "{rule}");
        }

        // The control: none of the refusals left a trace, and the renewal itself is taken once.
        let renewal = log.next("agent:ada", "op-renew", EVENT, good());
        seen.project(std::slice::from_ref(&renewal)).unwrap();
        log.records.push(renewal);
        let again = log.next("agent:ada", "op-again", EVENT, good());
        assert!(
            matches!(seen.project(&[again]), Err(ProjectError::Invalid { why, .. }) if why.contains("less than one hour")),
            "the projector must keep the new end of the session"
        );
    }

    /// `fos-lvb12`: catches an `atlasd::hosted` projector
    /// that rejects `slot.expire` as `ProjectError::Unknown`, diverges from `HostedAtlas`
    /// (`oracle`) on slot `OpIntent`/`OpCommit`/`SessionEvent` records at any prefix, or
    /// disagrees with `HostedAtlas::query_for` on `VisibilityPolicy::Public` visibility
    /// and dense renumbering when foreign private mail sits between slot events.
    #[test]
    fn fos_lvb12_atlasd_projects_slots_and_agrees_on_public_visibility() {
        use hosted_plane::atlas::live_mail_message_id;
        use hosted_plane::session::Caller;
        use hosted_plane::slots::{
            SLOT_ACQUIRE_METHOD, SLOT_EXPIRE_EVENT, SLOT_RELEASE_METHOD, SLOT_RENEW_METHOD,
        };

        let mut log = Log::new();
        register_session(&mut log, "agent:ada", "s-ada");
        register_session(&mut log, "agent:bob", "s-bob");

        // Hidden private mail from ada -> bob so a third reader (`agent:cy`) has dense
        // visible positions that differ from raw Witness sequence numbers.
        let mail_op = "op-mail-hidden";
        let mid = live_mail_message_id("agent:ada", mail_op);
        let digest = mail_content_digest("priv", "blake3:11");
        log.add(
            "agent:ada",
            mail_op,
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.send"),
                ("idempotency_key", "k-priv"),
                ("recipient", "agent:bob"),
                ("sender_session", "s-ada"),
                ("mail_content_digest", &digest),
            ]),
        );
        log.add(
            "agent:ada",
            mail_op,
            WitnessKind::MailIntent,
            object(&[
                ("message_id", &mid),
                ("idempotency_key", "k-priv"),
                ("recipient", "agent:bob"),
            ]),
        );
        log.add(
            "agent:ada",
            mail_op,
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", &mid),
                ("idempotency_key", "k-priv"),
                ("recipient", "agent:bob"),
                ("subject", "priv"),
                ("body_digest", "blake3:11"),
            ]),
        );

        // 1. slot.acquire (`slot-1`, ada)
        let acq1_receipt = JsonValue::obj(vec![
            ("slot_id", JsonValue::str_val("slot-1")),
            ("pool", JsonValue::str_val("build")),
            ("holder", JsonValue::str_val("agent:ada")),
            ("fence_token", JsonValue::from(1_u64)),
            ("expires_at_ms", JsonValue::from(200_000_u64)),
            ("capacity", JsonValue::from(2_u64)),
            ("in_use", JsonValue::from(1_u64)),
            ("advisory_only", JsonValue::Bool(true)),
            ("budget_charged", JsonValue::Bool(false)),
        ]);
        log.add(
            "agent:ada",
            "op-slot-acq-1",
            WitnessKind::OpIntent,
            object(&[("method", SLOT_ACQUIRE_METHOD), ("pool", "build")]),
        );
        log.add(
            "agent:ada",
            "op-slot-acq-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_ACQUIRE_METHOD)),
                ("pool", JsonValue::str_val("build")),
                ("slot_id", JsonValue::str_val("slot-1")),
                ("fence_token", JsonValue::from(1_u64)),
                ("session_id", JsonValue::str_val("s-ada")),
                ("expires_at_ms", JsonValue::from(200_000_u64)),
                ("capacity", JsonValue::from(2_u64)),
                ("receipt", acq1_receipt),
            ]),
        );

        // 2. slot.renew (`slot-1`, ada)
        let ren1_receipt = JsonValue::obj(vec![
            ("slot_id", JsonValue::str_val("slot-1")),
            ("pool", JsonValue::str_val("build")),
            ("holder", JsonValue::str_val("agent:ada")),
            ("fence_token", JsonValue::from(1_u64)),
            ("expires_at_ms", JsonValue::from(400_000_u64)),
            ("capacity", JsonValue::from(2_u64)),
            ("in_use", JsonValue::from(1_u64)),
            ("advisory_only", JsonValue::Bool(true)),
            ("budget_charged", JsonValue::Bool(false)),
        ]);
        log.add(
            "agent:ada",
            "op-slot-ren-1",
            WitnessKind::OpIntent,
            object(&[
                ("method", SLOT_RENEW_METHOD),
                ("pool", "build"),
                ("slot_id", "slot-1"),
            ]),
        );
        log.add(
            "agent:ada",
            "op-slot-ren-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_RENEW_METHOD)),
                ("pool", JsonValue::str_val("build")),
                ("slot_id", JsonValue::str_val("slot-1")),
                ("fence_token", JsonValue::from(1_u64)),
                ("session_id", JsonValue::str_val("s-ada")),
                ("expires_at_ms", JsonValue::from(400_000_u64)),
                ("capacity", JsonValue::from(2_u64)),
                ("receipt", ren1_receipt),
            ]),
        );

        // 3. slot.release (`slot-1`, ada)
        let rel1_receipt = JsonValue::obj(vec![
            ("slot_id", JsonValue::str_val("slot-1")),
            ("pool", JsonValue::str_val("build")),
            ("holder", JsonValue::str_val("agent:ada")),
            ("fence_token", JsonValue::from(1_u64)),
            ("released", JsonValue::Bool(true)),
            ("in_use", JsonValue::from(0_u64)),
            ("advisory_only", JsonValue::Bool(true)),
            ("budget_charged", JsonValue::Bool(false)),
        ]);
        log.add(
            "agent:ada",
            "op-slot-rel-1",
            WitnessKind::OpIntent,
            object(&[
                ("method", SLOT_RELEASE_METHOD),
                ("pool", "build"),
                ("slot_id", "slot-1"),
            ]),
        );
        log.add(
            "agent:ada",
            "op-slot-rel-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_RELEASE_METHOD)),
                ("pool", JsonValue::str_val("build")),
                ("slot_id", JsonValue::str_val("slot-1")),
                ("fence_token", JsonValue::from(1_u64)),
                ("session_id", JsonValue::str_val("s-ada")),
                ("receipt", rel1_receipt),
            ]),
        );

        // 4. slot.acquire (`slot-2`, bob) + automatic `slot.expire` (`SessionEvent`).
        let acq2_receipt = JsonValue::obj(vec![
            ("slot_id", JsonValue::str_val("slot-2")),
            ("pool", JsonValue::str_val("build")),
            ("holder", JsonValue::str_val("agent:bob")),
            ("fence_token", JsonValue::from(2_u64)),
            ("expires_at_ms", JsonValue::from(500_000_u64)),
            ("capacity", JsonValue::from(2_u64)),
            ("in_use", JsonValue::from(1_u64)),
            ("advisory_only", JsonValue::Bool(true)),
            ("budget_charged", JsonValue::Bool(false)),
        ]);
        log.add(
            "agent:bob",
            "op-slot-acq-2",
            WitnessKind::OpIntent,
            object(&[("method", SLOT_ACQUIRE_METHOD), ("pool", "build")]),
        );
        log.add(
            "agent:bob",
            "op-slot-acq-2",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_ACQUIRE_METHOD)),
                ("pool", JsonValue::str_val("build")),
                ("slot_id", JsonValue::str_val("slot-2")),
                ("fence_token", JsonValue::from(2_u64)),
                ("session_id", JsonValue::str_val("s-bob")),
                ("expires_at_ms", JsonValue::from(500_000_u64)),
                ("capacity", JsonValue::from(2_u64)),
                ("receipt", acq2_receipt),
            ]),
        );
        log.add(
            "hosted-plane",
            "op-slot-end-h0123456789abcdef0123456789abcdef",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val(SLOT_EXPIRE_EVENT)),
                ("pool", JsonValue::str_val("build")),
                ("slot_id", JsonValue::str_val("slot-2")),
                ("fence_token", JsonValue::from(2_u64)),
                ("holder", JsonValue::str_val("agent:bob")),
                ("expires_at_ms", JsonValue::from(500_000_u64)),
                ("reason", JsonValue::str_val("ttl_expired")),
            ]),
        );

        // 5. Leave `slot-3` (local `session_id: null`) active at the final cut so both full
        // and scoped `slots` tables hold a live row and row-mutation detection is proven.
        let acq3_receipt = JsonValue::obj(vec![
            ("slot_id", JsonValue::str_val("slot-3")),
            ("pool", JsonValue::str_val("build")),
            ("holder", JsonValue::str_val("agent:ada")),
            ("fence_token", JsonValue::from(3_u64)),
            ("expires_at_ms", JsonValue::from(600_000_u64)),
            ("capacity", JsonValue::from(2_u64)),
            ("in_use", JsonValue::from(1_u64)),
            ("advisory_only", JsonValue::Bool(true)),
            ("budget_charged", JsonValue::Bool(false)),
        ]);
        log.add(
            "agent:ada",
            "op-slot-acq-3",
            WitnessKind::OpIntent,
            object(&[("method", SLOT_ACQUIRE_METHOD), ("pool", "build")]),
        );
        log.add(
            "agent:ada",
            "op-slot-acq-3",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_ACQUIRE_METHOD)),
                ("pool", JsonValue::str_val("build")),
                ("slot_id", JsonValue::str_val("slot-3")),
                ("fence_token", JsonValue::from(3_u64)),
                ("session_id", JsonValue::Null),
                ("expires_at_ms", JsonValue::from(600_000_u64)),
                ("capacity", JsonValue::from(2_u64)),
                ("receipt", acq3_receipt),
            ]),
        );

        // Full SQL projection matches `HostedAtlas` oracle at every single prefix (batching
        // across chunks of 3 proves `Projector` preserves `SlotTable` state across batches).
        let full = copy(&log.records, 3);
        let head = log.records.len() as u64;
        for prefix in 1..=log.records.len() {
            assert_eq!(
                state(&full, prefix as u64),
                oracle(&log.records[..prefix]),
                "prefix {prefix} diverged between atlasd and HostedAtlas"
            );
        }

        // Tampering with `slots` in SQL is detected by `state()` vs `oracle()`.
        let want_head = oracle(&log.records);
        for sql in [
            "UPDATE slots SET expires_at_ms = expires_at_ms + 1 WHERE valid_to_seq IS NULL",
            "DELETE FROM slots WHERE valid_to_seq IS NULL",
        ] {
            let tampered = copy(&log.records, 3);
            assert_eq!(state(&tampered, head), want_head);
            assert!(tampered.query(sql).unwrap().is_empty());
            assert_ne!(state(&tampered, head), want_head, "{sql}");
        }

        // Non-operator third-party reader (`agent:cy`) sees all 5 slot operations, `slot.expire`,
        // and the live `slot-3` row in `slots`, hides ada's private mail, and densely renumbers
        // positions identically to `HostedAtlas::query_for`.
        let cy_scoped = assemble_scoped(
            &full,
            &Scope {
                principal: "agent:cy".into(),
                session: None,
            },
            None,
        )
        .unwrap();
        let atlas = HostedAtlas::rebuild_from_records(&log.records).unwrap();
        let mut cy = Caller::local("agent:cy");
        cy.operator = false;
        let cy_oracle = atlas.query_for(&cy);

        let expected_visible = (log.records.len() - 3) as u64;
        assert_eq!(
            cy_oracle.get("applied_seq").and_then(JsonValue::as_u64),
            Some(expected_visible)
        );
        let scoped_events = cy_scoped
            .query("SELECT seq, op_id, event FROM events ORDER BY seq")
            .unwrap();
        assert_eq!(scoped_events.len() as u64, expected_visible);
        assert!(
            scoped_events.iter().any(|r| {
                r[1] == SqliteValue::from("op-slot-end-h0123456789abcdef0123456789abcdef")
                    && r[2] == SqliteValue::from(SLOT_EXPIRE_EVENT)
            }),
            "slot.expire must be public in scoped atlasd view: {scoped_events:?}"
        );
        let scoped_slots = cy_scoped
            .query(
                "SELECT slot_id, pool, holder, session_id, fence_token, expires_at_ms \
                 FROM slots WHERE valid_to_seq IS NULL ORDER BY slot_id",
            )
            .unwrap();
        assert_eq!(scoped_slots.len(), 1, "{scoped_slots:?}");
        assert_eq!(
            scoped_slots[0],
            vec![
                SqliteValue::from("slot-3"),
                SqliteValue::from("build"),
                SqliteValue::from("agent:ada"),
                SqliteValue::Null,
                SqliteValue::Integer(3),
                SqliteValue::Integer(600_000),
            ]
        );
        let oracle_slots = cy_oracle
            .get("slots")
            .and_then(JsonValue::as_array)
            .expect("oracle slots");
        assert_eq!(oracle_slots.len(), 1);
        assert_eq!(
            oracle_slots[0].get("slot_id").and_then(JsonValue::as_str),
            Some("slot-3")
        );
        assert_eq!(oracle_slots[0].get("session_id"), Some(&JsonValue::Null));
        let sql_ops: Vec<(String, i64, i64)> = cy_scoped
            .query(
                "SELECT op_id, intent_seq, commit_seq FROM operations \
                 WHERE valid_to_seq IS NULL ORDER BY op_id",
            )
            .unwrap()
            .into_iter()
            .map(|r| match (&r[0], &r[1], &r[2]) {
                (SqliteValue::Text(id), SqliteValue::Integer(is), SqliteValue::Integer(cs)) => {
                    (id.to_string(), *is, *cs)
                }
                other => panic!("unexpected op row {other:?}"),
            })
            .collect();
        let oracle_ops: Vec<(String, i64, i64)> = cy_oracle
            .get("operations")
            .and_then(JsonValue::as_array)
            .unwrap()
            .iter()
            .map(|o| {
                (
                    o.get("op_id")
                        .and_then(JsonValue::as_str)
                        .unwrap()
                        .to_owned(),
                    o.get("intent_seq").and_then(JsonValue::as_i64).unwrap(),
                    o.get("commit_seq").and_then(JsonValue::as_i64).unwrap(),
                )
            })
            .collect();
        assert_eq!(sql_ops, oracle_ops);
        assert_eq!(
            sql_ops
                .iter()
                .map(|(id, _, _)| id.as_str())
                .collect::<Vec<_>>(),
            vec![
                "op-slot-acq-1",
                "op-slot-acq-2",
                "op-slot-acq-3",
                "op-slot-rel-1",
                "op-slot-ren-1",
            ]
        );
    }

    /// `fos-lvb12`: catches any rule of
    /// `SlotTable::apply` that `HostedAtlas` refuses while `atlasd` (`hosted::project`,
    /// chunked `hosted::Projector`, or `query::project_records`) silently accepts (or vice
    /// versa), and catches `assemble_scoped` leaking `ARCHIVE_IMPORTER_PRINCIPAL` slots.
    #[test]
    fn fos_lvb12_slot_table_rules_refused_by_both_server_and_atlasd() {
        use hosted_plane::config::MAX_SLOT_POOL_SIZE;
        use hosted_plane::session::Caller;
        use hosted_plane::slots::{
            SLOT_ACQUIRE_METHOD, SLOT_EXPIRE_EVENT, SLOT_RELEASE_METHOD, SLOT_RENEW_METHOD,
        };
        use hosted_plane::witness::PlaneError;

        #[allow(clippy::too_many_arguments)]
        fn acq_commit(
            pool: &str,
            slot_id: &str,
            holder: &str,
            session_id: Option<&str>,
            fence_token: u64,
            expires_at_ms: u64,
            capacity: u64,
            in_use: u64,
            advisory_only: bool,
            budget_charged: bool,
        ) -> JsonValue {
            let receipt = JsonValue::obj(vec![
                ("slot_id", JsonValue::str_val(slot_id)),
                ("pool", JsonValue::str_val(pool)),
                ("holder", JsonValue::str_val(holder)),
                ("fence_token", JsonValue::from(fence_token)),
                ("expires_at_ms", JsonValue::from(expires_at_ms)),
                ("capacity", JsonValue::from(capacity)),
                ("in_use", JsonValue::from(in_use)),
                ("advisory_only", JsonValue::Bool(advisory_only)),
                ("budget_charged", JsonValue::Bool(budget_charged)),
            ]);
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_ACQUIRE_METHOD)),
                ("pool", JsonValue::str_val(pool)),
                ("slot_id", JsonValue::str_val(slot_id)),
                ("fence_token", JsonValue::from(fence_token)),
                (
                    "session_id",
                    session_id.map_or(JsonValue::Null, JsonValue::str_val),
                ),
                ("expires_at_ms", JsonValue::from(expires_at_ms)),
                ("capacity", JsonValue::from(capacity)),
                ("receipt", receipt),
            ])
        }

        #[allow(clippy::too_many_arguments)]
        fn ren_commit(
            pool: &str,
            slot_id: &str,
            holder: &str,
            session_id: Option<&str>,
            fence_token: u64,
            expires_at_ms: u64,
            capacity: u64,
            in_use: u64,
            advisory_only: bool,
            budget_charged: bool,
        ) -> JsonValue {
            let receipt = JsonValue::obj(vec![
                ("slot_id", JsonValue::str_val(slot_id)),
                ("pool", JsonValue::str_val(pool)),
                ("holder", JsonValue::str_val(holder)),
                ("fence_token", JsonValue::from(fence_token)),
                ("expires_at_ms", JsonValue::from(expires_at_ms)),
                ("capacity", JsonValue::from(capacity)),
                ("in_use", JsonValue::from(in_use)),
                ("advisory_only", JsonValue::Bool(advisory_only)),
                ("budget_charged", JsonValue::Bool(budget_charged)),
            ]);
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_RENEW_METHOD)),
                ("pool", JsonValue::str_val(pool)),
                ("slot_id", JsonValue::str_val(slot_id)),
                ("fence_token", JsonValue::from(fence_token)),
                (
                    "session_id",
                    session_id.map_or(JsonValue::Null, JsonValue::str_val),
                ),
                ("expires_at_ms", JsonValue::from(expires_at_ms)),
                ("capacity", JsonValue::from(capacity)),
                ("receipt", receipt),
            ])
        }

        #[allow(clippy::too_many_arguments)]
        fn rel_commit(
            pool: &str,
            slot_id: &str,
            holder: &str,
            session_id: Option<&str>,
            fence_token: u64,
            released: bool,
            in_use: u64,
            advisory_only: bool,
            budget_charged: bool,
        ) -> JsonValue {
            let receipt = JsonValue::obj(vec![
                ("slot_id", JsonValue::str_val(slot_id)),
                ("pool", JsonValue::str_val(pool)),
                ("holder", JsonValue::str_val(holder)),
                ("fence_token", JsonValue::from(fence_token)),
                ("released", JsonValue::Bool(released)),
                ("in_use", JsonValue::from(in_use)),
                ("advisory_only", JsonValue::Bool(advisory_only)),
                ("budget_charged", JsonValue::Bool(budget_charged)),
            ]);
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_RELEASE_METHOD)),
                ("pool", JsonValue::str_val(pool)),
                ("slot_id", JsonValue::str_val(slot_id)),
                ("fence_token", JsonValue::from(fence_token)),
                (
                    "session_id",
                    session_id.map_or(JsonValue::Null, JsonValue::str_val),
                ),
                ("receipt", receipt),
            ])
        }

        fn exp_event(
            pool: &str,
            slot_id: &str,
            fence_token: u64,
            holder: &str,
            expires_at_ms: u64,
            reason: &str,
        ) -> JsonValue {
            JsonValue::obj(vec![
                ("event", JsonValue::str_val(SLOT_EXPIRE_EVENT)),
                ("pool", JsonValue::str_val(pool)),
                ("slot_id", JsonValue::str_val(slot_id)),
                ("fence_token", JsonValue::from(fence_token)),
                ("holder", JsonValue::str_val(holder)),
                ("expires_at_ms", JsonValue::from(expires_at_ms)),
                ("reason", JsonValue::str_val(reason)),
            ])
        }

        fn without_key(mut val: JsonValue, key: &str) -> JsonValue {
            if let JsonValue::Object(ref mut m) = val {
                m.remove(key);
            }
            val
        }

        // Valid baseline log:
        // - slot-1 (ada, s-ada): acquired, renewed, released
        // - slot-2 (bob, s-bob): acquired, expired
        // - slot-3 (ada, s-ada): active (pool "build", fence 3, expires 500)
        // - slot-4 (cy, null local): active (pool "build", fence 4, expires 600)
        let mut base = Log::new();
        register_session(&mut base, "agent:ada", "s-ada");
        register_session(&mut base, "agent:bob", "s-bob");
        base.add(
            "agent:ada",
            "op-1",
            WitnessKind::OpCommit,
            acq_commit(
                "build",
                "slot-1",
                "agent:ada",
                Some("s-ada"),
                1,
                200,
                3,
                1,
                true,
                false,
            ),
        );
        base.add(
            "agent:ada",
            "op-2",
            WitnessKind::OpCommit,
            ren_commit(
                "build",
                "slot-1",
                "agent:ada",
                Some("s-ada"),
                1,
                300,
                3,
                1,
                true,
                false,
            ),
        );
        base.add(
            "agent:ada",
            "op-3",
            WitnessKind::OpCommit,
            rel_commit(
                "build",
                "slot-1",
                "agent:ada",
                Some("s-ada"),
                1,
                true,
                0,
                true,
                false,
            ),
        );
        base.add(
            "agent:bob",
            "op-4",
            WitnessKind::OpCommit,
            acq_commit(
                "build",
                "slot-2",
                "agent:bob",
                Some("s-bob"),
                2,
                400,
                3,
                1,
                true,
                false,
            ),
        );
        base.add(
            "hosted-plane",
            "op-slot-end-h00000000000000000000000000000001",
            WitnessKind::SessionEvent,
            exp_event("build", "slot-2", 2, "agent:bob", 400, "ttl_expired"),
        );
        base.add(
            "agent:ada",
            "op-5",
            WitnessKind::OpCommit,
            acq_commit(
                "build",
                "slot-3",
                "agent:ada",
                Some("s-ada"),
                3,
                500,
                3,
                1,
                true,
                false,
            ),
        );
        base.add(
            "agent:cy",
            "op-6",
            WitnessKind::OpCommit,
            acq_commit(
                "build", "slot-4", "agent:cy", None, 4, 600, 3, 2, true, false,
            ),
        );

        assert_eq!(base.records.len(), 9);
        let base_store = copy(&base.records, 3);
        let base_digest = base_store.digest().unwrap();
        let digest_at_8 = copy(&base.records[..8], 2).digest().unwrap();
        assert_eq!(
            state(&base_store, base.records.len() as u64),
            oracle(&base.records)
        );

        // One damaged log per rule of `SlotTable::apply` across acquire, renew, release, expire,
        // each naming the exact error text expected from both server and atlasd.
        let bad_cases: Vec<(&str, &str, WitnessRecord)> = vec![
            // --- slot.acquire rules ---
            (
                "acquire: invalid pool name",
                "invalid slot pool name",
                base.next(
                    "agent:bob",
                    "op-bad-a1",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "Bad.Pool",
                        "slot-5",
                        "agent:bob",
                        Some("s-bob"),
                        5,
                        700,
                        3,
                        1,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: invalid slot_id (leading zero)",
                "invalid slot_id",
                base.next(
                    "agent:bob",
                    "op-bad-a2",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-05",
                        "agent:bob",
                        Some("s-bob"),
                        5,
                        700,
                        3,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: invalid slot_id (zero)",
                "invalid slot_id",
                base.next(
                    "agent:bob",
                    "op-bad-a2b",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-0",
                        "agent:bob",
                        Some("s-bob"),
                        5,
                        700,
                        3,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: non-sequential slot_id (reused released slot-1)",
                "slot_id and fence_token must advance by 1",
                base.next(
                    "agent:bob",
                    "op-bad-a4",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-1",
                        "agent:bob",
                        Some("s-bob"),
                        5,
                        700,
                        3,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: non-sequential fence_token (reused 4)",
                "slot_id and fence_token must advance by 1",
                base.next(
                    "agent:bob",
                    "op-bad-a5",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-5",
                        "agent:bob",
                        Some("s-bob"),
                        4,
                        700,
                        3,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: skipped slot_id (slot-6 after slot-4)",
                "slot_id and fence_token must advance by 1",
                base.next(
                    "agent:bob",
                    "op-bad-a5b",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-6",
                        "agent:bob",
                        Some("s-bob"),
                        5,
                        700,
                        3,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: skipped fence_token (6 after 4)",
                "slot_id and fence_token must advance by 1",
                base.next(
                    "agent:bob",
                    "op-bad-a5c",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-5",
                        "agent:bob",
                        Some("s-bob"),
                        6,
                        700,
                        3,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: i64::MAX jump",
                "slot_id and fence_token must advance by 1",
                base.next(
                    "agent:bob",
                    "op-bad-a5d",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        &format!("slot-{}", i64::MAX),
                        "agent:bob",
                        Some("s-bob"),
                        i64::MAX as u64,
                        700,
                        3,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: system/archive-importer principal",
                "slot holder cannot be under system/",
                base.next(
                    ARCHIVE_IMPORTER_PRINCIPAL,
                    "op-bad-a0a",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-5",
                        ARCHIVE_IMPORTER_PRINCIPAL,
                        None,
                        5,
                        700,
                        3,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: arbitrary system/ principal",
                "slot holder cannot be under system/",
                base.next(
                    "system/probe",
                    "op-bad-a0b",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-5",
                        "system/probe",
                        None,
                        5,
                        700,
                        3,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: expires_at_ms > i64::MAX",
                "missing or invalid integer field `expires_at_ms`",
                base.next(
                    "agent:bob",
                    "op-bad-a6",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-5",
                        "agent:bob",
                        Some("s-bob"),
                        5,
                        (i64::MAX as u64) + 1,
                        3,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: capacity > MAX_SLOT_POOL_SIZE",
                "invalid slot pool capacity",
                base.next(
                    "agent:bob",
                    "op-bad-a7b",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-5",
                        "agent:bob",
                        Some("s-bob"),
                        5,
                        700,
                        MAX_SLOT_POOL_SIZE + 1,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: missing session_id key",
                "missing session_id",
                base.next(
                    "agent:bob",
                    "op-bad-a8a",
                    WitnessKind::OpCommit,
                    without_key(
                        acq_commit(
                            "build",
                            "slot-5",
                            "agent:bob",
                            Some("s-bob"),
                            5,
                            700,
                            3,
                            3,
                            true,
                            false,
                        ),
                        "session_id",
                    ),
                ),
            ),
            (
                "acquire: empty string session_id",
                "invalid session_id",
                base.next(
                    "agent:bob",
                    "op-bad-a8b",
                    WitnessKind::OpCommit,
                    with(
                        acq_commit(
                            "build",
                            "slot-5",
                            "agent:bob",
                            Some("s-bob"),
                            5,
                            700,
                            3,
                            3,
                            true,
                            false,
                        ),
                        "session_id",
                        JsonValue::str_val(""),
                    ),
                ),
            ),
            (
                "acquire: duplicate active slot for same (pool, session)",
                "duplicate active slot for pool and session",
                base.next(
                    "agent:ada",
                    "op-bad-a9a",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-5",
                        "agent:ada",
                        Some("s-ada"),
                        5,
                        700,
                        3,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: duplicate active slot for same (pool, local null session)",
                "duplicate active slot for pool and session",
                base.next(
                    "agent:cy",
                    "op-bad-a9b",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build", "slot-5", "agent:cy", None, 5, 700, 3, 3, true, false,
                    ),
                ),
            ),
            (
                "acquire: over-capacity (3 > 2)",
                "slot.acquire exceeds declared capacity",
                base.next(
                    "agent:bob",
                    "op-bad-a10",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-5",
                        "agent:bob",
                        Some("s-bob"),
                        5,
                        700,
                        2,
                        3,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: missing receipt object",
                "missing slot.acquire receipt object",
                base.next(
                    "agent:bob",
                    "op-bad-a11",
                    WitnessKind::OpCommit,
                    without_key(
                        acq_commit(
                            "build",
                            "slot-5",
                            "agent:bob",
                            Some("s-bob"),
                            5,
                            700,
                            3,
                            3,
                            true,
                            false,
                        ),
                        "receipt",
                    ),
                ),
            ),
            (
                "acquire: receipt disagrees on in_use",
                "slot.acquire receipt disagrees with commit fields",
                base.next(
                    "agent:bob",
                    "op-bad-a12a",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-5",
                        "agent:bob",
                        Some("s-bob"),
                        5,
                        700,
                        3,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire: receipt advisory_only=false",
                "slot.acquire receipt disagrees with commit fields",
                base.next(
                    "agent:bob",
                    "op-bad-a12b",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-5",
                        "agent:bob",
                        Some("s-bob"),
                        5,
                        700,
                        3,
                        3,
                        false,
                        false,
                    ),
                ),
            ),
            (
                "acquire: receipt budget_charged=true",
                "slot.acquire receipt disagrees with commit fields",
                base.next(
                    "agent:bob",
                    "op-bad-a12c",
                    WitnessKind::OpCommit,
                    acq_commit(
                        "build",
                        "slot-5",
                        "agent:bob",
                        Some("s-bob"),
                        5,
                        700,
                        3,
                        3,
                        true,
                        true,
                    ),
                ),
            ),
            // --- slot.renew rules ---
            (
                "renew: invalid pool name",
                "invalid slot pool name",
                base.next(
                    "agent:ada",
                    "op-bad-r1",
                    WitnessKind::OpCommit,
                    ren_commit(
                        "Bad.Pool",
                        "slot-3",
                        "agent:ada",
                        Some("s-ada"),
                        3,
                        700,
                        3,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "renew: capacity > MAX_SLOT_POOL_SIZE",
                "invalid slot pool capacity",
                base.next(
                    "agent:ada",
                    "op-bad-r2b",
                    WitnessKind::OpCommit,
                    ren_commit(
                        "build",
                        "slot-3",
                        "agent:ada",
                        Some("s-ada"),
                        3,
                        700,
                        MAX_SLOT_POOL_SIZE + 1,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "renew: missing session_id key",
                "missing session_id",
                base.next(
                    "agent:ada",
                    "op-bad-r3",
                    WitnessKind::OpCommit,
                    without_key(
                        ren_commit(
                            "build",
                            "slot-3",
                            "agent:ada",
                            Some("s-ada"),
                            3,
                            700,
                            3,
                            2,
                            true,
                            false,
                        ),
                        "session_id",
                    ),
                ),
            ),
            (
                "renew: over-capacity (2 active > capacity 1)",
                "slot.renew exceeds declared capacity",
                base.next(
                    "agent:ada",
                    "op-bad-r4",
                    WitnessKind::OpCommit,
                    ren_commit(
                        "build",
                        "slot-3",
                        "agent:ada",
                        Some("s-ada"),
                        3,
                        700,
                        1,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "renew: inactive slot",
                "slot.renew names a slot that is not active",
                base.next(
                    "agent:ada",
                    "op-bad-r5",
                    WitnessKind::OpCommit,
                    ren_commit(
                        "build",
                        "slot-1",
                        "agent:ada",
                        Some("s-ada"),
                        1,
                        700,
                        3,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "renew: wrong holder",
                "slot.renew does not match active grant",
                base.next(
                    "agent:bob",
                    "op-bad-r6a",
                    WitnessKind::OpCommit,
                    ren_commit(
                        "build",
                        "slot-3",
                        "agent:bob",
                        Some("s-ada"),
                        3,
                        700,
                        3,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "renew: wrong session_id (other session)",
                "slot.renew does not match active grant",
                base.next(
                    "agent:ada",
                    "op-bad-r6b",
                    WitnessKind::OpCommit,
                    ren_commit(
                        "build",
                        "slot-3",
                        "agent:ada",
                        Some("s-other"),
                        3,
                        700,
                        3,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "renew: wrong session_id (null for session-owned slot)",
                "slot.renew does not match active grant",
                base.next(
                    "agent:ada",
                    "op-bad-r6c",
                    WitnessKind::OpCommit,
                    ren_commit(
                        "build",
                        "slot-3",
                        "agent:ada",
                        None,
                        3,
                        700,
                        3,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "renew: wrong fence_token",
                "slot.renew does not match active grant",
                base.next(
                    "agent:ada",
                    "op-bad-r6d",
                    WitnessKind::OpCommit,
                    ren_commit(
                        "build",
                        "slot-3",
                        "agent:ada",
                        Some("s-ada"),
                        99,
                        700,
                        3,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "renew: shortened expires_at_ms",
                "slot.renew shortened expires_at_ms",
                base.next(
                    "agent:ada",
                    "op-bad-r7",
                    WitnessKind::OpCommit,
                    ren_commit(
                        "build",
                        "slot-3",
                        "agent:ada",
                        Some("s-ada"),
                        3,
                        499,
                        3,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "renew: receipt disagrees on in_use",
                "slot.renew receipt disagrees with commit fields",
                base.next(
                    "agent:ada",
                    "op-bad-r8",
                    WitnessKind::OpCommit,
                    ren_commit(
                        "build",
                        "slot-3",
                        "agent:ada",
                        Some("s-ada"),
                        3,
                        700,
                        3,
                        1,
                        true,
                        false,
                    ),
                ),
            ),
            // --- slot.release rules ---
            (
                "release: invalid pool name",
                "invalid slot pool name",
                base.next(
                    "agent:ada",
                    "op-bad-l1",
                    WitnessKind::OpCommit,
                    rel_commit(
                        "Bad.Pool",
                        "slot-3",
                        "agent:ada",
                        Some("s-ada"),
                        3,
                        true,
                        1,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "release: missing session_id key",
                "missing session_id",
                base.next(
                    "agent:ada",
                    "op-bad-l2",
                    WitnessKind::OpCommit,
                    without_key(
                        rel_commit(
                            "build",
                            "slot-3",
                            "agent:ada",
                            Some("s-ada"),
                            3,
                            true,
                            1,
                            true,
                            false,
                        ),
                        "session_id",
                    ),
                ),
            ),
            (
                "release: inactive slot",
                "slot.release names a slot that is not active",
                base.next(
                    "agent:bob",
                    "op-bad-l3",
                    WitnessKind::OpCommit,
                    rel_commit(
                        "build",
                        "slot-2",
                        "agent:bob",
                        Some("s-bob"),
                        2,
                        true,
                        1,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "release: wrong holder",
                "slot.release does not match active grant",
                base.next(
                    "agent:bob",
                    "op-bad-l4a",
                    WitnessKind::OpCommit,
                    rel_commit(
                        "build",
                        "slot-3",
                        "agent:bob",
                        Some("s-ada"),
                        3,
                        true,
                        1,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "release: wrong session_id (other session)",
                "slot.release does not match active grant",
                base.next(
                    "agent:ada",
                    "op-bad-l4b",
                    WitnessKind::OpCommit,
                    rel_commit(
                        "build",
                        "slot-3",
                        "agent:ada",
                        Some("s-other"),
                        3,
                        true,
                        1,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "release: wrong session_id (null for session-owned slot)",
                "slot.release does not match active grant",
                base.next(
                    "agent:ada",
                    "op-bad-l4c",
                    WitnessKind::OpCommit,
                    rel_commit(
                        "build",
                        "slot-3",
                        "agent:ada",
                        None,
                        3,
                        true,
                        1,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "release: wrong fence_token",
                "slot.release does not match active grant",
                base.next(
                    "agent:ada",
                    "op-bad-l4d",
                    WitnessKind::OpCommit,
                    rel_commit(
                        "build",
                        "slot-3",
                        "agent:ada",
                        Some("s-ada"),
                        99,
                        true,
                        1,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "release: receipt released=false",
                "slot.release receipt disagrees with commit fields",
                base.next(
                    "agent:ada",
                    "op-bad-l5a",
                    WitnessKind::OpCommit,
                    rel_commit(
                        "build",
                        "slot-3",
                        "agent:ada",
                        Some("s-ada"),
                        3,
                        false,
                        1,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "release: receipt disagrees on in_use",
                "slot.release receipt disagrees with commit fields",
                base.next(
                    "agent:ada",
                    "op-bad-l5b",
                    WitnessKind::OpCommit,
                    rel_commit(
                        "build",
                        "slot-3",
                        "agent:ada",
                        Some("s-ada"),
                        3,
                        true,
                        0,
                        true,
                        false,
                    ),
                ),
            ),
            // --- slot.expire rules ---
            (
                "expire: invalid pool name",
                "invalid slot pool name",
                base.next(
                    "hosted-plane",
                    "op-slot-end-h00000000000000000000000000000010",
                    WitnessKind::SessionEvent,
                    exp_event("Bad.Pool", "slot-3", 3, "agent:ada", 500, "ttl_expired"),
                ),
            ),
            (
                "expire: invalid slot_id",
                "invalid slot_id",
                base.next(
                    "hosted-plane",
                    "op-slot-end-h00000000000000000000000000000011",
                    WitnessKind::SessionEvent,
                    exp_event("build", "slot-03", 3, "agent:ada", 500, "ttl_expired"),
                ),
            ),
            (
                "expire: unknown reason",
                "unknown slot.expire reason",
                base.next(
                    "hosted-plane",
                    "op-slot-end-h00000000000000000000000000000012",
                    WitnessKind::SessionEvent,
                    exp_event("build", "slot-3", 3, "agent:ada", 500, "manual_kill"),
                ),
            ),
            (
                "expire: inactive slot",
                "slot.expire names a slot that is not active",
                base.next(
                    "hosted-plane",
                    "op-slot-end-h00000000000000000000000000000013",
                    WitnessKind::SessionEvent,
                    exp_event("build", "slot-2", 2, "agent:bob", 400, "ttl_expired"),
                ),
            ),
            (
                "expire: mismatched holder",
                "slot.expire does not match active grant",
                base.next(
                    "hosted-plane",
                    "op-slot-end-h00000000000000000000000000000014",
                    WitnessKind::SessionEvent,
                    exp_event("build", "slot-3", 3, "agent:bob", 500, "ttl_expired"),
                ),
            ),
            (
                "expire: mismatched fence_token",
                "slot.expire does not match active grant",
                base.next(
                    "hosted-plane",
                    "op-slot-end-h00000000000000000000000000000015",
                    WitnessKind::SessionEvent,
                    exp_event("build", "slot-3", 99, "agent:ada", 500, "ttl_expired"),
                ),
            ),
            (
                "expire: mismatched expires_at_ms",
                "slot.expire does not match active grant",
                base.next(
                    "hosted-plane",
                    "op-slot-end-h00000000000000000000000000000016",
                    WitnessKind::SessionEvent,
                    exp_event("build", "slot-3", 3, "agent:ada", 999, "ttl_expired"),
                ),
            ),
            (
                "expire: wrong principal (agent:bob)",
                "slot.expire must be written by hosted-plane",
                base.next(
                    "agent:bob",
                    "op-slot-end-h00000000000000000000000000000017",
                    WitnessKind::SessionEvent,
                    exp_event("build", "slot-3", 3, "agent:ada", 500, "ttl_expired"),
                ),
            ),
            (
                "expire: wrong principal (system/archive-importer)",
                "slot.expire must be written by hosted-plane",
                base.next(
                    ARCHIVE_IMPORTER_PRINCIPAL,
                    "op-slot-end-h00000000000000000000000000000018",
                    WitnessKind::SessionEvent,
                    exp_event("build", "slot-3", 3, "agent:ada", 500, "ttl_expired"),
                ),
            ),
        ];

        let bad_seq = (base.records.len() as i64) + 1;
        for (idx, (label, expected_why, bad_rec)) in bad_cases.into_iter().enumerate() {
            let mut damaged = base.records.clone();
            damaged.push(bad_rec);

            let expected_server = format!("slot record at seq {bad_seq}: {expected_why}");

            // 1. Server (`HostedAtlas::rebuild_from_records`) MUST refuse with the exact reason.
            let Err(server_err) = HostedAtlas::rebuild_from_records(&damaged) else {
                panic!("server accepted damaged log: {label}");
            };
            let PlaneError::ChainTampered(ref server_msg) = server_err else {
                panic!("{label}: expected ChainTampered from server, got {server_err:?}");
            };
            assert_eq!(
                server_msg, &expected_server,
                "{label}: unexpected server refusal text"
            );
            let expected_atlasd = server_err.to_string();

            // 2. Single-shot `hosted::project` MUST refuse with matching `ProjectError::Invalid`.
            let Err(proj_err) = project(&damaged) else {
                panic!("hosted::project accepted damaged log: {label}");
            };
            assert_eq!(
                proj_err,
                ProjectError::Invalid {
                    seq: bad_seq,
                    why: expected_atlasd.clone(),
                },
                "{label}: hosted::project error mismatch"
            );

            // 3. `atlasd::query::project_records` MUST refuse with matching `QueryError::Log`.
            let Err(q_err) = crate::query::project_records(&damaged) else {
                panic!("query::project_records accepted damaged log: {label}");
            };
            assert!(
                matches!(
                    q_err,
                    crate::query::QueryError::Log(ProjectError::Invalid { seq, ref why })
                        if seq == bad_seq && *why == expected_atlasd
                ),
                "{label}: expected QueryError::Log(Invalid {{ seq: {bad_seq}, why: {expected_atlasd:?} }}), got {q_err:?}"
            );

            // 4. Chunked `Projector` (batch = 3) MUST refuse in the trailing batch with matching
            //    text and leave the prior committed `Store` untouched.
            let mut store = Store::new(&SCHEMA).unwrap();
            let mut projector = Projector::new();
            let mut failed = false;
            for chunk in damaged.chunks(3) {
                let from = store.cut().unwrap();
                match projector.project(chunk) {
                    Ok(steps) => store.apply(&from, &steps, |_, _| {}).unwrap(),
                    Err(ProjectError::Invalid { seq, why })
                        if seq == bad_seq && why == expected_atlasd =>
                    {
                        failed = true;
                        break;
                    }
                    Err(other) => panic!("{label}: unexpected chunk error {other:?}"),
                }
            }
            assert!(failed, "{label}: chunked projector did not fail");
            assert_eq!(
                store.digest().unwrap(),
                base_digest,
                "{label}: store digest moved on refused trailing batch"
            );

            // Also verify mid-batch refusal (batch = 2 puts valid seq 9 and bad seq 10
            // together; the whole batch must be rejected, leaving `store` at seq 8).
            if idx == 0 {
                let mut mid_store = Store::new(&SCHEMA).unwrap();
                let mut mid_proj = Projector::new();
                let mut mid_failed = false;
                for chunk in damaged.chunks(2) {
                    let from = mid_store.cut().unwrap();
                    match mid_proj.project(chunk) {
                        Ok(steps) => mid_store.apply(&from, &steps, |_, _| {}).unwrap(),
                        Err(ProjectError::Invalid { seq, why })
                            if seq == bad_seq && why == expected_atlasd =>
                        {
                            mid_failed = true;
                            break;
                        }
                        Err(other) => panic!("{label}: unexpected mid-batch error {other:?}"),
                    }
                }
                assert!(mid_failed, "{label}: mid-batch projector did not fail");
                assert_eq!(
                    mid_store.digest().unwrap(),
                    digest_at_8,
                    "{label}: mid-batch refusal must not apply partial chunk"
                );
                // Reusing `mid_proj` on valid seq 9 alone must succeed and reach `base_digest`,
                // proving `mid_proj.slots` was NOT mutated when the 2-record batch failed.
                let from_8 = mid_store.cut().unwrap();
                let valid_step_9 = mid_proj
                    .project(&base.records[8..9])
                    .expect("mid_proj.slots must stay clean after failed mid-batch");
                mid_store.apply(&from_8, &valid_step_9, |_, _| {}).unwrap();
                assert_eq!(
                    mid_store.digest().unwrap(),
                    base_digest,
                    "{label}: clean seq 9 after failed mid-batch must match base_digest"
                );
            }
        }

        // Empty-log `fence_token == 0` and empty-log jump (`slot-2`, token 2) are both refused.
        let empty = Log::new();
        for (label, slot_id, tok) in [("zero-fence", "slot-1", 0u64), ("empty-jump", "slot-2", 2)] {
            let bad = vec![empty.next(
                "agent:bob",
                &format!("op-bad-{label}"),
                WitnessKind::OpCommit,
                acq_commit(
                    "build",
                    slot_id,
                    "agent:bob",
                    None,
                    tok,
                    700,
                    1,
                    1,
                    true,
                    false,
                ),
            )];
            let expected = "slot record at seq 1: slot_id and fence_token must advance by 1";
            let server_err = HostedAtlas::rebuild_from_records(&bad).unwrap_err();
            assert_eq!(
                server_err,
                PlaneError::ChainTampered(expected.to_owned()),
                "{label}"
            );
            assert_eq!(
                project(&bad).unwrap_err(),
                ProjectError::Invalid {
                    seq: 1,
                    why: server_err.to_string(),
                },
                "{label}"
            );
        }

        // 5. Scoped `slots` matches `HostedAtlas::query_for` for all active public slots
        //    (no `system/` slot can ever exist in a valid log).
        let scoped_base = assemble_scoped(
            &base_store,
            &Scope {
                principal: "agent:bob".into(),
                session: Some("s-bob".into()),
            },
            None,
        )
        .unwrap();
        let scoped_slot_ids: Vec<String> = scoped_base
            .query("SELECT slot_id FROM slots WHERE valid_to_seq IS NULL ORDER BY slot_id")
            .unwrap()
            .into_iter()
            .map(|r| match &r[0] {
                SqliteValue::Text(s) => s.to_string(),
                other => panic!("unexpected slot_id {other:?}"),
            })
            .collect();
        assert_eq!(scoped_slot_ids, vec!["slot-3", "slot-4"]);
        let atlas_base = HostedAtlas::rebuild_from_records(&base.records).unwrap();
        let mut bob = Caller::local("agent:bob");
        bob.operator = false;
        bob.session = Some("s-bob".into());
        let bob_oracle_ids: Vec<String> = atlas_base
            .query_for(&bob)
            .get("slots")
            .and_then(JsonValue::as_array)
            .unwrap()
            .iter()
            .map(|s| {
                s.get("slot_id")
                    .and_then(JsonValue::as_str)
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(scoped_slot_ids, bob_oracle_ids);
    }

    #[test]
    fn plane_and_store_agree_on_single_field_kind_event_and_method_mutations() {
        use hosted_plane::bus::HostedState;
        use hosted_plane::config::{ConfigTransactor, ConfigValue};
        use hosted_plane::slots::{SLOT_ACQUIRE_METHOD, SLOT_EXPIRE_EVENT};
        use hosted_plane::witness::{HostedWitness, ProfileJail};
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

        let plane_accepts = |records: &[WitnessRecord]| -> bool {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("fos-parity-{}-{id}", std::process::id()));
            drop(fs::remove_dir_all(&dir));
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            let mut raw = String::new();
            for rec in records {
                raw.push_str(&rec.to_json().to_canonical_string());
                raw.push('\n');
            }
            fs::write(dir.join("witness.log"), raw).unwrap();
            let ok = ProfileJail::open(&dir).and_then(HostedState::open).is_ok();
            drop(fs::remove_dir_all(&dir));
            ok
        };

        let store_accepts = |records: &[WitnessRecord]| -> bool {
            let Ok(steps) = project(records) else {
                return false;
            };
            let Ok(mut store) = Store::new(&SCHEMA) else {
                return false;
            };
            store.apply(&SCHEMA.start(), &steps, |_, _| {}).is_ok()
        };

        let reseal = |records: &[WitnessRecord]| -> Vec<WitnessRecord> {
            let mut out = Vec::with_capacity(records.len());
            let mut prev = GENESIS_HASH.to_owned();
            for (idx, rec) in records.iter().enumerate() {
                let next = sealed(
                    (idx as u64) + 1,
                    &prev,
                    &rec.principal,
                    &rec.op_id,
                    rec.kind,
                    rec.payload.clone(),
                );
                prev = next.record_hash.clone();
                out.push(next);
            }
            out
        };

        let mutate_kind = |records: &[WitnessRecord], idx: usize, kind: WitnessKind| {
            let mut mutated = records.to_vec();
            mutated[idx].kind = kind;
            reseal(&mutated)
        };

        let mutate_field =
            |records: &[WitnessRecord], idx: usize, key: &str, value: Option<JsonValue>| {
                let mut mutated = records.to_vec();
                let JsonValue::Object(ref mut fields) = mutated[idx].payload else {
                    panic!("record payload must be an object");
                };
                match value {
                    Some(v) => {
                        fields.insert(key.to_owned(), v);
                    }
                    None => {
                        fields.remove(key);
                    }
                }
                reseal(&mutated)
            };

        // Build a valid config.commit payload through ConfigTransactor itself.
        let cfg_payload = {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("fos-cfg-seed-{}-{id}", std::process::id()));
            drop(fs::remove_dir_all(&dir));
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            let jail = ProfileJail::open(&dir).unwrap();
            let mut w = HostedWitness::open(&jail, "witness.log").unwrap();
            let mut cfg = ConfigTransactor::new(ConfigTransactor::default_system_schema());
            let mut changes = BTreeMap::new();
            changes.insert("slots.build".to_owned(), ConfigValue::Uint(2));
            cfg.commit_batch(&mut w, "op-cfg-1", "admin:sys", GENESIS_HASH, changes)
                .unwrap();
            let payload = w.records()[0].payload.clone();
            drop(w);
            drop(fs::remove_dir_all(&dir));
            payload
        };

        // Base log exercising every WitnessKind and replay domain the plane writes.
        let mut base = Log::new();
        // 0: SessionRegister
        base.add(
            "agent:ada",
            "op-s1",
            WitnessKind::SessionRegister,
            object(&[
                ("session_id", "s-ada"),
                ("alias", "ada"),
                ("zone_id", "zone:0"),
                ("posture", "COOPERATIVE_GATE"),
            ]),
        );
        // 1: DepotPublish
        base.add(
            "agent:ada",
            "op-dep-1",
            WitnessKind::DepotPublish,
            with(
                object(&[
                    ("domain", "oci"),
                    ("root_name", "r1"),
                    (
                        "digest",
                        "blake3:0000000000000000000000000000000000000000000000000000000000000001",
                    ),
                ]),
                "generation",
                JsonValue::Int(1),
            ),
        );
        // 2: LeaseAcquire
        let mut lease_acq = object(&[
            ("path", "src/a.rs"),
            ("lease_id", "lease-1"),
            ("reason", "edit"),
        ]);
        lease_acq = with(lease_acq, "fence_token", JsonValue::Int(1));
        lease_acq = with(lease_acq, "expires_at_ms", JsonValue::Int(10_000));
        base.add(
            "agent:ada",
            "op-lease-1",
            WitnessKind::LeaseAcquire,
            lease_acq,
        );
        // 3: LeaseConflict
        base.add(
            "agent:bob",
            "op-lease-conflict-1",
            WitnessKind::LeaseConflict,
            object(&[("path", "src/a.rs")]),
        );
        // 4: SessionEvent(lease.renew)
        let mut lease_ren = object(&[
            ("event", "lease.renew"),
            ("path", "src/a.rs"),
            ("lease_id", "lease-1"),
        ]);
        lease_ren = with(lease_ren, "fence_token", JsonValue::Int(1));
        lease_ren = with(lease_ren, "expires_at_ms", JsonValue::Int(20_000));
        base.add(
            "agent:ada",
            "op-lease-ren-1",
            WitnessKind::SessionEvent,
            lease_ren,
        );
        // 5: SessionEvent(lease.release)
        base.add(
            "agent:ada",
            "op-lease-rel-1",
            WitnessKind::SessionEvent,
            object(&[("event", "lease.release"), ("path", "src/a.rs")]),
        );
        // 6..=11: Mail lifecycle (OpIntent, MailIntent, MailDeliver, OpCommit, MailAck, request.done)
        let body_digest = "blake3:0000000000000000000000000000000000000000000000000000000000000002";
        let content_digest = mail_content_digest("hi", body_digest);
        base.add(
            "agent:ada",
            "op-mail-1",
            WitnessKind::OpIntent,
            object(&[
                ("method", "mail.send"),
                ("idempotency_key", "k-m1"),
                ("recipient", "agent:bob"),
                ("sender_session", "s-ada"),
                ("mail_content_digest", &content_digest),
            ]),
        );
        base.add(
            "agent:ada",
            "op-mail-1",
            WitnessKind::MailIntent,
            object(&[
                ("message_id", "msg_1"),
                ("idempotency_key", "k-m1"),
                ("recipient", "agent:bob"),
            ]),
        );
        base.add(
            "agent:ada",
            "op-mail-1",
            WitnessKind::MailDeliver,
            object(&[
                ("message_id", "msg_1"),
                ("idempotency_key", "k-m1"),
                ("recipient", "agent:bob"),
                ("subject", "hi"),
                ("body_digest", body_digest),
            ]),
        );
        let mail_receipt = with(
            with(
                object(&[
                    ("message_id", "msg_1"),
                    ("sender", "agent:ada"),
                    ("recipient", "agent:bob"),
                    ("idempotency_key", "k-m1"),
                    ("body_digest", body_digest),
                ]),
                "delivered_count",
                JsonValue::Int(1),
            ),
            "replayed",
            JsonValue::Bool(false),
        );
        base.add(
            "agent:ada",
            "op-mail-1",
            WitnessKind::OpCommit,
            with(object(&[("method", "mail.send")]), "receipt", mail_receipt),
        );
        base.add(
            "agent:ada",
            "op-mail-1",
            WitnessKind::MailAck,
            object(&[("message_id", "msg_1")]),
        );
        let mail_replay = with(
            with(
                object(&[
                    ("message_id", "msg_1"),
                    ("sender", "agent:ada"),
                    ("recipient", "agent:bob"),
                    ("idempotency_key", "k-m1"),
                    ("body_digest", body_digest),
                ]),
                "delivered_count",
                JsonValue::Int(1),
            ),
            "replayed",
            JsonValue::Bool(true),
        );
        base.add(
            "agent:ada",
            "op-mail-replay-1",
            WitnessKind::SessionEvent,
            with(
                object(&[("event", "request.done"), ("method", "mail.send")]),
                "receipt",
                mail_replay,
            ),
        );
        // 12..=14: Build slot lifecycle (OpIntent, OpCommit, SessionEvent(slot.expire))
        base.add(
            "agent:ada",
            "op-slot-acq-1",
            WitnessKind::OpIntent,
            object(&[("method", SLOT_ACQUIRE_METHOD), ("pool", "build")]),
        );
        let slot_receipt = JsonValue::obj(vec![
            ("slot_id", JsonValue::str_val("slot-1")),
            ("pool", JsonValue::str_val("build")),
            ("holder", JsonValue::str_val("agent:ada")),
            ("fence_token", JsonValue::from(1_u64)),
            ("expires_at_ms", JsonValue::from(5_000_u64)),
            ("capacity", JsonValue::from(2_u64)),
            ("in_use", JsonValue::from(1_u64)),
            ("advisory_only", JsonValue::Bool(true)),
            ("budget_charged", JsonValue::Bool(false)),
        ]);
        base.add(
            "agent:ada",
            "op-slot-acq-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_ACQUIRE_METHOD)),
                ("pool", JsonValue::str_val("build")),
                ("slot_id", JsonValue::str_val("slot-1")),
                ("fence_token", JsonValue::from(1_u64)),
                ("session_id", JsonValue::str_val("s-ada")),
                ("expires_at_ms", JsonValue::from(5_000_u64)),
                ("capacity", JsonValue::from(2_u64)),
                ("receipt", slot_receipt),
            ]),
        );
        base.add(
            "hosted-plane",
            "op-slot-end-h00000000000000000000000000000001",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val(SLOT_EXPIRE_EVENT)),
                ("pool", JsonValue::str_val("build")),
                ("slot_id", JsonValue::str_val("slot-1")),
                ("fence_token", JsonValue::from(1_u64)),
                ("holder", JsonValue::str_val("agent:ada")),
                ("expires_at_ms", JsonValue::from(5_000_u64)),
                ("reason", JsonValue::str_val("ttl_expired")),
            ]),
        );
        // 15: OpCommit(config.commit)
        base.add("admin:sys", "op-cfg-1", WitnessKind::OpCommit, cfg_payload);
        // 16: OpCommit(exposure.grant)
        base.add(
            "admin:sys",
            "op-exp-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("exposure.grant")),
                ("amount", JsonValue::from(50_u64)),
            ]),
        );
        // 17: OpCommit(anchor.capture)
        let first_hash = base.records[0].record_hash.clone();
        base.add(
            "agent:ada",
            "op-anc-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("anchor.capture")),
                ("anchor_id", JsonValue::str_val("a1")),
                ("cut_seq", JsonValue::from(1_u64)),
                ("cut_hash", JsonValue::str_val(&first_hash)),
                ("table", JsonValue::str_val("atlas")),
                (
                    "result_hash",
                    JsonValue::str_val(
                        "blake3:0000000000000000000000000000000000000000000000000000000000000003",
                    ),
                ),
                (
                    "anchor_digest",
                    JsonValue::str_val(
                        "blake3:0000000000000000000000000000000000000000000000000000000000000004",
                    ),
                ),
                ("scoped_principal", JsonValue::str_val("agent:ada")),
            ]),
        );
        // 18: OpCommit(mail.contact.policy)
        let pol_receipt = JsonValue::obj(vec![
            ("principal", JsonValue::str_val("agent:ada")),
            ("policy", JsonValue::str_val("contacts_only")),
            ("previous_policy", JsonValue::str_val("open")),
            ("changed", JsonValue::Bool(true)),
        ]);
        base.add(
            "agent:ada",
            "op-pol-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.contact.policy")),
                ("principal", JsonValue::str_val("agent:ada")),
                ("policy", JsonValue::str_val("contacts_only")),
                ("receipt", pol_receipt),
            ]),
        );
        // 19: SessionEvent(situation.read)
        base.add(
            "agent:ada",
            "op-ev-1",
            WitnessKind::SessionEvent,
            object(&[("event", "situation.read")]),
        );

        assert!(
            plane_accepts(&base.records),
            "plane must accept valid base log"
        );
        assert!(
            store_accepts(&base.records),
            "store must accept valid base log"
        );

        let table: Vec<(&str, Vec<WitnessRecord>, Option<bool>)> = vec![
            // Single-field `kind` mutations across every record kind.
            (
                "SessionRegister kind -> SessionEvent",
                mutate_kind(&base.records, 0, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "SessionRegister kind -> OpCommit",
                mutate_kind(&base.records, 0, WitnessKind::OpCommit),
                Some(false),
            ),
            (
                "DepotPublish kind -> SessionEvent",
                mutate_kind(&base.records, 1, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "LeaseAcquire kind -> SessionEvent",
                mutate_kind(&base.records, 2, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "LeaseAcquire kind -> OpCommit",
                mutate_kind(&base.records, 2, WitnessKind::OpCommit),
                Some(false),
            ),
            (
                "LeaseConflict kind -> SessionEvent",
                mutate_kind(&base.records, 3, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "lease.renew kind -> OpCommit",
                mutate_kind(&base.records, 4, WitnessKind::OpCommit),
                Some(false),
            ),
            (
                "lease.release kind -> OpCommit",
                mutate_kind(&base.records, 5, WitnessKind::OpCommit),
                Some(false),
            ),
            (
                "mail OpIntent kind -> SessionEvent",
                mutate_kind(&base.records, 6, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "MailIntent kind -> SessionEvent",
                mutate_kind(&base.records, 7, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "MailDeliver kind -> SessionEvent",
                mutate_kind(&base.records, 8, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "mail OpCommit kind -> SessionEvent",
                mutate_kind(&base.records, 9, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "MailAck kind -> SessionEvent",
                mutate_kind(&base.records, 10, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "request.done kind -> OpCommit",
                mutate_kind(&base.records, 11, WitnessKind::OpCommit),
                Some(false),
            ),
            (
                "slot OpIntent kind -> SessionEvent",
                mutate_kind(&base.records, 12, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "slot OpIntent kind -> OpCommit",
                mutate_kind(&base.records, 12, WitnessKind::OpCommit),
                Some(false),
            ),
            (
                "slot OpCommit kind -> SessionEvent",
                mutate_kind(&base.records, 13, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "slot OpCommit kind -> OpIntent",
                mutate_kind(&base.records, 13, WitnessKind::OpIntent),
                Some(false),
            ),
            (
                "slot.expire kind -> OpCommit",
                mutate_kind(&base.records, 14, WitnessKind::OpCommit),
                Some(false),
            ),
            (
                "config.commit kind -> SessionEvent",
                mutate_kind(&base.records, 15, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "config.commit kind -> OpIntent",
                mutate_kind(&base.records, 15, WitnessKind::OpIntent),
                Some(true),
            ),
            (
                "exposure.grant kind -> SessionEvent",
                mutate_kind(&base.records, 16, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "exposure.grant kind -> OpIntent",
                mutate_kind(&base.records, 16, WitnessKind::OpIntent),
                Some(true),
            ),
            (
                "anchor.capture kind -> SessionEvent",
                mutate_kind(&base.records, 17, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "mail.contact.policy kind -> OpIntent",
                mutate_kind(&base.records, 18, WitnessKind::OpIntent),
                Some(false),
            ),
            (
                "mail.contact.policy kind -> SessionEvent",
                mutate_kind(&base.records, 18, WitnessKind::SessionEvent),
                Some(false),
            ),
            (
                "SessionEvent situation.read kind -> OpCommit",
                mutate_kind(&base.records, 19, WitnessKind::OpCommit),
                Some(false),
            ),
            // Single-field `event` mutations on SessionEvent records.
            (
                "SessionEvent event -> unknown name",
                mutate_field(
                    &base.records,
                    19,
                    "event",
                    Some(JsonValue::str_val("unknown.future_event")),
                ),
                Some(false),
            ),
            (
                "SessionEvent event -> empty string",
                mutate_field(&base.records, 19, "event", Some(JsonValue::str_val(""))),
                Some(false),
            ),
            (
                "SessionEvent event -> slot.expired typo",
                mutate_field(
                    &base.records,
                    19,
                    "event",
                    Some(JsonValue::str_val("slot.expired")),
                ),
                Some(false),
            ),
            (
                "SessionEvent event removed",
                mutate_field(&base.records, 19, "event", None),
                Some(false),
            ),
            (
                "SessionEvent event -> integer",
                mutate_field(&base.records, 19, "event", Some(JsonValue::Int(7))),
                Some(false),
            ),
            (
                "SessionEvent event -> edit.refused",
                mutate_field(
                    &base.records,
                    19,
                    "event",
                    Some(JsonValue::str_val("edit.refused")),
                ),
                Some(true),
            ),
            (
                "SessionEvent event -> session.end without fields",
                mutate_field(
                    &base.records,
                    19,
                    "event",
                    Some(JsonValue::str_val("session.end")),
                ),
                Some(false),
            ),
            (
                "SessionEvent event -> lease.release without path",
                mutate_field(
                    &base.records,
                    19,
                    "event",
                    Some(JsonValue::str_val("lease.release")),
                ),
                Some(false),
            ),
            (
                "slot.expire event -> slot.expired",
                mutate_field(
                    &base.records,
                    14,
                    "event",
                    Some(JsonValue::str_val("slot.expired")),
                ),
                Some(false),
            ),
            (
                "request.done event -> request.finished",
                mutate_field(
                    &base.records,
                    11,
                    "event",
                    Some(JsonValue::str_val("request.finished")),
                ),
                Some(false),
            ),
            (
                "lease.renew event -> lease.revoke",
                mutate_field(
                    &base.records,
                    4,
                    "event",
                    Some(JsonValue::str_val("lease.revoke")),
                ),
                Some(false),
            ),
            // Single-field `method` mutations across commits and request.done.
            (
                "slot commit method -> config.commit",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("config.commit")),
                ),
                Some(false),
            ),
            (
                "slot commit method -> config.rollback",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("config.rollback")),
                ),
                Some(false),
            ),
            (
                "slot commit method -> config.trial_confirmed",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("config.trial_confirmed")),
                ),
                Some(false),
            ),
            (
                "slot commit method -> config.image_trial",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("config.image_trial")),
                ),
                Some(false),
            ),
            (
                "slot commit method -> config.authority_spend",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("config.authority_spend")),
                ),
                Some(false),
            ),
            (
                "slot commit method -> exposure.grant",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("exposure.grant")),
                ),
                Some(false),
            ),
            (
                "slot commit method -> exposure.reserve",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("exposure.reserve")),
                ),
                Some(false),
            ),
            (
                "slot commit method -> exposure.cancel",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("exposure.cancel")),
                ),
                Some(false),
            ),
            (
                "slot commit method -> exposure.reconcile",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("exposure.reconcile")),
                ),
                Some(false),
            ),
            (
                "slot commit method -> anchor.capture",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("anchor.capture")),
                ),
                Some(false),
            ),
            (
                "slot commit method -> mail.send",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("mail.send")),
                ),
                Some(false),
            ),
            (
                "slot commit method -> mail.ack",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("mail.ack")),
                ),
                Some(false),
            ),
            (
                "slot commit method -> mail.contact.policy",
                mutate_field(
                    &base.records,
                    13,
                    "method",
                    Some(JsonValue::str_val("mail.contact.policy")),
                ),
                Some(false),
            ),
            (
                "slot commit method removed",
                mutate_field(&base.records, 13, "method", None),
                Some(false),
            ),
            (
                "config.commit method -> exposure.grant",
                mutate_field(
                    &base.records,
                    15,
                    "method",
                    Some(JsonValue::str_val("exposure.grant")),
                ),
                Some(false),
            ),
            (
                "config.commit method -> config.rollback",
                mutate_field(
                    &base.records,
                    15,
                    "method",
                    Some(JsonValue::str_val("config.rollback")),
                ),
                Some(true),
            ),
            (
                "config.commit method -> config.trial_confirmed",
                mutate_field(
                    &base.records,
                    15,
                    "method",
                    Some(JsonValue::str_val("config.trial_confirmed")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> config.commit",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("config.commit")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> exposure.reserve",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("exposure.reserve")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> lease.acquire",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("lease.acquire")),
                ),
                Some(true),
            ),
            (
                "exposure.grant method -> config.rollback",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("config.rollback")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> config.image_trial",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("config.image_trial")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> config.authority_spend",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("config.authority_spend")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> exposure.cancel",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("exposure.cancel")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> exposure.reconcile",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("exposure.reconcile")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> anchor.capture",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("anchor.capture")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> mail.send",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("mail.send")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> mail.reply",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("mail.reply")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> mail.ack",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("mail.ack")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> mail.mark_read",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("mail.mark_read")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method -> mail.contact.policy",
                mutate_field(
                    &base.records,
                    16,
                    "method",
                    Some(JsonValue::str_val("mail.contact.policy")),
                ),
                Some(false),
            ),
            (
                "exposure.grant method removed",
                mutate_field(&base.records, 16, "method", None),
                Some(false),
            ),
            (
                "anchor.capture method -> config.commit",
                mutate_field(
                    &base.records,
                    17,
                    "method",
                    Some(JsonValue::str_val("config.commit")),
                ),
                Some(false),
            ),
            (
                "mail.contact.policy method -> exposure.grant",
                mutate_field(
                    &base.records,
                    18,
                    "method",
                    Some(JsonValue::str_val("exposure.grant")),
                ),
                Some(false),
            ),
            (
                "request.done method -> mail.contact.policy",
                mutate_field(
                    &base.records,
                    11,
                    "method",
                    Some(JsonValue::str_val("mail.contact.policy")),
                ),
                Some(false),
            ),
        ];

        for (label, records, expected) in table {
            let plane_ok = plane_accepts(&records);
            let store_ok = store_accepts(&records);
            assert_eq!(
                plane_ok, store_ok,
                "plane ({plane_ok}) and store ({store_ok}) disagreed on `{label}`"
            );
            if let Some(want) = expected {
                assert_eq!(
                    plane_ok, want,
                    "unexpected parity outcome on `{label}`: got {plane_ok}, want {want}"
                );
            }
        }

        // Also walk a generated mixed log, mutating one field per record.
        let made = generated(7, 24).records;
        assert!(plane_accepts(&made) && store_accepts(&made));
        for (idx, rec) in made.iter().enumerate() {
            match rec.kind {
                WitnessKind::SessionEvent => {
                    let mutated = mutate_field(
                        &made,
                        idx,
                        "event",
                        Some(JsonValue::str_val("unlisted.generated_event")),
                    );
                    let plane_ok = plane_accepts(&mutated);
                    let store_ok = store_accepts(&mutated);
                    assert_eq!(
                        plane_ok, store_ok,
                        "generated idx {idx} event mutation mismatch"
                    );
                    assert!(
                        !plane_ok,
                        "generated idx {idx} unknown event must be refused"
                    );
                }
                WitnessKind::OpCommit => {
                    for target_method in ["config.commit", "exposure.grant"] {
                        let mutated = mutate_field(
                            &made,
                            idx,
                            "method",
                            Some(JsonValue::str_val(target_method)),
                        );
                        let plane_ok = plane_accepts(&mutated);
                        let store_ok = store_accepts(&mutated);
                        assert_eq!(
                            plane_ok, store_ok,
                            "generated idx {idx} method->{target_method} mismatch"
                        );
                        assert!(
                            !plane_ok,
                            "generated idx {idx} method->{target_method} must be refused"
                        );
                    }
                }
                _ => {
                    let mutated = mutate_kind(&made, idx, WitnessKind::SessionEvent);
                    let plane_ok = plane_accepts(&mutated);
                    let store_ok = store_accepts(&mutated);
                    assert_eq!(
                        plane_ok, store_ok,
                        "generated idx {idx} ({:?}) kind->SessionEvent mismatch",
                        rec.kind
                    );
                }
            }
        }
    }

    #[test]
    fn scoped_store_strips_foreign_request_keys_and_matches_equal_rights_peers() {
        use hosted_plane::slots::SLOT_ACQUIRE_METHOD;

        let mut log = Log::new();
        for (who, op, sid, alias) in [
            ("agent:ada", "op-reg-ada", "s-ada", "ada"),
            ("agent:cy", "op-reg-cy", "s-cy", "cy"),
            ("agent:dan", "op-reg-dan", "s-dan", "dan"),
        ] {
            log.add(
                who,
                op,
                WitnessKind::SessionRegister,
                object(&[
                    ("session_id", sid),
                    ("alias", alias),
                    ("zone_id", "zone:0"),
                    ("posture", "COOPERATIVE_GATE"),
                ]),
            );
        }

        // Public slot records with caller-private idempotency_key and request digests.
        let req_digest = "blake3:1111111111111111111111111111111111111111111111111111111111111111";
        let req_digest_v1 =
            "blake3:2222222222222222222222222222222222222222222222222222222222222222";
        log.add(
            "agent:ada",
            "op-slot-ada-1",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_ACQUIRE_METHOD)),
                ("pool", JsonValue::str_val("build")),
                ("idempotency_key", JsonValue::str_val("ada-secret-slot-key")),
                ("request_digest", JsonValue::str_val(req_digest)),
                ("request_digest_v1", JsonValue::str_val(req_digest_v1)),
            ]),
        );
        let slot_receipt = JsonValue::obj(vec![
            ("slot_id", JsonValue::str_val("slot-1")),
            ("pool", JsonValue::str_val("build")),
            ("holder", JsonValue::str_val("agent:ada")),
            ("fence_token", JsonValue::from(1_u64)),
            ("expires_at_ms", JsonValue::from(9_000_u64)),
            ("capacity", JsonValue::from(4_u64)),
            ("in_use", JsonValue::from(1_u64)),
            ("advisory_only", JsonValue::Bool(true)),
            ("budget_charged", JsonValue::Bool(false)),
        ]);
        log.add(
            "agent:ada",
            "op-slot-ada-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_ACQUIRE_METHOD)),
                ("pool", JsonValue::str_val("build")),
                ("slot_id", JsonValue::str_val("slot-1")),
                ("fence_token", JsonValue::from(1_u64)),
                ("session_id", JsonValue::str_val("s-ada")),
                ("expires_at_ms", JsonValue::from(9_000_u64)),
                ("capacity", JsonValue::from(4_u64)),
                ("idempotency_key", JsonValue::str_val("ada-secret-slot-key")),
                ("request_digest", JsonValue::str_val(req_digest)),
                ("receipt", slot_receipt),
            ]),
        );

        // Public workspace.fork sub-operation carrying `of_request` and receipt request keys.
        let of_req_digest =
            "blake3:3333333333333333333333333333333333333333333333333333333333333333";
        let legacy_receipt_digest =
            "blake3:4444444444444444444444444444444444444444444444444444444444444444";
        let of_req = JsonValue::obj(vec![
            ("op_id", JsonValue::str_val("ada-req-1")),
            ("principal", JsonValue::str_val("agent:ada")),
            ("method", JsonValue::str_val("workspace.fork")),
            ("digest", JsonValue::str_val(of_req_digest)),
        ]);
        log.add(
            "agent:ada",
            "op-fork-sub-1",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                ("of_request", of_req),
            ]),
        );
        log.add(
            "agent:ada",
            "op-fork-sub-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("branch", JsonValue::str_val("b1")),
                        (
                            "idempotency_key",
                            JsonValue::str_val("ada-legacy-receipt-key"),
                        ),
                        ("request_digest", JsonValue::str_val(legacy_receipt_digest)),
                    ]),
                ),
            ]),
        );
        log.add(
            "agent:ada",
            "ada-req-1",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("request.done")),
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("branch", JsonValue::str_val("b1")),
                        (
                            "idempotency_key",
                            JsonValue::str_val("ada-done-receipt-key"),
                        ),
                    ]),
                ),
            ]),
        );

        // Isolated public receipts covering `request_digest_v1`, `of_request`, `edit_key_v1`,
        // and `edit_args_digest` on their own so no key can mask another in `operations.receipt`.
        let receipt_rdv1 =
            "blake3:5555555555555555555555555555555555555555555555555555555555555555";
        let receipt_of_req_digest =
            "blake3:6666666666666666666666666666666666666666666666666666666666666666";
        let hidden_top_of_req_digest =
            "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let hidden_receipt_of_req_digest =
            "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let edit_key_v1 = "blake3:7777777777777777777777777777777777777777777777777777777777777777";
        let edit_args_digest =
            "blake3:8888888888888888888888888888888888888888888888888888888888888888";
        let edit_args_only =
            "blake3:9999999999999999999999999999999999999999999999999999999999999999";
        log.add(
            "agent:ada",
            "op-fork-rdv1-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("branch", JsonValue::str_val("b2")),
                        ("request_digest_v1", JsonValue::str_val(receipt_rdv1)),
                    ]),
                ),
            ]),
        );
        log.add(
            "agent:ada",
            "op-fork-ofreq-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("branch", JsonValue::str_val("b3")),
                        (
                            "of_request",
                            JsonValue::obj(vec![
                                ("op_id", JsonValue::str_val("ada-req-rec-1")),
                                ("principal", JsonValue::str_val("agent:ada")),
                                ("method", JsonValue::str_val("workspace.fork")),
                                ("digest", JsonValue::str_val(receipt_of_req_digest)),
                            ]),
                        ),
                    ]),
                ),
            ]),
        );
        log.add(
            "agent:ada",
            "op-fork-top-hidden-1",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "of_request",
                    JsonValue::obj(vec![
                        ("op_id", JsonValue::str_val("ada-hidden-top-req-1")),
                        ("principal", JsonValue::str_val("agent:ada")),
                        ("method", JsonValue::str_val("workspace.swarm.run")),
                        ("digest", JsonValue::str_val(hidden_top_of_req_digest)),
                    ]),
                ),
            ]),
        );
        log.add(
            "agent:ada",
            "op-fork-hidden-ofreq-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("branch", JsonValue::str_val("b4")),
                        (
                            "of_request",
                            JsonValue::obj(vec![
                                ("op_id", JsonValue::str_val("ada-hidden-rec-req-1")),
                                ("principal", JsonValue::str_val("agent:ada")),
                                ("method", JsonValue::str_val("workspace.swarm.run")),
                                ("digest", JsonValue::str_val(hidden_receipt_of_req_digest)),
                            ]),
                        ),
                    ]),
                ),
            ]),
        );
        log.add(
            "agent:ada",
            "op-edit-ada-1",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.edit")),
                ("path", JsonValue::str_val("src/a.rs")),
                ("edit_key_v1", JsonValue::str_val(edit_key_v1)),
                ("edit_args_digest", JsonValue::str_val(edit_args_digest)),
            ]),
        );
        log.add(
            "agent:ada",
            "op-edit-ada-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.edit")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("action", JsonValue::str_val("workspace.edit")),
                        ("path", JsonValue::str_val("src/a.rs")),
                        ("edit_key_v1", JsonValue::str_val(edit_key_v1)),
                        ("edit_args_digest", JsonValue::str_val(edit_args_digest)),
                    ]),
                ),
            ]),
        );
        log.add(
            "agent:ada",
            "op-edit-args-only-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.edit")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("action", JsonValue::str_val("workspace.edit")),
                        ("path", JsonValue::str_val("src/b.rs")),
                        ("edit_args_digest", JsonValue::str_val(edit_args_only)),
                    ]),
                ),
            ]),
        );

        let full = copy(&log.records, 4);
        let scoped_cy = assemble_scoped(
            &full,
            &Scope {
                principal: "agent:cy".into(),
                session: Some("s-cy".into()),
            },
            None,
        )
        .unwrap();
        let scoped_dan = assemble_scoped(
            &full,
            &Scope {
                principal: "agent:dan".into(),
                session: Some("s-dan".into()),
            },
            None,
        )
        .unwrap();
        let scoped_ada = assemble_scoped(
            &full,
            &Scope {
                principal: "agent:ada".into(),
                session: Some("s-ada".into()),
            },
            None,
        )
        .unwrap();

        // Two readers with the same rights obtain the exact same scoped copy digest.
        assert_eq!(
            scoped_cy.digest().unwrap(),
            scoped_dan.digest().unwrap(),
            "two readers with equal rights must get the same scoped store digest"
        );
        assert_ne!(
            scoped_ada.digest().unwrap(),
            scoped_cy.digest().unwrap(),
            "caller keeps its own request keys so its scoped digest differs"
        );

        let forbidden = [
            "\"idempotency_key\"",
            "\"request_digest\"",
            "\"request_digest_v1\"",
            "\"edit_key_v1\"",
            "\"edit_args_digest\"",
            "ada-secret-slot-key",
            "ada-legacy-receipt-key",
            "ada-done-receipt-key",
            "ada-hidden-top-req-1",
            "ada-hidden-rec-req-1",
            req_digest,
            req_digest_v1,
            of_req_digest,
            legacy_receipt_digest,
            receipt_rdv1,
            receipt_of_req_digest,
            hidden_top_of_req_digest,
            hidden_receipt_of_req_digest,
            edit_key_v1,
            edit_args_digest,
            edit_args_only,
        ];

        // Foreign readers keep `op_id` on public records, keep `{op_id, principal, method}`
        // (never `digest`) on foreign visible `of_request` links, strip foreign hidden
        // `of_request` links whole, and see none of the stripped request/edit keys.
        let cy_events = scoped_cy
            .query("SELECT op_id, payload FROM events ORDER BY seq")
            .unwrap();
        let cy_ev_ops: Vec<&str> = cy_events
            .iter()
            .map(|r| col_str(&r[0], "events.op_id").unwrap())
            .collect();
        for op_id in [
            "op-slot-ada-1",
            "op-fork-sub-1",
            "ada-req-1",
            "op-fork-rdv1-1",
            "op-fork-ofreq-1",
            "op-fork-top-hidden-1",
            "op-fork-hidden-ofreq-1",
            "op-edit-ada-1",
            "op-edit-args-only-1",
        ] {
            assert!(
                cy_ev_ops.contains(&op_id),
                "scoped events must keep `{op_id}`"
            );
        }
        let mut saw_visible_top_of_req = false;
        let mut saw_visible_nested_of_req = false;
        for row in &cy_events {
            let op_id = col_str(&row[0], "events.op_id").unwrap();
            let payload = col_str(&row[1], "events.payload").unwrap();
            for secret in forbidden {
                assert!(
                    !payload.contains(secret),
                    "scoped events payload leaked `{secret}`: {payload}"
                );
            }
            let parsed = parse_json(payload).unwrap();
            if op_id == "op-fork-sub-1" && parsed.get("receipt").is_none() {
                assert_eq!(
                    parsed.get("of_request"),
                    Some(&JsonValue::obj(vec![
                        ("op_id", JsonValue::str_val("ada-req-1")),
                        ("principal", JsonValue::str_val("agent:ada")),
                        ("method", JsonValue::str_val("workspace.fork")),
                    ])),
                    "scoped events must keep visible foreign top-level of_request without digest"
                );
                saw_visible_top_of_req = true;
            }
            if op_id == "op-fork-ofreq-1" {
                assert_eq!(
                    parsed.get("receipt").and_then(|r| r.get("of_request")),
                    Some(&JsonValue::obj(vec![
                        ("op_id", JsonValue::str_val("ada-req-rec-1")),
                        ("principal", JsonValue::str_val("agent:ada")),
                        ("method", JsonValue::str_val("workspace.fork")),
                    ])),
                    "scoped events must keep visible foreign nested of_request without digest"
                );
                saw_visible_nested_of_req = true;
            }
            if op_id == "op-fork-top-hidden-1" {
                assert!(
                    parsed.get("of_request").is_none(),
                    "scoped events must strip hidden foreign top-level of_request whole: {payload}"
                );
            }
            if op_id == "op-fork-hidden-ofreq-1" {
                assert!(
                    parsed
                        .get("receipt")
                        .and_then(|r| r.get("of_request"))
                        .is_none(),
                    "scoped events must strip hidden foreign nested of_request whole: {payload}"
                );
            }
        }
        assert!(saw_visible_top_of_req && saw_visible_nested_of_req);
        let cy_ops = scoped_cy
            .query("SELECT op_id, receipt FROM operations ORDER BY op_id, valid_from_seq")
            .unwrap();
        let cy_op_ids: Vec<&str> = cy_ops
            .iter()
            .map(|r| col_str(&r[0], "operations.op_id").unwrap())
            .collect();
        for op_id in [
            "op-slot-ada-1",
            "op-fork-sub-1",
            "op-fork-rdv1-1",
            "op-fork-ofreq-1",
            "op-fork-top-hidden-1",
            "op-fork-hidden-ofreq-1",
            "op-edit-ada-1",
            "op-edit-args-only-1",
        ] {
            assert!(
                cy_op_ids.contains(&op_id),
                "scoped operations must keep `{op_id}`"
            );
        }
        let mut saw_op_visible_of_req = false;
        for row in &cy_ops {
            let op_id = col_str(&row[0], "operations.op_id").unwrap();
            if let SqliteValue::Text(receipt) = &row[1] {
                for secret in forbidden {
                    assert!(
                        !receipt.contains(secret),
                        "scoped operations receipt leaked `{secret}`: {receipt}"
                    );
                }
                let parsed = parse_json(receipt).unwrap();
                if op_id == "op-fork-ofreq-1" {
                    assert_eq!(
                        parsed.get("of_request"),
                        Some(&JsonValue::obj(vec![
                            ("op_id", JsonValue::str_val("ada-req-rec-1")),
                            ("principal", JsonValue::str_val("agent:ada")),
                            ("method", JsonValue::str_val("workspace.fork")),
                        ])),
                        "scoped operations.receipt must keep visible foreign of_request without digest"
                    );
                    saw_op_visible_of_req = true;
                }
                if op_id == "op-fork-hidden-ofreq-1" {
                    assert!(
                        parsed.get("of_request").is_none(),
                        "scoped operations.receipt must strip hidden foreign of_request whole: {receipt}"
                    );
                }
            }
        }
        assert!(saw_op_visible_of_req);

        // Caller (`agent:ada`) and full operator copy retain all request keys, `of_request`,
        // `edit_key_v1`, and `edit_args_digest` in both `events` and `operations.receipt`.
        for (who, store) in [("ada", &scoped_ada), ("operator", &full)] {
            let joined_events: String = store
                .query("SELECT payload FROM events ORDER BY seq")
                .unwrap()
                .into_iter()
                .map(|r| col_str(&r[0], "events.payload").unwrap().to_owned())
                .collect::<Vec<_>>()
                .join("\n");
            for expected in forbidden {
                assert!(
                    joined_events.contains(expected),
                    "{who} must retain `{expected}` in events"
                );
            }
            assert!(
                joined_events.contains("\"of_request\""),
                "{who} must retain `of_request` in events"
            );
            let joined_receipts: String = store
                .query("SELECT receipt FROM operations WHERE receipt IS NOT NULL ORDER BY op_id, valid_from_seq")
                .unwrap()
                .into_iter()
                .map(|r| col_str(&r[0], "operations.receipt").unwrap().to_owned())
                .collect::<Vec<_>>()
                .join("\n");
            for expected in [
                "\"idempotency_key\"",
                "\"request_digest\"",
                "\"request_digest_v1\"",
                "\"of_request\"",
                "\"edit_key_v1\"",
                "\"edit_args_digest\"",
                "ada-legacy-receipt-key",
                "ada-done-receipt-key",
                "ada-req-rec-1",
                "ada-hidden-rec-req-1",
                legacy_receipt_digest,
                receipt_rdv1,
                receipt_of_req_digest,
                hidden_receipt_of_req_digest,
                edit_key_v1,
                edit_args_digest,
                edit_args_only,
            ] {
                assert!(
                    joined_receipts.contains(expected),
                    "{who} must retain `{expected}` in operations.receipt"
                );
            }
        }
    }
}
