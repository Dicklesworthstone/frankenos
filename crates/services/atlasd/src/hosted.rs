//! The projector for the log of the hosted plane (`STA.03`).
//!
//! A change closes the row that held before and adds the one that holds from this record on, so a
//! copy answers for every earlier prefix too. `hosted_plane::atlas` reads the same log without SQL,
//! and the tests compare the two after every record.

use fsqlite::SqliteValue;
use hosted_plane::approvals::{receipt_of_request, receipt_of_vote};
use hosted_plane::atlas::{OpLifecycle, workspace_path};
use hosted_plane::json::JsonValue;
use hosted_plane::witness::{GENESIS_HASH, WitnessKind, WitnessRecord};

use crate::project::ProjectError;
use crate::store::{Change, Cut, Schema, Step};

pub const SCHEMA: Schema = Schema {
    sql: include_str!("hosted.sql"),
    version: 1,
    tables: &[
        ("witness_meta", "singleton"),
        ("events", "seq"),
        ("sessions", "session_id, valid_from_seq"),
        ("leases", "path, valid_from_seq"),
        ("mail", "message_id, valid_from_seq"),
        ("depot_roots", "domain, root_name, valid_from_seq"),
        ("operations", "op_id, valid_from_seq"),
    ],
    genesis: GENESIS_HASH,
};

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

/// The sender's own key says whether this is the same message again.
const END_MAIL: &str = "UPDATE mail SET valid_to_seq = ?1 \
     WHERE sender = ?2 AND idempotency_key = ?3 AND valid_to_seq IS NULL";
const MAIL_AGAIN: &str = "INSERT INTO mail \
     (message_id, sender, recipient, idempotency_key, subject, body_digest, deliveries, acked, \
      valid_from_seq, valid_to_seq) \
     SELECT message_id, sender, recipient, idempotency_key, subject, body_digest, \
            deliveries + 1, acked, ?1, NULL \
     FROM mail WHERE sender = ?2 AND idempotency_key = ?3 AND valid_to_seq = ?1";
const MAIL: &str = "INSERT INTO mail \
     (message_id, sender, recipient, idempotency_key, subject, body_digest, deliveries, acked, \
      valid_from_seq, valid_to_seq) \
     SELECT ?4, ?2, ?5, ?3, ?6, ?7, 1, 0, ?1, NULL \
     WHERE NOT EXISTS (SELECT 1 FROM mail \
                       WHERE sender = ?2 AND idempotency_key = ?3 AND valid_to_seq IS NULL)";
const END_UNREAD_MAIL: &str = "UPDATE mail SET valid_to_seq = ?1 \
     WHERE message_id = ?2 AND acked = 0 AND valid_to_seq IS NULL";
const READ_MAIL: &str = "INSERT INTO mail \
     (message_id, sender, recipient, idempotency_key, subject, body_digest, deliveries, acked, \
      valid_from_seq, valid_to_seq) \
     SELECT message_id, sender, recipient, idempotency_key, subject, body_digest, \
            deliveries, 1, ?1, NULL \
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
    fn text(&self, name: &'static str) -> Result<SqliteValue, ProjectError> {
        let value = self.payload.get(name).and_then(JsonValue::as_str);
        value.map(Into::into).ok_or(self.lacks(name))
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
    let seq = last.seq + 1;
    let got = i64::try_from(record.seq).ok();
    if got != Some(seq) {
        return Err(ProjectError::OutOfOrder { wanted: seq, got });
    }
    if record.prev_hash != last.chain {
        return Err(ProjectError::Unchained { seq });
    }
    let payload = &record.payload;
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
                let this = vec![at, op_id, principal, fields.text("method")?];
                changes.extend(end(ANSWER, this, payload.get("receipt").cloned()));
            }
            _ => {}
        },
        WitnessKind::MailIntent => {}
        WitnessKind::MailDeliver => {
            let key = vec![at, principal, fields.text("idempotency_key")?];
            let mut row = key.clone();
            for name in ["message_id", "recipient", "subject", "body_digest"] {
                row.push(fields.text(name)?);
            }
            changes.push(change(END_MAIL, key.clone()));
            changes.push(change(MAIL_AGAIN, key));
            changes.push(change(MAIL, row));
        }
        WitnessKind::MailAck => {
            let key = vec![at, fields.text("message_id")?];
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

    /// `count` records of every kind, in an order that the plane accepts.
    pub(crate) fn generated(seed: u64, count: usize) -> Log {
        let mut dice = Dice(seed);
        let mut log = Log::new();
        while log.records.len() < count {
            let n = log.records.len();
            let who = dice.pick(&AGENTS);
            let path = dice.pick(&PATHS);
            let own = format!("op-{n}");
            match dice.roll(15) {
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
                    let key = format!("k-{}", dice.roll(6));
                    let payload = object(&[
                        ("message_id", &format!("msg_{n}")),
                        ("idempotency_key", &key),
                        ("body_digest", "blake3:0"),
                    ]);
                    let payload = with(payload, "recipient", JsonValue::str_val("agent:bob"));
                    let payload = with(payload, "subject", JsonValue::str_val("; DROP TABLE mail"));
                    let intent = format!("intent-{n}");
                    log.add(who, &intent, WitnessKind::MailIntent, payload.clone());
                    log.add(who, &own, WitnessKind::MailDeliver, payload);
                }
                9 => {
                    let ids: Vec<String> = log.atlas.mail.keys().cloned().collect();
                    let id = match ids.is_empty() {
                        true => "msg_none",
                        false => ids[dice.roll(ids.len() as u64) as usize].as_str(),
                    };
                    let payload = object(&[("message_id", id)]);
                    log.add(who, &own, WitnessKind::MailAck, payload);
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
                roll => {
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
        let mut names = same(&["message_id", "sender", "recipient", "idempotency_key"]);
        names.extend(same(&["subject", "body_digest", "acked"]));
        names.push(("delivered_count", "deliveries"));
        let mail = rows(store, seq, "mail", "message_id", &names);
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
}
