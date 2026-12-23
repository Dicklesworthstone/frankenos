//! Derived Atlas view rebuilt strictly from the verified Witness prefix
//! (`FOS-INV-15`, `FOS-INV-32`, `fos-b327`, `fos-go0s`).

use crate::approvals::{receipt_of_request, receipt_of_vote};
use crate::durable;
use crate::json::JsonValue;
use crate::witness::{
    DiskStep, GENESIS_HASH, HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord,
    disk, is_request_done, request_in,
};
use depotd::blake3_hex;
use std::collections::BTreeMap;
use std::fs::{self, File};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionProjection {
    pub session_id: String,
    pub principal: String,
    pub alias: String,
    pub zone_id: String,
    pub posture: String,
    pub event_seqs: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub path: String,
    pub lease_id: String,
    pub holder: String,
    pub fence_token: u64,
    pub reason: String,
    pub acquired_seq: u64,
    pub conflicts: u64,
    /// When the lease ends by itself (`fos-zckc7.11`). A lease from an older log
    /// has no end, and stays until its holder releases it.
    pub expires_at_ms: Option<u64>,
}

impl Lease {
    pub fn is_live(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_none_or(|end| now_ms < end)
    }

    /// The end, for a reply or a record. `null` is a lease without an end.
    pub fn end_json(&self) -> JsonValue {
        end_json(self.expires_at_ms)
    }

    fn event(&self, event: &str, expires_at_ms: Option<u64>) -> JsonValue {
        JsonValue::obj(vec![
            ("event", JsonValue::str_val(event)),
            ("path", JsonValue::str_val(&self.path)),
            ("lease_id", JsonValue::str_val(&self.lease_id)),
            ("fence_token", JsonValue::Int(self.fence_token as i64)),
            ("expires_at_ms", end_json(expires_at_ms)),
        ])
    }

    /// The record that moves the end. A renewal never makes a lease shorter.
    pub fn renewal(&self, until_ms: u64) -> JsonValue {
        let until = self.expires_at_ms.map(|end| end.max(until_ms));
        self.event(LEASE_RENEW, until)
    }
}

fn end_json(expires_at_ms: Option<u64>) -> JsonValue {
    expires_at_ms.map_or(JsonValue::Null, |ms| JsonValue::Int(ms as i64))
}

const LEASE_RELEASE: &str = "lease.release";
const LEASE_RENEW: &str = "lease.renew";
const LEASE_EXPIRE: &str = "lease.expire";

/// How long a lease lasts if the caller does not say (`nerve/lease.nerve`).
pub const DEFAULT_LEASE_MS: u64 = 30 * 60 * 1000;

/// When a lease that is taken or renewed now ends.
pub fn lease_end(now_ms: u64, ttl_ms: Option<u64>) -> Result<u64, &'static str> {
    match ttl_ms.unwrap_or(DEFAULT_LEASE_MS) {
        ttl @ 1000..=86_400_000 => Ok(now_ms.saturating_add(ttl)),
        _ => Err("`ttl_ms` must be in 1000..=86400000"),
    }
}

/// The leases that the log has not ended, and the highest numbers it ever gave
/// out. Atlas and the workspace replay both keep it, from the same records, so
/// `lease.acquire` and `workspace.lease.acquire` see the same leases.
///
/// Only a record takes a lease out, so the table is the same whenever the log is
/// read. A lease whose time is over can still be here, and every question about
/// who holds a path takes the time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseTable {
    held: BTreeMap<String, Lease>,
    last_number: u64,
    last_token: u64,
}

impl LeaseTable {
    /// The lease on exactly this path, also if its time is over.
    pub fn on(&self, path: &str) -> Option<&Lease> {
        self.held.get(path)
    }

    /// All leases in the order of their paths, also those whose time is over.
    pub fn all(&self) -> impl Iterator<Item = &Lease> {
        self.held.values()
    }

    pub fn live(&self, now_ms: u64) -> impl Iterator<Item = &Lease> {
        self.all().filter(move |lease| lease.is_live(now_ms))
    }

    /// The leases on the path and on the directories above it, from the top.
    fn over<'a>(&'a self, path: &str) -> impl Iterator<Item = &'a Lease> {
        let above = path.match_indices('/').map(|(at, _)| &path[..at]);
        above.chain([path]).filter_map(|p| self.held.get(p))
    }

    /// Every lease that shares a file with a lease on the path.
    fn touching<'a>(&'a self, path: &str) -> impl Iterator<Item = &'a Lease> {
        let inside = format!("{path}/");
        let below = self.held.range(inside.clone()..);
        let below = below.take_while(move |(p, _)| p.starts_with(&inside));
        self.over(path).chain(below.map(|(_, lease)| lease))
    }

    /// The live lease that decides who may change the file at `path`.
    pub fn covering(&self, path: &str, now_ms: u64) -> Option<&Lease> {
        self.over(path).filter(|lease| lease.is_live(now_ms)).last()
    }

    pub fn is_holder(&self, agent: &str, path: &str, now_ms: u64) -> bool {
        self.covering(path, now_ms)
            .is_some_and(|lease| lease.holder == agent)
    }

    /// The live leases that keep `agent` from changing the file at `path`, from
    /// the top. None if the nearest is its own.
    pub fn against(&self, agent: &str, path: &str, now_ms: u64) -> Vec<&Lease> {
        if self.is_holder(agent, path, now_ms) {
            return Vec::new();
        }
        let others = self.over(path).filter(|lease| lease.holder != agent);
        others.filter(|lease| lease.is_live(now_ms)).collect()
    }

    /// A live lease that keeps `agent` from taking one on `path`.
    pub fn in_the_way(&self, agent: &str, path: &str, now_ms: u64) -> Option<&Lease> {
        self.touching(path)
            .find(|lease| lease.holder != agent && lease.is_live(now_ms))
    }

    /// The records that end what is over on, above and below the path. They have
    /// to be in the log before a new lease on the path.
    pub fn expirations(&self, path: &str, now_ms: u64) -> Vec<JsonValue> {
        self.touching(path)
            .filter(|lease| !lease.is_live(now_ms))
            .map(|lease| lease.event(LEASE_EXPIRE, lease.expires_at_ms))
            .collect()
    }

    /// Take in one record. A record about something else changes nothing.
    pub fn apply(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let event = rec.payload.get("event").and_then(JsonValue::as_str);
        let event = event.filter(|_| rec.kind == WitnessKind::SessionEvent);
        let release = event == Some(LEASE_RELEASE);
        let change = matches!(event, Some(LEASE_RENEW | LEASE_EXPIRE));
        let conflict = rec.kind == WitnessKind::LeaseConflict;
        if !release && !change && !conflict && rec.kind != WitnessKind::LeaseAcquire {
            return Ok(());
        }
        // A refusal names the path that was asked for, and the lease in its way.
        let leased = rec.payload.get("leased_path").and_then(JsonValue::as_str);
        let path = leased.map_or_else(|| req_str(&rec.payload, "path"), |p| Ok(p.to_owned()))?;
        // Older logs hold a path the way its caller wrote it.
        let path = workspace_path(&path).unwrap_or(path);
        if release {
            self.held.remove(&path);
            return Ok(());
        }
        if conflict {
            if let Some(lease) = self.held.get_mut(&path) {
                lease.conflicts = lease.conflicts.saturating_add(1);
            }
            return Ok(());
        }
        let lease_id = req_str(&rec.payload, "lease_id")?;
        let fence_token = rec
            .payload
            .get("fence_token")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| PlaneError::ChainTampered("missing fence_token".into()))?;
        let expires_at_ms = match rec.payload.get("expires_at_ms") {
            None | Some(JsonValue::Null) => None,
            Some(end) => Some(
                end.as_u64()
                    .ok_or_else(|| PlaneError::ChainTampered("invalid expires_at_ms".into()))?,
            ),
        };
        if change {
            let lease = self.held.get_mut(&path);
            let lease = lease.filter(|l| l.lease_id == lease_id && l.fence_token == fence_token);
            let Some(lease) = lease else {
                return Err(PlaneError::ChainTampered(format!(
                    "seq {} changes {lease_id} on `{path}`, which is not held",
                    rec.seq
                )));
            };
            if event == Some(LEASE_RENEW) {
                lease.expires_at_ms = expires_at_ms;
            } else {
                self.held.remove(&path);
            }
            return Ok(());
        }
        // Released leases count too: their numbers must never come back.
        self.last_token = self.last_token.max(fence_token);
        let number = lease_id
            .strip_prefix("lease")
            .and_then(|rest| rest.strip_prefix(['-', '_']))
            .and_then(|number| number.parse().ok());
        self.last_number = self.last_number.max(number.unwrap_or(0));
        let before = self.held.get(&path);
        if before.is_some_and(|l| {
            l.holder == rec.principal && l.lease_id == lease_id && l.fence_token == fence_token
        }) {
            // The holder asked again and still has the same lease.
            return Ok(());
        }
        let conflicts = before.map_or(0, |l| l.conflicts);
        let reason = rec.payload.get("reason").and_then(JsonValue::as_str);
        let lease = Lease {
            path: path.clone(),
            lease_id,
            holder: rec.principal.clone(),
            fence_token,
            reason: reason.unwrap_or("").to_owned(),
            acquired_seq: rec.seq,
            conflicts,
            expires_at_ms,
        };
        self.held.insert(path, lease);
        Ok(())
    }

    /// The id and the fence token of the next lease, above all earlier ones.
    pub fn next_numbers(&self) -> Result<(String, u64), PlaneError> {
        let after = |last: u64| last.checked_add(1).filter(|n| i64::try_from(*n).is_ok());
        match (after(self.last_number), after(self.last_token)) {
            (Some(number), Some(token)) => Ok((format!("lease-{number}"), token)),
            _ => Err(PlaneError::InvalidInput(
                "no lease number is left above those in the log".into(),
            )),
        }
    }
}

/// The one spelling of a path below the workspace root: `./a`, `a/` and `a` are
/// the same path. The error says why a path names nothing in the workspace.
pub fn workspace_path(path: &str) -> Result<String, &'static str> {
    if path.contains(['\0', '\\']) {
        return Err("invalid workspace path");
    }
    if path.starts_with('/') {
        return Err("absolute path refused inside workspace");
    }
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect();
    if parts.is_empty() {
        return Err("path names nothing inside the workspace");
    }
    if parts.contains(&"..") {
        return Err("workspace escape component refused");
    }
    if parts.iter().any(|part| part.starts_with(".fos-tmp-")) {
        return Err("reserved temporary staging prefix refused");
    }
    Ok(parts.join("/"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailProjection {
    pub message_id: String,
    pub sender: String,
    pub recipient: String,
    pub idempotency_key: String,
    pub subject: String,
    pub body_digest: String,
    pub delivered_count: u64,
    pub acked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepotRootProjection {
    pub domain: String,
    pub root_name: String,
    pub digest: String,
    pub generation: u64,
    pub owner: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpLifecycle {
    IntentOnly,
    Committed,
}

impl OpLifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IntentOnly => "UnresolvedAfterDurableIntent",
            Self::Committed => "Committed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpProjection {
    pub op_id: String,
    pub principal: String,
    pub method: String,
    pub state: OpLifecycle,
    pub intent_seq: u64,
    pub commit_seq: Option<u64>,
    pub execution_count: u64,
    pub receipt: Option<JsonValue>,
}

impl OpProjection {
    /// An operation whose end nobody knows yet.
    pub(crate) fn begun(op_id: &str, principal: &str, method: String, seq: u64) -> Self {
        Self {
            op_id: op_id.to_owned(),
            principal: principal.to_owned(),
            method,
            state: OpLifecycle::IntentOnly,
            intent_seq: seq,
            commit_seq: None,
            execution_count: 0,
            receipt: None,
        }
    }
}

/// Strictly derived read catalogue rebuilt from `witness.log`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedAtlas {
    pub applied_seq: u64,
    pub witness_head_hash: String,
    pub sessions: BTreeMap<String, SessionProjection>,
    pub leases: LeaseTable,
    pub mail: BTreeMap<String, MailProjection>,
    pub mail_by_idem: BTreeMap<(String, String), String>,
    pub depot_roots: BTreeMap<(String, String), DepotRootProjection>,
    pub operations: BTreeMap<String, OpProjection>,
}

#[cfg(test)]
thread_local! {
    /// How often this thread turned a whole view into JSON (`fos-zckc7.13`).
    pub(crate) static WHOLE_VIEWS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl HostedAtlas {
    pub fn empty() -> Self {
        Self {
            applied_seq: 0,
            witness_head_hash: GENESIS_HASH.to_string(),
            sessions: BTreeMap::new(),
            leases: LeaseTable::default(),
            mail: BTreeMap::new(),
            mail_by_idem: BTreeMap::new(),
            depot_roots: BTreeMap::new(),
            operations: BTreeMap::new(),
        }
    }

    /// Rebuild an in-memory Atlas view strictly from a verified slice of Witness records.
    pub fn rebuild_from_records(records: &[WitnessRecord]) -> Result<Self, PlaneError> {
        let mut atlas = Self::empty();
        for rec in records {
            atlas.apply(rec)?;
        }
        Ok(atlas)
    }

    /// Rebuild a fresh Atlas view strictly from the verified Witness log inside `jail`
    /// and persist the canonical view snapshot atomically (`fos-b327`).
    pub fn rebuild_from_witness(
        jail: &ProfileJail,
        witness_file: &str,
        atlas_file: &str,
    ) -> Result<Self, PlaneError> {
        let records = HostedWitness::verify_and_read_all(jail, witness_file)?;
        let atlas = Self::rebuild_from_records(&records)?;
        atlas.persist(jail, atlas_file)?;
        Ok(atlas)
    }

    pub fn apply(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let expected_seq = self
            .applied_seq
            .checked_add(1)
            .ok_or_else(|| PlaneError::ChainTampered("atlas sequence overflow".into()))?;
        if rec.seq != expected_seq {
            return Err(PlaneError::ChainTampered(format!(
                "atlas sequence discontinuity: expected {expected_seq}, got {}",
                rec.seq
            )));
        }
        if rec.prev_hash != self.witness_head_hash {
            return Err(PlaneError::ChainTampered(format!(
                "atlas hash chain discontinuity at seq {}: expected prev_hash {}, got {}",
                rec.seq, self.witness_head_hash, rec.prev_hash
            )));
        }
        // Verify canonical record integrity & hash binding even when `apply` is invoked directly
        // without passing through `HostedWitness::verify_and_read_all`.
        let _ = WitnessRecord::from_json(&rec.to_json())?;
        match rec.kind {
            WitnessKind::SessionRegister => {
                let session_id = req_str(&rec.payload, "session_id")?;
                let alias = req_str(&rec.payload, "alias")?;
                let zone_id = req_str(&rec.payload, "zone_id")?;
                let posture = req_str(&rec.payload, "posture")?;
                self.sessions.insert(
                    session_id.clone(),
                    SessionProjection {
                        session_id,
                        principal: rec.principal.clone(),
                        alias,
                        zone_id,
                        posture,
                        event_seqs: vec![rec.seq],
                    },
                );
            }
            WitnessKind::DepotPublish => {
                let domain = req_str(&rec.payload, "domain")?;
                let root_name = req_str(&rec.payload, "root_name")?;
                let digest = req_str(&rec.payload, "digest")?;
                let generation = rec
                    .payload
                    .get("generation")
                    .and_then(JsonValue::as_u64)
                    .ok_or_else(|| PlaneError::ChainTampered("missing depot generation".into()))?;
                self.depot_roots.insert(
                    (domain.clone(), root_name.clone()),
                    DepotRootProjection {
                        domain,
                        root_name,
                        digest,
                        generation,
                        owner: rec.principal.clone(),
                    },
                );
            }
            WitnessKind::LeaseAcquire
            | WitnessKind::LeaseConflict
            | WitnessKind::MailIntent
            | WitnessKind::SessionEvent => {
                self.leases.apply(rec)?;
                if is_request_done(rec.kind, &rec.payload) {
                    let method = req_str(&rec.payload, "method")?;
                    let op = self.request(&rec.op_id, &rec.principal, method, rec.seq)?;
                    op.state = OpLifecycle::Committed;
                    op.commit_seq = Some(rec.seq);
                    op.execution_count = 1;
                    op.receipt = rec.payload.get("receipt").cloned();
                }
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::MailDeliver => {
                let message_id = req_str(&rec.payload, "message_id")?;
                let recipient = req_str(&rec.payload, "recipient")?;
                let idem = req_str(&rec.payload, "idempotency_key")?;
                let subject = req_str(&rec.payload, "subject")?;
                let body_digest = req_str(&rec.payload, "body_digest")?;
                let key = (rec.principal.clone(), idem.clone());
                if let Some(existing_id) = self.mail_by_idem.get(&key).cloned() {
                    if let Some(m) = self.mail.get_mut(&existing_id) {
                        m.delivered_count = m.delivered_count.saturating_add(1);
                    }
                } else {
                    self.mail_by_idem.insert(key, message_id.clone());
                    self.mail.insert(
                        message_id.clone(),
                        MailProjection {
                            message_id,
                            sender: rec.principal.clone(),
                            recipient,
                            idempotency_key: idem,
                            subject,
                            body_digest,
                            delivered_count: 1,
                            acked: false,
                        },
                    );
                }
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::MailAck => {
                let message_id = req_str(&rec.payload, "message_id")?;
                if let Some(m) = self.mail.get_mut(&message_id) {
                    m.acked = true;
                }
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::OpIntent => {
                self.begin_request(rec)?;
                let method = req_str(&rec.payload, "method")?;
                let receipt = receipt_of_request(rec);
                self.operations
                    .entry(rec.op_id.clone())
                    .or_insert_with(|| OpProjection {
                        op_id: rec.op_id.clone(),
                        principal: rec.principal.clone(),
                        method,
                        state: match receipt {
                            Some(_) => OpLifecycle::Committed,
                            None => OpLifecycle::IntentOnly,
                        },
                        intent_seq: rec.seq,
                        commit_seq: receipt.as_ref().map(|_| rec.seq),
                        execution_count: u64::from(receipt.is_some()),
                        receipt,
                    });
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::OpCommit => {
                self.begin_request(rec)?;
                let method = req_str(&rec.payload, "method")?;
                let receipt = rec.payload.get("receipt").cloned();
                let receipt = receipt.or_else(|| receipt_of_vote(rec));
                if let Some(existing) = self.operations.get(&rec.op_id)
                    && (existing.principal != rec.principal || existing.method != method)
                {
                    return Err(PlaneError::ChainTampered(format!(
                        "op_commit `{}` principal/method mismatch against op_intent",
                        rec.op_id
                    )));
                }
                let entry = self.operations.entry(rec.op_id.clone()).or_insert_with(|| {
                    OpProjection::begun(&rec.op_id, &rec.principal, method, rec.seq)
                });
                entry.state = OpLifecycle::Committed;
                entry.commit_seq = Some(rec.seq);
                entry.execution_count = entry.execution_count.saturating_add(1);
                entry.receipt = receipt;
                self.record_session_seq(&rec.principal, rec.seq);
            }
        }
        self.applied_seq = rec.seq;
        self.witness_head_hash = rec.record_hash.clone();
        Ok(())
    }

    /// A request whose operations have names of their own is open from the first of
    /// them until its receipt (`fos-3uuir`).
    fn begin_request(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        if let Some(begun) = request_in(rec) {
            self.request(&begun.op_id, &begun.principal, begun.method, rec.seq)?;
        }
        Ok(())
    }

    fn request(
        &mut self,
        op_id: &str,
        principal: &str,
        method: String,
        seq: u64,
    ) -> Result<&mut OpProjection, PlaneError> {
        let op = self.operations.entry(op_id.to_owned());
        let op = op.or_insert_with(|| OpProjection::begun(op_id, principal, method.clone(), seq));
        if op.principal != principal || op.method != method {
            return Err(PlaneError::ChainTampered(format!(
                "request `{op_id}` at seq {seq} has the name of another operation"
            )));
        }
        Ok(op)
    }

    fn record_session_seq(&mut self, principal: &str, seq: u64) {
        for sess in self.sessions.values_mut() {
            if sess.principal == principal {
                sess.event_seqs.push(seq);
            }
        }
    }

    fn canonical_state_json(&self) -> JsonValue {
        #[cfg(test)]
        WHOLE_VIEWS.with(|n| n.set(n.get() + 1));
        let sessions: Vec<JsonValue> = self
            .sessions
            .values()
            .map(|s| {
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(&s.session_id)),
                    ("principal", JsonValue::str_val(&s.principal)),
                    ("alias", JsonValue::str_val(&s.alias)),
                    ("zone_id", JsonValue::str_val(&s.zone_id)),
                    ("posture", JsonValue::str_val(&s.posture)),
                    (
                        "event_seqs",
                        JsonValue::Array(
                            s.event_seqs
                                .iter()
                                .map(|n| JsonValue::Int(*n as i64))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        let leases: Vec<JsonValue> = self
            .leases
            .all()
            .map(|l| {
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val(&l.path)),
                    ("lease_id", JsonValue::str_val(&l.lease_id)),
                    ("holder", JsonValue::str_val(&l.holder)),
                    ("fence_token", JsonValue::Int(l.fence_token as i64)),
                    ("expires_at_ms", l.end_json()),
                    ("conflicts", JsonValue::Int(l.conflicts as i64)),
                ])
            })
            .collect();
        let mail: Vec<JsonValue> = self
            .mail
            .values()
            .map(|m| {
                JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val(&m.message_id)),
                    ("sender", JsonValue::str_val(&m.sender)),
                    ("recipient", JsonValue::str_val(&m.recipient)),
                    ("idempotency_key", JsonValue::str_val(&m.idempotency_key)),
                    ("subject", JsonValue::str_val(&m.subject)),
                    ("body_digest", JsonValue::str_val(&m.body_digest)),
                    ("delivered_count", JsonValue::Int(m.delivered_count as i64)),
                    ("acked", JsonValue::Bool(m.acked)),
                ])
            })
            .collect();
        let depot_roots: Vec<JsonValue> = self
            .depot_roots
            .values()
            .map(|r| {
                JsonValue::obj(vec![
                    ("domain", JsonValue::str_val(&r.domain)),
                    ("root_name", JsonValue::str_val(&r.root_name)),
                    ("digest", JsonValue::str_val(&r.digest)),
                    ("generation", JsonValue::Int(r.generation as i64)),
                    ("owner", JsonValue::str_val(&r.owner)),
                ])
            })
            .collect();
        let operations: Vec<JsonValue> = self
            .operations
            .values()
            .map(|o| {
                JsonValue::obj(vec![
                    ("op_id", JsonValue::str_val(&o.op_id)),
                    ("principal", JsonValue::str_val(&o.principal)),
                    ("method", JsonValue::str_val(&o.method)),
                    ("state", JsonValue::str_val(o.state.as_str())),
                    ("intent_seq", JsonValue::Int(o.intent_seq as i64)),
                    (
                        "commit_seq",
                        o.commit_seq
                            .map_or(JsonValue::Null, |n| JsonValue::Int(n as i64)),
                    ),
                    ("execution_count", JsonValue::Int(o.execution_count as i64)),
                ])
            })
            .collect();
        JsonValue::obj(vec![
            ("applied_seq", JsonValue::Int(self.applied_seq as i64)),
            (
                "witness_head_hash",
                JsonValue::str_val(&self.witness_head_hash),
            ),
            ("sessions", JsonValue::Array(sessions)),
            ("leases", JsonValue::Array(leases)),
            ("mail", JsonValue::Array(mail)),
            ("depot_roots", JsonValue::Array(depot_roots)),
            ("operations", JsonValue::Array(operations)),
        ])
    }

    pub fn to_query_json(&self) -> JsonValue {
        let state = self.canonical_state_json();
        let digest = state_digest(&state);
        let mut state = match state {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        };
        state.insert("cut_digest".into(), JsonValue::str_val(digest));
        JsonValue::Object(state)
    }

    /// The digest of the whole view. It reads everything the view holds, so it is
    /// for a reply or a comparison, not for each record (`fos-zckc7.13`).
    pub fn cut_digest(&self) -> String {
        state_digest(&self.canonical_state_json())
    }

    pub fn persist(&self, jail: &ProfileJail, atlas_file: &str) -> Result<(), PlaneError> {
        let final_path = jail.resolve_rel(atlas_file)?;
        if fs::symlink_metadata(&final_path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(PlaneError::InvalidInput(format!(
                "refusing to overwrite symlink atlas target `{atlas_file}`"
            )));
        }
        let mut encoded = self.to_query_json().to_canonical_string();
        encoded.push('\n');
        disk(DiskStep::View).map_err(|e| PlaneError::Io(e.to_string()))?;
        // The view is derived from the log, so one that a power cut takes back is
        // only older. For its reader that is the same as one that was not saved.
        durable::replace(&final_path, encoded.as_bytes(), Some(0o600))
            .map_err(|e| PlaneError::Io(e.to_string()))
    }

    /// Zero out `atlas.view` on disk to simulate starting with an empty Atlas view (`fos-b327`).
    pub fn reset_view_file(jail: &ProfileJail, atlas_file: &str) -> Result<(), PlaneError> {
        let path = jail.resolve_rel(atlas_file)?;
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err(PlaneError::InvalidInput(format!(
                    "refusing to reset symlink atlas target `{atlas_file}`"
                )));
            }
            let f = File::create(&path).map_err(|e| PlaneError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| PlaneError::Io(e.to_string()))?;
        }
        Ok(())
    }
}

fn state_digest(state: &JsonValue) -> String {
    let canonical = state.to_canonical_string();
    #[cfg(test)]
    crate::witness::settle_tests::record_hashed_bytes(canonical.len() as u64);
    blake3_hex(canonical.as_bytes())
}

fn req_str(v: &JsonValue, key: &str) -> Result<String, PlaneError> {
    v.get(key)
        .and_then(JsonValue::as_str)
        .map(String::from)
        .ok_or_else(|| PlaneError::ChainTampered(format!("missing string field `{key}`")))
}
