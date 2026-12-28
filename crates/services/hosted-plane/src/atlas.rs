//! Derived Atlas view rebuilt strictly from the verified Witness prefix
//! (`FOS-INV-15`, `FOS-INV-32`, `fos-b327`, `fos-go0s`).

use crate::approvals::{receipt_of_request, receipt_of_vote};
use crate::durable;
use crate::json::{JsonValue, parse_json};
use crate::session::Caller;
use crate::witness::{
    DiskStep, GENESIS_HASH, HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord,
    disk, is_request_done, parse_blake3_hex, request_in,
};
use depotd::blake3_hex;
use std::collections::BTreeMap;
use std::fs;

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

    /// The record that gives this lease back (`lease.release` / `workspace.lease.release`).
    pub fn release_event(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("event", JsonValue::str_val(LEASE_RELEASE)),
            ("path", JsonValue::str_val(&self.path)),
            ("lease_id", JsonValue::str_val(&self.lease_id)),
            ("fence_token", JsonValue::Int(self.fence_token as i64)),
        ])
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

/// Supported schema version for authority-bearing hosted Witness records (`docs/spec/atlas.md`).
pub const HOSTED_SCHEMA_VER: i64 = 1;

/// Single shared list of never-skippable authority-bearing `WitnessKind`s (`docs/spec/atlas.md`).
/// Consulted by both `HostedAtlas::apply` and `atlasd::hosted::project` so unknown `schema_ver`
/// values are refused identically on both sides while non-authority `SessionEvent` records are not.
pub const AUTHORITY_WITNESS_KINDS: [WitnessKind; 9] = [
    WitnessKind::SessionRegister,
    WitnessKind::DepotPublish,
    WitnessKind::LeaseAcquire,
    WitnessKind::LeaseConflict,
    WitnessKind::MailIntent,
    WitnessKind::MailDeliver,
    WitnessKind::MailAck,
    WitnessKind::OpIntent,
    WitnessKind::OpCommit,
];

pub fn is_authority_kind(kind: WitnessKind) -> bool {
    AUTHORITY_WITNESS_KINDS.contains(&kind)
}

fn nonneg_i64(value: &JsonValue) -> Option<u64> {
    value.as_i64().and_then(|n| u64::try_from(n).ok())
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
            .and_then(nonneg_i64)
            .ok_or_else(|| PlaneError::ChainTampered("missing fence_token".into()))?;
        let expires_at_ms = match rec.payload.get("expires_at_ms") {
            None | Some(JsonValue::Null) => None,
            Some(end) => Some(
                nonneg_i64(end)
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

/// Provenance of a letter imported read-only from a foreign mail archive (`fos-u8ad`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedMailOrigin {
    pub archive_kind: String,
    pub project_slug: String,
    pub archive_message_id: i64,
    pub created: String,
    pub path: String,
    pub file_digest: String,
    pub claimed_sender: String,
    pub recipient_kind: String,
    pub thread_id: Option<String>,
    pub topic: Option<String>,
    pub importance: String,
    pub ack_required: bool,
}

impl ImportedMailOrigin {
    pub fn from_json(v: &JsonValue) -> Result<Self, PlaneError> {
        let Some(obj) = v.as_object() else {
            return Err(PlaneError::ChainTampered(
                "imported mail origin must be an object".into(),
            ));
        };
        if obj.len() != 12 {
            return Err(PlaneError::ChainTampered(format!(
                "unexpected imported mail origin field count: {}",
                obj.len()
            )));
        }
        let req_non_empty = |key: &str| -> Result<String, PlaneError> {
            let s = req_str(v, key)?;
            if s.is_empty() || s.contains('\0') {
                return Err(PlaneError::ChainTampered(format!(
                    "empty or NUL field `imported.{key}`"
                )));
            }
            Ok(s)
        };
        let opt_str = |key: &str| match v.get(key) {
            Some(JsonValue::Null) => Ok(None),
            Some(JsonValue::Str(s)) if !s.contains('\0') => Ok(Some(s.clone())),
            _ => Err(PlaneError::ChainTampered(format!(
                "invalid optional string field `imported.{key}`"
            ))),
        };
        let archive_kind = req_non_empty("archive_kind")?;
        if archive_kind != crate::migration::MAIL_ARCHIVE_KIND {
            return Err(PlaneError::ChainTampered(format!(
                "unsupported `imported.archive_kind`: `{archive_kind}`"
            )));
        }
        let project_slug = req_non_empty("project_slug")?;
        if project_slug == "." || project_slug == ".." || project_slug.contains(['/', '\\']) {
            return Err(PlaneError::ChainTampered(format!(
                "invalid `imported.project_slug`: `{project_slug}`"
            )));
        }
        let archive_message_id = v
            .get("archive_message_id")
            .and_then(JsonValue::as_i64)
            .filter(|&id| id >= 0)
            .ok_or_else(|| {
                PlaneError::ChainTampered(
                    "missing or negative integer `imported.archive_message_id`".into(),
                )
            })?;
        let created = req_non_empty("created")?;
        if crate::shadow::micros(&created).is_none() {
            return Err(PlaneError::ChainTampered(format!(
                "invalid RFC 3339 UTC timestamp `imported.created`: `{created}`"
            )));
        }
        let path = req_non_empty("path")?;
        let file_digest = req_non_empty("file_digest")?;
        let _ = parse_blake3_hex(&file_digest)?;
        let claimed_sender = req_non_empty("claimed_sender")?;
        let recipient_kind = req_non_empty("recipient_kind")?;
        if !matches!(recipient_kind.as_str(), "to" | "cc" | "bcc") {
            return Err(PlaneError::ChainTampered(format!(
                "invalid `imported.recipient_kind`: `{recipient_kind}`"
            )));
        }
        let importance = req_non_empty("importance")?;
        let ack_required = v
            .get("ack_required")
            .and_then(JsonValue::as_bool)
            .ok_or_else(|| {
                PlaneError::ChainTampered("missing bool `imported.ack_required`".into())
            })?;
        Ok(Self {
            archive_kind,
            project_slug,
            archive_message_id,
            created,
            path,
            file_digest,
            claimed_sender,
            recipient_kind,
            thread_id: opt_str("thread_id")?,
            topic: opt_str("topic")?,
            importance,
            ack_required,
        })
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("archive_kind", JsonValue::str_val(&self.archive_kind)),
            ("project_slug", JsonValue::str_val(&self.project_slug)),
            (
                "archive_message_id",
                JsonValue::Int(self.archive_message_id),
            ),
            ("created", JsonValue::str_val(&self.created)),
            ("path", JsonValue::str_val(&self.path)),
            ("file_digest", JsonValue::str_val(&self.file_digest)),
            ("claimed_sender", JsonValue::str_val(&self.claimed_sender)),
            ("recipient_kind", JsonValue::str_val(&self.recipient_kind)),
            (
                "thread_id",
                self.thread_id
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::str_val),
            ),
            (
                "topic",
                self.topic
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::str_val),
            ),
            ("importance", JsonValue::str_val(&self.importance)),
            ("ack_required", JsonValue::Bool(self.ack_required)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailProjection {
    pub message_id: String,
    /// Position in this recipient's live delivery history. Never use the sender's
    /// acknowledgement or the global message number as an inbox cursor. `None` for
    /// imported archive letters, which are history and never take an inbox number.
    pub event_seq: Option<u64>,
    pub sender: String,
    pub recipient: String,
    pub idempotency_key: String,
    pub subject: String,
    pub body_digest: String,
    pub delivered_count: u64,
    pub acked: bool,
    /// Origin metadata for letters imported from a foreign mail archive.
    /// Omitted in `canonical_state_json` when `None`.
    pub imported: Option<ImportedMailOrigin>,
}

/// The hosted mail method has one interface major and one live epoch. Only
/// the authenticated session can distinguish two uses of a principal name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct MailKey {
    method: String,
    principal: String,
    session: Option<String>,
    key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MailAdmission {
    key: MailKey,
    recipient: String,
    content_digest: Option<String>,
    message_id: Option<String>,
}

/// Derived entirely from Witness. An intent owns the key before there is an
/// allocated message ID, a delivery or a terminal operation receipt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct MailIndex {
    by_key: BTreeMap<MailKey, String>,
    by_operation: BTreeMap<String, MailAdmission>,
    allocated: BTreeMap<String, String>,
    delivered_to: BTreeMap<String, u64>,
}

/// A read by key and a retransmission consult the same recorded state.
/// Only a send seeing `Unused` can start another operation.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MailLookup<'a> {
    Unused,
    Conflict,
    Withheld,
    Unresolved(&'a OpProjection),
    Committed(&'a MailProjection),
}

/// Deterministic live mail message ID derived from `(principal, op_id)` rather than
/// a cross-caller global counter (`#59697`, `FOS-INV-32`). Legacy `msg_<u64>` IDs
/// already recorded in older Witness logs remain valid and replay unchanged.
pub fn live_mail_message_id(principal: &str, op_id: &str) -> String {
    let preimage = format!(
        "FOS-MAIL-ID-V1\0{}\0{principal}\0{}\0{op_id}",
        principal.len(),
        op_id.len(),
    );
    let digest = blake3_hex(preimage.as_bytes());
    let hex = digest.strip_prefix("blake3:").unwrap_or(&digest);
    format!("msg_{}", &hex[..32])
}

/// Parse a legacy positive decimal `msg_<u64>` ID.
pub(crate) fn legacy_mail_message_number(id: &str) -> Option<u64> {
    id.strip_prefix("msg_")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0 && id == format!("msg_{n}"))
}

/// Whether `id` is a valid live mail ID for `(principal, op_id)`: either a legacy
/// positive decimal `msg_<u64>` or `live_mail_message_id(principal, op_id)`.
pub fn is_valid_live_mail_id(id: &str, principal: &str, op_id: &str) -> bool {
    legacy_mail_message_number(id).is_some() || id == live_mail_message_id(principal, op_id)
}

/// The body itself is private and volatile. A replay can still check the
/// subject and body digest of a delivery against the original intent.
pub(crate) fn mail_content_digest(subject: &str, body_digest: &str) -> String {
    let fields = JsonValue::Array(vec![
        JsonValue::str_val(subject),
        JsonValue::str_val(body_digest),
    ]);
    blake3_hex(fields.to_canonical_string().as_bytes())
}

pub(crate) fn mail_reply_content_digest(
    reply_to: &str,
    subject: &str,
    body_digest: &str,
) -> String {
    let fields = JsonValue::Array(vec![
        JsonValue::str_val(reply_to),
        JsonValue::str_val(subject),
        JsonValue::str_val(body_digest),
    ]);
    blake3_hex(fields.to_canonical_string().as_bytes())
}

/// Canonical content commitment for a live mail delivery: hashes
/// `[reply_to, subject, body_digest]` when `reply_to` is non-empty (`mail.reply`)
/// and `[subject, body_digest]` otherwise (`mail.send`). Shared by `hosted-plane`
/// and `atlasd` so both verify identical content bindings.
pub fn mail_delivery_content_digest(
    reply_to: Option<&str>,
    subject: &str,
    body_digest: &str,
) -> String {
    match reply_to {
        Some(parent) if !parent.is_empty() => {
            mail_reply_content_digest(parent, subject, body_digest)
        }
        _ => mail_content_digest(subject, body_digest),
    }
}

/// Syntactic shape of an archive-imported `MailDeliver` record (new 32-hex
/// `imp_mail_` with `imported` origin by `system/archive-importer`, or legacy
/// 16-hex `imp_mail_` without `imported`), matching `idempotency_key` and `op_id`.
/// Shared by `HostedAtlas` and `atlasd::hosted`.
pub fn is_import_delivery_shape(
    rec: &WitnessRecord,
    message_id: &str,
    idempotency_key: &str,
    has_origin: bool,
) -> bool {
    let Some(suffix) = message_id.strip_prefix("imp_mail_") else {
        return false;
    };
    let valid_len = if has_origin {
        suffix.len() == 32 && rec.principal == crate::migration::ARCHIVE_IMPORTER_PRINCIPAL
    } else {
        // Legacy `imp_mail_<16hex>` records from before real-archive import.
        suffix.len() == 16
    };
    valid_len
        && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        && idempotency_key == message_id
        && rec.op_id == format!("op-{message_id}")
}

/// Validate and parse the optional `imported` origin on a `MailDeliver` record,
/// enforcing the exact 6-field payload allowlist, NUL-free recipient/subject,
/// canonical 64-hex `body_digest`, and canonical `imported_mail_stable_id`.
/// Shared by `HostedAtlas::deliver_mail` and `atlasd::hosted`.
pub fn validate_imported_mail_delivery(
    rec: &WitnessRecord,
    message_id: &str,
    recipient: &str,
    subject: &str,
    body_digest: &str,
) -> Result<Option<ImportedMailOrigin>, PlaneError> {
    let imported = rec
        .payload
        .get("imported")
        .map(ImportedMailOrigin::from_json)
        .transpose()?;
    if let Some(origin) = &imported {
        let Some(obj) = rec.payload.as_object() else {
            return Err(mail_fault(rec, "imported mail payload must be an object"));
        };
        if obj.len() != 6 {
            return Err(mail_fault(
                rec,
                "imported mail payload must have exact 6 fields",
            ));
        }
        if recipient.contains('\0') || subject.contains('\0') {
            return Err(mail_fault(
                rec,
                "imported mail recipient or subject contains NUL",
            ));
        }
        let _ = parse_blake3_hex(body_digest)?;
        let expected_id = crate::migration::imported_mail_stable_id(
            &origin.archive_kind,
            &origin.project_slug,
            origin.archive_message_id,
            recipient,
        );
        if message_id != expected_id.as_str() {
            return Err(mail_fault(
                rec,
                "imported message_id does not match canonical stable id",
            ));
        }
    }
    Ok(imported)
}

fn mail_fault(rec: &WitnessRecord, what: &str) -> PlaneError {
    PlaneError::ChainTampered(format!("mail at seq {}: {what}", rec.seq))
}

impl MailAdmission {
    fn owned_by(&self, caller: &Caller) -> bool {
        self.key.principal == caller.principal
            && self.key.session == caller.session
            && (caller.session.is_some() || caller.is_local())
    }

    fn from_intent(rec: &WitnessRecord) -> Result<Self, PlaneError> {
        let method = req_str(&rec.payload, "method")?;
        let key = req_str(&rec.payload, "idempotency_key")?;
        let recipient = req_str(&rec.payload, "recipient")?;
        if recipient.is_empty() {
            return Err(mail_fault(rec, "empty recipient"));
        }
        if key.is_empty() || recipient.is_empty() {
            return Err(mail_fault(rec, "empty key or recipient"));
        }
        let optional = |name| {
            rec.payload
                .get(name)
                .map(|_| req_str(&rec.payload, name))
                .transpose()
        };
        let session = optional("sender_session")?;
        let content_digest = optional("mail_content_digest")?;
        if session.is_some() && content_digest.is_none() {
            return Err(mail_fault(
                rec,
                "session intent without a content commitment",
            ));
        }
        Ok(Self {
            key: MailKey {
                method,
                principal: rec.principal.clone(),
                session,
                key,
            },
            recipient,
            content_digest,
            message_id: None,
        })
    }

    fn binds(&self, rec: &WitnessRecord) -> bool {
        let field = |name| rec.payload.get(name).and_then(JsonValue::as_str);
        self.key.principal == rec.principal
            && field("recipient") == Some(self.recipient.as_str())
            && field("idempotency_key") == Some(self.key.key.as_str())
    }
}

impl MailIndex {
    fn allocate(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let id = req_str(&rec.payload, "message_id")?;
        if !is_valid_live_mail_id(&id, &rec.principal, &rec.op_id) {
            return Err(mail_fault(rec, "invalid message id"));
        }
        let admission = self
            .by_operation
            .get_mut(&rec.op_id)
            .filter(|a| a.binds(rec) && a.message_id.is_none())
            .ok_or_else(|| mail_fault(rec, "message does not match an open intent"))?;
        if self.allocated.contains_key(&id) {
            return Err(mail_fault(rec, "message id already allocated"));
        }
        admission.message_id = Some(id.clone());
        self.allocated.insert(id, rec.op_id.clone());
        Ok(())
    }

    fn is_import_delivery(
        &self,
        rec: &WitnessRecord,
        message_id: &str,
        idempotency_key: &str,
        has_origin: bool,
    ) -> bool {
        is_import_delivery_shape(rec, message_id, idempotency_key, has_origin)
            && !self.by_operation.contains_key(&rec.op_id)
    }

    fn check_delivery(&self, rec: &WitnessRecord, mail: &MailProjection) -> Result<(), PlaneError> {
        // HST.04 archives have stable import IDs and no live send operation.
        if self.is_import_delivery(
            rec,
            &mail.message_id,
            &mail.idempotency_key,
            mail.imported.is_some(),
        ) {
            return Ok(());
        }
        if mail.imported.is_some() {
            return Err(mail_fault(
                rec,
                "live delivery cannot carry imported origin",
            ));
        }
        let admission = self
            .by_operation
            .get(&rec.op_id)
            .filter(|a| a.binds(rec) && a.message_id.as_ref() == Some(&mail.message_id))
            .ok_or_else(|| mail_fault(rec, "delivery does not match its allocated message"))?;
        let expected_digest = mail_delivery_content_digest(
            rec.payload.get("reply_to").and_then(JsonValue::as_str),
            &mail.subject,
            &mail.body_digest,
        );
        if let Some(digest) = &admission.content_digest
            && *digest != expected_digest
        {
            return Err(mail_fault(rec, "delivery changed the admitted content"));
        }
        Ok(())
    }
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
    /// Whether the operation's `request.done` (or `anchor.capture` commit) was recorded
    /// by an operator (`Some(true)`), a non-operator (`Some(false)`), or an older log
    /// without that flag (`None`, `#59697` point 6).
    pub operator: Option<bool>,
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
            operator: None,
        }
    }
}

use crate::migration::ARCHIVE_IMPORTER_PRINCIPAL;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranscriptPrevious {
    pub record_id: String,
    pub bytes: u64,
    pub file_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranscriptProjection {
    pub record_id: String,
    pub program: String,
    pub session_id: String,
    pub first_time: Option<String>,
    pub last_time: Option<String>,
    pub line_counts: BTreeMap<String, u64>,
    pub bytes: u64,
    pub file_digest: String,
    pub posture: String,
    pub previous: Option<TranscriptPrevious>,
}

/// Method name for bounded live swarm runs (`fos-cn2z0`), visible only to the owning
/// principal and operators (`#59322`).
const SWARM_RUN_METHOD: &str = "workspace.swarm.run";

/// Single declarative visibility policy shared by `HostedAtlas::record_visibility`
/// and `HostedAtlas::can_read_operation` (`FOS-INV-32`, C8 fail closed).
/// Anything not named in the explicit allowlists below defaults to `OperatorOnly`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisibilityPolicy {
    /// Visible to every caller.
    Public,
    /// Visible to operators only (`oper.sock` and `Caller::local`).
    OperatorOnly,
    /// Visible to operators and the owning principal (`rec.principal` / `op.principal`).
    PrincipalOnly,
    /// Visible to operators and the session owning the admitting `mail.send` / `mail.reply` operation.
    MailSession,
}

/// True for mail methods whose `OpIntent` opens a sender-owned mail admission
/// (`mail.send`, `mail.reply`) and whose `OpCommit`/`request.done` receipts are
/// checked against their delivery. Derived from `method_visibility_policy` so
/// `hosted-plane` and `atlasd` share one source of truth.
pub fn is_admitted_mail_method(method: &str) -> bool {
    matches!(
        method_visibility_policy(method),
        VisibilityPolicy::MailSession
    )
}

/// True for the methods by which a recipient settles a letter in its own mailbox. Their
/// `OpCommit` names the letter, and only the principal who received it can write one.
/// Shared by `HostedAtlas` and `atlasd::hosted`.
pub fn is_mailbox_method(method: &str) -> bool {
    matches!(method, "mail.ack" | "mail.mark_read")
}

/// Shared method visibility table for `OpIntent`, `OpCommit`,
/// `SessionEvent("request.done")`, and `HostedAtlas::can_read_operation`.
/// Every unlisted method fails closed to `OperatorOnly`.
pub fn method_visibility_policy(method: &str) -> VisibilityPolicy {
    match method {
        "mail.send" | "mail.reply" => VisibilityPolicy::MailSession,

        // Approval votes are accepted only on `oper.sock` / `Caller::local`.
        "approval.vote" => VisibilityPolicy::OperatorOnly,

        // Privileged or caller-private records: hidden from strangers, visible to
        // the calling principal and to operators.
        SWARM_RUN_METHOD
        | "anchor.capture"
        | "exposure.grant"
        | "atlas.rebuild"
        | "approval.challenge"
        | "approval.spend"
        | "approval.return"
        | "crash.unlock-vault"
        | "crash.vault_opened"
        | "crash.vault_closed"
        | "secret.add"
        | "secret.broker_inject"
        | "secret.broker_inject_denied"
        | "secret.broker_sign"
        | "secret.broker_sign_denied"
        | "secret.crash_sanitized"
        | "secret.custody_bind"
        | "secret.export-raw"
        | "secret.issue-ref"
        | "secret.issue_ref"
        | "secret.r3_declassify"
        | "secret.raw_bytes_denied"
        | "secret.reseal"
        | "secret.revoke"
        | "secret.rotate"
        | "secret.sign"
        | "secret.unlock"
        | "secret.unlock_denied"
        | "identity.approval_denied"
        | "identity.auth"
        | "identity.authenticate"
        | "identity.bind-agent"
        | "identity.bind_delegated_session"
        | "identity.delegate"
        | "identity.delegate_denied"
        | "identity.delegated_bind_denied"
        | "identity.enroll"
        | "identity.enroll_denied"
        | "identity.enroll_first_authority"
        | "identity.login_denied"
        | "identity.password-login"
        | "identity.register_delegated_key"
        | "identity.revoke"
        | "identity.revoke_key"
        | "mail.ack"
        | "mail.mark_read" => VisibilityPolicy::PrincipalOnly,

        // Explicit public allowlist for shared plane/workspace operations.
        "allowance.settle"
        | "allowance.spend"
        | "audit.record"
        | "budget.carve"
        | "workspace.budget.carve"
        | "config.authority_spend"
        | "config.commit"
        | "config.image_trial"
        | "config.rollback"
        | "config.trial.eval"
        | "config.trial.start"
        | "config.trial_confirmed"
        | "config.views"
        | "depot.publish"
        | "exposure.cancel"
        | "exposure.reconcile"
        | "exposure.reserve"
        | "lease.acquire"
        | "lease.release"
        | "lease.renew"
        | "log.gap"
        | "oci.import"
        | "oci.materialize"
        | "service.fault"
        | "service.restart"
        | "service.start"
        | "service.stop"
        | "workspace.discard"
        | "workspace.edit"
        | "workspace.fork"
        | "workspace.fork.edit"
        | "workspace.init"
        | "workspace.promote"
        | "workspace.undo" => VisibilityPolicy::Public,

        _ => VisibilityPolicy::OperatorOnly,
    }
}

/// Visibility of a `SessionEvent("request.done")` record (and its `OpProjection`,
/// `#59697` point 6 / `#59685` point 5):
/// - Any `PrincipalOnly` method recorded with `"operator": true` is `OperatorOnly`,
///   so an agent sharing the operator's principal name cannot read the operator's receipt.
/// - An `"atlas.rebuild"` record without `"operator"` (`None`, older logs) fails closed
///   to `OperatorOnly`; only `"operator": false` is visible to its non-operator principal.
pub fn request_done_visibility_policy(method: &str, operator: Option<bool>) -> VisibilityPolicy {
    let base = method_visibility_policy(method);
    match base {
        VisibilityPolicy::PrincipalOnly => {
            if operator == Some(true)
                || (matches!(method, "atlas.rebuild" | "anchor.capture") && operator != Some(false))
            {
                VisibilityPolicy::OperatorOnly
            } else {
                VisibilityPolicy::PrincipalOnly
            }
        }
        other => other,
    }
}

/// Shared `SessionEvent` visibility table by `event` (and `method` for
/// `request.done`). Every unlisted event fails closed to `OperatorOnly`.
pub fn event_visibility_policy(event: &str, method: Option<&str>) -> VisibilityPolicy {
    event_visibility_policy_with_operator(event, method, None)
}

/// Same as [`event_visibility_policy`], factoring in `"operator"` on `request.done`.
pub fn event_visibility_policy_with_operator(
    event: &str,
    method: Option<&str>,
    operator: Option<bool>,
) -> VisibilityPolicy {
    match event {
        crate::witness::REQUEST_DONE => method.map_or(VisibilityPolicy::OperatorOnly, |m| {
            request_done_visibility_policy(m, operator)
        }),
        crate::migration::TRANSCRIPT_IMPORT_EVENT => VisibilityPolicy::OperatorOnly,
        "crash.vault_opened" | "crash.vault_closed" | "approval.spend" | "approval.return" => {
            VisibilityPolicy::PrincipalOnly
        }
        "session.end"
        | LEASE_RELEASE
        | LEASE_RENEW
        | LEASE_EXPIRE
        | "workspace.epoch.advance"
        | "workspace.idem.compact"
        | "edit.refused"
        | "log.cut" => VisibilityPolicy::Public,
        _ => VisibilityPolicy::OperatorOnly,
    }
}

/// Whether this `anchor.capture` fixed the whole log, for operators, and not what one
/// agent sees. Anything but a name in `scoped_principal` names no agent.
fn is_anchor_of_operator(payload: &JsonValue) -> bool {
    let agent = payload.get("scoped_principal");
    agent.and_then(JsonValue::as_str).is_none()
}

/// Unified policy by principal, `WitnessKind`, `method`, and `event`. `said` is what
/// earlier records of this operation say about who made it. A `request.done` without
/// `operator` leaves that as it is, so the whole operation has one answer.
pub fn record_policy(rec: &WitnessRecord, said: Option<bool>) -> VisibilityPolicy {
    if rec.principal == ARCHIVE_IMPORTER_PRINCIPAL {
        return VisibilityPolicy::OperatorOnly;
    }
    match rec.kind {
        WitnessKind::SessionRegister
        | WitnessKind::DepotPublish
        | WitnessKind::LeaseAcquire
        | WitnessKind::LeaseConflict => VisibilityPolicy::Public,
        WitnessKind::MailIntent | WitnessKind::MailDeliver | WitnessKind::MailAck => {
            VisibilityPolicy::MailSession
        }
        WitnessKind::OpIntent | WitnessKind::OpCommit => {
            let Some(method) = rec.payload.get("method").and_then(JsonValue::as_str) else {
                return VisibilityPolicy::OperatorOnly;
            };
            if method == "anchor.capture"
                && rec.kind == WitnessKind::OpCommit
                && is_anchor_of_operator(&rec.payload)
            {
                VisibilityPolicy::OperatorOnly
            } else {
                method_visibility_policy(method)
            }
        }
        WitnessKind::SessionEvent => {
            let event = rec.payload.get("event").and_then(JsonValue::as_str);
            let method = rec.payload.get("method").and_then(JsonValue::as_str);
            let operator = rec.payload.get("operator").and_then(JsonValue::as_bool);
            let operator = operator.or(said);
            event.map_or(VisibilityPolicy::OperatorOnly, |ev| {
                event_visibility_policy_with_operator(ev, method, operator)
            })
        }
    }
}

/// Single visibility classification shared by `can_read_record` and `VisibleSeqMap`
/// (`FOS-INV-32`, `#59294`, `#59299`, `#59322`, `#59587`).
#[derive(Clone, Debug, PartialEq, Eq)]
enum RecordVisibility {
    /// Visible to every caller.
    Public,
    /// Visible to operators only (`system/archive-importer`, imported archive mail,
    /// approval votes, or any unlisted record kind/method/event).
    OperatorOnly,
    /// Visible to operators and the owning principal.
    PrincipalOnly(String),
    /// Visible to operators and the session owning the admitting `mail.send` / `mail.reply` op_id.
    MailOp(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct KeyedEntry {
    op_id: String,
    request_digest: String,
    receipt: Option<JsonValue>,
}

/// Outcome of checking an explicit `idempotency_key` across retries that may
/// arrive with a fresh `op_id`. Shared by mail, leases, and slots (`fos-lvb12`).
#[derive(Debug)]
pub(crate) enum KeyedCheck {
    Unused,
    Replay(JsonValue),
    Conflict,
    Unresolved { op_id: String },
}

/// Witness-derived index of `(principal, method, idempotency_key)` admissions
/// from `OpIntent` through `OpCommit`, so an exact retry replays after commit,
/// a different request conflicts, and an intent without commit forces reconcile
/// instead of acting a second time on a newer resource.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeyedOps {
    by_key: BTreeMap<(String, String, String), KeyedEntry>,
    by_op: BTreeMap<String, (String, String, String)>,
}

impl KeyedOps {
    pub(crate) fn begin(
        &mut self,
        principal: &str,
        method: &str,
        key: &str,
        op_id: &str,
        request_digest: &str,
    ) {
        let lookup = (principal.to_owned(), method.to_owned(), key.to_owned());
        if self.by_key.contains_key(&lookup) {
            return;
        }
        self.by_op.insert(op_id.to_owned(), lookup.clone());
        self.by_key.insert(
            lookup,
            KeyedEntry {
                op_id: op_id.to_owned(),
                request_digest: request_digest.to_owned(),
                receipt: None,
            },
        );
    }

    pub(crate) fn commit(&mut self, op_id: &str, receipt: &JsonValue) {
        let Some(lookup) = self.by_op.get(op_id) else {
            return;
        };
        if let Some(entry) = self.by_key.get_mut(lookup)
            && entry.op_id == op_id
            && entry.receipt.is_none()
        {
            entry.receipt = Some(receipt.clone());
        }
    }

    pub(crate) fn check(
        &self,
        principal: &str,
        method: &str,
        key: &str,
        request_digest: &str,
    ) -> KeyedCheck {
        let lookup = (principal.to_owned(), method.to_owned(), key.to_owned());
        let Some(existing) = self.by_key.get(&lookup) else {
            return KeyedCheck::Unused;
        };
        if existing.request_digest != request_digest {
            return KeyedCheck::Conflict;
        }
        let Some(receipt) = &existing.receipt else {
            return KeyedCheck::Unresolved {
                op_id: existing.op_id.clone(),
            };
        };
        let mut out = match receipt {
            JsonValue::Object(fields) => fields.clone(),
            _ => BTreeMap::new(),
        };
        out.insert("op_id".into(), JsonValue::str_val(&existing.op_id));
        out.insert("replayed".into(), JsonValue::Bool(true));
        out.insert("effect_repeated".into(), JsonValue::Bool(false));
        out.insert("request_compared".into(), JsonValue::Bool(true));
        out.insert("execution_count".into(), JsonValue::from(1_u64));
        out.insert("receipt".into(), receipt.clone());
        KeyedCheck::Replay(JsonValue::Object(out))
    }
}

/// Strictly derived read catalogue rebuilt from `witness.log`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedAtlas {
    pub applied_seq: u64,
    pub witness_head_hash: String,
    pub sessions: BTreeMap<String, SessionProjection>,
    pub leases: LeaseTable,
    pub(crate) keyed_ops: KeyedOps,
    pub mail: BTreeMap<String, MailProjection>,
    pub mail_by_idem: BTreeMap<(String, String), String>,
    mail_index: MailIndex,
    pub transcripts: BTreeMap<(String, String), TranscriptProjection>,
    transcript_records: BTreeMap<String, (String, String, u64, String)>,
    /// Maps each restricted Witness sequence (`1..=applied_seq`) to its
    /// `RecordVisibility` rule; `Public` sequences are omitted.
    seq_visibility: BTreeMap<u64, RecordVisibility>,
    pub depot_roots: BTreeMap<(String, String), DepotRootProjection>,
    pub operations: BTreeMap<String, OpProjection>,
}

/// Maps visible raw Witness sequences (`1..=applied_seq`) to dense per-reader
/// positions (`1..=visible_count`) so hidden records leave no numbering gaps
/// (`FOS-INV-32`, matching `atlasd`).
#[derive(Clone, Debug)]
pub(crate) struct VisibleSeqMap {
    /// `None` when every sequence `1..=visible_count` is visible (identity map).
    positions: Option<Vec<Option<u64>>>,
    pub(crate) visible_count: u64,
}

impl VisibleSeqMap {
    pub(crate) fn has_hidden(&self) -> bool {
        self.positions.is_some()
    }
    pub(crate) fn position(&self, raw_seq: u64) -> Option<u64> {
        match &self.positions {
            None => (1..=self.visible_count)
                .contains(&raw_seq)
                .then_some(raw_seq),
            Some(map) => {
                let idx = usize::try_from(raw_seq.checked_sub(1)?).ok()?;
                map.get(idx).copied().flatten()
            }
        }
    }

    pub(crate) fn visible_at_or_before(&self, raw_seq: u64) -> u64 {
        match &self.positions {
            None => raw_seq.min(self.visible_count),
            Some(map) => {
                let end = usize::try_from(raw_seq).unwrap_or(map.len()).min(map.len());
                map[..end].iter().rev().find_map(|p| *p).unwrap_or(0)
            }
        }
    }

    /// Inverse of `position` for a scoped caller's stored position (`0..=visible_count`):
    /// `0` maps to raw `0`, `1..=visible_count` maps to the unique raw Witness sequence
    /// at that visible position, and values above `visible_count` return `None`.
    pub(crate) fn raw_seq_for_position(&self, scoped_pos: u64) -> Option<u64> {
        if scoped_pos == 0 {
            return Some(0);
        }
        if scoped_pos > self.visible_count {
            return None;
        }
        match &self.positions {
            None => Some(scoped_pos),
            Some(map) => map
                .iter()
                .enumerate()
                .find_map(|(idx, pos)| (*pos == Some(scoped_pos)).then_some((idx + 1) as u64)),
        }
    }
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
            keyed_ops: KeyedOps::default(),
            mail: BTreeMap::new(),
            mail_by_idem: BTreeMap::new(),
            mail_index: MailIndex::default(),
            transcripts: BTreeMap::new(),
            transcript_records: BTreeMap::new(),
            seq_visibility: BTreeMap::new(),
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

    pub(crate) fn recipient_delivery_count(&self, recipient: &str) -> u64 {
        self.mail_index
            .delivered_to
            .get(recipient)
            .copied()
            .unwrap_or(0)
    }

    /// Check whether an `HST.04` read-only archive mail delivery will be accepted
    /// by `apply(WitnessKind::MailDeliver)` before appending it to Witness.
    pub(crate) fn can_import_mail(
        &self,
        stable_id: &str,
        op_id: &str,
        recipient: &str,
    ) -> Result<(), PlaneError> {
        if self.mail.contains_key(stable_id) {
            return Err(PlaneError::InvalidInput(format!(
                "archive message `{stable_id}` already exists"
            )));
        }
        if self.mail_index.by_operation.contains_key(op_id) {
            return Err(PlaneError::OperationTaken(format!(
                "archive import op_id `{op_id}` collides with an existing mail operation"
            )));
        }
        if self
            .recipient_delivery_count(recipient)
            .checked_add(1)
            .is_none()
        {
            return Err(PlaneError::InvalidInput(format!(
                "recipient `{recipient}` delivery sequence exhausted"
            )));
        }
        Ok(())
    }

    /// True when a transcript snapshot with this exact identity, byte length, and
    /// digest is already recorded in Witness (whether it is the newest or an earlier snapshot).
    pub(crate) fn has_transcript_version(
        &self,
        program: &str,
        session_id: &str,
        bytes: u64,
        file_digest: &str,
    ) -> bool {
        let record_id = crate::migration::imported_transcript_record_id(
            program,
            session_id,
            bytes,
            file_digest,
        );
        self.transcript_records
            .get(&record_id)
            .is_some_and(|(p, sid, b, d)| {
                p == program && sid == session_id && *b == bytes && d == file_digest
            })
    }

    pub(crate) fn lookup_mail(
        &self,
        caller: &Caller,
        method: &str,
        client_key: &str,
        request: Option<(&str, &str)>,
    ) -> MailLookup<'_> {
        let key = MailKey {
            method: method.to_owned(),
            principal: caller.principal.clone(),
            session: caller.session.clone(),
            key: client_key.to_owned(),
        };
        let index = &self.mail_index;
        let Some(op_id) = index.by_key.get(&key) else {
            // An older log can prove the key was used without saying which
            // session used it. Neither disclose it nor send it again.
            if key.session.is_some()
                && index.by_key.contains_key(&MailKey {
                    session: None,
                    ..key
                })
            {
                return MailLookup::Withheld;
            }
            return MailLookup::Unused;
        };
        let Some(admission) = index.by_operation.get(op_id).filter(|a| a.owned_by(caller)) else {
            return MailLookup::Withheld;
        };
        let Some(operation) = self.operations.get(op_id) else {
            return MailLookup::Withheld;
        };
        if let Some((recipient, digest)) = request {
            if admission.recipient != recipient {
                return MailLookup::Conflict;
            }
            match &admission.content_digest {
                Some(saved) if saved != digest => return MailLookup::Conflict,
                None => return MailLookup::Withheld,
                _ => {}
            }
        }
        let delivery = admission
            .message_id
            .as_ref()
            .and_then(|id| self.mail.get(id));
        match (operation.state, delivery) {
            (OpLifecycle::Committed, Some(mail)) => MailLookup::Committed(mail),
            _ => MailLookup::Unresolved(operation),
        }
    }

    fn admission_for_message(&self, id: &str) -> Option<&MailAdmission> {
        let op = self.mail_index.allocated.get(id)?;
        self.mail_index.by_operation.get(op)
    }

    /// An operation that returned a replay has its own ID. Its authority
    /// still comes from the session that originally admitted the message.
    /// Operators (`caller.operator`, i.e., `oper.sock` or in-process
    /// `Caller::local`) retain the full log.
    pub(crate) fn can_read_operation(&self, caller: &Caller, operation: &OpProjection) -> bool {
        if caller.operator {
            return true;
        }
        if operation.principal == ARCHIVE_IMPORTER_PRINCIPAL {
            return false;
        }
        match request_done_visibility_policy(&operation.method, operation.operator) {
            VisibilityPolicy::Public => true,
            VisibilityPolicy::OperatorOnly => false,
            VisibilityPolicy::PrincipalOnly => caller.principal == operation.principal,
            VisibilityPolicy::MailSession => {
                let admission = self
                    .mail_index
                    .by_operation
                    .get(&operation.op_id)
                    .or_else(|| {
                        let receipt = operation.receipt.as_ref()?;
                        self.admission_for_message(receipt.get("message_id")?.as_str()?)
                    });
                admission.is_some_and(|a| a.owned_by(caller))
            }
        }
    }

    /// Classify one Witness record under the single visibility table shared by
    /// `can_read_record`, `can_read_operation`, and `VisibleSeqMap`.
    fn record_visibility(&self, rec: &WitnessRecord) -> RecordVisibility {
        let said = self.operations.get(&rec.op_id).and_then(|op| op.operator);
        match record_policy(rec, said) {
            VisibilityPolicy::Public => RecordVisibility::Public,
            VisibilityPolicy::OperatorOnly => RecordVisibility::OperatorOnly,
            VisibilityPolicy::PrincipalOnly => {
                RecordVisibility::PrincipalOnly(rec.principal.clone())
            }
            VisibilityPolicy::MailSession => match rec.kind {
                WitnessKind::MailIntent | WitnessKind::MailDeliver | WitnessKind::MailAck => rec
                    .payload
                    .get("message_id")
                    .and_then(JsonValue::as_str)
                    .and_then(|id| self.mail_index.allocated.get(id))
                    .cloned()
                    .map_or(RecordVisibility::OperatorOnly, RecordVisibility::MailOp),
                _ => self
                    .operations
                    .get(&rec.op_id)
                    .and_then(|op| {
                        if self.mail_index.by_operation.contains_key(&op.op_id) {
                            Some(op.op_id.clone())
                        } else {
                            op.receipt
                                .as_ref()?
                                .get("message_id")?
                                .as_str()
                                .and_then(|id| self.mail_index.allocated.get(id))
                                .cloned()
                        }
                    })
                    .map_or(RecordVisibility::OperatorOnly, RecordVisibility::MailOp),
            },
        }
    }

    fn is_visibility_allowed(&self, caller: &Caller, vis: &RecordVisibility) -> bool {
        if caller.operator {
            return true;
        }
        match vis {
            RecordVisibility::Public => true,
            RecordVisibility::OperatorOnly => false,
            RecordVisibility::PrincipalOnly(owner) => caller.principal == *owner,
            RecordVisibility::MailOp(op_id) => self
                .mail_index
                .by_operation
                .get(op_id)
                .is_some_and(|a| a.owned_by(caller)),
        }
    }

    /// Apply the single visibility rule stored in `seq_visibility` before selecting
    /// raw records for workspace queries or session replay.
    pub(crate) fn can_read_record(&self, caller: &Caller, rec: &WitnessRecord) -> bool {
        self.is_seq_visible(caller, rec.seq)
    }

    fn check_mail_intent(&self, rec: &WitnessRecord) -> Result<MailAdmission, PlaneError> {
        let admission = MailAdmission::from_intent(rec)?;
        if self.operations.contains_key(&rec.op_id)
            || self.mail_index.by_key.contains_key(&admission.key)
        {
            return Err(mail_fault(rec, "duplicate admission"));
        }
        if let Some(session) = &admission.key.session
            && self
                .sessions
                .get(session)
                .is_none_or(|s| s.principal != rec.principal)
        {
            return Err(mail_fault(rec, "sender does not own this session"));
        }
        Ok(admission)
    }

    fn deliver_mail(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let message_id = req_str(&rec.payload, "message_id")?;
        if self.mail.contains_key(&message_id) {
            return Err(mail_fault(rec, "duplicate delivery"));
        }
        let recipient = req_str(&rec.payload, "recipient")?;
        if recipient.is_empty() {
            return Err(mail_fault(rec, "empty recipient"));
        }
        let idempotency_key = req_str(&rec.payload, "idempotency_key")?;
        let subject = req_str(&rec.payload, "subject")?;
        let body_digest = req_str(&rec.payload, "body_digest")?;
        let imported =
            validate_imported_mail_delivery(rec, &message_id, &recipient, &subject, &body_digest)?;
        let is_import = self.mail_index.is_import_delivery(
            rec,
            &message_id,
            &idempotency_key,
            imported.is_some(),
        );
        let event_seq = if is_import {
            None
        } else {
            Some(
                self.mail_index
                    .delivered_to
                    .get(&recipient)
                    .copied()
                    .unwrap_or(0)
                    .checked_add(1)
                    .ok_or_else(|| mail_fault(rec, "recipient sequence exhausted"))?,
            )
        };
        let mail = MailProjection {
            message_id: message_id.clone(),
            event_seq,
            sender: rec.principal.clone(),
            recipient: recipient.clone(),
            idempotency_key,
            subject,
            body_digest,
            delivered_count: 1,
            acked: false,
            imported,
        };
        self.mail_index.check_delivery(rec, &mail)?;
        if let Some(seq) = event_seq {
            self.mail_index.delivered_to.insert(recipient, seq);
        }
        if self.mail_index.by_operation.contains_key(&rec.op_id) {
            self.mail_by_idem.insert(
                (rec.principal.clone(), mail.idempotency_key.clone()),
                message_id.clone(),
            );
        }
        self.mail.insert(message_id, mail);
        Ok(())
    }

    /// A letter that was imported from an archive is in no mailbox, so nobody can settle it.
    fn check_mailbox_commit(&self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let id = req_str(&rec.payload, "message_id")?;
        let received = self
            .mail
            .get(&id)
            .is_some_and(|mail| mail.event_seq.is_some() && mail.recipient == rec.principal);
        if received {
            Ok(())
        } else {
            Err(mail_fault(rec, "settled by someone who did not receive it"))
        }
    }

    fn check_mail_receipt(
        &self,
        rec: &WitnessRecord,
        method: &str,
        replay: bool,
    ) -> Result<(), PlaneError> {
        let receipt = rec
            .payload
            .get("receipt")
            .ok_or_else(|| mail_fault(rec, "missing receipt"))?;
        let field = |name| receipt.get(name).and_then(JsonValue::as_str);
        let id = field("message_id").ok_or_else(|| mail_fault(rec, "missing message ID"))?;
        let mail = self
            .mail
            .get(id)
            .ok_or_else(|| mail_fault(rec, "receipt without delivery"))?;
        let original = self
            .mail_index
            .allocated
            .get(id)
            .and_then(|op| self.operations.get(op))
            .ok_or_else(|| mail_fault(rec, "receipt without original operation"))?;
        let valid_operation = if replay {
            original.state == OpLifecycle::Committed && original.op_id != rec.op_id && mail.acked
        } else {
            original.state == OpLifecycle::IntentOnly && original.op_id == rec.op_id
        };
        if !valid_operation
            || original.principal != rec.principal
            || original.method != method
            || mail.sender != rec.principal
            || field("sender") != Some(mail.sender.as_str())
            || field("recipient") != Some(mail.recipient.as_str())
            || field("idempotency_key") != Some(mail.idempotency_key.as_str())
            || field("body_digest") != Some(mail.body_digest.as_str())
            || receipt.get("delivered_count").and_then(JsonValue::as_u64) != Some(1)
            || receipt.get("replayed").and_then(JsonValue::as_bool) != Some(replay)
        {
            return Err(mail_fault(rec, "receipt does not match its delivery"));
        }
        Ok(())
    }

    fn acknowledge_mail(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let id = req_str(&rec.payload, "message_id")?;
        let original = self
            .mail_index
            .allocated
            .get(&id)
            .and_then(|op| self.operations.get(op));
        let Some(op) = original.filter(|op| op.state == OpLifecycle::Committed) else {
            return Err(mail_fault(rec, "acknowledgement without a committed send"));
        };
        if op.principal != rec.principal
            || (op.op_id != rec.op_id && self.operations.contains_key(&rec.op_id))
        {
            return Err(mail_fault(rec, "foreign acknowledgement"));
        }
        let mail = self
            .mail
            .get_mut(&id)
            .ok_or_else(|| mail_fault(rec, "missing delivery"))?;
        mail.acked = true;
        Ok(())
    }

    fn import_transcript(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let fault = |why: &str| {
            PlaneError::ChainTampered(format!(
                "transcript import record at seq {}: {why}",
                rec.seq
            ))
        };
        if rec.principal != crate::migration::ARCHIVE_IMPORTER_PRINCIPAL {
            return Err(fault("must be written by system/archive-importer"));
        }
        let Some(obj) = rec.payload.as_object() else {
            return Err(fault("payload must be an object"));
        };
        // Exact 11-key allowlist prevents prompt/answer/tool/folder text fields from sneaking in.
        if obj.len() != 11 {
            return Err(fault("unexpected payload field count"));
        }
        if req_str(&rec.payload, "event")? != crate::migration::TRANSCRIPT_IMPORT_EVENT {
            return Err(fault("unexpected event name"));
        }
        let posture = req_str(&rec.payload, "posture")?;
        if posture != "OBSERVE_ONLY" {
            return Err(fault("posture must be OBSERVE_ONLY"));
        }
        let program = req_str(&rec.payload, "program")?;
        if !matches!(program.as_str(), "claude-code" | "codex") {
            return Err(fault("unsupported transcript program"));
        }
        let session_id = req_str(&rec.payload, "session_id")?;
        if !crate::migration::is_valid_transcript_session_id(&session_id) {
            return Err(fault("invalid transcript session_id"));
        }
        let bytes = rec
            .payload
            .get("bytes")
            .and_then(nonneg_i64)
            .filter(|&n| n >= 1)
            .ok_or_else(|| fault("bytes must be a positive integer"))?;
        let file_digest = req_str(&rec.payload, "file_digest")?;
        let _ = parse_blake3_hex(&file_digest)?;
        let record_id = req_str(&rec.payload, "record_id")?;
        let expected_id = crate::migration::imported_transcript_record_id(
            &program,
            &session_id,
            bytes,
            &file_digest,
        );
        if record_id != expected_id || rec.op_id != format!("op-{record_id}") {
            return Err(fault("record_id or op_id does not match canonical digest"));
        }
        if self.transcript_records.contains_key(&record_id) {
            return Err(fault("duplicate transcript record_id"));
        }
        let parse_opt_time = |key: &str| -> Result<Option<(u64, String)>, PlaneError> {
            match rec.payload.get(key) {
                Some(JsonValue::Null) => Ok(None),
                Some(JsonValue::Str(s)) => {
                    let us = crate::shadow::micros(s).ok_or_else(|| fault("invalid timestamp"))?;
                    Ok(Some((us, s.clone())))
                }
                _ => Err(fault("timestamp field must be RFC 3339 string or null")),
            }
        };
        let first = parse_opt_time("first_time")?;
        let last = parse_opt_time("last_time")?;
        if let (Some((f_us, _)), Some((l_us, _))) = (&first, &last)
            && f_us > l_us
        {
            return Err(fault("first_time is after last_time"));
        }
        let Some(counts_obj) = rec
            .payload
            .get("line_counts")
            .and_then(JsonValue::as_object)
            .filter(|m| !m.is_empty())
        else {
            return Err(fault("line_counts must be a non-empty object"));
        };
        let mut line_counts = BTreeMap::new();
        for (kind, count_val) in counts_obj {
            if !crate::migration::is_valid_line_type(kind) {
                return Err(fault("invalid line type key in line_counts"));
            }
            let count = nonneg_i64(count_val)
                .filter(|&n| n >= 1)
                .ok_or_else(|| fault("line_counts values must be positive integers"))?;
            line_counts.insert(kind.clone(), count);
        }

        let previous = match rec.payload.get("previous") {
            Some(JsonValue::Null) => None,
            Some(prev_val) => {
                let Some(pobj) = prev_val.as_object() else {
                    return Err(fault("previous must be an object or null"));
                };
                if pobj.len() != 3 {
                    return Err(fault("previous must have exact 3 fields"));
                }
                let prev_id = req_str(prev_val, "record_id")?;
                let prev_bytes = prev_val
                    .get("bytes")
                    .and_then(nonneg_i64)
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| fault("previous.bytes must be a positive integer"))?;
                let prev_digest = req_str(prev_val, "file_digest")?;
                let _ = parse_blake3_hex(&prev_digest)?;
                Some(TranscriptPrevious {
                    record_id: prev_id,
                    bytes: prev_bytes,
                    file_digest: prev_digest,
                })
            }
            None => return Err(fault("missing previous field")),
        };

        let key = (program.clone(), session_id.clone());
        match (self.transcripts.get(&key), &previous) {
            (None, None) => {}
            (None, Some(_)) => {
                return Err(fault("previous set without prior record for transcript"));
            }
            (Some(_), None) => {
                return Err(fault("subsequent transcript record must name previous"));
            }
            (Some(prior), Some(prev)) => {
                if prev.record_id != prior.record_id
                    || prev.bytes != prior.bytes
                    || prev.file_digest != prior.file_digest
                    || bytes <= prior.bytes
                {
                    return Err(fault(
                        "previous does not match prior record or bytes did not grow",
                    ));
                }
            }
        }

        self.transcript_records.insert(
            record_id.clone(),
            (
                program.clone(),
                session_id.clone(),
                bytes,
                file_digest.clone(),
            ),
        );
        self.transcripts.insert(
            key,
            TranscriptProjection {
                record_id,
                program,
                session_id,
                first_time: first.map(|(_, s)| s),
                last_time: last.map(|(_, s)| s),
                line_counts,
                bytes,
                file_digest,
                posture,
                previous,
            },
        );
        Ok(())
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
        // Refuse unknown `schema_ver` on never-skippable authority records before mutating state.
        if is_authority_kind(rec.kind)
            && let Some(ver) = rec.payload.get("schema_ver")
            && ver.as_i64() != Some(HOSTED_SCHEMA_VER)
        {
            return Err(PlaneError::ChainTampered(format!(
                "unsupported schema_ver on authority record {} at seq {}",
                rec.kind.as_str(),
                rec.seq
            )));
        }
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
                    .and_then(nonneg_i64)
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
            WitnessKind::LeaseAcquire | WitnessKind::LeaseConflict | WitnessKind::SessionEvent => {
                self.leases.apply(rec)?;
                if is_request_done(rec.kind, &rec.payload) {
                    let method = req_str(&rec.payload, "method")?;
                    let operator = match rec.payload.get("operator") {
                        None => None,
                        Some(JsonValue::Bool(b)) => Some(*b),
                        Some(_) => {
                            return Err(PlaneError::ChainTampered(format!(
                                "request.done at seq {} has non-boolean `operator`",
                                rec.seq
                            )));
                        }
                    };
                    if is_admitted_mail_method(&method) {
                        self.check_mail_receipt(rec, &method, true)?;
                    }
                    let op = self.request(&rec.op_id, &rec.principal, method, rec.seq)?;
                    op.state = OpLifecycle::Committed;
                    op.commit_seq = Some(rec.seq);
                    op.execution_count = 1;
                    op.receipt = rec.payload.get("receipt").cloned();
                    if let Some(flag) = operator {
                        op.operator = Some(flag);
                    }
                }
                if rec.kind == WitnessKind::SessionEvent
                    && rec.payload.get("event").and_then(JsonValue::as_str)
                        == Some(crate::migration::TRANSCRIPT_IMPORT_EVENT)
                {
                    self.import_transcript(rec)?;
                }
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::MailIntent => {
                self.mail_index.allocate(rec)?;
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::MailDeliver => {
                self.deliver_mail(rec)?;
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::MailAck => {
                self.acknowledge_mail(rec)?;
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::OpIntent => {
                let method = req_str(&rec.payload, "method")?;
                let mail = is_admitted_mail_method(&method)
                    .then(|| self.check_mail_intent(rec))
                    .transpose()?;
                self.begin_request(rec)?;
                if let Some(admission) = mail {
                    self.mail_index
                        .by_key
                        .insert(admission.key.clone(), rec.op_id.clone());
                    self.mail_index
                        .by_operation
                        .insert(rec.op_id.clone(), admission);
                }
                let receipt = receipt_of_request(rec);
                if let Some(idem) = rec
                    .payload
                    .get("idempotency_key")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    && let Some(request_digest) = rec
                        .payload
                        .get("request_digest")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty())
                {
                    self.keyed_ops
                        .begin(&rec.principal, &method, idem, &rec.op_id, request_digest);
                    if let Some(ref committed) = receipt {
                        self.keyed_ops.commit(&rec.op_id, committed);
                    }
                }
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
                        operator: None,
                    });
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::OpCommit => {
                let method = req_str(&rec.payload, "method")?;
                if is_admitted_mail_method(&method) {
                    self.check_mail_receipt(rec, &method, false)?;
                }
                if is_mailbox_method(&method) {
                    self.check_mailbox_commit(rec)?;
                }
                self.begin_request(rec)?;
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
                let is_anchor_capture = method == "anchor.capture";
                let entry = self.operations.entry(rec.op_id.clone()).or_insert_with(|| {
                    OpProjection::begun(&rec.op_id, &rec.principal, method.clone(), rec.seq)
                });
                entry.state = OpLifecycle::Committed;
                entry.commit_seq = Some(rec.seq);
                entry.execution_count = entry.execution_count.saturating_add(1);
                entry.receipt = receipt.clone();
                if let Some(ref commit_receipt) = receipt {
                    if let Some(idem) = rec
                        .payload
                        .get("idempotency_key")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty())
                        && let Some(request_digest) = rec
                            .payload
                            .get("request_digest")
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty())
                    {
                        self.keyed_ops.begin(
                            &rec.principal,
                            &method,
                            idem,
                            &rec.op_id,
                            request_digest,
                        );
                    }
                    self.keyed_ops.commit(&rec.op_id, commit_receipt);
                }
                if is_anchor_capture {
                    entry.operator = Some(is_anchor_of_operator(&rec.payload));
                }
                self.record_session_seq(&rec.principal, rec.seq);
            }
        }
        let vis = self.record_visibility(rec);
        if vis != RecordVisibility::Public {
            self.seq_visibility.insert(rec.seq, vis);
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

    pub(crate) fn is_seq_visible(&self, caller: &Caller, seq: u64) -> bool {
        if seq == 0 || seq > self.applied_seq {
            return false;
        }
        if caller.operator {
            return true;
        }
        match self.seq_visibility.get(&seq) {
            None => true,
            Some(vis) => self.is_visibility_allowed(caller, vis),
        }
    }

    /// Dense per-reader visible sequence positions (`1..=visible_count`), omitting
    /// every record that `caller` is not authorized to read (`FOS-INV-32`).
    pub(crate) fn visible_seq_map(&self, caller: &Caller) -> VisibleSeqMap {
        if caller.operator {
            return VisibleSeqMap {
                positions: None,
                visible_count: self.applied_seq,
            };
        }
        let any_hidden = self
            .seq_visibility
            .keys()
            .any(|&seq| !self.is_seq_visible(caller, seq));
        if !any_hidden {
            return VisibleSeqMap {
                positions: None,
                visible_count: self.applied_seq,
            };
        }
        let len = usize::try_from(self.applied_seq).unwrap_or(0);
        let mut positions = Vec::with_capacity(len);
        let mut visible_count = 0u64;
        for seq in 1..=self.applied_seq {
            if self.is_seq_visible(caller, seq) {
                visible_count += 1;
                positions.push(Some(visible_count));
            } else {
                positions.push(None);
            }
        }
        VisibleSeqMap {
            positions: Some(positions),
            visible_count,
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
                let mut fields = vec![
                    ("message_id", JsonValue::str_val(&m.message_id)),
                    ("sender", JsonValue::str_val(&m.sender)),
                    ("recipient", JsonValue::str_val(&m.recipient)),
                    ("idempotency_key", JsonValue::str_val(&m.idempotency_key)),
                    ("subject", JsonValue::str_val(&m.subject)),
                    ("body_digest", JsonValue::str_val(&m.body_digest)),
                    ("delivered_count", JsonValue::Int(m.delivered_count as i64)),
                    ("acked", JsonValue::Bool(m.acked)),
                ];
                if let Some(imported) = &m.imported {
                    fields.push(("imported", imported.to_json()));
                }
                JsonValue::obj(fields)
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

    /// Scoped Atlas projection for `caller`: keeps only mail and `mail.send` / `mail.reply`
    /// operations admitted under `caller`'s session, densely renumbers all visible sequence fields
    /// `1..=N`, computes `cut_digest` strictly from the visible state, and omits
    /// `witness_head_hash` for non-operator views (`FOS-INV-32`). Operators
    /// (`oper.sock` and in-process `Caller::local`) retain the whole view with
    /// `witness_head_hash` and chain-bound `cut_digest`.
    pub(crate) fn scoped_query_for(&self, caller: &Caller) -> (JsonValue, VisibleSeqMap) {
        if caller.operator {
            let seq_map = VisibleSeqMap {
                positions: None,
                visible_count: self.applied_seq,
            };
            return (self.to_query_json(), seq_map);
        }
        #[cfg(test)]
        WHOLE_VIEWS.with(|n| n.set(n.get() + 1));
        let seq_map = self.visible_seq_map(caller);

        let sessions: Vec<JsonValue> = self
            .sessions
            .values()
            .filter(|s| s.principal != ARCHIVE_IMPORTER_PRINCIPAL)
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
                                .filter_map(|&n| seq_map.position(n))
                                .map(|n| JsonValue::Int(n as i64))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        let leases: Vec<JsonValue> = self
            .leases
            .all()
            .filter(|l| l.holder != ARCHIVE_IMPORTER_PRINCIPAL)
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
            .filter(|m| {
                self.admission_for_message(&m.message_id)
                    .is_some_and(|a| a.owned_by(caller))
            })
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
            .filter(|r| r.owner != ARCHIVE_IMPORTER_PRINCIPAL)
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
            .filter_map(|o| {
                if !self.can_read_operation(caller, o) {
                    return None;
                }
                let intent_seq = seq_map.position(o.intent_seq)?;
                let commit_seq = match o.commit_seq {
                    Some(n) => JsonValue::Int(seq_map.position(n)? as i64),
                    None => JsonValue::Null,
                };
                Some(JsonValue::obj(vec![
                    ("op_id", JsonValue::str_val(&o.op_id)),
                    ("principal", JsonValue::str_val(&o.principal)),
                    ("method", JsonValue::str_val(&o.method)),
                    ("state", JsonValue::str_val(o.state.as_str())),
                    ("intent_seq", JsonValue::Int(intent_seq as i64)),
                    ("commit_seq", commit_seq),
                    ("execution_count", JsonValue::Int(o.execution_count as i64)),
                ]))
            })
            .collect();
        let semantic = JsonValue::obj(vec![
            ("applied_seq", JsonValue::Int(seq_map.visible_count as i64)),
            ("sessions", JsonValue::Array(sessions)),
            ("leases", JsonValue::Array(leases)),
            ("mail", JsonValue::Array(mail)),
            ("depot_roots", JsonValue::Array(depot_roots)),
            ("operations", JsonValue::Array(operations)),
        ]);
        let digest = state_digest(&semantic);
        let mut fields = match semantic {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        };
        fields.insert("cut_digest".into(), JsonValue::str_val(digest));
        (JsonValue::Object(fields), seq_map)
    }

    /// A caller sees only the mail admitted under its current session, with dense
    /// visible sequence numbers, a digest over the visible state alone, and no raw
    /// chain hash on scoped views (`FOS-INV-32`, matching `atlasd`).
    pub fn query_for(&self, caller: &Caller) -> JsonValue {
        self.scoped_query_for(caller).0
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

    /// The last record in the saved view. Nothing if there is none or it cannot be
    /// read, which is no damage: the log has everything.
    pub fn saved_seq(jail: &ProfileJail, atlas_file: &str) -> Option<u64> {
        let text = fs::read_to_string(jail.resolve_rel(atlas_file).ok()?).ok()?;
        parse_json(&text).ok()?.get("applied_seq")?.as_u64()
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

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_rec(
        seq: u64,
        prev_hash: &str,
        op_id: &str,
        principal: &str,
        kind: WitnessKind,
        payload: JsonValue,
    ) -> WitnessRecord {
        let record_hash =
            WitnessRecord::compute_hash(seq, prev_hash, op_id, principal, kind, &payload);
        WitnessRecord {
            seq,
            prev_hash: prev_hash.to_owned(),
            op_id: op_id.to_owned(),
            principal: principal.to_owned(),
            kind,
            payload,
            record_hash,
        }
    }

    /// Mail #59587 (2C.1 & 2C.2): `scoped_query_for` must filter
    /// `ARCHIVE_IMPORTER_PRINCIPAL` out of `sessions`, `leases`, and `depot_roots`
    /// (matching `atlasd`), and `transcript.import` must have its own `OperatorOnly`
    /// row in the shared event visibility table independent of principal name.
    #[test]
    fn fos_59587_2c_importer_filtered_from_scoped_atlas_and_transcript_import_operator_only() {
        let mut atlas = HostedAtlas::empty();
        let mut prev = GENESIS_HASH.to_owned();
        let mut seq = 0u64;
        let mut push = |op_id: &str, principal: &str, kind: WitnessKind, payload: JsonValue| {
            seq += 1;
            let rec = mk_rec(seq, &prev, op_id, principal, kind, payload);
            prev = rec.record_hash.clone();
            atlas.apply(&rec).unwrap();
        };

        push(
            "op-bob-reg",
            "bob",
            WitnessKind::SessionRegister,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_bob")),
                ("alias", JsonValue::str_val("bob")),
                ("zone_id", JsonValue::str_val("z-main")),
                ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
            ]),
        );
        push(
            "op-imp-reg",
            ARCHIVE_IMPORTER_PRINCIPAL,
            WitnessKind::SessionRegister,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_imp")),
                ("alias", JsonValue::str_val("importer")),
                ("zone_id", JsonValue::str_val("z-imp")),
                ("posture", JsonValue::str_val("OBSERVE_ONLY")),
            ]),
        );
        push(
            "op-imp-lease",
            ARCHIVE_IMPORTER_PRINCIPAL,
            WitnessKind::LeaseAcquire,
            JsonValue::obj(vec![
                ("path", JsonValue::str_val("imp/hidden.txt")),
                ("lease_id", JsonValue::str_val("lease-1")),
                ("fence_token", JsonValue::Int(1)),
            ]),
        );
        push(
            "op-imp-depot",
            ARCHIVE_IMPORTER_PRINCIPAL,
            WitnessKind::DepotPublish,
            JsonValue::obj(vec![
                ("domain", JsonValue::str_val("imp-domain")),
                ("root_name", JsonValue::str_val("hidden-root")),
                (
                    "digest",
                    JsonValue::str_val(
                        "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    ),
                ),
                ("generation", JsonValue::Int(1)),
            ]),
        );

        let file_digest = "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let tr_id = crate::migration::imported_transcript_record_id(
            "codex",
            "sess-2c-private",
            256,
            file_digest,
        );
        push(
            &format!("op-{tr_id}"),
            ARCHIVE_IMPORTER_PRINCIPAL,
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                (
                    "event",
                    JsonValue::str_val(crate::migration::TRANSCRIPT_IMPORT_EVENT),
                ),
                ("record_id", JsonValue::str_val(&tr_id)),
                ("program", JsonValue::str_val("codex")),
                ("session_id", JsonValue::str_val("sess-2c-private")),
                ("first_time", JsonValue::Null),
                ("last_time", JsonValue::Null),
                (
                    "line_counts",
                    JsonValue::obj(vec![("message", JsonValue::Int(3))]),
                ),
                ("bytes", JsonValue::Int(256)),
                ("file_digest", JsonValue::str_val(file_digest)),
                ("posture", JsonValue::str_val("OBSERVE_ONLY")),
                ("previous", JsonValue::Null),
            ]),
        );

        let bob = Caller {
            principal: "bob".into(),
            session: Some("sess_bob".into()),
            ..Caller::default()
        };
        let scoped = atlas.query_for(&bob);
        assert_eq!(
            scoped.get("applied_seq").and_then(JsonValue::as_u64),
            Some(1)
        );
        assert_eq!(
            scoped
                .get("sessions")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(1),
            "ARCHIVE_IMPORTER_PRINCIPAL session must be filtered out: {scoped:?}"
        );
        assert_eq!(
            scoped
                .get("leases")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(0),
            "ARCHIVE_IMPORTER_PRINCIPAL lease must be filtered out: {scoped:?}"
        );
        assert_eq!(
            scoped
                .get("depot_roots")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(0),
            "ARCHIVE_IMPORTER_PRINCIPAL depot_root must be filtered out: {scoped:?}"
        );
        let wire = scoped.to_canonical_string();
        for forbidden in [
            ARCHIVE_IMPORTER_PRINCIPAL,
            "sess_imp",
            "imp/hidden.txt",
            "hidden-root",
            "sess-2c-private",
        ] {
            assert!(!wire.contains(forbidden), "leaked `{forbidden}`: {wire}");
        }

        // Operators retain all importer entries.
        let whole = atlas.query_for(&Caller::local("op"));
        assert_eq!(
            whole.get("applied_seq").and_then(JsonValue::as_u64),
            Some(5)
        );
        assert_eq!(
            whole
                .get("sessions")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(2)
        );
        assert_eq!(
            whole
                .get("leases")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(1)
        );
        assert_eq!(
            whole
                .get("depot_roots")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(1)
        );

        // 2C.2: explicit `transcript.import` event row classifies as `OperatorOnly`
        // regardless of principal name.
        assert_eq!(
            event_visibility_policy(crate::migration::TRANSCRIPT_IMPORT_EVENT, None),
            VisibilityPolicy::OperatorOnly
        );
        let non_importer_tr = mk_rec(
            1,
            GENESIS_HASH,
            "op-tr-other",
            "ann",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![(
                "event",
                JsonValue::str_val(crate::migration::TRANSCRIPT_IMPORT_EVENT),
            )]),
        );
        assert_eq!(
            record_policy(&non_importer_tr, None),
            VisibilityPolicy::OperatorOnly
        );
    }
}
