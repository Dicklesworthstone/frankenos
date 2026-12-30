//! Derived Atlas view rebuilt strictly from the verified Witness prefix
//! (`FOS-INV-15`, `FOS-INV-32`, `fos-b327`, `fos-go0s`).

use crate::approvals::{ApprovalBroker, receipt_of_request, receipt_of_vote};
use crate::durable;
use crate::json::{JsonValue, parse_json};
use crate::session::Caller;
use crate::slots::{
    SLOT_ACQUIRE_METHOD, SLOT_EXPIRE_EVENT, SLOT_RELEASE_METHOD, SLOT_RENEW_METHOD, SlotTable,
};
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
    /// When the lease ends by itself (`fos-zckc7.11`). A lease from an older log can have
    /// no end, until a session renews it.
    pub expires_at_ms: Option<u64>,
    /// The session that took or last renewed the lease, and with which it ends at the latest
    /// (`fos-lvb12`). A caller without a session has none, and neither has a lease from an
    /// older log.
    pub session_id: Option<String>,
}

/// The session for which a lease is taken or renewed.
#[derive(Clone, Copy, Debug)]
pub struct LeaseSession<'a> {
    pub id: &'a str,
    pub expires_ms: u64,
}

impl LeaseSession<'_> {
    /// A new lease lasts no longer than the session that takes it.
    pub(crate) fn cap(session: Option<Self>, end_ms: u64) -> u64 {
        session.map_or(end_ms, |session| end_ms.min(session.expires_ms))
    }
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

    /// The lease after a renewal. It belongs to the session that renewed it, if there is one,
    /// and lasts no longer than that. Nothing else makes a renewed lease shorter.
    pub fn renewed(&self, until_ms: u64, session: Option<LeaseSession<'_>>) -> Self {
        let mut lease = self.clone();
        let until = self.expires_at_ms.map(|end| end.max(until_ms));
        let last = session.map(|session| session.expires_ms);
        lease.expires_at_ms = until.into_iter().chain(last).min();
        lease.session_id = session.map(|session| session.id.to_owned());
        lease
    }

    /// The record that makes the lease what `renewed` says.
    pub fn renew_event(&self) -> JsonValue {
        let mut event = self.event(LEASE_RENEW, self.expires_at_ms);
        if let (JsonValue::Object(fields), Some(session)) = (&mut event, &self.session_id) {
            fields.insert("session_id".into(), JsonValue::str_val(session));
        }
        event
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

    /// The record that revokes this lease (`lease.revoke`). Names `holder`,
    /// `revoked_by`, and any `approval_op_id` so the log never looks like a
    /// release by the holder and replay can verify the approval.
    pub fn revoke_event(&self, revoked_by: &str, approval_op_id: Option<&str>) -> JsonValue {
        let mut fields = vec![
            ("event", JsonValue::str_val(LEASE_REVOKE)),
            ("path", JsonValue::str_val(&self.path)),
            ("lease_id", JsonValue::str_val(&self.lease_id)),
            ("fence_token", JsonValue::from(self.fence_token)),
            ("holder", JsonValue::str_val(&self.holder)),
            ("revoked_by", JsonValue::str_val(revoked_by)),
        ];
        if let Some(aid) = approval_op_id {
            fields.push(("approval_op_id", JsonValue::str_val(aid)));
        }
        JsonValue::obj(fields)
    }
}

fn end_json(expires_at_ms: Option<u64>) -> JsonValue {
    expires_at_ms.map_or(JsonValue::Null, |ms| JsonValue::Int(ms as i64))
}

const LEASE_RELEASE: &str = "lease.release";
const LEASE_RENEW: &str = "lease.renew";
const LEASE_EXPIRE: &str = "lease.expire";
const LEASE_REVOKE: &str = "lease.revoke";

/// A lease revoked through `lease.revoke`, retained per former holder so only the
/// former holder learns who revoked it and what to do next (`fos-lvb12`, `fos-rf41`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedLease {
    pub path: String,
    pub lease_id: String,
    pub holder: String,
    pub fence_token: u64,
    pub revoked_by: String,
    pub revoked_seq: u64,
}

/// How long a lease lasts if the caller does not say (`nerve/lease.nerve`).
pub const DEFAULT_LEASE_MS: u64 = 30 * 60 * 1000;

/// When a lease that is taken or renewed now ends.
pub fn lease_end(now_ms: u64, ttl_ms: Option<u64>) -> Result<u64, &'static str> {
    match ttl_ms.unwrap_or(DEFAULT_LEASE_MS) {
        ttl @ 1000..=86_400_000 => now_ms
            .checked_add(ttl)
            .filter(|end| i64::try_from(*end).is_ok())
            .ok_or("lease expiry exceeds maximum representable timestamp"),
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
    /// Most recent revocation for `(holder, path)` that the holder has not replaced
    /// with a fresh covering lease.
    revoked: BTreeMap<(String, String), RevokedLease>,
    /// Every revoked `(holder, fence_token)` so presenting a revoked fence token
    /// is always recognized as revoked even after taking a newer lease.
    revoked_tokens: BTreeMap<(String, u64), RevokedLease>,
    last_number: u64,
    last_token: u64,
    /// Which session started which: a session's end is the end of those too.
    spawners: BTreeMap<String, String>,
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

    /// Most recent unreplaced revocation of `holder`'s lease on exactly `path`.
    pub fn revoked_exact(&self, holder: &str, path: &str) -> Option<&RevokedLease> {
        self.revoked.get(&(holder.to_owned(), path.to_owned()))
    }

    /// Most recent unreplaced revocation of `holder`'s lease covering `path`
    /// (on `path` itself or an ancestor directory).
    pub fn revoked_covering(&self, holder: &str, path: &str) -> Option<&RevokedLease> {
        let above = path.match_indices('/').map(|(at, _)| &path[..at]);
        above
            .chain([path])
            .filter_map(|p| self.revoked.get(&(holder.to_owned(), p.to_owned())))
            .max_by_key(|rev| rev.revoked_seq)
    }

    /// Revoked lease of `holder` matching an explicitly presented `fence_token`
    /// that covered `path`.
    pub fn revoked_token_covering(
        &self,
        holder: &str,
        path: &str,
        fence_token: u64,
    ) -> Option<&RevokedLease> {
        let rev = self.revoked_tokens.get(&(holder.to_owned(), fence_token))?;
        let covers = path == rev.path
            || path
                .strip_prefix(&rev.path)
                .is_some_and(|rest| rest.starts_with('/'));
        covers.then_some(rev)
    }

    /// Validate a `SessionEvent("lease.revoke")` record without mutating state.
    pub(crate) fn validate_revoke(&self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        if rec.kind != WitnessKind::SessionEvent
            || rec.payload.get("event").and_then(JsonValue::as_str) != Some(LEASE_REVOKE)
        {
            return Ok(());
        }
        if rec.payload.get("leased_path").is_some() {
            return Err(PlaneError::ChainTampered(format!(
                "seq {} lease.revoke must not carry `leased_path`",
                rec.seq
            )));
        }
        let raw_path = req_str(&rec.payload, "path")?;
        let path = workspace_path(&raw_path).map_err(|why| {
            PlaneError::ChainTampered(format!("seq {} lease.revoke invalid path: {why}", rec.seq))
        })?;
        let lease_id = req_str(&rec.payload, "lease_id")?;
        let fence_token = rec
            .payload
            .get("fence_token")
            .and_then(nonneg_i64)
            .ok_or_else(|| PlaneError::ChainTampered("missing fence_token".into()))?;
        let holder = req_str(&rec.payload, "holder")?;
        let revoked_by = req_str(&rec.payload, "revoked_by")?;
        if revoked_by != rec.principal {
            return Err(PlaneError::ChainTampered(format!(
                "seq {} lease.revoke revoked_by `{revoked_by}` does not match principal `{}`",
                rec.seq, rec.principal
            )));
        }
        let matches = self.held.get(&path).is_some_and(|l| {
            l.lease_id == lease_id && l.fence_token == fence_token && l.holder == holder
        });
        if !matches {
            return Err(PlaneError::ChainTampered(format!(
                "seq {} revokes {lease_id} (token {fence_token}) on `{path}` for `{holder}`, which is not held",
                rec.seq
            )));
        }
        Ok(())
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

    /// The leases that this record ends because it ends their session, or one that started
    /// their session (`fos-lvb12`), also those whose time is over.
    pub fn ended_with_session(&self, rec: &WitnessRecord) -> Vec<&Lease> {
        let text = |key: &str| rec.payload.get(key).and_then(JsonValue::as_str);
        let ends = rec.kind == WitnessKind::SessionEvent && text("event") == Some("session.end");
        let Some(ended) = text("session_id").filter(|_| ends) else {
            return Vec::new();
        };
        let with = |lease: &&Lease| {
            let first = lease.session_id.as_deref();
            let line =
                std::iter::successors(first, |id| self.spawners.get(*id).map(String::as_str));
            // In a log from before session numbers were unique, a line can be a circle.
            line.take(self.spawners.len() + 1).any(|id| id == ended)
        };
        self.all().filter(with).collect()
    }

    /// Take in one record. A record about something else changes nothing.
    pub fn apply(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        if rec.kind == WitnessKind::SessionRegister {
            let id = req_str(&rec.payload, "session_id")?;
            match rec.payload.get("spawner").and_then(JsonValue::as_str) {
                Some(spawner) => self.spawners.insert(id, spawner.to_owned()),
                None => self.spawners.remove(&id),
            };
            return Ok(());
        }
        let ended = self.ended_with_session(rec);
        let ended: Vec<String> = ended.into_iter().map(|lease| lease.path.clone()).collect();
        for path in ended {
            self.held.remove(&path);
        }
        let event = rec.payload.get("event").and_then(JsonValue::as_str);
        let event = event.filter(|_| rec.kind == WitnessKind::SessionEvent);
        let release = event == Some(LEASE_RELEASE);
        let revoke = event == Some(LEASE_REVOKE);
        let change = matches!(event, Some(LEASE_RENEW | LEASE_EXPIRE));
        let conflict = rec.kind == WitnessKind::LeaseConflict;
        if !release && !revoke && !change && !conflict && rec.kind != WitnessKind::LeaseAcquire {
            return Ok(());
        }
        if revoke {
            self.validate_revoke(rec)?;
            let path = workspace_path(&req_str(&rec.payload, "path")?).map_err(|why| {
                PlaneError::ChainTampered(format!(
                    "seq {} lease.revoke invalid path: {why}",
                    rec.seq
                ))
            })?;
            let lease_id = req_str(&rec.payload, "lease_id")?;
            let fence_token = rec
                .payload
                .get("fence_token")
                .and_then(nonneg_i64)
                .ok_or_else(|| PlaneError::ChainTampered("missing fence_token".into()))?;
            let holder = req_str(&rec.payload, "holder")?;
            let revoked_by = req_str(&rec.payload, "revoked_by")?;
            self.last_token = self.last_token.max(fence_token);
            self.held.remove(&path);
            if revoked_by != holder {
                let record = RevokedLease {
                    path: path.clone(),
                    lease_id,
                    holder: holder.clone(),
                    fence_token,
                    revoked_by,
                    revoked_seq: rec.seq,
                };
                self.revoked_tokens
                    .insert((holder.clone(), fence_token), record.clone());
                self.revoked.insert((holder, path), record);
            }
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
        let session_id = match rec.payload.get("session_id") {
            None => None,
            Some(JsonValue::Str(id)) if !id.is_empty() => Some(id.clone()),
            Some(_) => {
                return Err(PlaneError::ChainTampered(format!(
                    "seq {} has an invalid session_id",
                    rec.seq
                )));
            }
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
                lease.session_id = session_id;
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
            session_id,
        };
        let prefix = format!("{path}/");
        self.revoked.retain(|(holder, revoked_path), _| {
            holder != &rec.principal
                || (revoked_path != &path && !revoked_path.starts_with(&prefix))
        });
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
    if parts.len() >= 2
        && parts[0].eq_ignore_ascii_case("zones")
        && crate::durable::is_reserved_zone_leftover_name(parts[1])
    {
        return Err("reserved zone staging name refused");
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
    Committed(&'a MailProjection, &'a str),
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
    /// Visible to operators and the two principals (`from` and `to`) named in a contact record.
    ContactPair,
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

/// True for the contact-policy mutation methods whose `OpCommit` records carry
/// principal-checked contact state (`fos-lvb12`, §23.7). Shared by `HostedAtlas`
/// and `atlasd::hosted`.
pub fn is_contact_method(method: &str) -> bool {
    matches!(
        method,
        "mail.contact.policy" | "mail.contact.request" | "mail.contact.respond"
    )
}

/// Extract `(from, to)` principals from a contact record payload or receipt for
/// `VisibilityPolicy::ContactPair`. Missing or empty names return `None` (fail closed).
pub fn contact_pair_participants(val: &JsonValue) -> Option<(&str, &str)> {
    let from = val
        .get("from")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())?;
    let to = val
        .get("to")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())?;
    Some((from, to))
}

/// Shared method visibility table for `OpIntent`, `OpCommit`,
/// `SessionEvent("request.done")`, and `HostedAtlas::can_read_operation`.
/// Every unlisted method fails closed to `OperatorOnly`.
pub fn method_visibility_policy(method: &str) -> VisibilityPolicy {
    match method {
        "mail.send" | "mail.reply" => VisibilityPolicy::MailSession,
        "mail.contact.request" | "mail.contact.respond" => VisibilityPolicy::ContactPair,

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
        | "crash.seal"
        | "crash.seal-core"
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
        | "mail.mark_read"
        | "mail.contact.policy" => VisibilityPolicy::PrincipalOnly,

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
        | "lease.revoke"
        | SLOT_ACQUIRE_METHOD
        | SLOT_RELEASE_METHOD
        | SLOT_RENEW_METHOD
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

/// Every `WitnessKind::SessionEvent` `payload.event` name accepted when replaying a hosted
/// log. Both `HostedAtlas` and `atlasd` check this single list and fail closed on missing,
/// non-string, or unlisted event names. Historical CLI and test event names remain listed
/// so older logs stay readable.
pub const KNOWN_SESSION_EVENTS: [&str; 23] = [
    LEASE_RELEASE,
    LEASE_REVOKE,
    LEASE_RENEW,
    LEASE_EXPIRE,
    crate::witness::REQUEST_DONE,
    crate::migration::TRANSCRIPT_IMPORT_EVENT,
    "session.end",
    "session.renew",
    SLOT_EXPIRE_EVENT,
    "approval.spend",
    "approval.return",
    "crash.seal",
    "crash.vault_opened",
    "crash.vault_closed",
    "log.cut",
    "log.gap",
    "workspace.epoch.advance",
    "workspace.idem.compact",
    "edit.refused",
    "workspace.serve.ready",
    "workspace.serve.stopped",
    "vault.resealed",
    "situation.read",
];

/// Whether `event` is a known `WitnessKind::SessionEvent` `payload.event` name.
pub fn is_known_session_event(event: &str) -> bool {
    KNOWN_SESSION_EVENTS.contains(&event)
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
        "crash.seal" | "crash.vault_opened" | "crash.vault_closed" | "approval.spend"
        | "approval.return" => VisibilityPolicy::PrincipalOnly,
        "session.end"
        | "session.renew"
        | LEASE_RELEASE
        | LEASE_RENEW
        | LEASE_EXPIRE
        | LEASE_REVOKE
        | SLOT_EXPIRE_EVENT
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

/// Caller-private request fields stripped from records when shown to another non-operator
/// principal: caller-chosen `idempotency_key` and argument digests (`request_digest`,
/// `request_digest_v1`), and the same two of an edit (`edit_key_v1`, `edit_args_digest`).
const FOREIGN_REQUEST_FIELDS: [&str; 5] = [
    "idempotency_key",
    "request_digest",
    "request_digest_v1",
    "edit_key_v1",
    "edit_args_digest",
];

/// Whether this JSON text can hold a field that `scoped_record_payload` or
/// `scoped_operation_receipt` takes away. `false` is certain, `true` is not.
pub fn may_hold_request_fields(text: &str) -> bool {
    text.contains("of_request") || FOREIGN_REQUEST_FIELDS.iter().any(|key| text.contains(key))
}

/// Whether a non-operator `reader` may see a foreign (`principal != reader`) operation
/// of `(principal, method)` given optional `ContactPair` participants `(from, to)`.
/// Shared by `HostedAtlas::can_read_operation` and `scoped_of_request` so foreign
/// `of_request` links follow the exact same rule as `atlas.query`.
fn foreign_operation_visible(
    principal: &str,
    method: &str,
    operator: Option<bool>,
    participants: Option<(&str, &str)>,
    reader: &str,
) -> bool {
    if principal == ARCHIVE_IMPORTER_PRINCIPAL {
        return false;
    }
    match request_done_visibility_policy(method, operator) {
        VisibilityPolicy::Public => true,
        VisibilityPolicy::ContactPair => {
            participants.is_some_and(|(from, to)| reader == from || reader == to)
        }
        VisibilityPolicy::OperatorOnly
        | VisibilityPolicy::PrincipalOnly
        | VisibilityPolicy::MailSession => false,
    }
}

/// Scope an `of_request` link for a non-operator `reader`: the caller's own link stays
/// whole; a foreign link whose target operation is visible under `atlas.query`'s rule
/// keeps only `{op_id, principal, method}` and never `digest`; a link to a hidden
/// operation or a malformed link is dropped as a whole.
fn scoped_of_request(
    req: &JsonValue,
    reader: &str,
    participants: Option<(&str, &str)>,
) -> Option<JsonValue> {
    let req_principal = req.get("principal").and_then(JsonValue::as_str)?;
    if req_principal == reader {
        return Some(req.clone());
    }
    let op_id = req.get("op_id").and_then(JsonValue::as_str)?;
    let method = req.get("method").and_then(JsonValue::as_str)?;
    if !foreign_operation_visible(req_principal, method, None, participants, reader) {
        return None;
    }
    Some(JsonValue::obj(vec![
        ("op_id", JsonValue::str_val(op_id)),
        ("principal", JsonValue::str_val(req_principal)),
        ("method", JsonValue::str_val(method)),
    ]))
}

/// Shorten a Witness record payload for a non-operator reader: strips `reason` from
/// another principal's `LeaseAcquire`, strips `approval_op_id` from another principal's
/// `SessionEvent("lease.revoke")`, strips caller-private request keys
/// (`FOREIGN_REQUEST_FIELDS`) from another principal's records (including inside any
/// nested `receipt` object), and scopes `of_request` (top-level and inside nested
/// `receipt`) so foreign links to visible operations keep only `{op_id, principal, method}`
/// without `digest` while links to hidden operations are removed whole. The caller's own
/// records and operator views stay whole.
pub fn scoped_record_payload(
    kind: WitnessKind,
    writer: &str,
    payload: &JsonValue,
    reader: &str,
) -> JsonValue {
    let JsonValue::Object(fields) = payload else {
        return payload.clone();
    };
    let is_foreign_writer = writer != reader;
    let payload_participants = contact_pair_participants(payload)
        .or_else(|| fields.get("receipt").and_then(contact_pair_participants));
    let top_of_request = fields
        .get("of_request")
        .map(|req| scoped_of_request(req, reader, payload_participants));
    let change_top_of_request = fields
        .get("of_request")
        .zip(top_of_request.as_ref())
        .is_some_and(|(orig, scoped)| scoped.as_ref() != Some(orig));
    let strip_reason =
        is_foreign_writer && kind == WitnessKind::LeaseAcquire && fields.contains_key("reason");
    let strip_approval = is_foreign_writer
        && kind == WitnessKind::SessionEvent
        && fields.get("event").and_then(JsonValue::as_str) == Some(LEASE_REVOKE)
        && fields.contains_key("approval_op_id");
    let strip_top_keys = is_foreign_writer
        && FOREIGN_REQUEST_FIELDS
            .iter()
            .any(|key| fields.contains_key(*key));
    let receipt_obj = fields.get("receipt").and_then(JsonValue::as_object);
    let receipt_participants = fields
        .get("receipt")
        .and_then(contact_pair_participants)
        .or(payload_participants);
    let receipt_of_request = receipt_obj
        .and_then(|receipt| receipt.get("of_request"))
        .map(|req| scoped_of_request(req, reader, receipt_participants));
    let change_receipt_of_request = receipt_obj
        .and_then(|receipt| receipt.get("of_request"))
        .zip(receipt_of_request.as_ref())
        .is_some_and(|(orig, scoped)| scoped.as_ref() != Some(orig));
    let strip_receipt_keys = is_foreign_writer
        && receipt_obj.is_some_and(|receipt| {
            FOREIGN_REQUEST_FIELDS
                .iter()
                .any(|key| receipt.contains_key(*key))
        });
    if !change_top_of_request
        && !strip_reason
        && !strip_approval
        && !strip_top_keys
        && !strip_receipt_keys
        && !change_receipt_of_request
    {
        return payload.clone();
    }
    let mut shortened = fields.clone();
    if change_top_of_request {
        match top_of_request.flatten() {
            Some(kept) => {
                shortened.insert("of_request".into(), kept);
            }
            None => {
                shortened.remove("of_request");
            }
        }
    }
    if strip_reason {
        shortened.remove("reason");
    }
    if strip_approval {
        shortened.remove("approval_op_id");
    }
    if strip_top_keys {
        for key in FOREIGN_REQUEST_FIELDS {
            shortened.remove(key);
        }
    }
    if (strip_receipt_keys || change_receipt_of_request)
        && let Some(JsonValue::Object(receipt)) = shortened.get_mut("receipt")
    {
        if strip_receipt_keys {
            for key in FOREIGN_REQUEST_FIELDS {
                receipt.remove(key);
            }
        }
        if change_receipt_of_request {
            match receipt_of_request.flatten() {
                Some(kept) => {
                    receipt.insert("of_request".into(), kept);
                }
                None => {
                    receipt.remove("of_request");
                }
            }
        }
    }
    JsonValue::Object(shortened)
}

/// Strip caller-private request fields from a stored operation receipt JSON value and
/// scope any `of_request` link for a non-operator `reader`.
pub fn scoped_operation_receipt(writer: &str, receipt: &JsonValue, reader: &str) -> JsonValue {
    let JsonValue::Object(fields) = receipt else {
        return receipt.clone();
    };
    let is_foreign_writer = writer != reader;
    let strip_keys = is_foreign_writer
        && FOREIGN_REQUEST_FIELDS
            .iter()
            .any(|key| fields.contains_key(*key));
    let participants = contact_pair_participants(receipt);
    let scoped_req = fields
        .get("of_request")
        .map(|req| scoped_of_request(req, reader, participants));
    let change_of_request = fields
        .get("of_request")
        .zip(scoped_req.as_ref())
        .is_some_and(|(orig, scoped)| scoped.as_ref() != Some(orig));
    if !strip_keys && !change_of_request {
        return receipt.clone();
    }
    let mut shortened = fields.clone();
    if strip_keys {
        for key in FOREIGN_REQUEST_FIELDS {
            shortened.remove(key);
        }
    }
    if change_of_request {
        match scoped_req.flatten() {
            Some(kept) => {
                shortened.insert("of_request".into(), kept);
            }
            None => {
                shortened.remove("of_request");
            }
        }
    }
    JsonValue::Object(shortened)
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
                match method_visibility_policy(method) {
                    VisibilityPolicy::PrincipalOnly if said == Some(true) => {
                        VisibilityPolicy::OperatorOnly
                    }
                    policy => policy,
                }
            }
        }
        WitnessKind::SessionEvent => {
            let event = rec.payload.get("event").and_then(JsonValue::as_str);
            let method = rec.payload.get("method").and_then(JsonValue::as_str);
            let operator = rec.payload.get("operator").and_then(JsonValue::as_bool);
            let operator = if said == Some(true) {
                Some(true)
            } else {
                operator.or(said)
            };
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
    /// Visible to operators and the two named contact participants `(from, to)`.
    ContactPair(String, String),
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
    /// `None` in the view of a scoped copy (`rebuild_from_scoped_records`).
    revoke_approvals: Option<ApprovalBroker>,
    pub contacts: crate::contacts::ContactStore,
    pub slots: SlotTable,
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
            revoke_approvals: Some(ApprovalBroker::for_hosted()),
            contacts: crate::contacts::ContactStore::default(),
            slots: SlotTable::default(),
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
        Self::empty().with_records(records)
    }

    /// The same for a copy of the log with only the records that one agent may read. Each `lease.revoke` is in
    /// it, because that record is public, but not each approval behind one. So this view checks which lease a
    /// revocation ends and not who approved it. A letter belongs to its sender's copy, so the copy of the one
    /// who received it settles a letter that is not there. The plane checked both when it read its whole log.
    pub(crate) fn rebuild_from_scoped_records(
        records: &[WitnessRecord],
    ) -> Result<Self, PlaneError> {
        let mut atlas = Self::empty();
        atlas.revoke_approvals = None;
        atlas.with_records(records)
    }

    fn with_records(mut self, records: &[WitnessRecord]) -> Result<Self, PlaneError> {
        for rec in records {
            self.apply(rec)?;
        }
        Ok(self)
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
            (OpLifecycle::Committed, Some(mail)) => MailLookup::Committed(mail, op_id.as_str()),
            _ => MailLookup::Unresolved(operation),
        }
    }

    /// Whether this caller sent the letter: this session, not another one with the same name.
    pub(crate) fn sent_by(&self, caller: &Caller, message_id: &str) -> bool {
        self.admission_for_message(message_id)
            .is_some_and(|admission| admission.owned_by(caller))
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
        if caller.principal != operation.principal {
            let participants = operation
                .receipt
                .as_ref()
                .and_then(contact_pair_participants);
            return foreign_operation_visible(
                &operation.principal,
                &operation.method,
                operation.operator,
                participants,
                &caller.principal,
            );
        }
        match request_done_visibility_policy(&operation.method, operation.operator) {
            VisibilityPolicy::Public | VisibilityPolicy::PrincipalOnly => true,
            VisibilityPolicy::OperatorOnly => false,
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
            VisibilityPolicy::ContactPair => operation
                .receipt
                .as_ref()
                .and_then(contact_pair_participants)
                .is_some_and(|(from, to)| caller.principal == from || caller.principal == to),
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
            VisibilityPolicy::ContactPair => contact_pair_participants(&rec.payload)
                .or_else(|| {
                    rec.payload
                        .get("receipt")
                        .and_then(contact_pair_participants)
                })
                .or_else(|| {
                    self.operations
                        .get(&rec.op_id)
                        .and_then(|op| op.receipt.as_ref())
                        .and_then(contact_pair_participants)
                })
                .map_or(RecordVisibility::OperatorOnly, |(from, to)| {
                    RecordVisibility::ContactPair(from.to_owned(), to.to_owned())
                }),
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
            RecordVisibility::ContactPair(from, to) => {
                caller.principal == *from || caller.principal == *to
            }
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
        let received = match self.mail.get(&id) {
            Some(mail) => mail.event_seq.is_some() && mail.recipient == rec.principal,
            // Only a scoped copy may lack the letter (`rebuild_from_scoped_records`).
            None => self.revoke_approvals.is_none(),
        };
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
        if rec.kind == WitnessKind::SessionEvent {
            let event = req_str(&rec.payload, "event")?;
            if !is_known_session_event(&event) {
                return Err(PlaneError::ChainTampered(format!(
                    "unknown session_event:{event} at seq {}",
                    rec.seq
                )));
            }
        }
        let contact_change = self.contacts.check(rec)?;
        let is_lease_revoke = rec.kind == WitnessKind::SessionEvent
            && rec.payload.get("event").and_then(JsonValue::as_str) == Some(LEASE_REVOKE);
        if is_lease_revoke {
            self.leases.validate_revoke(rec)?;
            if let Some(approvals) = &self.revoke_approvals {
                approvals.check_lease_revoke_record(rec)?;
            }
        }
        match rec.kind {
            WitnessKind::SessionRegister => {
                let session_id = req_str(&rec.payload, "session_id")?;
                let alias = req_str(&rec.payload, "alias")?;
                let zone_id = req_str(&rec.payload, "zone_id")?;
                let posture = req_str(&rec.payload, "posture")?;
                self.leases.apply(rec)?;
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
                self.slots.apply(rec)?;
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
                    let earlier = [Some(op.intent_seq), op.commit_seq];
                    op.state = OpLifecycle::Committed;
                    op.commit_seq = Some(rec.seq);
                    op.execution_count = 1;
                    op.receipt = rec.payload.get("receipt").cloned();
                    if let Some(flag) = operator
                        && op.operator != Some(true)
                    {
                        op.operator = Some(flag);
                    }
                    // Only now the log says that a person did this. Its earlier records are no
                    // more for an agent of the same name than this one.
                    let hide_earlier = op.operator == Some(true)
                        || request_done_visibility_policy(&op.method, op.operator)
                            == VisibilityPolicy::OperatorOnly;
                    if hide_earlier {
                        for seq in earlier.into_iter().flatten() {
                            if let Some(vis @ RecordVisibility::PrincipalOnly(_)) =
                                self.seq_visibility.get_mut(&seq)
                            {
                                *vis = RecordVisibility::OperatorOnly;
                            }
                        }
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
                self.check_begin_request(rec)?;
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
                if let Some(existing) = self.operations.get(&rec.op_id)
                    && (existing.principal != rec.principal || existing.method != method)
                {
                    return Err(PlaneError::ChainTampered(format!(
                        "op_commit `{}` principal/method mismatch against op_intent",
                        rec.op_id
                    )));
                }
                self.check_begin_request(rec)?;
                self.slots.apply(rec)?;
                self.begin_request(rec)?;
                let receipt = rec.payload.get("receipt").cloned();
                let receipt = receipt.or_else(|| receipt_of_vote(rec));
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
                let mut hide_intent: Option<u64> = None;
                if is_anchor_capture {
                    let is_op = entry.operator == Some(true) || is_anchor_of_operator(&rec.payload);
                    entry.operator = Some(is_op);
                    if is_op {
                        hide_intent = Some(entry.intent_seq);
                    }
                }
                if let Some(intent_seq) = hide_intent
                    && let Some(vis @ RecordVisibility::PrincipalOnly(_)) =
                        self.seq_visibility.get_mut(&intent_seq)
                {
                    *vis = RecordVisibility::OperatorOnly;
                }
                self.record_session_seq(&rec.principal, rec.seq);
            }
        }
        if let Some(approvals) = &mut self.revoke_approvals {
            approvals.apply_for_revoke_check(rec)?;
        }
        self.contacts.take(contact_change);
        let vis = self.record_visibility(rec);
        if vis != RecordVisibility::Public {
            self.seq_visibility.insert(rec.seq, vis);
        }
        self.applied_seq = rec.seq;
        self.witness_head_hash = rec.record_hash.clone();
        Ok(())
    }

    /// Request link on `rec`: full logs require `digest`, while a scoped copy keeps only
    /// `{op_id, principal, method}` on foreign visible `of_request` links.
    fn request_link_in(&self, rec: &WitnessRecord) -> Option<(String, String, String)> {
        if self.revoke_approvals.is_some() {
            let begun = request_in(rec)?;
            return Some((begun.op_id, begun.principal, begun.method));
        }
        let req = rec.payload.get("of_request")?;
        let text = |key| req.get(key)?.as_str().map(str::to_owned);
        Some((text("op_id")?, text("principal")?, text("method")?))
    }

    fn check_begin_request(&self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        if let Some((op_id, principal, method)) = self.request_link_in(rec)
            && let Some(op) = self.operations.get(&op_id)
            && (op.principal != principal || op.method != method)
        {
            return Err(PlaneError::ChainTampered(format!(
                "request `{op_id}` at seq {} has the name of another operation",
                rec.seq
            )));
        }
        Ok(())
    }

    /// A request whose operations have names of their own is open from the first of
    /// them until its receipt (`fos-3uuir`).
    fn begin_request(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        if let Some((op_id, principal, method)) = self.request_link_in(rec) {
            self.request(&op_id, &principal, method, rec.seq)?;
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

    fn canonical_state_json_inner(&self, full: bool) -> JsonValue {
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
        let slots: Vec<JsonValue> = self
            .slots
            .all()
            .map(|s| {
                JsonValue::obj(vec![
                    ("slot_id", JsonValue::str_val(&s.slot_id)),
                    ("pool", JsonValue::str_val(&s.pool)),
                    ("holder", JsonValue::str_val(&s.holder)),
                    (
                        "session_id",
                        s.session_id
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::str_val),
                    ),
                    ("fence_token", JsonValue::Int(s.fence_token as i64)),
                    ("expires_at_ms", JsonValue::Int(s.expires_at_ms as i64)),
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
        let mut fields = vec![
            ("applied_seq", JsonValue::Int(self.applied_seq as i64)),
            ("sessions", JsonValue::Array(sessions)),
            ("leases", JsonValue::Array(leases)),
            ("mail", JsonValue::Array(mail)),
            ("depot_roots", JsonValue::Array(depot_roots)),
            ("operations", JsonValue::Array(operations)),
        ];
        push_nonempty_table(&mut fields, "slots", slots);
        if full {
            fields.push((
                "witness_head_hash",
                JsonValue::str_val(&self.witness_head_hash),
            ));
            let contact_policies: Vec<JsonValue> = self
                .contacts
                .policies()
                .map(|(principal, policy)| {
                    JsonValue::obj(vec![
                        ("principal", JsonValue::str_val(principal)),
                        ("policy", JsonValue::str_val(policy.as_str())),
                    ])
                })
                .collect();
            let contact_links: Vec<JsonValue> = self
                .contacts
                .links()
                .map(|link| {
                    JsonValue::obj(vec![
                        ("from", JsonValue::str_val(&link.from)),
                        ("to", JsonValue::str_val(&link.to)),
                        ("status", JsonValue::str_val(link.status.as_str())),
                        (
                            "reason_digest",
                            JsonValue::str_val(blake3_hex(link.reason.as_bytes())),
                        ),
                    ])
                })
                .collect();
            push_nonempty_table(&mut fields, "contact_policies", contact_policies);
            push_nonempty_table(&mut fields, "contact_links", contact_links);
        }
        JsonValue::obj(fields)
    }

    fn canonical_state_json(&self) -> JsonValue {
        self.canonical_state_json_inner(true)
    }

    fn hashed_view(state: JsonValue) -> JsonValue {
        let digest = state_digest(&state);
        let mut state = match state {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        };
        state.insert("cut_digest".into(), JsonValue::str_val(digest));
        JsonValue::Object(state)
    }

    pub fn to_query_json(&self) -> JsonValue {
        Self::hashed_view(self.canonical_state_json())
    }

    /// Hashed scoped checkpoint view for `FOS-EXPORT-CLOSURE-SCOPED-V1` exports:
    /// carries the six-field (plus non-empty `slots`) table set and `cut_digest` of a
    /// caller's scoped `atlas.query` (omitting `witness_head_hash`, `contact_policies`,
    /// and `contact_links`), matching `scoped_hashed_for` and `atlasd`'s scoped tables.
    pub(crate) fn to_scoped_checkpoint_json(&self) -> JsonValue {
        Self::hashed_view(self.canonical_state_json_inner(false))
    }

    /// Fill empty `[]` arrays onto a hashed Atlas view for client replies (`atlas.query`,
    /// `workspace.atlas`) without changing `cut_digest`, which stays bound to the hashed
    /// form where empty extension tables are omitted.
    fn with_reply_tables(mut view: JsonValue, include_contacts: bool) -> JsonValue {
        if let JsonValue::Object(ref mut fields) = view {
            fields
                .entry("slots".into())
                .or_insert_with(|| JsonValue::Array(Vec::new()));
            if include_contacts {
                fields
                    .entry("contact_policies".into())
                    .or_insert_with(|| JsonValue::Array(Vec::new()));
                fields
                    .entry("contact_links".into())
                    .or_insert_with(|| JsonValue::Array(Vec::new()));
            }
        }
        view
    }

    /// Whether a Depot root is visible to a scoped (non-operator) caller.
    pub(crate) fn depot_root_visible_to_scoped(root: &DepotRootProjection) -> bool {
        root.owner != ARCHIVE_IMPORTER_PRINCIPAL
    }

    /// Hashed and anchorable Atlas projection for `caller`: omits empty extension tables
    /// (`slots`, and for operators `contact_policies` and `contact_links`) so logs that
    /// never wrote those tables hash and serialize identically to the seven-field legacy
    /// view (`FOS-INV-32`). Operators (`oper.sock` and in-process `Caller::local`) retain
    /// the whole view with `witness_head_hash` and chain-bound `cut_digest`.
    pub(crate) fn scoped_hashed_for(&self, caller: &Caller) -> (JsonValue, VisibleSeqMap) {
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
        let slots: Vec<JsonValue> = self
            .slots
            .all()
            .map(|s| {
                JsonValue::obj(vec![
                    ("slot_id", JsonValue::str_val(&s.slot_id)),
                    ("pool", JsonValue::str_val(&s.pool)),
                    ("holder", JsonValue::str_val(&s.holder)),
                    (
                        "session_id",
                        s.session_id
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::str_val),
                    ),
                    ("fence_token", JsonValue::Int(s.fence_token as i64)),
                    ("expires_at_ms", JsonValue::Int(s.expires_at_ms as i64)),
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
            .filter(|r| Self::depot_root_visible_to_scoped(r))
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
        let mut semantic_fields = vec![
            ("applied_seq", JsonValue::Int(seq_map.visible_count as i64)),
            ("sessions", JsonValue::Array(sessions)),
            ("leases", JsonValue::Array(leases)),
            ("mail", JsonValue::Array(mail)),
            ("depot_roots", JsonValue::Array(depot_roots)),
            ("operations", JsonValue::Array(operations)),
        ];
        push_nonempty_table(&mut semantic_fields, "slots", slots);
        let semantic = JsonValue::obj(semantic_fields);
        let digest = state_digest(&semantic);
        let mut fields = match semantic {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        };
        fields.insert("cut_digest".into(), JsonValue::str_val(digest));
        (JsonValue::Object(fields), seq_map)
    }

    /// Client-reply Atlas projection for `caller`: carries the same `cut_digest` as
    /// [`Self::scoped_hashed_for`] while always including `slots: []` (and for operators
    /// `contact_policies: []` and `contact_links: []`) to satisfy the Nerve reply schemas.
    /// Non-operator replies never include contact tables (`FOS-INV-32`).
    pub(crate) fn scoped_query_for(&self, caller: &Caller) -> (JsonValue, VisibleSeqMap) {
        let (view, seq_map) = self.scoped_hashed_for(caller);
        (Self::with_reply_tables(view, caller.operator), seq_map)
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

    fn persist_view(
        &self,
        jail: &ProfileJail,
        atlas_file: &str,
        view: &JsonValue,
    ) -> Result<(), PlaneError> {
        let final_path = jail.resolve_rel(atlas_file)?;
        if fs::symlink_metadata(&final_path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(PlaneError::InvalidInput(format!(
                "refusing to overwrite symlink atlas target `{atlas_file}`"
            )));
        }
        let mut encoded = view.to_canonical_string();
        encoded.push('\n');
        disk(DiskStep::View).map_err(|e| PlaneError::Io(e.to_string()))?;
        // `durable::replace` distinguishes failures before the rename (`Unchanged` -> `Io`)
        // from a failed directory sync after the rename (`Unsettled` -> `OutcomeUnknown`).
        durable::replace(&final_path, encoded.as_bytes(), Some(0o600)).map_err(PlaneError::from)
    }

    pub fn persist(&self, jail: &ProfileJail, atlas_file: &str) -> Result<(), PlaneError> {
        self.persist_view(jail, atlas_file, &self.to_query_json())
    }

    /// Persist the scoped checkpoint view when restoring a scoped export into a fresh profile.
    pub(crate) fn persist_scoped(
        &self,
        jail: &ProfileJail,
        atlas_file: &str,
    ) -> Result<(), PlaneError> {
        self.persist_view(jail, atlas_file, &self.to_scoped_checkpoint_json())
    }

    /// The last record in the saved view. Nothing if there is none or it cannot be
    /// read, which is no damage: the log has everything.
    pub fn saved_seq(jail: &ProfileJail, atlas_file: &str) -> Option<u64> {
        let text = fs::read_to_string(jail.resolve_rel(atlas_file).ok()?).ok()?;
        parse_json(&text).ok()?.get("applied_seq")?.as_u64()
    }

    /// Whether the regular file at `atlas_file` already holds this exact canonical saved view
    /// (same `applied_seq`, `cut_digest`, and tables, with empty extension tables omitted).
    pub fn matches_saved_view(&self, jail: &ProfileJail, atlas_file: &str) -> bool {
        let Ok(path) = jail.resolve_rel(atlas_file) else {
            return false;
        };
        // A link is not followed, and a pipe would never end.
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
            return false;
        }
        let Ok(text) = fs::read_to_string(path) else {
            return false;
        };
        let Ok(saved) = parse_json(&text) else {
            return false;
        };
        saved == self.to_query_json()
    }
}

/// Include an extension table (`slots`, `contact_policies`, `contact_links`) in a hashed,
/// saved, or exported Atlas view only when it holds at least one row.
fn push_nonempty_table(
    fields: &mut Vec<(&'static str, JsonValue)>,
    name: &'static str,
    rows: Vec<JsonValue>,
) {
    if !rows.is_empty() {
        fields.push((name, JsonValue::Array(rows)));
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
                .get("slots")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(0),
            "ARCHIVE_IMPORTER_PRINCIPAL slot must be filtered out: {scoped:?}"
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

        // Operators retain all importer entries (no importer slot can exist in a valid log).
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
                .get("slots")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(0)
        );
        assert_eq!(
            whole
                .get("depot_roots")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(1)
        );

        // Any slot grant to a `system/` principal (including `system/archive-importer`) is
        // tampered and refused by `HostedAtlas::apply`.
        for who in [ARCHIVE_IMPORTER_PRINCIPAL, "system/probe"] {
            let receipt = JsonValue::obj(vec![
                ("slot_id", JsonValue::str_val("slot-1")),
                ("pool", JsonValue::str_val("build")),
                ("holder", JsonValue::str_val(who)),
                ("fence_token", JsonValue::Int(1)),
                ("expires_at_ms", JsonValue::Int(900_000)),
                ("capacity", JsonValue::Int(1)),
                ("in_use", JsonValue::Int(1)),
                ("advisory_only", JsonValue::Bool(true)),
                ("budget_charged", JsonValue::Bool(false)),
            ]);
            let bad = mk_rec(
                seq + 1,
                &prev,
                "op-sys-slot",
                who,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    (
                        "method",
                        JsonValue::str_val(crate::slots::SLOT_ACQUIRE_METHOD),
                    ),
                    ("pool", JsonValue::str_val("build")),
                    ("slot_id", JsonValue::str_val("slot-1")),
                    ("fence_token", JsonValue::Int(1)),
                    ("session_id", JsonValue::Null),
                    ("expires_at_ms", JsonValue::Int(900_000)),
                    ("capacity", JsonValue::Int(1)),
                    ("receipt", receipt),
                ]),
            );
            assert!(
                matches!(atlas.clone().apply(&bad), Err(PlaneError::ChainTampered(_))),
                "slot grant to `{who}` must be refused as ChainTampered"
            );
        }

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

    /// The `request.done` of an older log does not say whether a person asked. What the
    /// operation's earlier records said decides then, as it does in the store's scoped copy.
    #[test]
    fn a_request_done_without_operator_follows_what_its_operation_said_before() {
        let mut atlas = HostedAtlas::empty();
        let mut prev = GENESIS_HASH.to_owned();
        let mut push = |op_id: &str, kind: WitnessKind, payload: Vec<(&str, JsonValue)>| {
            let seq = atlas.applied_seq + 1;
            let rec = mk_rec(seq, &prev, op_id, "shared", kind, JsonValue::obj(payload));
            prev = rec.record_hash.clone();
            atlas.apply(&rec).unwrap();
        };
        let method = |name: &str| ("method", JsonValue::str_val(name));
        let done = || ("event", JsonValue::str_val("request.done"));
        let receipt = || ("receipt", JsonValue::obj(vec![]));
        let capture = "anchor.capture";

        // An agent's own anchor, then the anchor of a person with the same name.
        push(
            "op-agent",
            WitnessKind::OpCommit,
            vec![
                method(capture),
                ("scoped_principal", JsonValue::str_val("shared")),
            ],
        );
        push(
            "op-agent",
            WitnessKind::SessionEvent,
            vec![done(), method(capture), receipt()],
        );
        push("op-person", WitnessKind::OpCommit, vec![method(capture)]);
        push(
            "op-person",
            WitnessKind::SessionEvent,
            vec![done(), method(capture), receipt()],
        );
        // A person's grant, whose second `request.done` no longer says that it was a person.
        push(
            "op-grant",
            WitnessKind::OpCommit,
            vec![method("exposure.grant")],
        );
        push(
            "op-grant",
            WitnessKind::SessionEvent,
            vec![
                done(),
                method("exposure.grant"),
                ("operator", JsonValue::Bool(true)),
                receipt(),
            ],
        );
        push(
            "op-grant",
            WitnessKind::SessionEvent,
            vec![done(), method("exposure.grant"), receipt()],
        );

        let caller = |principal: &str, operator: bool| Caller {
            principal: principal.into(),
            operator,
            ..Caller::default()
        };
        let seen = |by: &Caller| -> Vec<u64> {
            let all = 1..=atlas.applied_seq;
            all.filter(|&seq| atlas.is_seq_visible(by, seq)).collect()
        };
        let agent = caller("shared", false);
        assert_eq!(seen(&agent), [1, 2]);
        assert_eq!(seen(&caller("stranger", false)), Vec::<u64>::new());
        assert_eq!(seen(&caller("shared", true)), [1, 2, 3, 4, 5, 6, 7]);

        // The operations follow the same rule as their records.
        let operations: Vec<&str> = atlas
            .operations
            .values()
            .filter(|op| atlas.can_read_operation(&agent, op))
            .map(|op| op.op_id.as_str())
            .collect();
        assert_eq!(operations, ["op-agent"]);
    }

    /// A request whose parts have names of their own is known from the first part on. The copy
    /// for another agent holds that link without its digest and must know the request too.
    #[test]
    fn a_shortened_copy_keeps_an_open_request_whose_digest_was_taken_away() {
        let method = "workspace.fork";
        let part = JsonValue::obj(vec![
            ("method", JsonValue::str_val(method)),
            (
                "of_request",
                JsonValue::obj(vec![
                    ("op_id", JsonValue::str_val("op-request")),
                    ("principal", JsonValue::str_val("ann")),
                    ("method", JsonValue::str_val(method)),
                    ("digest", JsonValue::str_val("blake3:aa")),
                ]),
            ),
        ]);
        let record = |payload: JsonValue| {
            let kind = WitnessKind::OpIntent;
            [mk_rec(1, GENESIS_HASH, "op-part", "ann", kind, payload)]
        };
        let whole = HostedAtlas::rebuild_from_records(&record(part.clone())).unwrap();
        let request = &whole.operations["op-request"];
        assert_eq!(request.state, OpLifecycle::IntentOnly);
        let bob = Caller {
            principal: "bob".into(),
            ..Caller::default()
        };
        assert!(whole.can_read_operation(&bob, request));

        let short = scoped_record_payload(WitnessKind::OpIntent, "ann", &part, "bob");
        let link = short.get("of_request").expect("the link stays");
        assert!(link.get("op_id").is_some() && link.get("digest").is_none());
        let copy = HostedAtlas::rebuild_from_scoped_records(&record(short.clone())).unwrap();
        assert_eq!(copy.operations, whole.operations);

        // The whole log always holds the digest, so there such a link names no request.
        let whole = HostedAtlas::rebuild_from_records(&record(short)).unwrap();
        assert!(!whole.operations.contains_key("op-request"));
    }

    #[test]
    fn legacy_seven_field_view_matches_hand_built_bytes_anchors_exports_doctor_and_extension_deltas()
     {
        use crate::anchors::{
            AsOfOutcome, EvidenceAnchor, capture_anchor, restore_into_fresh_profile, verify_anchor,
            verify_export_closure,
        };
        use crate::bus::HostedState;
        use crate::doctor::{CheckStatus, diagnose_profile_readonly};
        use crate::witness::short_test_dir;

        let flip_hex_tail = |digest: &str| -> String {
            let mut chars: Vec<char> = digest.chars().collect();
            let last = chars.last_mut().expect("non-empty digest");
            *last = if *last == '0' { '1' } else { '0' };
            chars.into_iter().collect()
        };

        let dep_digest = "blake3:1111111111111111111111111111111111111111111111111111111111111111";
        let body_digest = "blake3:2222222222222222222222222222222222222222222222222222222222222222";
        let content_digest = mail_delivery_content_digest(None, "hello", body_digest);

        let root = short_test_dir("atlas-legacy7");
        drop(fs::remove_dir_all(&root));
        fs::create_dir_all(&root).unwrap();
        let jail = ProfileJail::open(&root).unwrap();
        let mut witness = HostedWitness::open(&jail, "witness.log").unwrap();

        // Write ONLY the record kinds that pre-slot/pre-contact profiles contain.
        witness
            .append(
                "op-reg-alice",
                "alice",
                WitnessKind::SessionRegister,
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val("sess_alice")),
                    ("alias", JsonValue::str_val("alice")),
                    ("zone_id", JsonValue::str_val("z1")),
                    ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                ]),
            )
            .unwrap();
        witness
            .append(
                "op-dep-1",
                "alice",
                WitnessKind::DepotPublish,
                JsonValue::obj(vec![
                    ("domain", JsonValue::str_val("oci")),
                    ("root_name", JsonValue::str_val("app")),
                    ("digest", JsonValue::str_val(dep_digest)),
                    ("generation", JsonValue::Int(1)),
                ]),
            )
            .unwrap();
        witness
            .append(
                "op-lease-1",
                "alice",
                WitnessKind::LeaseAcquire,
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val("src/lib.rs")),
                    ("lease_id", JsonValue::str_val("lease-1")),
                    ("fence_token", JsonValue::Int(1)),
                    ("reason", JsonValue::str_val("work")),
                    ("expires_at_ms", JsonValue::Int(900_000)),
                ]),
            )
            .unwrap();
        witness
            .append(
                "op-mail-1",
                "alice",
                WitnessKind::OpIntent,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.send")),
                    ("idempotency_key", JsonValue::str_val("k-m1")),
                    ("recipient", JsonValue::str_val("bob")),
                    ("sender_session", JsonValue::str_val("sess_alice")),
                    ("mail_content_digest", JsonValue::str_val(&content_digest)),
                ]),
            )
            .unwrap();
        witness
            .append(
                "op-mail-1",
                "alice",
                WitnessKind::MailIntent,
                JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val("msg_1")),
                    ("idempotency_key", JsonValue::str_val("k-m1")),
                    ("recipient", JsonValue::str_val("bob")),
                ]),
            )
            .unwrap();
        witness
            .append(
                "op-mail-1",
                "alice",
                WitnessKind::MailDeliver,
                JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val("msg_1")),
                    ("idempotency_key", JsonValue::str_val("k-m1")),
                    ("recipient", JsonValue::str_val("bob")),
                    ("subject", JsonValue::str_val("hello")),
                    ("body_digest", JsonValue::str_val(body_digest)),
                ]),
            )
            .unwrap();
        witness
            .append(
                "op-mail-1",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.send")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("message_id", JsonValue::str_val("msg_1")),
                            ("sender", JsonValue::str_val("alice")),
                            ("recipient", JsonValue::str_val("bob")),
                            ("idempotency_key", JsonValue::str_val("k-m1")),
                            ("body_digest", JsonValue::str_val(body_digest)),
                            ("delivered_count", JsonValue::Int(1)),
                            ("replayed", JsonValue::Bool(false)),
                        ]),
                    ),
                ]),
            )
            .unwrap();
        witness
            .append(
                "op-mail-1",
                "alice",
                WitnessKind::MailAck,
                JsonValue::obj(vec![("message_id", JsonValue::str_val("msg_1"))]),
            )
            .unwrap();

        let base_records = witness.records().to_vec();
        let head_hash = witness.head_hash().to_owned();
        let atlas = HostedAtlas::rebuild_from_records(&base_records).unwrap();

        // 1. Hand-build the exact canonical JSON of the seven legacy full-view fields and
        //    six legacy scoped-view fields directly from the records, without calling any
        //    Atlas serialization helper.
        let depot_json = format!(
            r#"{{"digest":"{dep_digest}","domain":"oci","generation":1,"owner":"alice","root_name":"app"}}"#
        );
        let lease_json = r#"{"conflicts":0,"expires_at_ms":900000,"fence_token":1,"holder":"alice","lease_id":"lease-1","path":"src/lib.rs"}"#;
        let mail_json = format!(
            r#"{{"acked":true,"body_digest":"{body_digest}","delivered_count":1,"idempotency_key":"k-m1","message_id":"msg_1","recipient":"bob","sender":"alice","subject":"hello"}}"#
        );
        let op_mail_json = r#"{"commit_seq":7,"execution_count":1,"intent_seq":4,"method":"mail.send","op_id":"op-mail-1","principal":"alice","state":"Committed"}"#;
        let sess_json = r#"{"alias":"alice","event_seqs":[1,3,4,5,6,7,8],"posture":"COOPERATIVE_GATE","principal":"alice","session_id":"sess_alice","zone_id":"z1"}"#;

        let hand_full_state = format!(
            r#"{{"applied_seq":8,"depot_roots":[{depot_json}],"leases":[{lease_json}],"mail":[{mail_json}],"operations":[{op_mail_json}],"sessions":[{sess_json}],"witness_head_hash":"{head_hash}"}}"#
        );
        let hand_full_cut_digest = blake3_hex(hand_full_state.as_bytes());
        let hand_full_view = format!(
            r#"{{"applied_seq":8,"cut_digest":"{hand_full_cut_digest}","depot_roots":[{depot_json}],"leases":[{lease_json}],"mail":[{mail_json}],"operations":[{op_mail_json}],"sessions":[{sess_json}],"witness_head_hash":"{head_hash}"}}"#
        );

        let hand_scoped_state = format!(
            r#"{{"applied_seq":8,"depot_roots":[{depot_json}],"leases":[{lease_json}],"mail":[{mail_json}],"operations":[{op_mail_json}],"sessions":[{sess_json}]}}"#
        );
        let hand_scoped_cut_digest = blake3_hex(hand_scoped_state.as_bytes());
        let hand_scoped_view = format!(
            r#"{{"applied_seq":8,"cut_digest":"{hand_scoped_cut_digest}","depot_roots":[{depot_json}],"leases":[{lease_json}],"mail":[{mail_json}],"operations":[{op_mail_json}],"sessions":[{sess_json}]}}"#
        );

        assert_eq!(atlas.cut_digest(), hand_full_cut_digest);
        assert_eq!(atlas.to_query_json().to_canonical_string(), hand_full_view);

        let alice = Caller {
            principal: "alice".into(),
            session: Some("sess_alice".into()),
            operator: false,
            ..Caller::default()
        };
        assert_eq!(
            atlas.scoped_hashed_for(&alice).0.to_canonical_string(),
            hand_scoped_view
        );

        // Client replies still carry empty `[]` arrays while reporting the hashed `cut_digest`.
        let op_reply = atlas.query_for(&Caller::local("op"));
        assert_eq!(
            op_reply.get("cut_digest").and_then(JsonValue::as_str),
            Some(hand_full_cut_digest.as_str())
        );
        assert_eq!(op_reply.get("slots"), Some(&JsonValue::Array(Vec::new())));
        assert_eq!(
            op_reply.get("contact_policies"),
            Some(&JsonValue::Array(Vec::new()))
        );
        assert_eq!(
            op_reply.get("contact_links"),
            Some(&JsonValue::Array(Vec::new()))
        );

        let alice_reply = atlas.query_for(&alice);
        assert_eq!(
            alice_reply.get("cut_digest").and_then(JsonValue::as_str),
            Some(hand_scoped_cut_digest.as_str())
        );
        assert_eq!(
            alice_reply.get("slots"),
            Some(&JsonValue::Array(Vec::new()))
        );
        assert!(alice_reply.get("contact_policies").is_none());
        assert!(alice_reply.get("contact_links").is_none());

        // 2. Hand-built legacy saved `atlas.view` and `atlas/projection.json` pass doctor
        //    and `matches_saved_view`; flipping one character in either is refused.
        fs::write(root.join("atlas.view"), format!("{hand_full_view}\n")).unwrap();
        let proj_dir = root.join("atlas");
        fs::create_dir_all(&proj_dir).unwrap();
        let hand_proj = format!(
            r#"{{"applied_seq":8,"cut_digest":"{hand_full_cut_digest}","record_count":8,"witness_head":"{head_hash}"}}"#
        );
        fs::write(proj_dir.join("projection.json"), &hand_proj).unwrap();

        assert!(atlas.matches_saved_view(&jail, "atlas.view"));
        let doc_ok = diagnose_profile_readonly(&root, false).unwrap();
        assert!(
            doc_ok.findings.iter().any(|f| {
                f.check_id == "atlas_witness_agreement" && f.status == CheckStatus::Passed
            }),
            "legacy seven-field atlas.view and projection.json must pass doctor: {doc_ok:?}"
        );

        let bad_cut = flip_hex_tail(&hand_full_cut_digest);
        let bad_view = hand_full_view.replacen(&hand_full_cut_digest, &bad_cut, 1);
        assert_ne!(bad_view, hand_full_view);
        fs::write(root.join("atlas.view"), format!("{bad_view}\n")).unwrap();
        assert!(!atlas.matches_saved_view(&jail, "atlas.view"));
        let doc_bad_view = diagnose_profile_readonly(&root, false).unwrap();
        assert!(
            doc_bad_view.findings.iter().any(|f| {
                f.check_id == "atlas_witness_agreement" && f.status == CheckStatus::Failed
            }),
            "one flipped char in atlas.view must fail doctor"
        );

        // Row-tampered `atlas.view` or extra empty `"slots":[]` keeping the original
        // `cut_digest`, plus symlink, FIFO, and directory paths, must all fail
        // `matches_saved_view`.
        let mut tampered_rows_doc = parse_json(&hand_full_view).unwrap();
        if let JsonValue::Object(ref mut m) = tampered_rows_doc {
            m.insert("leases".into(), JsonValue::Array(Vec::new()));
        }
        assert_eq!(
            tampered_rows_doc
                .get("cut_digest")
                .and_then(JsonValue::as_str),
            Some(hand_full_cut_digest.as_str())
        );
        fs::write(
            root.join("atlas.view"),
            format!("{}\n", tampered_rows_doc.to_canonical_string()),
        )
        .unwrap();
        assert!(
            !atlas.matches_saved_view(&jail, "atlas.view"),
            "row-tampered atlas.view keeping cut_digest must not match"
        );

        let mut extra_empty_doc = parse_json(&hand_full_view).unwrap();
        if let JsonValue::Object(ref mut m) = extra_empty_doc {
            m.insert("slots".into(), JsonValue::Array(Vec::new()));
        }
        fs::write(
            root.join("atlas.view"),
            format!("{}\n", extra_empty_doc.to_canonical_string()),
        )
        .unwrap();
        assert!(
            !atlas.matches_saved_view(&jail, "atlas.view"),
            "atlas.view carrying empty slots array must not match"
        );

        let view_path = root.join("atlas.view");
        let real_view = root.join("real.view");
        fs::write(&real_view, format!("{hand_full_view}\n")).unwrap();
        fs::remove_file(&view_path).unwrap();
        std::os::unix::fs::symlink(&real_view, &view_path).unwrap();
        assert!(
            !atlas.matches_saved_view(&jail, "atlas.view"),
            "symlink atlas.view must not match"
        );
        fs::remove_file(&view_path).unwrap();
        fs::remove_file(&real_view).unwrap();

        let mkfifo = std::process::Command::new("mkfifo")
            .arg(&view_path)
            .status()
            .unwrap();
        assert!(mkfifo.success(), "mkfifo failed");
        assert!(
            !atlas.matches_saved_view(&jail, "atlas.view"),
            "FIFO atlas.view must be rejected without blocking"
        );
        fs::remove_file(&view_path).unwrap();

        fs::create_dir(&view_path).unwrap();
        assert!(
            !atlas.matches_saved_view(&jail, "atlas.view"),
            "directory atlas.view must not match"
        );
        fs::remove_dir(&view_path).unwrap();

        fs::write(&view_path, format!("{hand_full_view}\n")).unwrap();

        let bad_proj = hand_proj.replacen(&hand_full_cut_digest, &bad_cut, 1);
        fs::write(proj_dir.join("projection.json"), &bad_proj).unwrap();
        let doc_bad_proj = diagnose_profile_readonly(&root, false).unwrap();
        assert!(
            doc_bad_proj.findings.iter().any(|f| {
                f.check_id == "atlas_witness_agreement" && f.status == CheckStatus::Failed
            }),
            "one flipped char in atlas/projection.json must fail doctor"
        );
        fs::write(proj_dir.join("projection.json"), &hand_proj).unwrap();

        // 3. Hand-built legacy operator anchor verifies; one flipped character is refused.
        let hand_op_result_hash =
            blake3_hex(format!("FOS-ASOF-V1\0atlas_state\0{hand_full_view}").as_bytes());
        let hand_op_anchor_digest = blake3_hex(
            format!("FOS-ANCHOR-V1\08\0{head_hash}\0atlas_state\0{hand_op_result_hash}").as_bytes(),
        );
        let hand_op_anchor = EvidenceAnchor {
            cut_seq: 8,
            cut_hash: head_hash.clone(),
            table: "atlas_state".into(),
            result_hash: hand_op_result_hash.clone(),
            anchor_digest: hand_op_anchor_digest.clone(),
        };
        assert!(matches!(
            verify_anchor(&witness, 1, &hand_op_anchor),
            Ok(AsOfOutcome::Verified { .. })
        ));
        let mut bad_op_anchor = hand_op_anchor.clone();
        bad_op_anchor.result_hash = flip_hex_tail(&hand_op_result_hash);
        bad_op_anchor.anchor_digest = blake3_hex(
            format!(
                "FOS-ANCHOR-V1\08\0{head_hash}\0atlas_state\0{}",
                bad_op_anchor.result_hash
            )
            .as_bytes(),
        );
        assert!(matches!(
            verify_anchor(&witness, 1, &bad_op_anchor),
            Err(PlaneError::ChainTampered(_))
        ));
        let mut bad_op_digest = hand_op_anchor.clone();
        bad_op_digest.anchor_digest = flip_hex_tail(&hand_op_anchor_digest);
        assert!(matches!(
            verify_anchor(&witness, 1, &bad_op_digest),
            Err(PlaneError::ChainTampered(_))
        ));

        // 4. Hand-built legacy seven-field full export (`FOS-EXPORT-CLOSURE-V1`) and
        //    six-field scoped export (`FOS-EXPORT-CLOSURE-SCOPED-V1`) verify and restore;
        //    flipping one character, forging `"slots":[]` or tampered rows, or adding
        //    `witness_head_hash` to a scoped export are all refused.
        let witness_seg_json =
            JsonValue::Array(base_records.iter().map(WitnessRecord::to_json).collect());
        let allowance_json = JsonValue::obj(vec![
            ("granted_units", JsonValue::Int(0)),
            ("pending_units", JsonValue::Int(0)),
            ("remaining_units", JsonValue::Int(0)),
            ("settled_ops", JsonValue::Array(Vec::new())),
            ("spent_units", JsonValue::Int(0)),
        ]);
        let ws_digest = blake3_hex(witness_seg_json.to_canonical_string().as_bytes());
        let al_digest = blake3_hex(allowance_json.to_canonical_string().as_bytes());
        let hand_full_doc = parse_json(&hand_full_view).unwrap();
        let hand_scoped_doc = parse_json(&hand_scoped_view).unwrap();
        let build_bundle =
            |scoped: bool, domain: &str, atlas_doc: JsonValue| -> (String, String, String) {
                let ac_digest = blake3_hex(atlas_doc.to_canonical_string().as_bytes());
                let comp_digests = JsonValue::obj(vec![
                    ("allowance_ledger", JsonValue::str_val(&al_digest)),
                    ("atlas_checkpoint", JsonValue::str_val(&ac_digest)),
                    ("witness_segment", JsonValue::str_val(&ws_digest)),
                ]);
                let closure_digest = blake3_hex(
                    format!(
                        "{domain}\08\0{head_hash}\00\0{}",
                        comp_digests.to_canonical_string()
                    )
                    .as_bytes(),
                );
                let mut fields = vec![
                    ("schema", JsonValue::Int(1)),
                    ("prefix_seq", JsonValue::Int(8)),
                    ("head_hash", JsonValue::str_val(&head_hash)),
                    ("granted_units", JsonValue::Int(0)),
                    ("component_digests", comp_digests),
                    ("closure_digest", JsonValue::str_val(&closure_digest)),
                    (
                        "components",
                        JsonValue::obj(vec![
                            ("allowance_ledger", allowance_json.clone()),
                            ("atlas_checkpoint", atlas_doc),
                            ("witness_segment", witness_seg_json.clone()),
                        ]),
                    ),
                ];
                if scoped {
                    fields.push(("scoped", JsonValue::Bool(true)));
                }
                (
                    JsonValue::obj(fields).to_canonical_string(),
                    ac_digest,
                    closure_digest,
                )
            };
        for (scoped, domain, hand_atlas_doc) in [
            (false, "FOS-EXPORT-CLOSURE-V1", &hand_full_doc),
            (true, "FOS-EXPORT-CLOSURE-SCOPED-V1", &hand_scoped_doc),
        ] {
            let (raw_bundle, ac_digest, closure_digest) =
                build_bundle(scoped, domain, hand_atlas_doc.clone());
            let verified = verify_export_closure(raw_bundle.as_bytes())
                .unwrap_or_else(|e| panic!("scoped={scoped} export failed: {e}"));
            assert_eq!(verified.scoped, scoped);
            assert_eq!(verified.atlas_digest, ac_digest);

            let restore_dir = short_test_dir(if scoped {
                "atlas-scoped6-res"
            } else {
                "atlas-legacy7-res-op"
            });
            drop(fs::remove_dir_all(&restore_dir));
            let restored = restore_into_fresh_profile(raw_bundle.as_bytes(), &restore_dir).unwrap();
            assert_eq!(restored.atlas_digest, ac_digest);
            assert_eq!(restored.witness.head_seq(), 8);
            drop(fs::remove_dir_all(&restore_dir));

            let bad_bundle =
                raw_bundle.replacen(&closure_digest, &flip_hex_tail(&closure_digest), 1);
            assert_ne!(bad_bundle, raw_bundle);
            assert!(matches!(
                verify_export_closure(bad_bundle.as_bytes()),
                Err(PlaneError::ChainTampered(_))
            ));

            // Self-consistent forged exports whose `atlas_checkpoint` injects `"slots":[]`
            // or tampers rows (with recomputed `component_digests` and `closure_digest`)
            // must be refused at independent replay verification.
            let mut forged_empty_slots = hand_atlas_doc.clone();
            if let JsonValue::Object(ref mut m) = forged_empty_slots {
                m.insert("slots".into(), JsonValue::Array(Vec::new()));
            }
            let (forged_slots_bundle, _, _) = build_bundle(scoped, domain, forged_empty_slots);
            assert!(
                matches!(
                    verify_export_closure(forged_slots_bundle.as_bytes()),
                    Err(PlaneError::ChainTampered(ref msg))
                        if msg.contains("AtlasCheckpointReplayMismatch")
                ),
                "scoped={scoped} export with forged empty slots array must fail replay check"
            );

            let mut forged_rows = hand_atlas_doc.clone();
            if let JsonValue::Object(ref mut m) = forged_rows {
                m.insert("leases".into(), JsonValue::Array(Vec::new()));
            }
            let (forged_rows_bundle, _, _) = build_bundle(scoped, domain, forged_rows);
            assert!(
                matches!(
                    verify_export_closure(forged_rows_bundle.as_bytes()),
                    Err(PlaneError::ChainTampered(ref msg))
                        if msg.contains("AtlasCheckpointReplayMismatch")
                ),
                "scoped={scoped} export with tampered atlas_checkpoint rows must fail replay check"
            );
        }

        // A scoped export bundle carrying `witness_head_hash` (even on a zero-contact log
        // with recomputed digests) must be refused at replay verification.
        let (forged_scoped_with_head, _, _) =
            build_bundle(true, "FOS-EXPORT-CLOSURE-SCOPED-V1", hand_full_doc);
        assert!(
            matches!(
                verify_export_closure(forged_scoped_with_head.as_bytes()),
                Err(PlaneError::ChainTampered(ref msg))
                    if msg.contains("AtlasCheckpointReplayMismatch")
            ),
            "scoped export carrying witness_head_hash without contacts must fail replay check"
        );

        // 5. Adding one slot, one contact policy, or one contact link changes `cut_digest`
        //    compared to omitting it, and two different links produce different digests.
        let slot_acq_payload = JsonValue::obj(vec![
            ("method", JsonValue::str_val(SLOT_ACQUIRE_METHOD)),
            ("pool", JsonValue::str_val("build")),
            ("slot_id", JsonValue::str_val("slot-1")),
            ("fence_token", JsonValue::Int(1)),
            ("session_id", JsonValue::str_val("sess_alice")),
            ("expires_at_ms", JsonValue::Int(950_000)),
            ("capacity", JsonValue::Int(2)),
            (
                "receipt",
                JsonValue::obj(vec![
                    ("slot_id", JsonValue::str_val("slot-1")),
                    ("pool", JsonValue::str_val("build")),
                    ("holder", JsonValue::str_val("alice")),
                    ("fence_token", JsonValue::Int(1)),
                    ("expires_at_ms", JsonValue::Int(950_000)),
                    ("capacity", JsonValue::Int(2)),
                    ("in_use", JsonValue::Int(1)),
                    ("advisory_only", JsonValue::Bool(true)),
                    ("budget_charged", JsonValue::Bool(false)),
                ]),
            ),
        ]);
        let rec_slot = mk_rec(
            9,
            &head_hash,
            "op-slot-acq",
            "alice",
            WitnessKind::OpCommit,
            slot_acq_payload.clone(),
        );
        let mut with_slot = atlas.clone();
        with_slot.apply(&rec_slot).unwrap();
        assert!(with_slot.to_query_json().get("slots").is_some());
        assert!(with_slot.to_query_json().get("contact_policies").is_none());
        assert!(with_slot.to_query_json().get("contact_links").is_none());
        let mut slot_state_without_slots = with_slot.canonical_state_json();
        if let JsonValue::Object(ref mut m) = slot_state_without_slots {
            m.remove("slots");
        }
        assert_ne!(
            with_slot.cut_digest(),
            state_digest(&slot_state_without_slots),
            "non-empty slots must change cut_digest"
        );

        let rec_pol = mk_rec(
            9,
            &head_hash,
            "op-pol-bob",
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
                        ("previous_policy", JsonValue::str_val("open")),
                        ("changed", JsonValue::Bool(true)),
                    ]),
                ),
            ]),
        );
        let mut with_pol = atlas.clone();
        with_pol.apply(&rec_pol).unwrap();
        assert!(with_pol.to_query_json().get("contact_policies").is_some());
        assert!(with_pol.to_query_json().get("slots").is_none());
        assert!(with_pol.to_query_json().get("contact_links").is_none());
        let mut pol_state_without_pol = with_pol.canonical_state_json();
        if let JsonValue::Object(ref mut m) = pol_state_without_pol {
            m.remove("contact_policies");
        }
        assert_ne!(
            with_pol.cut_digest(),
            state_digest(&pol_state_without_pol),
            "non-empty contact_policies must change cut_digest"
        );

        let mk_link_rec = |to: &str, reason: &str| {
            mk_rec(
                9,
                &head_hash,
                "op-link-1",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.contact.request")),
                    ("from", JsonValue::str_val("alice")),
                    ("to", JsonValue::str_val(to)),
                    ("status", JsonValue::str_val("pending")),
                    ("reason", JsonValue::str_val(reason)),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("from", JsonValue::str_val("alice")),
                            ("to", JsonValue::str_val(to)),
                            ("status", JsonValue::str_val("pending")),
                            ("reason", JsonValue::str_val(reason)),
                            ("changed", JsonValue::Bool(true)),
                        ]),
                    ),
                ]),
            )
        };
        let mut with_link_a = atlas.clone();
        with_link_a.apply(&mk_link_rec("bob", "alpha")).unwrap();
        assert!(with_link_a.to_query_json().get("contact_links").is_some());
        assert!(with_link_a.to_query_json().get("slots").is_none());
        assert!(
            with_link_a
                .to_query_json()
                .get("contact_policies")
                .is_none()
        );
        let mut link_state_without_links = with_link_a.canonical_state_json();
        if let JsonValue::Object(ref mut m) = link_state_without_links {
            m.remove("contact_links");
        }
        assert_ne!(
            with_link_a.cut_digest(),
            state_digest(&link_state_without_links),
            "non-empty contact_links must change cut_digest"
        );

        let mut with_link_b = atlas.clone();
        with_link_b.apply(&mk_link_rec("bob", "beta")).unwrap();
        let mut with_link_c = atlas.clone();
        with_link_c.apply(&mk_link_rec("carol", "alpha")).unwrap();
        assert_ne!(
            with_link_a.cut_digest(),
            with_link_b.cut_digest(),
            "two links with different reasons must yield different digests"
        );
        assert_ne!(
            with_link_a.cut_digest(),
            with_link_c.cut_digest(),
            "two links to different peers must yield different digests"
        );

        // 6. After the last slot ends, `slots` is empty again and omitted from the hashed
        //    and saved view (returning to the exact seven-field layout, though with a new
        //    digest reflecting the advanced seq, head hash, and operations), while client
        //    replies still report `slots: []`.
        let slot_rel_payload = JsonValue::obj(vec![
            ("method", JsonValue::str_val(SLOT_RELEASE_METHOD)),
            ("pool", JsonValue::str_val("build")),
            ("slot_id", JsonValue::str_val("slot-1")),
            ("fence_token", JsonValue::Int(1)),
            ("session_id", JsonValue::str_val("sess_alice")),
            (
                "receipt",
                JsonValue::obj(vec![
                    ("slot_id", JsonValue::str_val("slot-1")),
                    ("pool", JsonValue::str_val("build")),
                    ("holder", JsonValue::str_val("alice")),
                    ("fence_token", JsonValue::Int(1)),
                    ("released", JsonValue::Bool(true)),
                    ("in_use", JsonValue::Int(0)),
                    ("advisory_only", JsonValue::Bool(true)),
                    ("budget_charged", JsonValue::Bool(false)),
                ]),
            ),
        ]);
        let rec_slot_rel = mk_rec(
            10,
            &rec_slot.record_hash,
            "op-slot-rel",
            "alice",
            WitnessKind::OpCommit,
            slot_rel_payload.clone(),
        );
        let mut after_last_slot = with_slot.clone();
        after_last_slot.apply(&rec_slot_rel).unwrap();

        let op_slot_acq_json = r#"{"commit_seq":9,"execution_count":1,"intent_seq":9,"method":"slot.acquire","op_id":"op-slot-acq","principal":"alice","state":"Committed"}"#;
        let op_slot_rel_json = r#"{"commit_seq":10,"execution_count":1,"intent_seq":10,"method":"slot.release","op_id":"op-slot-rel","principal":"alice","state":"Committed"}"#;
        let sess_10_json = r#"{"alias":"alice","event_seqs":[1,3,4,5,6,7,8,9,10],"posture":"COOPERATIVE_GATE","principal":"alice","session_id":"sess_alice","zone_id":"z1"}"#;
        let hand_ended_state = format!(
            r#"{{"applied_seq":10,"depot_roots":[{depot_json}],"leases":[{lease_json}],"mail":[{mail_json}],"operations":[{op_mail_json},{op_slot_acq_json},{op_slot_rel_json}],"sessions":[{sess_10_json}],"witness_head_hash":"{}"}}"#,
            rec_slot_rel.record_hash
        );
        let hand_ended_digest = blake3_hex(hand_ended_state.as_bytes());
        assert_eq!(after_last_slot.cut_digest(), hand_ended_digest);
        assert_ne!(hand_ended_digest, hand_full_cut_digest);
        assert_ne!(hand_ended_digest, with_slot.cut_digest());
        assert!(after_last_slot.to_query_json().get("slots").is_none());
        assert!(
            after_last_slot
                .scoped_hashed_for(&alice)
                .0
                .get("slots")
                .is_none()
        );
        assert_eq!(
            after_last_slot.query_for(&Caller::local("op")).get("slots"),
            Some(&JsonValue::Array(Vec::new()))
        );
        assert_eq!(
            after_last_slot.query_for(&alice).get("slots"),
            Some(&JsonValue::Array(Vec::new()))
        );

        // 7. Hand-built legacy agent anchor (over the six old scoped fields) verifies
        //    through `HostedState::dispatch_method_for_test` (`anchor.verify`), refuses one
        //    flipped character, AND both operator and agent anchors captured before and
        //    during the slot still verify after the last slot ends.
        let hand_agent_cut_hash =
            blake3_hex(format!("FOS-CUT-SCOPED-V1\08\0{hand_scoped_cut_digest}").as_bytes());
        let hand_agent_result_hash =
            blake3_hex(format!("FOS-ASOF-SCOPED-V1\0atlas\0{hand_scoped_view}").as_bytes());
        let hand_agent_anchor_digest = blake3_hex(
            format!("FOS-ANCHOR-V1\08\0{hand_agent_cut_hash}\0atlas\0{hand_agent_result_hash}")
                .as_bytes(),
        );
        witness
            .append(
                "op-anc-legacy-agent",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("anchor.capture")),
                    ("anchor_id", JsonValue::str_val("legacy-agent-anc")),
                    ("cut_seq", JsonValue::Int(8)),
                    ("table", JsonValue::str_val("atlas")),
                    ("cut_hash", JsonValue::str_val(&hand_agent_cut_hash)),
                    ("result_hash", JsonValue::str_val(&hand_agent_result_hash)),
                    (
                        "anchor_digest",
                        JsonValue::str_val(&hand_agent_anchor_digest),
                    ),
                    ("scoped_principal", JsonValue::str_val("alice")),
                    ("scoped_session", JsonValue::str_val("sess_alice")),
                ]),
            )
            .unwrap();
        let bad_agent_result_hash = flip_hex_tail(&hand_agent_result_hash);
        let bad_agent_anchor_digest = blake3_hex(
            format!("FOS-ANCHOR-V1\08\0{hand_agent_cut_hash}\0atlas\0{bad_agent_result_hash}")
                .as_bytes(),
        );
        witness
            .append(
                "op-anc-legacy-agent-bad",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("anchor.capture")),
                    ("anchor_id", JsonValue::str_val("legacy-agent-anc-bad")),
                    ("cut_seq", JsonValue::Int(8)),
                    ("table", JsonValue::str_val("atlas")),
                    ("cut_hash", JsonValue::str_val(&hand_agent_cut_hash)),
                    ("result_hash", JsonValue::str_val(&bad_agent_result_hash)),
                    (
                        "anchor_digest",
                        JsonValue::str_val(&bad_agent_anchor_digest),
                    ),
                    ("scoped_principal", JsonValue::str_val("alice")),
                    ("scoped_session", JsonValue::str_val("sess_alice")),
                ]),
            )
            .unwrap();

        // Append slot.acquire (seq 11), capture active operator & agent anchors, then end
        // the slot with slot.release.
        let slot_acq_rec = witness
            .append(
                "op-slot-acq-live",
                "alice",
                WitnessKind::OpCommit,
                slot_acq_payload,
            )
            .unwrap();
        let active_seq = slot_acq_rec.seq;
        let op_anc_active = capture_anchor(&witness, 1, active_seq, "atlas_state").unwrap();
        drop(witness);

        let mut state = HostedState::open(jail.clone()).unwrap();
        let cap_active = state.dispatch_method_for_test(
            &alice,
            "op-cap-active-agent",
            "anchor.capture",
            &JsonValue::obj(vec![
                ("anchor_id", JsonValue::str_val("agent-anc-active")),
                ("cut_seq", JsonValue::from(active_seq)),
            ]),
        );
        assert_eq!(
            cap_active.get("ok"),
            Some(&JsonValue::Bool(true)),
            "{cap_active:?}"
        );
        drop(state);

        let mut witness_after = HostedWitness::open(&jail, "witness.log").unwrap();
        witness_after
            .append(
                "op-slot-rel-live",
                "alice",
                WitnessKind::OpCommit,
                slot_rel_payload,
            )
            .unwrap();

        // Both operator anchors (pre-slot legacy 7-field anchor and active-slot anchor)
        // still verify after the last slot ended.
        assert!(matches!(
            verify_anchor(&witness_after, 1, &hand_op_anchor),
            Ok(AsOfOutcome::Verified { .. })
        ));
        assert!(matches!(
            verify_anchor(&witness_after, 1, &op_anc_active),
            Ok(AsOfOutcome::Verified { .. })
        ));
        drop(witness_after);

        // Reopen HostedState after the last slot ended: both legacy pre-slot agent anchor
        // and active-slot agent anchor verify, while the 1-char tampered legacy agent
        // anchor is refused with CHAIN_TAMPERED.
        let mut state_ended = HostedState::open(jail.clone()).unwrap();
        for aid in ["legacy-agent-anc", "agent-anc-active"] {
            let v = state_ended.dispatch_method_for_test(
                &alice,
                &format!("op-verify-{aid}"),
                "anchor.verify",
                &JsonValue::obj(vec![("anchor_id", JsonValue::str_val(aid))]),
            );
            assert_eq!(v.get("ok"), Some(&JsonValue::Bool(true)), "{aid}: {v:?}");
            assert_eq!(
                v.get("data").and_then(|d| d.get("verified")),
                Some(&JsonValue::Bool(true)),
                "{aid}: {v:?}"
            );
        }
        let v_bad = state_ended.dispatch_method_for_test(
            &alice,
            "op-verify-bad",
            "anchor.verify",
            &JsonValue::obj(vec![(
                "anchor_id",
                JsonValue::str_val("legacy-agent-anc-bad"),
            )]),
        );
        assert_eq!(v_bad.get("ok"), Some(&JsonValue::Bool(false)), "{v_bad:?}");
        assert_eq!(
            v_bad
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("CHAIN_TAMPERED"),
            "{v_bad:?}"
        );
        drop(state_ended);

        drop(fs::remove_dir_all(&root));
    }

    #[test]
    fn mailbox_commit_controls_refuse_missing_and_foreign_letters_on_whole_and_scoped_logs() {
        let mut base: Vec<WitnessRecord> = Vec::new();
        let append = |records: &mut Vec<WitnessRecord>,
                      op_id: &str,
                      principal: &str,
                      kind: WitnessKind,
                      payload: JsonValue| {
            let seq = (records.len() as u64) + 1;
            let prev = records
                .last()
                .map_or_else(|| GENESIS_HASH.to_owned(), |r| r.record_hash.clone());
            records.push(mk_rec(seq, &prev, op_id, principal, kind, payload));
        };

        for (who, op, sid) in [
            ("ann", "op-reg-ann", "sess_ann"),
            ("bob", "op-reg-bob", "sess_bob"),
            ("eve", "op-reg-eve", "sess_eve"),
        ] {
            append(
                &mut base,
                op,
                who,
                WitnessKind::SessionRegister,
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(sid)),
                    ("alias", JsonValue::str_val(who)),
                    ("zone_id", JsonValue::str_val("zone:0")),
                    ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                ]),
            );
        }

        let push_mail = |records: &mut Vec<WitnessRecord>,
                         sender: &str,
                         session: &str,
                         recipient: &str,
                         op_id: &str,
                         idem: &str,
                         subject: &str|
         -> String {
            let mid = live_mail_message_id(sender, op_id);
            let body_digest = blake3_hex(format!("body-{op_id}").as_bytes());
            let content_digest = mail_content_digest(subject, &body_digest);
            append(
                records,
                op_id,
                sender,
                WitnessKind::OpIntent,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.send")),
                    ("recipient", JsonValue::str_val(recipient)),
                    ("idempotency_key", JsonValue::str_val(idem)),
                    ("sender_session", JsonValue::str_val(session)),
                    ("mail_content_digest", JsonValue::str_val(&content_digest)),
                ]),
            );
            append(
                records,
                op_id,
                sender,
                WitnessKind::MailIntent,
                JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val(&mid)),
                    ("recipient", JsonValue::str_val(recipient)),
                    ("idempotency_key", JsonValue::str_val(idem)),
                ]),
            );
            append(
                records,
                op_id,
                sender,
                WitnessKind::MailDeliver,
                JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val(&mid)),
                    ("recipient", JsonValue::str_val(recipient)),
                    ("idempotency_key", JsonValue::str_val(idem)),
                    ("subject", JsonValue::str_val(subject)),
                    ("body_digest", JsonValue::str_val(&body_digest)),
                ]),
            );
            append(
                records,
                op_id,
                sender,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.send")),
                    (
                        "receipt",
                        JsonValue::obj(vec![
                            ("message_id", JsonValue::str_val(&mid)),
                            ("sender", JsonValue::str_val(sender)),
                            ("recipient", JsonValue::str_val(recipient)),
                            ("idempotency_key", JsonValue::str_val(idem)),
                            ("body_digest", JsonValue::str_val(&body_digest)),
                            ("delivered_count", JsonValue::Int(1)),
                            ("replayed", JsonValue::Bool(false)),
                        ]),
                    ),
                ]),
            );
            append(
                records,
                op_id,
                sender,
                WitnessKind::MailAck,
                JsonValue::obj(vec![("message_id", JsonValue::str_val(&mid))]),
            );
            mid
        };

        // Keep a sessions-only prefix to model a recipient's scoped copy that lacks the letter.
        let sessions_only = base.clone();
        let msg_to_bob = push_mail(&mut base, "ann", "sess_ann", "bob", "op-send-1", "k1", "hi");
        let msg_self_ann = push_mail(
            &mut base,
            "ann",
            "sess_ann",
            "ann",
            "op-send-self",
            "k-self",
            "note",
        );

        // Also add an imported archive letter addressed to `bob` (event_seq = None).
        let imp_id = crate::migration::imported_mail_stable_id(
            crate::migration::MAIL_ARCHIVE_KIND,
            "demo",
            42,
            "bob",
        );
        let imp_body_digest = blake3_hex(b"archived-body");
        let imp_file_digest = blake3_hex(b"archived-file");
        append(
            &mut base,
            &format!("op-{imp_id}"),
            ARCHIVE_IMPORTER_PRINCIPAL,
            WitnessKind::MailDeliver,
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val(&imp_id)),
                ("idempotency_key", JsonValue::str_val(&imp_id)),
                ("recipient", JsonValue::str_val("bob")),
                ("subject", JsonValue::str_val("archived")),
                ("body_digest", JsonValue::str_val(&imp_body_digest)),
                (
                    "imported",
                    JsonValue::obj(vec![
                        (
                            "archive_kind",
                            JsonValue::str_val(crate::migration::MAIL_ARCHIVE_KIND),
                        ),
                        ("project_slug", JsonValue::str_val("demo")),
                        ("archive_message_id", JsonValue::Int(42)),
                        ("created", JsonValue::str_val("2026-12-22T04:16:18Z")),
                        (
                            "path",
                            JsonValue::str_val("projects/demo/messages/2026/12/42.md"),
                        ),
                        ("file_digest", JsonValue::str_val(&imp_file_digest)),
                        ("claimed_sender", JsonValue::str_val("ann")),
                        ("recipient_kind", JsonValue::str_val("to")),
                        ("thread_id", JsonValue::Null),
                        ("topic", JsonValue::Null),
                        ("importance", JsonValue::str_val("normal")),
                        ("ack_required", JsonValue::Bool(false)),
                    ]),
                ),
            ]),
        );

        let mailbox_payload = |method: &str, mid: &str| {
            let receipt = if method == "mail.ack" {
                JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val(mid)),
                    ("event_seq", JsonValue::from(1_u64)),
                    ("acked_cursor", JsonValue::from(1_u64)),
                    ("already_acked", JsonValue::Bool(false)),
                ])
            } else {
                JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val(mid)),
                    ("event_seq", JsonValue::from(1_u64)),
                    ("read", JsonValue::Bool(true)),
                    ("already_read", JsonValue::Bool(false)),
                    ("acked_cursor", JsonValue::from(0_u64)),
                ])
            };
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(method)),
                ("message_id", JsonValue::str_val(mid)),
                ("event_seq", JsonValue::from(1_u64)),
                ("receipt", receipt),
            ])
        };

        for method in ["mail.ack", "mail.mark_read"] {
            // 1. Whole log: settling a letter that does not exist must be refused.
            let mut whole_missing = base.clone();
            append(
                &mut whole_missing,
                "op-settle-missing",
                "bob",
                WitnessKind::OpCommit,
                mailbox_payload(method, "msg_does_not_exist"),
            );
            assert!(
                matches!(
                    HostedAtlas::rebuild_from_records(&whole_missing),
                    Err(PlaneError::ChainTampered(_))
                ),
                "whole log must refuse `{method}` for nonexistent letter"
            );

            // 2. Whole log: settling a letter addressed to another agent must be refused.
            for wrong_principal in ["eve", "ann"] {
                let mut whole_foreign = base.clone();
                append(
                    &mut whole_foreign,
                    "op-settle-foreign",
                    wrong_principal,
                    WitnessKind::OpCommit,
                    mailbox_payload(method, &msg_to_bob),
                );
                assert!(
                    matches!(
                        HostedAtlas::rebuild_from_records(&whole_foreign),
                        Err(PlaneError::ChainTampered(_))
                    ),
                    "whole log must refuse `{method}` by `{wrong_principal}` on bob's letter"
                );
            }

            // 3. Whole log: settling an imported archive letter must be refused.
            let mut whole_imported = base.clone();
            append(
                &mut whole_imported,
                "op-settle-imported",
                "bob",
                WitnessKind::OpCommit,
                mailbox_payload(method, &imp_id),
            );
            assert!(
                matches!(
                    HostedAtlas::rebuild_from_records(&whole_imported),
                    Err(PlaneError::ChainTampered(_))
                ),
                "whole log must refuse `{method}` on imported archive letter"
            );

            // 4. Scoped copy where the letter IS present and went to another agent must be refused.
            //    (Uses a realistic scoped copy containing ann's sent mail to bob, without the
            //    operator-only imported record.)
            let mut scoped_with_letter = sessions_only.clone();
            let scoped_msg_to_bob = push_mail(
                &mut scoped_with_letter,
                "ann",
                "sess_ann",
                "bob",
                "op-scoped-send-1",
                "ks1",
                "hi-scoped",
            );
            for wrong_principal in ["ann", "eve"] {
                let mut scoped_foreign = scoped_with_letter.clone();
                append(
                    &mut scoped_foreign,
                    "op-scoped-settle-foreign",
                    wrong_principal,
                    WitnessKind::OpCommit,
                    mailbox_payload(method, &scoped_msg_to_bob),
                );
                assert!(
                    matches!(
                        HostedAtlas::rebuild_from_scoped_records(&scoped_foreign),
                        Err(PlaneError::ChainTampered(_))
                    ),
                    "scoped copy with letter present must refuse `{method}` by `{wrong_principal}` on bob's letter"
                );
            }

            // 5. Positive controls:
            //    (a) Whole log accepts the real recipient settling its own received letter
            //        (both from another agent and self-sent).
            let mut whole_ok = base.clone();
            append(
                &mut whole_ok,
                "op-settle-ok",
                "bob",
                WitnessKind::OpCommit,
                mailbox_payload(method, &msg_to_bob),
            );
            append(
                &mut whole_ok,
                "op-settle-self-ok",
                "ann",
                WitnessKind::OpCommit,
                mailbox_payload(method, &msg_self_ann),
            );
            assert!(
                HostedAtlas::rebuild_from_records(&whole_ok).is_ok(),
                "whole log must accept `{method}` by the real recipient"
            );

            //    (b) Scoped copy lacking the letter accepts the recipient's own settlement.
            let mut scoped_absent_ok = sessions_only.clone();
            append(
                &mut scoped_absent_ok,
                "op-scoped-absent-ok",
                "bob",
                WitnessKind::OpCommit,
                mailbox_payload(method, &msg_to_bob),
            );
            assert!(
                HostedAtlas::rebuild_from_scoped_records(&scoped_absent_ok).is_ok(),
                "scoped copy lacking sender's letter must accept recipient's `{method}`"
            );

            //    (c) Scoped copy with a self-sent letter present accepts the recipient settling it.
            let mut scoped_self_ok = sessions_only.clone();
            let scoped_self_mid = push_mail(
                &mut scoped_self_ok,
                "ann",
                "sess_ann",
                "ann",
                "op-scoped-self-1",
                "ks-self",
                "self-note",
            );
            append(
                &mut scoped_self_ok,
                "op-scoped-self-settle",
                "ann",
                WitnessKind::OpCommit,
                mailbox_payload(method, &scoped_self_mid),
            );
            assert!(
                HostedAtlas::rebuild_from_scoped_records(&scoped_self_ok).is_ok(),
                "scoped copy with self-sent letter present must accept `{method}` by self"
            );
        }
    }
}
