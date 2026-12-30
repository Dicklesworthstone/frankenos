//! Advisory counted build slots (`plan §23.7`, `fos-lvb12`).
//!
//! A build slot is an advisory counted lease on a configured named resource pool
//! (`slots.<pool> = <size>` in authoritative config, owner `admin:sys`). State is
//! derived solely from Witness (`OpCommit` for `slot.acquire`/`slot.renew`/`slot.release`
//! and `SessionEvent` for `slot.expire`). On the hosted plane slots are uncharged
//! (`budget_charged: false`) and carry `advisory_only: true`.

use crate::config::{MAX_SLOT_POOL_SIZE, SLOT_CONFIG_PREFIX, is_valid_slot_pool_name};
use crate::json::JsonValue;
use crate::session::Sessions;
use crate::witness::{PlaneError, WitnessKind, WitnessRecord};
use crate::workflow::WorkflowError;
use std::collections::{BTreeMap, BTreeSet};

pub const SLOT_ACQUIRE_METHOD: &str = "slot.acquire";
pub const SLOT_RENEW_METHOD: &str = "slot.renew";
pub const SLOT_RELEASE_METHOD: &str = "slot.release";
pub const SLOT_EXPIRE_EVENT: &str = "slot.expire";
pub const SLOT_EXPIRE_OP_PREFIX: &str = "op-slot-end-";
pub const SLOT_EXPIRE_PRINCIPAL: &str = "hosted-plane";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotGrant {
    pub slot_id: String,
    pub pool: String,
    pub holder: String,
    /// Authenticated session ID that acquired this grant, or `None` for local in-process callers.
    pub session_id: Option<String>,
    pub fence_token: u64,
    pub acquired_seq: u64,
    pub expires_at_ms: u64,
}

impl SlotGrant {
    pub fn is_live_at(&self, now_ms: u64) -> bool {
        now_ms < self.expires_at_ms
    }

    pub fn is_live(&self, sessions: &Sessions, lease_now_ms: u64, session_now_ms: u64) -> bool {
        if !self.is_live_at(lease_now_ms) {
            return false;
        }
        self.session_id
            .as_deref()
            .is_none_or(|sid| sessions.alive(sid, session_now_ms).is_ok())
    }

    pub fn owned_by(&self, principal: &str, session_id: Option<&str>) -> bool {
        self.holder == principal && self.session_id.as_deref() == session_id
    }

    pub fn expire_event(&self, reason: &str) -> JsonValue {
        JsonValue::obj(vec![
            ("event", JsonValue::str_val(SLOT_EXPIRE_EVENT)),
            ("pool", JsonValue::str_val(&self.pool)),
            ("slot_id", JsonValue::str_val(&self.slot_id)),
            ("fence_token", JsonValue::from(self.fence_token)),
            ("holder", JsonValue::str_val(&self.holder)),
            ("expires_at_ms", JsonValue::from(self.expires_at_ms)),
            ("reason", JsonValue::str_val(reason)),
        ])
    }
}

/// State transition produced by [`SlotTable::apply_change`] for one Witness record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotChange {
    /// The record did not change build-slot state.
    None,
    /// A new grant became active (`slot.acquire`).
    Acquired(SlotGrant),
    /// An active grant's expiry was extended (`slot.renew`).
    Renewed(SlotGrant),
    /// An active grant ended (`slot.release` or `slot.expire`).
    Ended { slot_id: String },
}

/// Witness-derived active build-slot grants and monotonic grant/fence counters.
///
/// Only a Witness record removes a grant (`slot.release` or `slot.expire`), so
/// replaying the log yields the exact same table regardless of wall-clock time.
/// Every liveness question takes `(sessions, now_ms)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlotTable {
    active: BTreeMap<String, SlotGrant>,
    last_number: u64,
    last_token: u64,
}

fn damaged(rec: &WitnessRecord, why: &str) -> PlaneError {
    PlaneError::ChainTampered(format!("slot record at seq {}: {why}", rec.seq))
}

fn req_str(rec: &WitnessRecord, obj: &JsonValue, key: &str) -> Result<String, PlaneError> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .map(String::from)
        .ok_or_else(|| damaged(rec, &format!("missing string field `{key}`")))
}

fn req_u64(rec: &WitnessRecord, obj: &JsonValue, key: &str) -> Result<u64, PlaneError> {
    obj.get(key)
        .and_then(JsonValue::as_u64)
        .filter(|n| i64::try_from(*n).is_ok())
        .ok_or_else(|| damaged(rec, &format!("missing or invalid integer field `{key}`")))
}

fn req_bool(rec: &WitnessRecord, obj: &JsonValue, key: &str) -> Result<bool, PlaneError> {
    obj.get(key)
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| damaged(rec, &format!("missing boolean field `{key}`")))
}

fn req_opt_session_id(rec: &WitnessRecord) -> Result<Option<String>, PlaneError> {
    match rec.payload.get("session_id") {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) if !s.is_empty() => Ok(Some(s.clone())),
        None => Err(damaged(rec, "missing session_id")),
        Some(_) => Err(damaged(rec, "invalid session_id")),
    }
}

fn parse_slot_number(slot_id: &str) -> Option<u64> {
    let rest = slot_id.strip_prefix("slot-")?;
    let n: u64 = rest.parse().ok()?;
    (n >= 1 && i64::try_from(n).is_ok() && rest == n.to_string()).then_some(n)
}

impl SlotTable {
    pub fn get(&self, slot_id: &str) -> Option<&SlotGrant> {
        self.active.get(slot_id)
    }

    /// All currently active grants in deterministic `slot_id` order.
    pub fn all(&self) -> impl Iterator<Item = &SlotGrant> {
        self.active.values()
    }

    pub fn in_pool<'a>(&'a self, pool: &'a str) -> impl Iterator<Item = &'a SlotGrant> {
        self.active.values().filter(move |g| g.pool == pool)
    }

    pub fn held_by_caller(
        &self,
        pool: &str,
        principal: &str,
        session_id: Option<&str>,
    ) -> Option<&SlotGrant> {
        let mut grants = self.active.values();
        grants.find(|g| g.pool == pool && g.owned_by(principal, session_id))
    }

    /// Expiration events for grants in `pool` whose TTL has passed at `lease_now_ms`
    /// or whose holding session has ended, is provably expired (`expired_for_good` or
    /// past `expires_ms`), or is unknown at `session_now_ms`, in deterministic
    /// `slot_id` order. A clock set back before a session's `issued_ms` writes nothing.
    pub fn expirations_in_pool(
        &self,
        pool: &str,
        sessions: &Sessions,
        lease_now_ms: u64,
        session_now_ms: u64,
    ) -> Vec<JsonValue> {
        let mut out = Vec::new();
        for grant in self.in_pool(pool) {
            if let Some(sid) = grant.session_id.as_deref()
                && let Some(reason) = sessions.terminal_slot_reason(sid, session_now_ms)
            {
                out.push(grant.expire_event(reason));
            } else if !grant.is_live_at(lease_now_ms) {
                out.push(grant.expire_event("ttl_expired"));
            }
        }
        out
    }

    /// Expiration events for every active grant held by `ended_session_id` or any
    /// descendant session it started, across all pools.
    pub fn expirations_for_ended_session(
        &self,
        sessions: &Sessions,
        ended_session_id: &str,
    ) -> Vec<JsonValue> {
        self.active
            .values()
            .filter(|grant| {
                grant
                    .session_id
                    .as_deref()
                    .is_some_and(|sid| sessions.started(ended_session_id, sid))
            })
            .map(|grant| grant.expire_event("session_ended"))
            .collect()
    }

    /// The ID and fence token for the next grant, strictly above all earlier ones
    /// (including released and expired grants).
    pub fn next_numbers(&self) -> Result<(String, u64), PlaneError> {
        let after = |last: u64| last.checked_add(1).filter(|n| i64::try_from(*n).is_ok());
        match (after(self.last_number), after(self.last_token)) {
            (Some(number), Some(token)) => Ok((format!("slot-{number}"), token)),
            _ => Err(PlaneError::InvalidInput(
                "no slot number is left above those in the log".into(),
            )),
        }
    }

    /// Apply one Witness record to the slot table. Non-slot records are ignored;
    /// any malformed, non-monotonic, or inconsistent slot record fails closed with
    /// `PlaneError::ChainTampered`.
    pub fn apply(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        self.apply_change(rec).map(|_| ())
    }

    /// Same as [`Self::apply`], returning the resulting slot transition so projectors
    /// such as `atlasd` derive their SQL rows directly from this state machine.
    pub fn apply_change(&mut self, rec: &WitnessRecord) -> Result<SlotChange, PlaneError> {
        match rec.kind {
            WitnessKind::SessionEvent => {
                if rec.payload.get("event").and_then(JsonValue::as_str) != Some(SLOT_EXPIRE_EVENT) {
                    return Ok(SlotChange::None);
                }
                if rec.principal != SLOT_EXPIRE_PRINCIPAL {
                    return Err(damaged(rec, "slot.expire must be written by hosted-plane"));
                }
                let pool = req_str(rec, &rec.payload, "pool")?;
                if !is_valid_slot_pool_name(&pool) {
                    return Err(damaged(rec, "invalid slot pool name"));
                }
                let slot_id = req_str(rec, &rec.payload, "slot_id")?;
                if parse_slot_number(&slot_id).is_none() {
                    return Err(damaged(rec, "invalid slot_id"));
                }
                let fence_token = req_u64(rec, &rec.payload, "fence_token")?;
                let holder = req_str(rec, &rec.payload, "holder")?;
                let expires_at_ms = req_u64(rec, &rec.payload, "expires_at_ms")?;
                let reason = req_str(rec, &rec.payload, "reason")?;
                if !matches!(
                    reason.as_str(),
                    "ttl_expired" | "session_ended" | "session_expired"
                ) {
                    return Err(damaged(rec, "unknown slot.expire reason"));
                }
                let Some(existing) = self.active.get(&slot_id) else {
                    return Err(damaged(rec, "slot.expire names a slot that is not active"));
                };
                if existing.pool != pool
                    || existing.fence_token != fence_token
                    || existing.holder != holder
                    || existing.expires_at_ms != expires_at_ms
                {
                    return Err(damaged(rec, "slot.expire does not match active grant"));
                }
                self.active.remove(&slot_id);
                Ok(SlotChange::Ended { slot_id })
            }
            WitnessKind::OpCommit => {
                let method = rec.payload.get("method").and_then(JsonValue::as_str);
                match method {
                    Some(SLOT_ACQUIRE_METHOD) => self.apply_acquire(rec),
                    Some(SLOT_RENEW_METHOD) => self.apply_renew(rec),
                    Some(SLOT_RELEASE_METHOD) => self.apply_release(rec),
                    _ => Ok(SlotChange::None),
                }
            }
            _ => Ok(SlotChange::None),
        }
    }

    fn apply_acquire(&mut self, rec: &WitnessRecord) -> Result<SlotChange, PlaneError> {
        if rec.principal.starts_with("system/") {
            return Err(damaged(rec, "slot holder cannot be under system/"));
        }
        let pool = req_str(rec, &rec.payload, "pool")?;
        if !is_valid_slot_pool_name(&pool) {
            return Err(damaged(rec, "invalid slot pool name"));
        }
        let slot_id = req_str(rec, &rec.payload, "slot_id")?;
        let Some(number) = parse_slot_number(&slot_id) else {
            return Err(damaged(rec, "invalid slot_id"));
        };
        let fence_token = req_u64(rec, &rec.payload, "fence_token")?;
        if self.last_number.checked_add(1) != Some(number)
            || self.last_token.checked_add(1) != Some(fence_token)
        {
            return Err(damaged(rec, "slot_id and fence_token must advance by 1"));
        }
        let expires_at_ms = req_u64(rec, &rec.payload, "expires_at_ms")?;
        let capacity = req_u64(rec, &rec.payload, "capacity")?;
        if capacity > MAX_SLOT_POOL_SIZE {
            return Err(damaged(rec, "invalid slot pool capacity"));
        }
        let session_id = req_opt_session_id(rec)?;
        if self
            .in_pool(&pool)
            .any(|g| g.holder == rec.principal && g.session_id.as_deref() == session_id.as_deref())
        {
            return Err(damaged(rec, "duplicate active slot for pool and session"));
        }
        let active_in_pool = self.in_pool(&pool).count() as u64;
        let expected_in_use = active_in_pool
            .checked_add(1)
            .ok_or_else(|| damaged(rec, "slot count overflow"))?;
        if expected_in_use > capacity {
            return Err(damaged(rec, "slot.acquire exceeds declared capacity"));
        }
        let receipt = rec
            .payload
            .get("receipt")
            .filter(|v| v.as_object().is_some())
            .ok_or_else(|| damaged(rec, "missing slot.acquire receipt object"))?;
        if req_str(rec, receipt, "slot_id")? != slot_id
            || req_str(rec, receipt, "pool")? != pool
            || req_str(rec, receipt, "holder")? != rec.principal
            || req_u64(rec, receipt, "fence_token")? != fence_token
            || req_u64(rec, receipt, "expires_at_ms")? != expires_at_ms
            || req_u64(rec, receipt, "capacity")? != capacity
            || req_u64(rec, receipt, "in_use")? != expected_in_use
            || !req_bool(rec, receipt, "advisory_only")?
            || req_bool(rec, receipt, "budget_charged")?
        {
            return Err(damaged(
                rec,
                "slot.acquire receipt disagrees with commit fields",
            ));
        }
        self.last_number = number;
        self.last_token = fence_token;
        let grant = SlotGrant {
            slot_id: slot_id.clone(),
            pool,
            holder: rec.principal.clone(),
            session_id,
            fence_token,
            acquired_seq: rec.seq,
            expires_at_ms,
        };
        self.active.insert(slot_id, grant.clone());
        Ok(SlotChange::Acquired(grant))
    }

    fn apply_renew(&mut self, rec: &WitnessRecord) -> Result<SlotChange, PlaneError> {
        let pool = req_str(rec, &rec.payload, "pool")?;
        if !is_valid_slot_pool_name(&pool) {
            return Err(damaged(rec, "invalid slot pool name"));
        }
        let slot_id = req_str(rec, &rec.payload, "slot_id")?;
        let fence_token = req_u64(rec, &rec.payload, "fence_token")?;
        let session_id = req_opt_session_id(rec)?;
        let expires_at_ms = req_u64(rec, &rec.payload, "expires_at_ms")?;
        let capacity = req_u64(rec, &rec.payload, "capacity")?;
        if capacity > MAX_SLOT_POOL_SIZE {
            return Err(damaged(rec, "invalid slot pool capacity"));
        }
        let active_in_pool = self.in_pool(&pool).count() as u64;
        if active_in_pool > capacity {
            return Err(damaged(rec, "slot.renew exceeds declared capacity"));
        }
        let Some(existing) = self.active.get(&slot_id) else {
            return Err(damaged(rec, "slot.renew names a slot that is not active"));
        };
        if existing.pool != pool
            || existing.fence_token != fence_token
            || existing.holder != rec.principal
            || existing.session_id != session_id
        {
            return Err(damaged(rec, "slot.renew does not match active grant"));
        }
        if expires_at_ms < existing.expires_at_ms {
            return Err(damaged(rec, "slot.renew shortened expires_at_ms"));
        }
        let receipt = rec
            .payload
            .get("receipt")
            .filter(|v| v.as_object().is_some())
            .ok_or_else(|| damaged(rec, "missing slot.renew receipt object"))?;
        if req_str(rec, receipt, "slot_id")? != slot_id
            || req_str(rec, receipt, "pool")? != pool
            || req_str(rec, receipt, "holder")? != rec.principal
            || req_u64(rec, receipt, "fence_token")? != fence_token
            || req_u64(rec, receipt, "expires_at_ms")? != expires_at_ms
            || req_u64(rec, receipt, "capacity")? != capacity
            || req_u64(rec, receipt, "in_use")? != active_in_pool
            || !req_bool(rec, receipt, "advisory_only")?
            || req_bool(rec, receipt, "budget_charged")?
        {
            return Err(damaged(
                rec,
                "slot.renew receipt disagrees with commit fields",
            ));
        }
        let updated = match self.active.get_mut(&slot_id) {
            Some(grant) => {
                grant.expires_at_ms = expires_at_ms;
                grant.clone()
            }
            None => unreachable!("verified active grant above"),
        };
        Ok(SlotChange::Renewed(updated))
    }

    fn apply_release(&mut self, rec: &WitnessRecord) -> Result<SlotChange, PlaneError> {
        let pool = req_str(rec, &rec.payload, "pool")?;
        if !is_valid_slot_pool_name(&pool) {
            return Err(damaged(rec, "invalid slot pool name"));
        }
        let slot_id = req_str(rec, &rec.payload, "slot_id")?;
        let fence_token = req_u64(rec, &rec.payload, "fence_token")?;
        let session_id = req_opt_session_id(rec)?;
        let active_in_pool = self.in_pool(&pool).count() as u64;
        let Some(existing) = self.active.get(&slot_id) else {
            return Err(damaged(rec, "slot.release names a slot that is not active"));
        };
        if existing.pool != pool
            || existing.fence_token != fence_token
            || existing.holder != rec.principal
            || existing.session_id != session_id
        {
            return Err(damaged(rec, "slot.release does not match active grant"));
        }
        let expected_in_use = active_in_pool.saturating_sub(1);
        let receipt = rec
            .payload
            .get("receipt")
            .filter(|v| v.as_object().is_some())
            .ok_or_else(|| damaged(rec, "missing slot.release receipt object"))?;
        if req_str(rec, receipt, "slot_id")? != slot_id
            || req_str(rec, receipt, "pool")? != pool
            || req_str(rec, receipt, "holder")? != rec.principal
            || req_u64(rec, receipt, "fence_token")? != fence_token
            || !req_bool(rec, receipt, "released")?
            || req_u64(rec, receipt, "in_use")? != expected_in_use
            || !req_bool(rec, receipt, "advisory_only")?
            || req_bool(rec, receipt, "budget_charged")?
        {
            return Err(damaged(
                rec,
                "slot.release receipt disagrees with commit fields",
            ));
        }
        self.active.remove(&slot_id);
        Ok(SlotChange::Ended { slot_id })
    }
}

pub fn unknown_pool_error(pool: &str) -> WorkflowError {
    let key = format!("{SLOT_CONFIG_PREFIX}{pool}");
    WorkflowError::new(
        "UNKNOWN_KEY",
        format!(
            "slot pool `{pool}` is not configured (missing key `{key}`); an operator sets `{key}` with `config.commit`"
        ),
        JsonValue::obj(vec![
            ("key", JsonValue::str_val(key)),
            ("pool", JsonValue::str_val(pool)),
        ]),
    )
}

pub fn pool_conflict_error(
    pool: &str,
    capacity: u64,
    grants: &[&SlotGrant],
    message: String,
) -> WorkflowError {
    let in_use = grants.len() as u64;
    let next_expires_at_ms = grants.iter().map(|g| g.expires_at_ms).min();
    let holders: Vec<JsonValue> = grants
        .iter()
        .map(|g| g.holder.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(JsonValue::str_val)
        .collect();
    WorkflowError::new(
        "LEASE_CONFLICT",
        message,
        JsonValue::obj(vec![
            ("pool", JsonValue::str_val(pool)),
            ("capacity", JsonValue::from(capacity)),
            ("in_use", JsonValue::from(in_use)),
            (
                "next_expires_at_ms",
                next_expires_at_ms.map_or(JsonValue::Null, JsonValue::from),
            ),
            ("holders", JsonValue::Array(holders)),
            ("advisory_only", JsonValue::Bool(true)),
        ]),
    )
}

pub fn slot_not_held_error(pool: &str, slot_id: Option<&str>) -> WorkflowError {
    let message = match slot_id {
        Some(id) => format!("slot `{id}` is not held in pool `{pool}`"),
        None => format!("caller holds no active slot in pool `{pool}`"),
    };
    let mut details = vec![("pool", JsonValue::str_val(pool))];
    if let Some(id) = slot_id {
        details.push(("slot_id", JsonValue::str_val(id)));
    }
    WorkflowError::new("LEASE_NOT_HELD", message, JsonValue::obj(details))
}

pub fn slot_holder_mismatch_error(pool: &str, target: &SlotGrant, caller: &str) -> WorkflowError {
    let message = if caller == target.holder {
        format!(
            "caller session of `{caller}` cannot release or renew slot `{}` in pool `{pool}` held by another session",
            target.slot_id
        )
    } else {
        format!(
            "principal `{caller}` cannot release or renew slot `{}` in pool `{pool}` held by `{}`",
            target.slot_id, target.holder
        )
    };
    WorkflowError::new(
        "LEASE_HOLDER_MISMATCH",
        message,
        JsonValue::obj(vec![
            ("pool", JsonValue::str_val(pool)),
            ("slot_id", JsonValue::str_val(&target.slot_id)),
            ("holder", JsonValue::str_val(&target.holder)),
        ]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atlas::HostedAtlas;
    use crate::witness::GENESIS_HASH;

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

    #[allow(clippy::too_many_arguments)]
    fn acquire_payload(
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
    fn renew_payload(
        pool: &str,
        slot_id: &str,
        holder: &str,
        session_id: Option<&str>,
        fence_token: u64,
        expires_at_ms: u64,
        capacity: u64,
        in_use: u64,
    ) -> JsonValue {
        let receipt = JsonValue::obj(vec![
            ("slot_id", JsonValue::str_val(slot_id)),
            ("pool", JsonValue::str_val(pool)),
            ("holder", JsonValue::str_val(holder)),
            ("fence_token", JsonValue::from(fence_token)),
            ("expires_at_ms", JsonValue::from(expires_at_ms)),
            ("capacity", JsonValue::from(capacity)),
            ("in_use", JsonValue::from(in_use)),
            ("advisory_only", JsonValue::Bool(true)),
            ("budget_charged", JsonValue::Bool(false)),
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

    fn release_payload(
        pool: &str,
        slot_id: &str,
        holder: &str,
        session_id: Option<&str>,
        fence_token: u64,
        released: bool,
        in_use: u64,
    ) -> JsonValue {
        let receipt = JsonValue::obj(vec![
            ("slot_id", JsonValue::str_val(slot_id)),
            ("pool", JsonValue::str_val(pool)),
            ("holder", JsonValue::str_val(holder)),
            ("fence_token", JsonValue::from(fence_token)),
            ("released", JsonValue::Bool(released)),
            ("in_use", JsonValue::from(in_use)),
            ("advisory_only", JsonValue::Bool(true)),
            ("budget_charged", JsonValue::Bool(false)),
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

    /// Catches a `SlotTable::apply` / `HostedAtlas::rebuild_from_records` that
    /// silently accepts tampered, non-monotonic, over-capacity, duplicate-session,
    /// shortened-renew, mismatched, or receipt-contradicting slot Witness records
    /// instead of failing closed with `PlaneError::ChainTampered`.
    #[test]
    fn fos_lvb12_slot_table_rejects_damaged_witness_records() {
        let mut base = Vec::new();
        let mut prev = GENESIS_HASH.to_owned();
        let mut push = |records: &mut Vec<WitnessRecord>,
                        op_id: &str,
                        principal: &str,
                        kind: WitnessKind,
                        payload: JsonValue| {
            let seq = (records.len() as u64) + 1;
            let rec = mk_rec(seq, &prev, op_id, principal, kind, payload);
            prev = rec.record_hash.clone();
            records.push(rec);
        };

        // Valid baseline: acquire slot-1 (ann), renew slot-1, release slot-1,
        // acquire slot-2 (bob), expire slot-2 (ttl_expired), acquire slot-3 (ann).
        push(
            &mut base,
            "op-1",
            "ann",
            WitnessKind::OpCommit,
            acquire_payload(
                "build",
                "slot-1",
                "ann",
                Some("s-ann"),
                1,
                200,
                2,
                1,
                true,
                false,
            ),
        );
        push(
            &mut base,
            "op-2",
            "ann",
            WitnessKind::OpCommit,
            renew_payload("build", "slot-1", "ann", Some("s-ann"), 1, 300, 2, 1),
        );
        push(
            &mut base,
            "op-3",
            "ann",
            WitnessKind::OpCommit,
            release_payload("build", "slot-1", "ann", Some("s-ann"), 1, true, 0),
        );
        push(
            &mut base,
            "op-4",
            "bob",
            WitnessKind::OpCommit,
            acquire_payload(
                "build",
                "slot-2",
                "bob",
                Some("s-bob"),
                2,
                400,
                2,
                1,
                true,
                false,
            ),
        );
        push(
            &mut base,
            "op-slot-end-h00000000000000000000000000000001",
            "hosted-plane",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val(SLOT_EXPIRE_EVENT)),
                ("pool", JsonValue::str_val("build")),
                ("slot_id", JsonValue::str_val("slot-2")),
                ("fence_token", JsonValue::from(2_u64)),
                ("holder", JsonValue::str_val("bob")),
                ("expires_at_ms", JsonValue::from(400_u64)),
                ("reason", JsonValue::str_val("ttl_expired")),
            ]),
        );
        push(
            &mut base,
            "op-5",
            "ann",
            WitnessKind::OpCommit,
            acquire_payload(
                "build",
                "slot-3",
                "ann",
                Some("s-ann"),
                3,
                500,
                2,
                1,
                true,
                false,
            ),
        );

        let rebuilt = HostedAtlas::rebuild_from_records(&base).expect("valid slot log");
        assert_eq!(rebuilt.slots.in_pool("build").count(), 1);
        assert_eq!(rebuilt.slots.next_numbers().unwrap(), ("slot-4".into(), 4));

        let head_hash = base.last().unwrap().record_hash.clone();
        let next_seq = (base.len() as u64) + 1;

        let bad_cases = [
            (
                "reused slot_id slot-1",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-1",
                    "bob",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-1",
                        "bob",
                        Some("s-bob"),
                        4,
                        600,
                        2,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "reused fence_token 3",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-2",
                    "bob",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-4",
                        "bob",
                        Some("s-bob"),
                        3,
                        600,
                        2,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "over-capacity acquire (2 > 1)",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-3",
                    "bob",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-4",
                        "bob",
                        Some("s-bob"),
                        4,
                        600,
                        1,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "duplicate active grant for same (pool, session)",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-4",
                    "ann",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-4",
                        "ann",
                        Some("s-ann"),
                        4,
                        600,
                        2,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire receipt with budget_charged=true",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-5",
                    "bob",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-4",
                        "bob",
                        Some("s-bob"),
                        4,
                        600,
                        2,
                        2,
                        true,
                        true,
                    ),
                ),
            ),
            (
                "acquire receipt with advisory_only=false",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-6",
                    "bob",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-4",
                        "bob",
                        Some("s-bob"),
                        4,
                        600,
                        2,
                        2,
                        false,
                        false,
                    ),
                ),
            ),
            (
                "acquire receipt with wrong in_use",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-7",
                    "bob",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-4",
                        "bob",
                        Some("s-bob"),
                        4,
                        600,
                        2,
                        1,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "invalid slot_id leading zero",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-8",
                    "bob",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-04",
                        "bob",
                        Some("s-bob"),
                        4,
                        600,
                        2,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "invalid pool name",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-9",
                    "bob",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "Bad.Pool",
                        "slot-4",
                        "bob",
                        Some("s-bob"),
                        4,
                        600,
                        2,
                        1,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "renew shortens expires_at_ms",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-10",
                    "ann",
                    WitnessKind::OpCommit,
                    renew_payload("build", "slot-3", "ann", Some("s-ann"), 3, 499, 2, 1),
                ),
            ),
            (
                "renew wrong holder",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-11",
                    "bob",
                    WitnessKind::OpCommit,
                    renew_payload("build", "slot-3", "bob", Some("s-ann"), 3, 600, 2, 1),
                ),
            ),
            (
                "renew wrong session_id",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-11b",
                    "ann",
                    WitnessKind::OpCommit,
                    renew_payload("build", "slot-3", "ann", Some("s-other"), 3, 600, 2, 1),
                ),
            ),
            (
                "renew local null session_id for session-owned slot",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-11c",
                    "ann",
                    WitnessKind::OpCommit,
                    renew_payload("build", "slot-3", "ann", None, 3, 600, 2, 1),
                ),
            ),
            (
                "renew missing session_id key",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-11d",
                    "ann",
                    WitnessKind::OpCommit,
                    {
                        let mut p =
                            renew_payload("build", "slot-3", "ann", Some("s-ann"), 3, 600, 2, 1);
                        if let JsonValue::Object(ref mut m) = p {
                            m.remove("session_id");
                        }
                        p
                    },
                ),
            ),
            (
                "renew inactive slot",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-12",
                    "ann",
                    WitnessKind::OpCommit,
                    renew_payload("build", "slot-1", "ann", Some("s-ann"), 1, 600, 2, 1),
                ),
            ),
            (
                "release inactive slot",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-13",
                    "bob",
                    WitnessKind::OpCommit,
                    release_payload("build", "slot-2", "bob", Some("s-bob"), 2, true, 0),
                ),
            ),
            (
                "release receipt with released=false",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-14",
                    "ann",
                    WitnessKind::OpCommit,
                    release_payload("build", "slot-3", "ann", Some("s-ann"), 3, false, 0),
                ),
            ),
            (
                "release wrong fence_token",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-15",
                    "ann",
                    WitnessKind::OpCommit,
                    release_payload("build", "slot-3", "ann", Some("s-ann"), 99, true, 0),
                ),
            ),
            (
                "release wrong session_id",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-15b",
                    "ann",
                    WitnessKind::OpCommit,
                    release_payload("build", "slot-3", "ann", Some("s-other"), 3, true, 0),
                ),
            ),
            (
                "release local null session_id for session-owned slot",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-15c",
                    "ann",
                    WitnessKind::OpCommit,
                    release_payload("build", "slot-3", "ann", None, 3, true, 0),
                ),
            ),
            (
                "release missing session_id key",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-15d",
                    "ann",
                    WitnessKind::OpCommit,
                    {
                        let mut p =
                            release_payload("build", "slot-3", "ann", Some("s-ann"), 3, true, 0);
                        if let JsonValue::Object(ref mut m) = p {
                            m.remove("session_id");
                        }
                        p
                    },
                ),
            ),
            (
                "slot.expire unknown reason",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-slot-end-h00000000000000000000000000000002",
                    "hosted-plane",
                    WitnessKind::SessionEvent,
                    JsonValue::obj(vec![
                        ("event", JsonValue::str_val(SLOT_EXPIRE_EVENT)),
                        ("pool", JsonValue::str_val("build")),
                        ("slot_id", JsonValue::str_val("slot-3")),
                        ("fence_token", JsonValue::from(3_u64)),
                        ("holder", JsonValue::str_val("ann")),
                        ("expires_at_ms", JsonValue::from(500_u64)),
                        ("reason", JsonValue::str_val("other")),
                    ]),
                ),
            ),
            (
                "slot.expire mismatched expires_at_ms",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-slot-end-h00000000000000000000000000000003",
                    "hosted-plane",
                    WitnessKind::SessionEvent,
                    JsonValue::obj(vec![
                        ("event", JsonValue::str_val(SLOT_EXPIRE_EVENT)),
                        ("pool", JsonValue::str_val("build")),
                        ("slot_id", JsonValue::str_val("slot-3")),
                        ("fence_token", JsonValue::from(3_u64)),
                        ("holder", JsonValue::str_val("ann")),
                        ("expires_at_ms", JsonValue::from(999_u64)),
                        ("reason", JsonValue::str_val("ttl_expired")),
                    ]),
                ),
            ),
            (
                "slot.expire written by non-hosted-plane principal",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-slot-end-h00000000000000000000000000000004",
                    "bob",
                    WitnessKind::SessionEvent,
                    JsonValue::obj(vec![
                        ("event", JsonValue::str_val(SLOT_EXPIRE_EVENT)),
                        ("pool", JsonValue::str_val("build")),
                        ("slot_id", JsonValue::str_val("slot-3")),
                        ("fence_token", JsonValue::from(3_u64)),
                        ("holder", JsonValue::str_val("ann")),
                        ("expires_at_ms", JsonValue::from(500_u64)),
                        ("reason", JsonValue::str_val("ttl_expired")),
                    ]),
                ),
            ),
            (
                "slot.expire written by system/archive-importer",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-slot-end-h00000000000000000000000000000005",
                    "system/archive-importer",
                    WitnessKind::SessionEvent,
                    JsonValue::obj(vec![
                        ("event", JsonValue::str_val(SLOT_EXPIRE_EVENT)),
                        ("pool", JsonValue::str_val("build")),
                        ("slot_id", JsonValue::str_val("slot-3")),
                        ("fence_token", JsonValue::from(3_u64)),
                        ("holder", JsonValue::str_val("ann")),
                        ("expires_at_ms", JsonValue::from(500_u64)),
                        ("reason", JsonValue::str_val("ttl_expired")),
                    ]),
                ),
            ),
            (
                "acquire by system/archive-importer",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-sys-imp",
                    "system/archive-importer",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-4",
                        "system/archive-importer",
                        None,
                        4,
                        600,
                        2,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire by arbitrary system/ principal",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-sys-other",
                    "system/probe",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-4",
                        "system/probe",
                        None,
                        4,
                        600,
                        2,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire skips slot_id (slot-5 after slot-3)",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-skip-id",
                    "bob",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-5",
                        "bob",
                        Some("s-bob"),
                        4,
                        600,
                        2,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire skips fence_token (5 after 3)",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-skip-tok",
                    "bob",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-4",
                        "bob",
                        Some("s-bob"),
                        5,
                        600,
                        2,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire jumps slot_id and fence_token to i64::MAX",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-jump-max",
                    "bob",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        &format!("slot-{}", i64::MAX),
                        "bob",
                        Some("s-bob"),
                        i64::MAX as u64,
                        600,
                        2,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "acquire capacity above MAX_SLOT_POOL_SIZE",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-cap-max-acq",
                    "bob",
                    WitnessKind::OpCommit,
                    acquire_payload(
                        "build",
                        "slot-4",
                        "bob",
                        Some("s-bob"),
                        4,
                        600,
                        MAX_SLOT_POOL_SIZE + 1,
                        2,
                        true,
                        false,
                    ),
                ),
            ),
            (
                "renew capacity above MAX_SLOT_POOL_SIZE",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-cap-max-ren",
                    "ann",
                    WitnessKind::OpCommit,
                    renew_payload(
                        "build",
                        "slot-3",
                        "ann",
                        Some("s-ann"),
                        3,
                        600,
                        MAX_SLOT_POOL_SIZE + 1,
                        1,
                    ),
                ),
            ),
            (
                "renew over capacity (in_use 1 > capacity 0)",
                mk_rec(
                    next_seq,
                    &head_hash,
                    "op-bad-ren-over-zero",
                    "ann",
                    WitnessKind::OpCommit,
                    renew_payload("build", "slot-3", "ann", Some("s-ann"), 3, 600, 0, 1),
                ),
            ),
        ];

        for (label, bad_rec) in bad_cases {
            let mut damaged_log = base.clone();
            damaged_log.push(bad_rec);
            let Err(err) = HostedAtlas::rebuild_from_records(&damaged_log) else {
                panic!("must refuse damaged slot record: {label}");
            };
            assert!(
                matches!(err, PlaneError::ChainTampered(_)),
                "{label}: expected ChainTampered, got {err:?}"
            );
        }

        // Controls at exact boundary values: `capacity == MAX_SLOT_POOL_SIZE` on acquire/renew
        // and `active_in_pool == capacity` on renew must all replay cleanly.
        let mut ok_acq_max = base.clone();
        ok_acq_max.push(mk_rec(
            next_seq,
            &head_hash,
            "op-ok-cap-max-acq",
            "bob",
            WitnessKind::OpCommit,
            acquire_payload(
                "build",
                "slot-4",
                "bob",
                Some("s-bob"),
                4,
                600,
                MAX_SLOT_POOL_SIZE,
                2,
                true,
                false,
            ),
        ));
        let rebuilt_acq_max =
            HostedAtlas::rebuild_from_records(&ok_acq_max).expect("capacity == MAX on acquire");
        assert_eq!(rebuilt_acq_max.slots.in_pool("build").count(), 2);

        let mut ok_ren_max = base.clone();
        ok_ren_max.push(mk_rec(
            next_seq,
            &head_hash,
            "op-ok-cap-max-ren",
            "ann",
            WitnessKind::OpCommit,
            renew_payload(
                "build",
                "slot-3",
                "ann",
                Some("s-ann"),
                3,
                600,
                MAX_SLOT_POOL_SIZE,
                1,
            ),
        ));
        let rebuilt_ren_max =
            HostedAtlas::rebuild_from_records(&ok_ren_max).expect("capacity == MAX on renew");
        assert_eq!(
            rebuilt_ren_max.slots.get("slot-3").unwrap().expires_at_ms,
            600
        );

        let mut ok_ren_exact = base.clone();
        ok_ren_exact.push(mk_rec(
            next_seq,
            &head_hash,
            "op-ok-ren-exact",
            "ann",
            WitnessKind::OpCommit,
            renew_payload("build", "slot-3", "ann", Some("s-ann"), 3, 600, 1, 1),
        ));
        let rebuilt_ren_exact = HostedAtlas::rebuild_from_records(&ok_ren_exact)
            .expect("in_use == capacity == 1 on renew");
        assert_eq!(
            rebuilt_ren_exact.slots.get("slot-3").unwrap().expires_at_ms,
            600
        );

        // Nonzero over-capacity `apply_renew` (`active_in_pool 2 > capacity 1`) must fail
        // closed, while the matching `capacity == 2` control replays cleanly.
        let mut two_active = base.clone();
        two_active.push(mk_rec(
            next_seq,
            &head_hash,
            "op-ok-two-active",
            "bob",
            WitnessKind::OpCommit,
            acquire_payload(
                "build",
                "slot-4",
                "bob",
                Some("s-bob"),
                4,
                600,
                2,
                2,
                true,
                false,
            ),
        ));
        let two_head = two_active.last().unwrap().record_hash.clone();
        let two_seq = next_seq + 1;

        let mut two_ren_ok = two_active.clone();
        two_ren_ok.push(mk_rec(
            two_seq,
            &two_head,
            "op-ok-ren-two",
            "ann",
            WitnessKind::OpCommit,
            renew_payload("build", "slot-3", "ann", Some("s-ann"), 3, 650, 2, 2),
        ));
        let rebuilt_two_ok = HostedAtlas::rebuild_from_records(&two_ren_ok)
            .expect("in_use == capacity == 2 on renew");
        assert_eq!(
            rebuilt_two_ok.slots.get("slot-3").unwrap().expires_at_ms,
            650
        );

        let mut two_ren_over = two_active;
        two_ren_over.push(mk_rec(
            two_seq,
            &two_head,
            "op-bad-ren-two-over-one",
            "ann",
            WitnessKind::OpCommit,
            renew_payload("build", "slot-3", "ann", Some("s-ann"), 3, 650, 1, 2),
        ));
        assert!(matches!(
            HostedAtlas::rebuild_from_records(&two_ren_over),
            Err(PlaneError::ChainTampered(_))
        ));

        // Empty-log jump (starting at slot-2 / token 2 instead of 1) must also fail closed.
        let empty_jump = vec![mk_rec(
            1,
            GENESIS_HASH,
            "op-bad-empty-jump",
            "bob",
            WitnessKind::OpCommit,
            acquire_payload(
                "build",
                "slot-2",
                "bob",
                Some("s-bob"),
                2,
                600,
                1,
                1,
                true,
                false,
            ),
        )];
        assert!(matches!(
            HostedAtlas::rebuild_from_records(&empty_jump),
            Err(PlaneError::ChainTampered(_))
        ));
    }

    /// Catches a `Sessions::alive` that returns `Ok(())` for an unknown session ID
    /// (causing `SlotGrant::is_live` to treat a slot bound to an unregistered session
    /// as live and `SlotTable::expirations_in_pool` to skip expiring it).
    #[test]
    fn fos_lvb12_unknown_session_slot_grant_is_never_live() {
        let sessions = Sessions::default();
        let err = sessions
            .alive("sess_ghost", 100)
            .expect_err("unknown session id must not be alive");
        assert_eq!(err.code, "SESSION_UNKNOWN");

        let mut table = SlotTable::default();
        let acq = mk_rec(
            1,
            GENESIS_HASH,
            "op-ghost-1",
            "ann",
            WitnessKind::OpCommit,
            acquire_payload(
                "build",
                "slot-1",
                "ann",
                Some("sess_ghost"),
                1,
                10_000,
                1,
                1,
                true,
                false,
            ),
        );
        table.apply(&acq).expect("valid slot.acquire record");
        let grant = table.get("slot-1").expect("slot-1 active");
        assert!(
            !grant.is_live(&sessions, 100, 100),
            "grant bound to unknown session must never be live"
        );
        let expired = table.expirations_in_pool("build", &sessions, 100, 100);
        assert_eq!(expired.len(), 1);
        assert_eq!(
            expired[0].get("slot_id").and_then(JsonValue::as_str),
            Some("slot-1")
        );
        assert_eq!(
            expired[0].get("reason").and_then(JsonValue::as_str),
            Some("session_expired")
        );
    }

    /// Catches an `expirations_in_pool` that emits `slot.expire(reason: "session_expired")`
    /// when the wall clock is merely set back before a session's `issued_at_ms` (without
    /// proof of expiry), rather than only when the session or an ancestor is `expired_for_good`,
    /// past `expires_ms`, or unknown.
    #[test]
    fn fos_lvb12_clock_before_session_issued_does_not_emit_slot_expire() {
        let mut sessions = Sessions::default();
        let reg = mk_rec(
            1,
            GENESIS_HASH,
            "op-reg-1",
            "ann",
            WitnessKind::SessionRegister,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_1")),
                ("alias", JsonValue::str_val("ann")),
                ("zone_id", JsonValue::str_val("hosted_zone_1")),
                ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                ("secret_digest", JsonValue::str_val("d-ann-1")),
                ("channel", JsonValue::str_val("agent")),
                ("issued_at_ms", JsonValue::from(100_000_u64)),
                ("expires_ms", JsonValue::from(200_000_u64)),
            ]),
        );
        sessions.apply(&reg).expect("valid SessionRegister");

        let mut table = SlotTable::default();
        let acq = mk_rec(
            2,
            &reg.record_hash,
            "op-acq-1",
            "ann",
            WitnessKind::OpCommit,
            acquire_payload(
                "build",
                "slot-1",
                "ann",
                Some("sess_1"),
                1,
                50_000,
                1,
                1,
                true,
                false,
            ),
        );
        table.apply(&acq).expect("valid slot.acquire");
        let grant = table.get("slot-1").expect("slot-1 active");

        // Clock set back before `issued_at_ms` (99_999 < 100_000) while slot TTL is live:
        // `alive` refuses `SESSION_CLOCK_BEHIND`, `grant.is_live` is `false`, yet
        // `expirations_in_pool` emits NO `slot.expire` event.
        assert_eq!(
            sessions.alive("sess_1", 99_999).unwrap_err().code,
            "SESSION_CLOCK_BEHIND"
        );
        assert!(!grant.is_live(&sessions, 10_000, 99_999));
        assert!(
            table
                .expirations_in_pool("build", &sessions, 10_000, 99_999)
                .is_empty(),
            "clock before issued_ms must not emit slot.expire"
        );

        // If the slot's own TTL passes while clock is before `issued_ms`, `ttl_expired` fires.
        let ttl_exp = table.expirations_in_pool("build", &sessions, 50_000, 99_999);
        assert_eq!(ttl_exp.len(), 1);
        assert_eq!(
            ttl_exp[0].get("reason").and_then(JsonValue::as_str),
            Some("ttl_expired")
        );

        // Once clock reaches `expires_ms` (200_000), `session_expired` fires.
        let sess_exp = table.expirations_in_pool("build", &sessions, 10_000, 200_000);
        assert_eq!(sess_exp.len(), 1);
        assert_eq!(
            sess_exp[0].get("reason").and_then(JsonValue::as_str),
            Some("session_expired")
        );

        // Once a later record proves time reached `expires_ms`, `expired_for_good` holds even
        // if the clock is set back again before `issued_at_ms`.
        let prove = mk_rec(
            3,
            &acq.record_hash,
            "op-reg-2",
            "bob",
            WitnessKind::SessionRegister,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_2")),
                ("alias", JsonValue::str_val("bob")),
                ("zone_id", JsonValue::str_val("hosted_zone_2")),
                ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                ("secret_digest", JsonValue::str_val("d-bob-1")),
                ("channel", JsonValue::str_val("agent")),
                ("issued_at_ms", JsonValue::from(200_000_u64)),
                ("expires_ms", JsonValue::from(300_000_u64)),
            ]),
        );
        sessions
            .apply(&prove)
            .expect("valid proving SessionRegister");
        let proved_exp = table.expirations_in_pool("build", &sessions, 10_000, 99_999);
        assert_eq!(proved_exp.len(), 1);
        assert_eq!(
            proved_exp[0].get("reason").and_then(JsonValue::as_str),
            Some("session_expired")
        );
    }
}
