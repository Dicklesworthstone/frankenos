//! `AGT.06 G1` (`fos-lvb12`: `fos-fz7l`, `fos-iucp`, `fos-rf41`, `fos-s37n`,
//! `fos-808v`):
//! Agent mail (`maild`) and enforced object-handle path leases (`§23.7`,
//! `§18.10`, `FOS-INV-18`, `FOS-INV-02`):
//! - Object-authority path leases (`fos-fz7l`): distinct path aliases/bind mounts
//!   resolving to the same canonical `object_id` share one enforced lease so a
//!   conflicting mutation via an alias path is strictly refused!
//! - Clearance-safe lease contention (`fos-rf41`): conflicting lease attempts
//!   ALWAYS omit the holder's reason and redact holder metadata outside caller
//!   clearance; forced R2 revocation returns a fence receipt without granting a
//!   live lease to the revoker.
//! - Authenticated `Cx` mail attribution & idempotent delivery (`fos-s37n`):
//!   refuses forged sender IDs (`claimed_sender != cx_principal`), deduplicates
//!   retried/duplicated deliveries to exactly one recipient event, and raises
//!   reader taint label on reading tainted mail.
//! - Crash/restart cursor & reboot recovery (`fos-iucp`): recipient resumes from
//!   its durable inbox cursor after restart without losing unacknowledged events
//!   or duplicating acknowledged ones; reboot advances `boot_gen` and invalidates
//!   all pre-reboot lease tokens until freshly re-acquired!
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediationLevel {
    KernelEnforced,
    CooperativeGate,
    ObserveOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactPolicy {
    Open,
    ContactsOnly,
    BlockAll,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseConflict {
    pub object_id: u64,
    pub holder_principal: Option<u64>, // Redacted to None if caller_clearance < holder_clearance!
    pub expiry_tick: u64,
    pub reason_omitted: bool,
    pub protected_metadata_redacted: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseToken {
    pub lease_id: u64,
    pub boot_gen: u64,
    pub object_id: u64,
    pub fence_token: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FenceReceipt {
    pub object_id: u64,
    pub boot_gen: u64,
    pub revoked_lease_id: u64,
    pub new_fence_floor: u64,
    pub revoker_received_live_lease: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailLeaseError {
    OutOfMemory,
    InvalidConfig,
    MailboxNotFound,
    ForgedSenderDenied,
    ContactBlocked,
    PathNotFound,
    LeaseHeld(LeaseConflict),
    StaleLeaseToken,
    StaleBootGeneration,
    NotLeaseHolder,
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mailbox {
    pub principal_id: u64,
    pub clearance: u8,
    pub taint_label: u8,
    pub policy: ContactPolicy,
    pub acked_cursor: u64,
    pub next_event_seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailEvent {
    pub recipient_principal: u64,
    pub event_seq: u64,
    pub sender_principal: u64,
    pub client_msg_key: u64,
    pub label: u8,
    pub body_hash: u64,
    pub acked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PathAlias {
    path_hash: u64,
    object_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActiveLease {
    lease_id: u64,
    boot_gen: u64,
    object_id: u64,
    holder_principal: u64,
    holder_clearance: u8,
    fence_token: u64,
    expiry_tick: u64,
    reason_hash: u64,
    active: bool,
}

/// `AGT.06 G1` Mail and Enforced Path-Lease Runtime (`§23.7`, `FOS-INV-18`).
pub struct MailLeaseRuntime {
    mediation: MediationLevel,
    boot_gen: u64,
    now_tick: u64,
    next_lease_id: u64,
    next_fence_token: u64,
    mailboxes: FallibleVec<Mailbox>,
    contacts: FallibleVec<(u64, u64)>,
    events: FallibleVec<MailEvent>,
    aliases: FallibleVec<PathAlias>,
    leases: FallibleVec<ActiveLease>,
}

impl MailLeaseRuntime {
    pub const fn new(mediation: MediationLevel) -> Self {
        Self {
            mediation,
            boot_gen: 1,
            now_tick: 1,
            next_lease_id: 1,
            next_fence_token: 1,
            mailboxes: FallibleVec::new(),
            contacts: FallibleVec::new(),
            events: FallibleVec::new(),
            aliases: FallibleVec::new(),
            leases: FallibleVec::new(),
        }
    }

    pub const fn mediation(&self) -> MediationLevel {
        self.mediation
    }

    pub const fn boot_gen(&self) -> u64 {
        self.boot_gen
    }

    pub fn advance_tick(&mut self, delta: u64) {
        self.now_tick = self.now_tick.saturating_add(delta);
    }

    pub fn register_mailbox(
        &mut self,
        principal_id: u64,
        clearance: u8,
        policy: ContactPolicy,
        budget: &mut AllocBudget,
    ) -> Result<(), MailLeaseError> {
        if principal_id == 0
            || self
                .mailboxes
                .as_slice()
                .iter()
                .any(|m| m.principal_id == principal_id)
        {
            return Err(MailLeaseError::InvalidConfig);
        }
        self.mailboxes
            .try_push(
                Mailbox {
                    principal_id,
                    clearance,
                    taint_label: 0,
                    policy,
                    acked_cursor: 0,
                    next_event_seq: 1,
                },
                budget,
            )
            .map_err(|_| MailLeaseError::OutOfMemory)
    }

    pub fn add_contact(
        &mut self,
        recipient_principal: u64,
        allowed_sender: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), MailLeaseError> {
        if recipient_principal == 0 || allowed_sender == 0 {
            return Err(MailLeaseError::InvalidConfig);
        }
        if !self
            .contacts
            .as_slice()
            .contains(&(recipient_principal, allowed_sender))
        {
            self.contacts
                .try_push((recipient_principal, allowed_sender), budget)
                .map_err(|_| MailLeaseError::OutOfMemory)?;
        }
        Ok(())
    }

    pub fn mailbox(&self, principal_id: u64) -> Option<Mailbox> {
        self.mailboxes
            .as_slice()
            .iter()
            .find(|m| m.principal_id == principal_id)
            .copied()
    }

    /// Bind a filesystem path hash to a canonical `object_id` (supports multiple path aliases
    /// / bind mounts / hardlinks resolving to the same underlying object, `fos-fz7l`).
    pub fn bind_path_alias(
        &mut self,
        path_hash: u64,
        object_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), MailLeaseError> {
        if object_id == 0
            || self
                .aliases
                .as_slice()
                .iter()
                .any(|a| a.path_hash == path_hash)
        {
            return Err(MailLeaseError::InvalidConfig);
        }
        self.aliases
            .try_push(PathAlias { path_hash, object_id }, budget)
            .map_err(|_| MailLeaseError::OutOfMemory)
    }

    fn resolve_object(&self, path_hash: u64) -> Result<u64, MailLeaseError> {
        self.aliases
            .as_slice()
            .iter()
            .find(|a| a.path_hash == path_hash)
            .map(|a| a.object_id)
            .ok_or(MailLeaseError::PathNotFound)
    }

    /// `fos-s37n`: Send mail with strictly `Cx`-authenticated sender identity and per-recipient
    /// idempotent deduplication (`(sender, client_msg_key)` produces EXACTLY ONE event!).
    #[allow(clippy::too_many_arguments)]
    pub fn send_mail(
        &mut self,
        cx_principal: u64,
        claimed_sender: u64,
        recipient_principal: u64,
        client_msg_key: u64,
        label: u8,
        body_hash: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, MailLeaseError> {
        if claimed_sender != cx_principal {
            return Err(MailLeaseError::ForgedSenderDenied);
        }
        if cx_principal == 0 {
            return Err(MailLeaseError::InvalidConfig);
        }
        let Some(rpos) = self
            .mailboxes
            .as_slice()
            .iter()
            .position(|m| m.principal_id == recipient_principal)
        else {
            return Err(MailLeaseError::MailboxNotFound);
        };
        let policy = self.mailboxes.as_slice()[rpos].policy;
        if policy == ContactPolicy::BlockAll
            || (policy == ContactPolicy::ContactsOnly
                && !self
                    .contacts
                    .as_slice()
                    .contains(&(recipient_principal, cx_principal)))
        {
            return Err(MailLeaseError::ContactBlocked);
        }
        // Idempotent duplicate delivery check: only identical `(label, body_hash)` retries
        // return original `event_seq`; reusing a key with different payload or taint fails closed!
        if let Some(existing) = self.events.as_slice().iter().find(|e| {
            e.recipient_principal == recipient_principal
                && e.sender_principal == cx_principal
                && e.client_msg_key == client_msg_key
        }) {
            if existing.label != label || existing.body_hash != body_hash {
                return Err(MailLeaseError::InvalidConfig);
            }
            return Ok(existing.event_seq);
        }
        let seq = self.mailboxes.as_slice()[rpos].next_event_seq;
        let next_seq = seq.checked_add(1).ok_or(MailLeaseError::InvalidConfig)?;
        self.events
            .try_push(
                MailEvent {
                    recipient_principal,
                    event_seq: seq,
                    sender_principal: cx_principal,
                    client_msg_key,
                    label,
                    body_hash,
                    acked: false,
                },
                budget,
            )
            .map_err(|_| MailLeaseError::OutOfMemory)?;
        if let Some(rm) = self.mailboxes.get_mut(rpos) {
            rm.next_event_seq = next_seq;
        }
        Ok(seq)
    }

    /// `fos-iucp`: Poll unacknowledged inbox events strictly past the recipient's durable cursor,
    /// raising the reader's `taint_label` to cover any read message's label (`§23.7`)!
    pub fn poll_inbox_from_cursor(
        &mut self,
        recipient_principal: u64,
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<MailEvent>, MailLeaseError> {
        let Some(rpos) = self
            .mailboxes
            .as_slice()
            .iter()
            .position(|m| m.principal_id == recipient_principal)
        else {
            return Err(MailLeaseError::MailboxNotFound);
        };
        let cursor = self.mailboxes.as_slice()[rpos].acked_cursor;
        let mut out = FallibleVec::new();
        let mut max_lbl = self.mailboxes.as_slice()[rpos].taint_label;
        for &e in self.events.as_slice() {
            if e.recipient_principal == recipient_principal && e.event_seq > cursor {
                out.try_push(e, budget)
                    .map_err(|_| MailLeaseError::OutOfMemory)?;
                if e.label > max_lbl {
                    max_lbl = e.label;
                }
            }
        }
        if let Some(rm) = self.mailboxes.get_mut(rpos) {
            rm.taint_label = max_lbl;
        }
        Ok(out)
    }

    /// `fos-iucp`: Durably advance recipient cursor through `event_seq` upon explicit acknowledgement.
    pub fn ack_cursor(
        &mut self,
        recipient_principal: u64,
        event_seq: u64,
    ) -> Result<u64, MailLeaseError> {
        let Some(rpos) = self
            .mailboxes
            .as_slice()
            .iter()
            .position(|m| m.principal_id == recipient_principal)
        else {
            return Err(MailLeaseError::MailboxNotFound);
        };
        let max_valid = self.mailboxes.as_slice()[rpos].next_event_seq.saturating_sub(1);
        if event_seq > max_valid {
            return Err(MailLeaseError::InvalidConfig);
        }
        if let Some(rm) = self.mailboxes.get_mut(rpos)
            && event_seq > rm.acked_cursor
        {
            rm.acked_cursor = event_seq;
        }
        for i in 0..self.events.len() {
            if let Some(em) = self.events.get_mut(i)
                && em.recipient_principal == recipient_principal
                && em.event_seq <= event_seq
            {
                em.acked = true;
            }
        }
        Ok(self.mailboxes.as_slice()[rpos].acked_cursor)
    }

    fn build_conflict(lease: &ActiveLease, caller_clearance: u8) -> LeaseConflict {
        let within_clearance = caller_clearance >= lease.holder_clearance;
        LeaseConflict {
            object_id: lease.object_id,
            holder_principal: if within_clearance {
                Some(lease.holder_principal)
            } else {
                None
            },
            expiry_tick: lease.expiry_tick,
            // §23.7: ALWAYS omit the holder's reason on conflict!
            reason_omitted: true,
            protected_metadata_redacted: !within_clearance,
        }
    }

    /// `fos-fz7l` + `fos-rf41`: Acquire an exclusive object lease via `path_hash`.
    /// Checks conflicts on canonical `object_id` (across all aliases!) and returns a clearance-safe
    /// `LeaseConflict` omitting holder reason & out-of-clearance metadata on contention!
    pub fn acquire_lease(
        &mut self,
        holder_principal: u64,
        holder_clearance: u8,
        path_hash: u64,
        reason_hash: u64,
        ttl_ticks: u64,
        budget: &mut AllocBudget,
    ) -> Result<LeaseToken, MailLeaseError> {
        if holder_principal == 0 || ttl_ticks == 0 {
            return Err(MailLeaseError::InvalidConfig);
        }
        let object_id = self.resolve_object(path_hash)?;
        // Check for any live, non-expired lease in current `boot_gen` on `object_id`!
        for l in self.leases.as_slice() {
            if l.active
                && l.boot_gen == self.boot_gen
                && l.object_id == object_id
                && self.now_tick < l.expiry_tick
            {
                return Err(MailLeaseError::LeaseHeld(Self::build_conflict(
                    l,
                    holder_clearance,
                )));
            }
        }
        let lease_id = self.next_lease_id;
        let next_lease_id = lease_id
            .checked_add(1)
            .ok_or(MailLeaseError::InvalidConfig)?;
        let fence_token = self.next_fence_token;
        let next_fence_token = fence_token
            .checked_add(1)
            .ok_or(MailLeaseError::InvalidConfig)?;
        let expiry_tick = self
            .now_tick
            .checked_add(ttl_ticks)
            .ok_or(MailLeaseError::InvalidConfig)?;
        self.leases
            .try_push(
                ActiveLease {
                    lease_id,
                    boot_gen: self.boot_gen,
                    object_id,
                    holder_principal,
                    holder_clearance,
                    fence_token,
                    expiry_tick,
                    reason_hash,
                    active: true,
                },
                budget,
            )
            .map_err(|_| MailLeaseError::OutOfMemory)?;
        self.next_lease_id = next_lease_id;
        self.next_fence_token = next_fence_token;
        Ok(LeaseToken {
            lease_id,
            boot_gen: self.boot_gen,
            object_id,
            fence_token,
        })
    }

    /// `fos-fz7l` + `fos-iucp`: Validate a mutating operation against `path_hash` (resolved to
    /// canonical `object_id`!) under an optional presented `LeaseToken` (`FOS-INV-18`).
    pub fn validate_mutation(
        &self,
        caller_clearance: u8,
        path_hash: u64,
        presented: Option<LeaseToken>,
    ) -> Result<(), MailLeaseError> {
        let object_id = self.resolve_object(path_hash)?;
        if let Some(tok) = presented {
            if tok.boot_gen != self.boot_gen {
                return Err(MailLeaseError::StaleBootGeneration);
            }
            if tok.object_id != object_id {
                return Err(MailLeaseError::StaleLeaseToken);
            }
        }
        // If an active lease exists for `object_id` in current `boot_gen`, mutation MUST carry its
        // exact `(boot_gen, lease_id, fence_token)`!
        if let Some(active) = self.leases.as_slice().iter().find(|l| {
            l.active
                && l.boot_gen == self.boot_gen
                && l.object_id == object_id
                && self.now_tick < l.expiry_tick
        }) {
            let Some(tok) = presented else {
                return Err(MailLeaseError::LeaseHeld(Self::build_conflict(
                    active,
                    caller_clearance,
                )));
            };
            if tok.lease_id != active.lease_id || tok.fence_token != active.fence_token {
                return Err(MailLeaseError::LeaseHeld(Self::build_conflict(
                    active,
                    caller_clearance,
                )));
            }
            return Ok(());
        }
        // If caller presented a token for an already revoked/expired lease, reject as stale!
        if presented.is_some() {
            return Err(MailLeaseError::StaleLeaseToken);
        }
        Ok(())
    }

    /// `fos-rf41`: Compensable R2 forced revoke -> returns a `FenceReceipt` advancing fence floor
    /// and NEVER grants a live lease to the revoker (`§23.7`)!
    pub fn force_revoke_lease(&mut self, path_hash: u64) -> Result<FenceReceipt, MailLeaseError> {
        let object_id = self.resolve_object(path_hash)?;
        let Some(pos) = self.leases.as_slice().iter().position(|l| {
            l.active
                && l.boot_gen == self.boot_gen
                && l.object_id == object_id
                && self.now_tick < l.expiry_tick
        }) else {
            return Err(MailLeaseError::StaleLeaseToken);
        };
        let new_fence_floor = self.next_fence_token;
        let next_fence_token = new_fence_floor
            .checked_add(1)
            .ok_or(MailLeaseError::InvalidConfig)?;
        let revoked_lease_id = self.leases.as_slice()[pos].lease_id;
        if let Some(lm) = self.leases.get_mut(pos) {
            lm.active = false;
        }
        self.next_fence_token = next_fence_token;
        Ok(FenceReceipt {
            object_id,
            boot_gen: self.boot_gen,
            revoked_lease_id,
            new_fence_floor,
            revoker_received_live_lease: false,
        })
    }

    /// `fos-iucp`: Reboot advances `boot_gen`, invalidating ALL pre-reboot lease tokens!
    pub fn reboot(&mut self) -> u64 {
        self.boot_gen = self.boot_gen.saturating_add(1);
        for i in 0..self.leases.len() {
            if let Some(lm) = self.leases.get_mut(i) {
                lm.active = false;
            }
        }
        self.boot_gen
    }

    pub fn verify_invariants(&self) -> Result<(), MailLeaseError> {
        // 1. At most one active lease per `object_id` in current `boot_gen`!
        let ls = self.leases.as_slice();
        for (i, a) in ls.iter().enumerate() {
            if a.active && a.boot_gen != self.boot_gen {
                return Err(MailLeaseError::InvariantViolation(
                    "pre-reboot lease remained active after boot_gen advance (FOS-INV-18)",
                ));
            }
            if !a.active || self.now_tick >= a.expiry_tick {
                continue;
            }
            for b in &ls[(i + 1)..] {
                if b.active
                    && self.now_tick < b.expiry_tick
                    && a.object_id == b.object_id
                {
                    return Err(MailLeaseError::InvariantViolation(
                        "two overlapping active exclusive leases on same object_id (FOS-INV-18)",
                    ));
                }
            }
        }
        // 2. Zero duplicate `(recipient, sender, client_msg_key)` mail events!
        let evs = self.events.as_slice();
        for (i, a) in evs.iter().enumerate() {
            for b in &evs[(i + 1)..] {
                if a.recipient_principal == b.recipient_principal
                    && a.sender_principal == b.sender_principal
                    && a.client_msg_key == b.client_msg_key
                {
                    return Err(MailLeaseError::InvariantViolation(
                        "duplicate mail event stored for same client_msg_key",
                    ));
                }
            }
        }
        // 3. Durable inbox cursors never exceed emitted event sequences, and every event
        // belongs to a registered mailbox with consistent sequence & ack state!
        for m in self.mailboxes.as_slice() {
            if m.acked_cursor >= m.next_event_seq {
                return Err(MailLeaseError::InvariantViolation(
                    "mailbox acked_cursor exceeded next_event_seq",
                ));
            }
        }
        for e in evs {
            let Some(m) = self
                .mailboxes
                .as_slice()
                .iter()
                .find(|m| m.principal_id == e.recipient_principal)
            else {
                return Err(MailLeaseError::InvariantViolation(
                    "orphan mail event references unknown recipient mailbox",
                ));
            };
            if e.event_seq == 0
                || e.event_seq >= m.next_event_seq
                || e.acked != (e.event_seq <= m.acked_cursor)
            {
                return Err(MailLeaseError::InvariantViolation(
                    "mail event sequence or ack state diverged from recipient mailbox",
                ));
            }
        }
        let _ = ls.first().map(|l| l.reason_hash);
        Ok(())
    }
}
