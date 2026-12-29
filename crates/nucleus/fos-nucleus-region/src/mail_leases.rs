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
use fos_nucleus_collections::{FallibleMap, FallibleVec};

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
pub enum SubmissionMode {
    Live,
    Simulated,
}

/// Appendix D.2 admission identity sitting ABOVE the recipient mailbox cursor (`fos-3a9uy`).
/// Within one `(principal, session_id, idempotency_epoch, interface_major, method_id, mode,
/// client_msg_key)`, changing recipient, payload, or label is a semantic conflict (exit code 4)
/// with zero second enqueue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct D2AdmissionKey {
    pub principal: u64,
    pub session_id: u64,
    pub idempotency_epoch: u64,
    pub interface_major: u16,
    pub method_id: u16,
    pub mode: SubmissionMode,
    pub client_msg_key: u64,
}

impl D2AdmissionKey {
    pub const DEFAULT_MAIL_SEND_METHOD: u16 = 1;

    const fn session(self) -> (u64, u64) {
        (self.principal, self.session_id)
    }

    pub const fn default_live_send(principal: u64, client_msg_key: u64) -> Self {
        Self {
            principal,
            session_id: 0,
            idempotency_epoch: 1,
            interface_major: 1,
            method_id: Self::DEFAULT_MAIL_SEND_METHOD,
            mode: SubmissionMode::Live,
            client_msg_key,
        }
    }
}

/// Canonical semantic mail request bound to a [`D2AdmissionKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SemanticMailArgs {
    pub recipient_principal: u64,
    pub label: u8,
    pub body_hash: u64,
}

/// Durable Appendix D.2 disposition retained across compaction and restart (`fos-3a9uy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionDisposition {
    /// Reply lost after possible dispatch: exit code 11 (`wrote=unknown`, `retryable=false`),
    /// query by key, NEVER resend!
    UnknownOutcome { probe_ref: u64 },
    /// DB commit succeeded while deferred Git archive publication is still pending: exit code 12.
    PendingPublication {
        db_receipt_seq: u64,
        recipient_principal: u64,
        label: u8,
        body_hash: u64,
    },
    /// Terminal committed outcome (DB + archive publication complete): exit code 0, replayed
    /// ONLY after rechecking current caller disclosure rights.
    TerminalCommitted {
        db_receipt_seq: u64,
        recipient_principal: u64,
        label: u8,
        body_hash: u64,
    },
    /// Simulated dry-run/preview disposition (never populates or mutates live state).
    SimulatedPreview {
        recipient_principal: u64,
        label: u8,
        body_hash: u64,
    },
}

/// Typed reply from D.2 mail admission or key-based status query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionReply {
    AcceptedFresh {
        event_seq: u64,
        archive_pending: bool,
        exit_code: u8,
    },
    Pending {
        db_receipt_seq: u64,
        recipient_principal: u64,
        exit_code: u8,
    },
    UnknownOutcome {
        probe_ref: u64,
        wrote_unknown: bool,
        retryable: bool,
        exit_code: u8,
    },
    TerminalReplay {
        db_receipt_seq: u64,
        recipient_principal: u64,
        label: u8,
        body_hash: u64,
        replayed: bool,
        exit_code: u8,
    },
    /// Caller's disclosure rights narrowed after original commit: withhold stored payload/label
    /// without re-dispatching the effect!
    TerminalReplayDisclosureWithheld {
        db_receipt_seq: u64,
        replayed: bool,
        withheld: bool,
        exit_code: u8,
    },
    SimulatedOnly {
        replayed: bool,
        exit_code: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AdmissionRecord {
    key: D2AdmissionKey,
    args: SemanticMailArgs,
    disposition: AdmissionDisposition,
}

impl AdmissionRecord {
    fn pins_epoch(&self) -> bool {
        matches!(
            self.disposition,
            AdmissionDisposition::PendingPublication { .. }
                | AdmissionDisposition::UnknownOutcome { .. }
        )
    }

    fn matches_delivery(&self, event: Option<&MailEvent>) -> bool {
        match self.disposition {
            AdmissionDisposition::UnknownOutcome { .. } => {
                self.key.mode == SubmissionMode::Live && event.is_none()
            }
            AdmissionDisposition::SimulatedPreview {
                recipient_principal,
                label,
                body_hash,
            } => {
                self.key.mode == SubmissionMode::Simulated
                    && event.is_none()
                    && recipient_principal == self.args.recipient_principal
                    && label == self.args.label
                    && body_hash == self.args.body_hash
            }
            AdmissionDisposition::PendingPublication {
                db_receipt_seq,
                recipient_principal,
                label,
                body_hash,
            }
            | AdmissionDisposition::TerminalCommitted {
                db_receipt_seq,
                recipient_principal,
                label,
                body_hash,
            } => {
                self.key.mode == SubmissionMode::Live
                    && recipient_principal == self.args.recipient_principal
                    && label == self.args.label
                    && body_hash == self.args.body_hash
                    && event.is_some_and(|e| {
                        e.event_seq == db_receipt_seq
                            && e.recipient_principal == recipient_principal
                            && e.label == label
                            && e.body_hash == body_hash
                    })
            }
        }
    }
}

/// Keep the full key for the delivery oracle without exposing the sender's
/// session, epoch or method in the recipient's inbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Delivery {
    key: D2AdmissionKey,
    event: MailEvent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailLeaseError {
    OutOfMemory,
    InvalidConfig,
    MailboxNotFound,
    ForgedSenderDenied,
    PrincipalRevoked,
    DisclosureDenied,
    ContactBlocked,
    /// Appendix D.2 exit code 4: same scoped key reused for a different recipient, payload, or label.
    AdmissionConflict,
    /// This session has already closed the entire retry epoch.
    AdmissionExpired,
    /// Bounded admission store cannot evict required duplicate protection; refuse fresh admission!
    AdmissionStoreFull,
    PathNotFound,
    LeaseHeld(LeaseConflict),
    StaleLeaseToken,
    StaleBootGeneration,
    NotLeaseHolder,
    InvariantViolation(&'static str),
}

impl MailLeaseError {
    /// Exact Appendix D.2 exit code dictionary mapping.
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::InvalidConfig => 2,
            Self::MailboxNotFound | Self::PathNotFound => 3,
            Self::AdmissionConflict
            | Self::AdmissionExpired
            | Self::LeaseHeld(_)
            | Self::StaleLeaseToken
            | Self::StaleBootGeneration => 4,
            Self::ForgedSenderDenied
            | Self::PrincipalRevoked
            | Self::DisclosureDenied
            | Self::ContactBlocked
            | Self::NotLeaseHolder => 5,
            Self::OutOfMemory | Self::AdmissionStoreFull => 6,
            Self::InvariantViolation(_) => 16,
        }
    }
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

/// `AGT.06 G1` Mail and Enforced Path-Lease Runtime (`§23.7`, `FOS-INV-18`, Appendix D.2).
pub struct MailLeaseRuntime {
    mediation: MediationLevel,
    boot_gen: u64,
    now_tick: u64,
    next_lease_id: u64,
    next_fence_token: u64,
    next_probe_ref: u64,
    max_admission_entries: Option<usize>,
    mailboxes: FallibleVec<Mailbox>,
    contacts: FallibleVec<(u64, u64)>,
    revoked_principals: FallibleVec<u64>,
    // A missing cut permits epoch zero. A retired session must never become
    // indistinguishable from a session that has not submitted anything yet.
    retired_through: FallibleMap<(u64, u64), Option<u64>>,
    admissions: FallibleVec<AdmissionRecord>,
    events: FallibleVec<Delivery>,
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
            next_probe_ref: 1,
            max_admission_entries: None,
            mailboxes: FallibleVec::new(),
            contacts: FallibleVec::new(),
            revoked_principals: FallibleVec::new(),
            retired_through: FallibleMap::new(),
            admissions: FallibleVec::new(),
            events: FallibleVec::new(),
            aliases: FallibleVec::new(),
            leases: FallibleVec::new(),
        }
    }

    /// Bound both live records and session fences. When either table fills,
    /// refuse growth instead of evicting duplicate protection.
    pub fn set_max_admission_entries(&mut self, cap: Option<usize>) {
        self.max_admission_entries = cap;
    }

    pub fn admission_count(&self) -> usize {
        self.admissions.len()
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    /// Count of accepted DB commits whose deferred archive publication is still pending (`fos-q9ba0`).
    pub fn pending_archive_count(&self) -> usize {
        self.admissions
            .as_slice()
            .iter()
            .filter(|r| {
                matches!(
                    r.disposition,
                    AdmissionDisposition::PendingPublication { .. }
                )
            })
            .count()
    }

    /// Verify that a saved D.2 admission receipt belongs to the exact `(key, recipient_principal,
    /// db_receipt_seq)` tuple so exchanging receipts across two recipients that both have event 1
    /// and equal body digests fails closed (`fos-q9ba0` AC #4).
    pub fn verify_receipt_binding(
        &self,
        key: D2AdmissionKey,
        expected_recipient: u64,
        expected_seq: u64,
    ) -> Result<(), MailLeaseError> {
        let Some(rec) = self.admissions.as_slice().iter().find(|r| r.key == key) else {
            return Err(MailLeaseError::InvalidConfig);
        };
        match rec.disposition {
            AdmissionDisposition::PendingPublication {
                db_receipt_seq,
                recipient_principal,
                ..
            }
            | AdmissionDisposition::TerminalCommitted {
                db_receipt_seq,
                recipient_principal,
                ..
            } if db_receipt_seq == expected_seq && recipient_principal == expected_recipient => {
                Ok(())
            }
            _ => Err(MailLeaseError::AdmissionConflict),
        }
    }

    /// Revoke a principal's active credentials; subsequent sends or stored-data replays fail
    /// closed under current authority (`fos-3a9uy`).
    pub fn revoke_principal(
        &mut self,
        principal_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), MailLeaseError> {
        if principal_id == 0 {
            return Err(MailLeaseError::InvalidConfig);
        }
        if !self.revoked_principals.as_slice().contains(&principal_id) {
            self.revoked_principals
                .try_push(principal_id, budget)
                .map_err(|_| MailLeaseError::OutOfMemory)?;
        }
        let mut deactivated = false;
        for i in 0..self.leases.len() {
            if self.leases.as_slice()[i].active
                && self.leases.as_slice()[i].holder_principal == principal_id
                && let Some(l) = self.leases.get_mut(i)
            {
                l.active = false;
                deactivated = true;
            }
        }
        if deactivated {
            self.next_fence_token = self.next_fence_token.saturating_add(1);
        }
        Ok(())
    }

    pub fn is_principal_revoked(&self, principal_id: u64) -> bool {
        self.revoked_principals.as_slice().contains(&principal_id)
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
            .try_push(
                PathAlias {
                    path_hash,
                    object_id,
                },
                budget,
            )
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

    fn check_session(&self, key: D2AdmissionKey) -> Result<(), MailLeaseError> {
        if self.is_principal_revoked(key.principal) {
            return Err(MailLeaseError::PrincipalRevoked);
        }
        if let Some(Some(cut)) = self.retired_through.get(&key.session())
            && key.idempotency_epoch <= *cut
        {
            return Err(MailLeaseError::AdmissionExpired);
        }
        Ok(())
    }

    fn record_admission(
        &mut self,
        record: AdmissionRecord,
        budget: &mut AllocBudget,
    ) -> Result<(), MailLeaseError> {
        // Fund the complete change before publishing the new session. The
        // reserved push cannot grow the vector or consume another permit.
        self.admissions
            .try_reserve(1, budget)
            .map_err(|_| MailLeaseError::OutOfMemory)?;
        let session = record.key.session();
        if self.retired_through.get(&session).is_none() {
            self.retired_through
                .try_insert(session, None, budget)
                .map_err(|_| MailLeaseError::OutOfMemory)?;
        }
        self.admissions
            .try_push(record, budget)
            .map_err(|_| MailLeaseError::OutOfMemory)
    }

    fn replay_disposition_with_disclosure_check(
        &self,
        caller_clearance: u8,
        disp: AdmissionDisposition,
    ) -> Result<AdmissionReply, MailLeaseError> {
        match disp {
            AdmissionDisposition::UnknownOutcome { probe_ref } => {
                Ok(AdmissionReply::UnknownOutcome {
                    probe_ref,
                    wrote_unknown: true,
                    retryable: false,
                    exit_code: 11,
                })
            }
            AdmissionDisposition::PendingPublication { label, .. } if caller_clearance < label => {
                Err(MailLeaseError::DisclosureDenied)
            }
            AdmissionDisposition::PendingPublication {
                db_receipt_seq,
                recipient_principal,
                ..
            } => Ok(AdmissionReply::Pending {
                db_receipt_seq,
                recipient_principal,
                exit_code: 12,
            }),
            AdmissionDisposition::TerminalCommitted {
                db_receipt_seq,
                recipient_principal,
                label,
                body_hash,
            } => {
                // Appendix D.2: Recheck current disclosure rights BEFORE returning stored data!
                if caller_clearance < label {
                    Ok(AdmissionReply::TerminalReplayDisclosureWithheld {
                        db_receipt_seq,
                        replayed: true,
                        withheld: true,
                        exit_code: 5,
                    })
                } else {
                    Ok(AdmissionReply::TerminalReplay {
                        db_receipt_seq,
                        recipient_principal,
                        label,
                        body_hash,
                        replayed: true,
                        exit_code: 0,
                    })
                }
            }
            AdmissionDisposition::SimulatedPreview { .. } => Ok(AdmissionReply::SimulatedOnly {
                replayed: true,
                exit_code: 0,
            }),
        }
    }

    /// Appendix D.2 scoped mail admission sitting ABOVE the recipient cursor (`fos-3a9uy`).
    /// - Serializes by `(principal, session_id, idempotency_epoch, interface_major, method_id,
    ///   mode, client_msg_key)` independently of `recipient_principal`.
    /// - Reusing the key with a different recipient, label, or body_hash returns
    ///   `Err(MailLeaseError::AdmissionConflict)` (exit code 4) with ZERO second enqueue.
    /// - Distinguishes lost reply (`UnknownOutcome`, exit 11), deferred archive publication
    ///   (`Pending`, exit 12), and terminal replay (`TerminalReplay`, exit 0, with live disclosure
    ///   recheck -> `TerminalReplayDisclosureWithheld`, exit 5 if clearance narrowed).
    /// - `SubmissionMode::Simulated` NEVER mutates live mailbox state or live admission keys.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_mail_d2(
        &mut self,
        key: D2AdmissionKey,
        claimed_sender: u64,
        caller_clearance: u8,
        args: SemanticMailArgs,
        defer_archive_publication: bool,
        simulate_lost_reply_after_possible_dispatch: bool,
        budget: &mut AllocBudget,
    ) -> Result<AdmissionReply, MailLeaseError> {
        if claimed_sender != key.principal {
            return Err(MailLeaseError::ForgedSenderDenied);
        }
        if key.principal == 0 {
            return Err(MailLeaseError::InvalidConfig);
        }
        self.check_session(key)?;

        // 1. Check existing D.2 admission entry ABOVE the recipient cursor FIRST!
        if let Some(existing) = self
            .admissions
            .as_slice()
            .iter()
            .find(|r| r.key == key)
            .copied()
        {
            if existing.args != args {
                return Err(MailLeaseError::AdmissionConflict);
            }
            return self
                .replay_disposition_with_disclosure_check(caller_clearance, existing.disposition);
        }

        // 2. Enforce bounded duplicate-protection capacity BEFORE admitting a fresh key!
        if let Some(cap) = self.max_admission_entries
            && (self.admissions.len() >= cap
                || (self.retired_through.len() >= cap
                    && self.retired_through.get(&key.session()).is_none()))
        {
            return Err(MailLeaseError::AdmissionStoreFull);
        }

        // 3. Validate target mailbox and contact policy.
        if self.is_principal_revoked(args.recipient_principal) {
            return Err(MailLeaseError::PrincipalRevoked);
        }
        let Some(rpos) = self
            .mailboxes
            .as_slice()
            .iter()
            .position(|m| m.principal_id == args.recipient_principal)
        else {
            return Err(MailLeaseError::MailboxNotFound);
        };
        let policy = self.mailboxes.as_slice()[rpos].policy;
        if policy == ContactPolicy::BlockAll
            || (policy == ContactPolicy::ContactsOnly
                && !self
                    .contacts
                    .as_slice()
                    .contains(&(args.recipient_principal, key.principal)))
        {
            return Err(MailLeaseError::ContactBlocked);
        }

        // 4. Simulated mode NEVER populates live mailbox state or live admission keys!
        if key.mode == SubmissionMode::Simulated {
            self.record_admission(
                AdmissionRecord {
                    key,
                    args,
                    disposition: AdmissionDisposition::SimulatedPreview {
                        recipient_principal: args.recipient_principal,
                        label: args.label,
                        body_hash: args.body_hash,
                    },
                },
                budget,
            )?;
            return Ok(AdmissionReply::SimulatedOnly {
                replayed: false,
                exit_code: 0,
            });
        }

        // 5. Lost reply after possible dispatch -> exit code 11 (`wrote=unknown`, `retryable=false`),
        //    query by key, NEVER resend!
        if simulate_lost_reply_after_possible_dispatch {
            let probe_ref = self.next_probe_ref;
            let next_probe = probe_ref
                .checked_add(1)
                .ok_or(MailLeaseError::InvalidConfig)?;
            self.record_admission(
                AdmissionRecord {
                    key,
                    args,
                    disposition: AdmissionDisposition::UnknownOutcome { probe_ref },
                },
                budget,
            )?;
            self.next_probe_ref = next_probe;
            return Ok(AdmissionReply::UnknownOutcome {
                probe_ref,
                wrote_unknown: true,
                retryable: false,
                exit_code: 11,
            });
        }

        // 6. Commit recipient mailbox DB event + record D.2 admission disposition (either pending
        //    deferred archive publication [12] or terminal committed [0]).
        let seq = self.mailboxes.as_slice()[rpos].next_event_seq;
        let next_seq = seq.checked_add(1).ok_or(MailLeaseError::InvalidConfig)?;
        let disp = if defer_archive_publication {
            AdmissionDisposition::PendingPublication {
                db_receipt_seq: seq,
                recipient_principal: args.recipient_principal,
                label: args.label,
                body_hash: args.body_hash,
            }
        } else {
            AdmissionDisposition::TerminalCommitted {
                db_receipt_seq: seq,
                recipient_principal: args.recipient_principal,
                label: args.label,
                body_hash: args.body_hash,
            }
        };
        self.events
            .try_reserve(1, budget)
            .map_err(|_| MailLeaseError::OutOfMemory)?;
        self.record_admission(
            AdmissionRecord {
                key,
                args,
                disposition: disp,
            },
            budget,
        )?;
        let event = MailEvent {
            recipient_principal: args.recipient_principal,
            event_seq: seq,
            sender_principal: key.principal,
            client_msg_key: key.client_msg_key,
            label: args.label,
            body_hash: args.body_hash,
            acked: false,
        };
        self.events
            .try_push(Delivery { key, event }, budget)
            .map_err(|_| MailLeaseError::OutOfMemory)?;
        if let Some(rm) = self.mailboxes.get_mut(rpos) {
            rm.next_event_seq = next_seq;
        }
        Ok(AdmissionReply::AcceptedFresh {
            event_seq: seq,
            archive_pending: defer_archive_publication,
            exit_code: if defer_archive_publication { 12 } else { 0 },
        })
    }

    /// Pure status query by saved D.2 key: NEVER dispatches a new effect, enforces authenticated
    /// principal ownership, and rechecks current disclosure rights (`fos-3a9uy`).
    pub fn query_admission_by_key(
        &self,
        key: D2AdmissionKey,
        caller_principal: u64,
        caller_clearance: u8,
    ) -> Result<Option<AdmissionReply>, MailLeaseError> {
        if caller_principal != key.principal {
            return Err(MailLeaseError::ForgedSenderDenied);
        }
        self.check_session(key)?;
        let Some(rec) = self
            .admissions
            .as_slice()
            .iter()
            .find(|r| r.key == key)
            .copied()
        else {
            return Ok(None);
        };
        self.replay_disposition_with_disclosure_check(caller_clearance, rec.disposition)
            .map(Some)
    }

    /// Bounded post-restart archive repair: completes a deferred Git archive publication,
    /// promoting `PendingPublication(12)` -> `TerminalCommitted(0)` with ZERO duplicate event!
    pub fn complete_pending_archive(&mut self, key: D2AdmissionKey) -> Result<u64, MailLeaseError> {
        let Some(pos) = self.admissions.as_slice().iter().position(|r| r.key == key) else {
            return Err(MailLeaseError::InvalidConfig);
        };
        let rec = self.admissions.as_slice()[pos];
        match rec.disposition {
            AdmissionDisposition::PendingPublication {
                db_receipt_seq,
                recipient_principal,
                label,
                body_hash,
            } => {
                if let Some(slot) = self.admissions.get_mut(pos) {
                    slot.disposition = AdmissionDisposition::TerminalCommitted {
                        db_receipt_seq,
                        recipient_principal,
                        label,
                        body_hash,
                    };
                }
                Ok(db_receipt_seq)
            }
            AdmissionDisposition::TerminalCommitted { db_receipt_seq, .. } => Ok(db_receipt_seq),
            _ => Err(MailLeaseError::InvalidConfig),
        }
    }

    /// Model a synchronized retirement cut (§20.1). An unresolved effect pins
    /// its whole epoch and every successor in that session, including previews.
    pub fn compact_admissions(&mut self, requested_through: u64) -> usize {
        for i in 0..self.retired_through.len() {
            let (session, previous) = self.retired_through.as_slice()[i];
            let first_pin = self
                .admissions
                .as_slice()
                .iter()
                .filter(|r| r.key.session() == session && r.pins_epoch())
                .map(|r| r.key.idempotency_epoch)
                .min();
            let cut = match first_pin {
                Some(epoch) if epoch <= requested_through => epoch.checked_sub(1),
                _ => Some(requested_through),
            };
            if let Some(slot) = self.retired_through.get_mut(&session) {
                *slot = previous.max(cut);
            }
        }
        let before = self.admissions.len();
        self.admissions.retain(|r| {
            !matches!(self.retired_through.get(&r.key.session()),
                Some(Some(cut)) if r.key.idempotency_epoch <= *cut)
        });
        before - self.admissions.len()
    }

    /// `fos-s37n` + `fos-3a9uy`: Send mail with strictly `Cx`-authenticated sender identity and
    /// Appendix D.2 admission identity hoisted ABOVE the recipient cursor: reusing
    /// `(cx_principal, client_msg_key)` for a different recipient, label, or payload fails closed
    /// with `MailLeaseError::AdmissionConflict` (exit code 4) and ZERO second enqueue!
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
        let key = D2AdmissionKey::default_live_send(cx_principal, client_msg_key);
        let args = SemanticMailArgs {
            recipient_principal,
            label,
            body_hash,
        };
        let caller_clearance = self
            .mailbox(cx_principal)
            .map_or(u8::MAX, |m| m.clearance.max(label));
        match self.submit_mail_d2(
            key,
            claimed_sender,
            caller_clearance,
            args,
            false,
            false,
            budget,
        )? {
            AdmissionReply::AcceptedFresh { event_seq, .. }
            | AdmissionReply::TerminalReplay {
                db_receipt_seq: event_seq,
                ..
            }
            | AdmissionReply::Pending {
                db_receipt_seq: event_seq,
                ..
            } => Ok(event_seq),
            AdmissionReply::TerminalReplayDisclosureWithheld { .. } => {
                Err(MailLeaseError::PrincipalRevoked)
            }
            AdmissionReply::UnknownOutcome { .. } | AdmissionReply::SimulatedOnly { .. } => {
                Err(MailLeaseError::InvalidConfig)
            }
        }
    }

    /// `fos-iucp`: Poll unacknowledged inbox events strictly past the recipient's durable cursor,
    /// raising the reader's `taint_label` to cover any read message's label (`§23.7`)!
    pub fn poll_inbox_from_cursor(
        &mut self,
        recipient_principal: u64,
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<MailEvent>, MailLeaseError> {
        if self.is_principal_revoked(recipient_principal) {
            return Err(MailLeaseError::PrincipalRevoked);
        }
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
        for delivery in self.events.as_slice() {
            let e = delivery.event;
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
        if self.is_principal_revoked(recipient_principal) {
            return Err(MailLeaseError::PrincipalRevoked);
        }
        let Some(rpos) = self
            .mailboxes
            .as_slice()
            .iter()
            .position(|m| m.principal_id == recipient_principal)
        else {
            return Err(MailLeaseError::MailboxNotFound);
        };
        let max_valid = self.mailboxes.as_slice()[rpos]
            .next_event_seq
            .saturating_sub(1);
        if event_seq > max_valid {
            return Err(MailLeaseError::InvalidConfig);
        }
        if let Some(rm) = self.mailboxes.get_mut(rpos)
            && event_seq > rm.acked_cursor
        {
            rm.acked_cursor = event_seq;
        }
        for i in 0..self.events.len() {
            if let Some(delivery) = self.events.get_mut(i)
                && delivery.event.recipient_principal == recipient_principal
                && delivery.event.event_seq <= event_seq
            {
                delivery.event.acked = true;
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
        if self.is_principal_revoked(holder_principal) {
            return Err(MailLeaseError::PrincipalRevoked);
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
                && !self.is_principal_revoked(l.holder_principal)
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
                if b.active && self.now_tick < b.expiry_tick && a.object_id == b.object_id {
                    return Err(MailLeaseError::InvariantViolation(
                        "two overlapping active exclusive leases on same object_id (FOS-INV-18)",
                    ));
                }
            }
        }
        // 2. Check each receipt against its actual event, including the
        // recipient. Two inboxes can both have event 1 and the same body.
        let adms = self.admissions.as_slice();
        let evs = self.events.as_slice();
        for (i, a) in adms.iter().enumerate() {
            if adms[i + 1..].iter().any(|b| b.key == a.key) {
                return Err(MailLeaseError::InvariantViolation(
                    "duplicate D.2 admission key stored in maild",
                ));
            }
            if !matches!(self.retired_through.get(&a.key.session()),
                Some(cut) if cut.is_none_or(|epoch| epoch < a.key.idempotency_epoch))
            {
                return Err(MailLeaseError::InvariantViolation(
                    "live admission outside its session retry window",
                ));
            }
            let delivered = evs.iter().find(|d| d.key == a.key).map(|d| &d.event);
            if !a.matches_delivery(delivered) {
                return Err(MailLeaseError::InvariantViolation(
                    "mail receipt diverged from its admission or delivery",
                ));
            }
        }
        for (i, delivery) in evs.iter().enumerate() {
            let Delivery { key, event } = delivery;
            if key.mode != SubmissionMode::Live
                || key.principal != event.sender_principal
                || key.client_msg_key != event.client_msg_key
                || evs[i + 1..].iter().any(|d| d.key == *key)
            {
                return Err(MailLeaseError::InvariantViolation(
                    "invalid or duplicate mail delivery identity",
                ));
            }
            let retired = matches!(self.retired_through.get(&key.session()),
                Some(Some(cut)) if key.idempotency_epoch <= *cut);
            if !retired && !adms.iter().any(|a| a.key == *key) {
                return Err(MailLeaseError::InvariantViolation(
                    "mail delivery without a live admission or retirement fence",
                ));
            }
            if self.mailbox(event.recipient_principal).is_none() {
                return Err(MailLeaseError::InvariantViolation(
                    "orphan mail event references unknown recipient mailbox",
                ));
            }
        }
        // 3. Each inbox must contain one contiguous sequence in delivery order.
        for m in self.mailboxes.as_slice() {
            let mut next = 1u64;
            for delivery in evs {
                let e = &delivery.event;
                if e.recipient_principal != m.principal_id {
                    continue;
                }
                if e.event_seq != next || e.acked != (next <= m.acked_cursor) {
                    return Err(MailLeaseError::InvariantViolation(
                        "mail event sequence or ack state diverged from recipient mailbox",
                    ));
                }
                next = next
                    .checked_add(1)
                    .ok_or(MailLeaseError::InvariantViolation(
                        "mail event sequence overflow",
                    ))?;
            }
            if next != m.next_event_seq || m.acked_cursor >= next {
                return Err(MailLeaseError::InvariantViolation(
                    "mailbox cursor diverged from its deliveries",
                ));
            }
        }
        let _ = ls.first().map(|l| l.reason_hash);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: SemanticMailArgs = SemanticMailArgs {
        recipient_principal: 2,
        label: 2,
        body_hash: 0x1234,
    };

    fn mailboxes() -> MailLeaseRuntime {
        let mut rt = MailLeaseRuntime::new(MediationLevel::CooperativeGate);
        for principal in [1, 2, 3] {
            rt.register_mailbox(
                principal,
                2,
                ContactPolicy::Open,
                &mut AllocBudget::unlimited(),
            )
            .unwrap();
        }
        rt
    }

    fn key(session_id: u64, epoch: u64) -> D2AdmissionKey {
        D2AdmissionKey {
            session_id,
            idempotency_epoch: epoch,
            ..D2AdmissionKey::default_live_send(1, 77)
        }
    }

    #[test]
    fn retired_prefix_survives_restart_and_does_not_consume_a_live_slot() {
        let mut rt = mailboxes();
        let mut budget = AllocBudget::unlimited();
        rt.set_max_admission_entries(Some(2));
        for epoch in [1, 3] {
            let reply = rt
                .submit_mail_d2(key(7, epoch), 1, 2, MESSAGE, false, false, &mut budget)
                .unwrap();
            assert!(matches!(reply, AdmissionReply::AcceptedFresh { .. }));
        }
        assert_eq!(rt.compact_admissions(2), 1);
        rt.reboot();
        assert_eq!(rt.compact_admissions(1), 0);
        let unused = D2AdmissionKey {
            client_msg_key: 99,
            ..key(7, 2)
        };
        for expired in [key(7, 1), unused] {
            let err = rt
                .submit_mail_d2(expired, 1, 2, MESSAGE, false, false, &mut budget)
                .unwrap_err();
            assert_eq!(err.exit_code(), 4);
            assert_eq!(rt.query_admission_by_key(expired, 1, 2), Err(err));
        }
        assert_eq!((rt.event_count(), rt.admission_count()), (2, 1));
        assert!(matches!(
            rt.submit_mail_d2(key(7, 3), 1, 2, MESSAGE, false, false, &mut budget),
            Ok(AdmissionReply::TerminalReplay {
                db_receipt_seq: 2,
                ..
            })
        ));
        assert!(matches!(
            rt.submit_mail_d2(key(7, 4), 1, 2, MESSAGE, false, false, &mut budget),
            Ok(AdmissionReply::AcceptedFresh { event_seq: 3, .. })
        ));
        assert_eq!(rt.compact_admissions(u64::MAX), 2);
        assert_eq!(rt.event_count(), 3);
        rt.verify_invariants().unwrap();
    }

    #[test]
    fn repair_and_unknown_outcomes_pin_only_their_own_session() {
        let mut rt = mailboxes();
        let mut budget = AllocBudget::unlimited();
        for (session, pending, lost) in [(1, true, false), (2, false, true), (3, false, false)] {
            rt.submit_mail_d2(key(session, 1), 1, 2, MESSAGE, pending, lost, &mut budget)
                .unwrap();
        }
        assert_eq!(rt.compact_admissions(1), 1);
        rt.reboot();
        assert!(matches!(
            rt.query_admission_by_key(key(1, 1), 1, 2),
            Ok(Some(AdmissionReply::Pending {
                db_receipt_seq: 1,
                ..
            }))
        ));
        assert!(matches!(
            rt.query_admission_by_key(key(2, 1), 1, 2),
            Ok(Some(AdmissionReply::UnknownOutcome {
                retryable: false,
                ..
            }))
        ));
        assert_eq!(rt.complete_pending_archive(key(1, 1)), Ok(1));
        assert_eq!(rt.complete_pending_archive(key(1, 1)), Ok(1));
        assert_eq!(rt.compact_admissions(1), 1);
        assert_eq!(rt.admission_count(), 1);
        assert_eq!(rt.event_count(), 2);
        rt.verify_invariants().unwrap();
    }

    #[test]
    fn a_pin_at_epoch_zero_retains_later_keys_and_cannot_be_evicted_for_a_new_session() {
        let mut rt = mailboxes();
        let mut budget = AllocBudget::unlimited();
        rt.set_max_admission_entries(Some(2));
        rt.submit_mail_d2(key(1, 0), 1, 2, MESSAGE, true, false, &mut budget)
            .unwrap();
        let preview = D2AdmissionKey {
            mode: SubmissionMode::Simulated,
            ..key(1, 1)
        };
        rt.submit_mail_d2(preview, 1, 2, MESSAGE, false, false, &mut budget)
            .unwrap();
        assert_eq!(rt.compact_admissions(u64::MAX), 0);
        assert_eq!(
            rt.submit_mail_d2(key(2, 0), 1, 2, MESSAGE, false, false, &mut budget),
            Err(MailLeaseError::AdmissionStoreFull)
        );
        assert_eq!(rt.complete_pending_archive(key(1, 0)), Ok(1));
        assert_eq!(rt.compact_admissions(1), 2);
        assert_eq!(
            rt.query_admission_by_key(preview, 1, 2),
            Err(MailLeaseError::AdmissionExpired)
        );
        rt.submit_mail_d2(key(2, 0), 1, 2, MESSAGE, false, false, &mut budget)
            .unwrap();
        assert_eq!(rt.compact_admissions(0), 1);
        assert_eq!(rt.admission_count(), 0);
        assert_eq!(
            rt.submit_mail_d2(key(3, 0), 1, 2, MESSAGE, false, false, &mut budget),
            Err(MailLeaseError::AdmissionStoreFull)
        );
        assert_eq!(
            rt.query_admission_by_key(key(1, 0), 1, 2),
            Err(MailLeaseError::AdmissionExpired)
        );
        assert_eq!(rt.event_count(), 2);
        rt.verify_invariants().unwrap();
    }

    #[test]
    fn funding_failures_leave_no_delivery_admission_probe_or_session() {
        for (mode, lost, allocations) in [
            (SubmissionMode::Live, false, 3),
            (SubmissionMode::Live, true, 2),
            (SubmissionMode::Simulated, false, 2),
        ] {
            for nth in 1..=allocations {
                let mut rt = mailboxes();
                rt.set_max_admission_entries(Some(1));
                let refused = D2AdmissionKey { mode, ..key(1, 0) };
                assert_eq!(
                    rt.submit_mail_d2(
                        refused,
                        1,
                        2,
                        MESSAGE,
                        true,
                        lost,
                        &mut AllocBudget::fail_on(nth)
                    ),
                    Err(MailLeaseError::OutOfMemory)
                );
                assert_eq!(rt.query_admission_by_key(refused, 1, 2), Ok(None));
                assert_eq!((rt.event_count(), rt.admission_count()), (0, 0));
                assert_eq!(rt.next_probe_ref, 1);
                assert_eq!(rt.pending_archive_count(), 0);
                assert!(matches!(
                    rt.submit_mail_d2(
                        key(2, 0),
                        1,
                        2,
                        MESSAGE,
                        false,
                        false,
                        &mut AllocBudget::unlimited()
                    ),
                    Ok(AdmissionReply::AcceptedFresh { event_seq: 1, .. })
                ));
                rt.verify_invariants().unwrap();
            }
        }
    }

    #[test]
    fn access_is_rechecked_before_reading_a_pending_receipt_or_advancing_a_cursor() {
        let mut rt = mailboxes();
        let mut budget = AllocBudget::unlimited();
        let pending = key(1, 1);
        rt.submit_mail_d2(pending, 1, 2, MESSAGE, true, false, &mut budget)
            .unwrap();
        let withheld = rt.query_admission_by_key(pending, 1, 1).unwrap_err();
        assert_eq!(withheld.exit_code(), 5);
        assert_eq!(
            rt.submit_mail_d2(pending, 1, 1, MESSAGE, false, false, &mut budget),
            Err(withheld)
        );
        rt.revoke_principal(2, &mut budget).unwrap();
        assert_eq!(
            rt.poll_inbox_from_cursor(2, &mut budget),
            Err(MailLeaseError::PrincipalRevoked)
        );
        assert_eq!(rt.ack_cursor(2, 1), Err(MailLeaseError::PrincipalRevoked));
        assert_eq!(rt.mailbox(2).unwrap().acked_cursor, 0);
        rt.revoke_principal(1, &mut budget).unwrap();
        for lookup in [pending, key(1, 2)] {
            assert_eq!(
                rt.query_admission_by_key(lookup, 1, 2),
                Err(MailLeaseError::PrincipalRevoked)
            );
        }
        assert_eq!(rt.complete_pending_archive(pending), Ok(1));
        assert_eq!(rt.event_count(), 1);
        rt.verify_invariants().unwrap();
    }

    #[test]
    fn a_receipt_cannot_move_between_inboxes_with_the_same_sequence_and_digest() {
        let mut rt = mailboxes();
        let mut budget = AllocBudget::unlimited();
        for (session, recipient) in [(7, 2), (8, 3)] {
            let args = SemanticMailArgs {
                recipient_principal: recipient,
                ..MESSAGE
            };
            let admission = key(session, 1);
            rt.submit_mail_d2(admission, 1, 2, args, true, false, &mut budget)
                .unwrap();
            assert_eq!(rt.verify_receipt_binding(admission, recipient, 1), Ok(()));
            assert_eq!(
                rt.verify_receipt_binding(admission, 5 - recipient, 1),
                Err(MailLeaseError::AdmissionConflict)
            );
        }
        rt.verify_invariants().unwrap();
        let (first, second) = rt.admissions.get_pair_mut(0, 1).unwrap();
        core::mem::swap(&mut first.disposition, &mut second.disposition);
        assert!(matches!(
            rt.verify_invariants(),
            Err(MailLeaseError::InvariantViolation(_))
        ));
    }

    #[test]
    fn delivery_identity_outlives_compaction_and_detects_a_duplicate_in_another_slot() {
        let mut rt = mailboxes();
        let mut budget = AllocBudget::unlimited();
        for session in [7, 8] {
            rt.submit_mail_d2(key(session, 1), 1, 2, MESSAGE, false, false, &mut budget)
                .unwrap();
        }
        rt.verify_invariants().unwrap();
        // Plant a third event with a valid new sequence but the first admission's key.
        let mut duplicate = rt.events.as_slice()[0];
        duplicate.event.event_seq = 3;
        rt.events.try_push(duplicate, &mut budget).unwrap();
        rt.mailboxes.get_mut(1).unwrap().next_event_seq = 4;
        assert!(matches!(
            rt.verify_invariants(),
            Err(MailLeaseError::InvariantViolation(_))
        ));
    }

    #[test]
    fn revoked_principal_cannot_acquire_or_use_prior_lease() {
        let mut rt = mailboxes();
        let mut budget = AllocBudget::unlimited();
        rt.bind_path_alias(100, 1, &mut budget).unwrap();
        let tok = rt.acquire_lease(1, 0, 100, 7, 100, &mut budget).unwrap();
        rt.validate_mutation(0, 100, Some(tok)).unwrap();
        rt.revoke_principal(1, &mut budget).unwrap();
        assert_eq!(
            rt.acquire_lease(1, 0, 100, 7, 100, &mut budget),
            Err(MailLeaseError::PrincipalRevoked)
        );
        assert_eq!(
            rt.validate_mutation(0, 100, Some(tok)),
            Err(MailLeaseError::StaleLeaseToken)
        );
    }
}
