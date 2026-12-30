//! Per-principal contact policies and directed contact links (`fos-lvb12`, plan §23.7).
//!
//! No second contact store exists: policies (`mail.contact.policy`), requests
//! (`mail.contact.request`), and responses (`mail.contact.respond`) are atomic
//! `WitnessKind::OpCommit` records projected into `ContactStore`, alongside live
//! committed `mail.send` and `mail.reply` exchanges for `auto` policy evaluation.

use crate::agent_plane::EpistemicValue;
use crate::bus::{HostedState, MediationPosture, request_digest};
use crate::json::JsonValue;
use crate::methods::Method;
use crate::migration::ARCHIVE_IMPORTER_PRINCIPAL;
use crate::reply;
use crate::session::Caller;
use crate::witness::{PlaneError, WitnessKind, WitnessRecord};
use crate::workflow::WorkflowError;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum UTF-8 byte length of a `mail.contact.request` `reason`
/// (matching `docs/spec/ffsd.md`).
pub const MAX_CONTACT_REASON_BYTES: usize = 4096;

/// Uniform neutral refusal message for every contact-policy block so a blocked
/// `mail.send` or `mail.reply` discloses neither policy, link state, nor whether
/// the recipient exists.
const CONTACT_BLOCKED_MESSAGE: &str = "recipient does not currently accept mail from this principal; send mail.contact.request (MCP: fos_mail_contact_request or request_contact) and wait for approval";

/// Per-principal contact policy. The plan names no default; principals with no
/// recorded policy default to `Open` so existing agent mail flows keep working
/// without forging consent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ContactPolicy {
    #[default]
    Open,
    Auto,
    ContactsOnly,
    BlockAll,
}

impl ContactPolicy {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "open" => Some(Self::Open),
            "auto" => Some(Self::Auto),
            "contacts_only" => Some(Self::ContactsOnly),
            "block_all" => Some(Self::BlockAll),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Auto => "auto",
            Self::ContactsOnly => "contacts_only",
            Self::BlockAll => "block_all",
        }
    }
}

/// State of a directed contact link `(from -> to)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactStatus {
    Pending,
    Approved,
    Blocked,
}

impl ContactStatus {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Blocked => "blocked",
        }
    }
}

/// Directed contact link `(from -> to)` projected from Witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactLink {
    pub from: String,
    pub to: String,
    pub status: ContactStatus,
    pub reason: String,
}

/// Validated mutation produced by [`ContactStore::check`] and committed
/// infallibly by [`ContactStore::take`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContactChange {
    None,
    LiveCommittedMail {
        sender: String,
        recipient: String,
    },
    SetPolicy {
        principal: String,
        policy: ContactPolicy,
    },
    UpsertLink(ContactLink),
}

/// Witness-derived projection of per-principal contact policies, directed contact
/// links, and live committed mail exchanges (`fos-lvb12`, §23.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContactStore {
    policies: BTreeMap<String, ContactPolicy>,
    links: BTreeMap<(String, String), ContactLink>,
    /// Directed pairs `(sender, recipient)` for which at least one live (non-imported)
    /// `mail.send` or `mail.reply` has reached `WitnessKind::OpCommit`.
    live_committed_mail: BTreeSet<(String, String)>,
}

impl ContactStore {
    pub fn from_records(records: &[WitnessRecord]) -> Result<Self, PlaneError> {
        let mut store = Self::default();
        for rec in records {
            store.apply(rec)?;
        }
        Ok(store)
    }

    pub fn policy_of(&self, principal: &str) -> ContactPolicy {
        self.policies
            .get(principal)
            .copied()
            .unwrap_or(ContactPolicy::Open)
    }

    pub fn link(&self, from: &str, to: &str) -> Option<&ContactLink> {
        self.links.get(&(from.to_owned(), to.to_owned()))
    }

    pub fn link_status(&self, from: &str, to: &str) -> Option<ContactStatus> {
        self.link(from, to).map(|link| link.status)
    }

    /// Recorded per-principal contact policies in deterministic `principal` order.
    pub fn policies(&self) -> impl Iterator<Item = (&str, ContactPolicy)> {
        self.policies.iter().map(|(k, v)| (k.as_str(), *v))
    }

    /// Recorded directed contact links in deterministic `(from, to)` order.
    pub fn links(&self) -> impl Iterator<Item = &ContactLink> {
        self.links.values()
    }

    /// True iff `recipient` previously committed a live (non-imported) `mail.send`
    /// or `mail.reply` to `sender`.
    fn recipient_previously_sent_live(&self, recipient: &str, sender: &str) -> bool {
        self.live_committed_mail
            .contains(&(recipient.to_owned(), sender.to_owned()))
    }

    /// Validate one verified Witness record against the current contact state without
    /// mutating `self`, returning the [`ContactChange`] to commit via [`Self::take`]
    /// or `PlaneError::ChainTampered` if the live state machine could not have written it.
    pub fn check(&self, rec: &WitnessRecord) -> Result<ContactChange, PlaneError> {
        let fault = |why: &str| {
            PlaneError::ChainTampered(format!(
                "contact record `{}` (seq {}): {why}",
                rec.op_id, rec.seq
            ))
        };
        if rec.kind == WitnessKind::OpIntent {
            if rec
                .payload
                .get("method")
                .and_then(JsonValue::as_str)
                .is_some_and(crate::atlas::is_contact_method)
            {
                return Err(fault(
                    "contact mutations must be single OpCommit records, not OpIntent",
                ));
            }
            return Ok(ContactChange::None);
        }
        if rec.kind == WitnessKind::SessionEvent {
            if rec.payload.get("event").and_then(JsonValue::as_str) == Some("request.done")
                && rec
                    .payload
                    .get("method")
                    .and_then(JsonValue::as_str)
                    .is_some_and(crate::atlas::is_contact_method)
            {
                return Err(fault(
                    "contact mutations must be single OpCommit records, not request.done",
                ));
            }
            return Ok(ContactChange::None);
        }
        if rec.kind != WitnessKind::OpCommit {
            return Ok(ContactChange::None);
        }
        let Some(method) = rec.payload.get("method").and_then(JsonValue::as_str) else {
            return Ok(ContactChange::None);
        };
        match method {
            "mail.send" | "mail.reply" => {
                if rec.principal != ARCHIVE_IMPORTER_PRINCIPAL
                    && let Some(receipt) = rec.payload.get("receipt")
                    && let Some(sender) = receipt.get("sender").and_then(JsonValue::as_str)
                    && let Some(recipient) = receipt.get("recipient").and_then(JsonValue::as_str)
                    && let Some(message_id) = receipt.get("message_id").and_then(JsonValue::as_str)
                    && sender == rec.principal
                    && !recipient.is_empty()
                    && !message_id.starts_with("imp_mail_")
                {
                    return Ok(ContactChange::LiveCommittedMail {
                        sender: sender.to_owned(),
                        recipient: recipient.to_owned(),
                    });
                }
                Ok(ContactChange::None)
            }
            "mail.contact.policy" => {
                if rec.principal == ARCHIVE_IMPORTER_PRINCIPAL
                    || rec.principal.is_empty()
                    || !reply::is_name(&rec.principal)
                {
                    return Err(fault("invalid contact principal"));
                }
                let owner = rec
                    .payload
                    .get("principal")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| fault("missing policy `principal`"))?;
                if owner != rec.principal {
                    return Err(fault("policy principal must match record principal"));
                }
                let policy_raw = rec
                    .payload
                    .get("policy")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| fault("missing contact `policy`"))?;
                let policy = ContactPolicy::parse(policy_raw)
                    .ok_or_else(|| fault("unknown contact policy"))?;
                let previous = self.policy_of(&rec.principal);
                let changed = previous != policy;
                let expected_receipt = JsonValue::obj(vec![
                    ("principal", JsonValue::str_val(rec.principal.as_str())),
                    ("policy", JsonValue::str_val(policy.as_str())),
                    ("previous_policy", JsonValue::str_val(previous.as_str())),
                    ("changed", JsonValue::Bool(changed)),
                ]);
                if rec.payload.get("receipt") != Some(&expected_receipt) {
                    return Err(fault("policy receipt does not match store state"));
                }
                Ok(ContactChange::SetPolicy {
                    principal: rec.principal.clone(),
                    policy,
                })
            }
            "mail.contact.request" => {
                if rec.principal == ARCHIVE_IMPORTER_PRINCIPAL
                    || rec.principal.is_empty()
                    || !reply::is_name(&rec.principal)
                {
                    return Err(fault("invalid contact principal"));
                }
                let from = rec
                    .payload
                    .get("from")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| fault("missing request `from`"))?;
                let to = rec
                    .payload
                    .get("to")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| fault("missing request `to`"))?;
                if from != rec.principal || to.is_empty() || !reply::is_name(to) || from == to {
                    return Err(fault("invalid contact request participants"));
                }
                let status_raw = rec
                    .payload
                    .get("status")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| fault("missing request `status`"))?;
                let reason = rec
                    .payload
                    .get("reason")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| fault("missing request `reason`"))?;
                if reason.len() > MAX_CONTACT_REASON_BYTES {
                    return Err(fault("contact request reason exceeds maximum length"));
                }
                let (expected_status, expected_reason, expected_changed) = match self.link(from, to)
                {
                    Some(existing) if existing.status == ContactStatus::Approved => {
                        (ContactStatus::Approved, existing.reason.as_str(), false)
                    }
                    Some(existing) if existing.status == ContactStatus::Blocked => {
                        (ContactStatus::Blocked, existing.reason.as_str(), false)
                    }
                    Some(existing) => (ContactStatus::Pending, reason, existing.reason != reason),
                    None => (ContactStatus::Pending, reason, true),
                };
                if status_raw != expected_status.as_str() {
                    return Err(fault("contact request status does not match store state"));
                }
                if reason != expected_reason {
                    return Err(fault("contact request reason does not match store state"));
                }
                let expected_receipt = JsonValue::obj(vec![
                    ("from", JsonValue::str_val(from)),
                    ("to", JsonValue::str_val(to)),
                    ("status", JsonValue::str_val(expected_status.as_str())),
                    ("reason", JsonValue::str_val(expected_reason)),
                    ("changed", JsonValue::Bool(expected_changed)),
                ]);
                if rec.payload.get("receipt") != Some(&expected_receipt) {
                    return Err(fault("request receipt does not match store state"));
                }
                match self.link(from, to) {
                    Some(existing) if existing.status != ContactStatus::Pending => {
                        Ok(ContactChange::None)
                    }
                    _ => Ok(ContactChange::UpsertLink(ContactLink {
                        from: from.to_owned(),
                        to: to.to_owned(),
                        status: ContactStatus::Pending,
                        reason: reason.to_owned(),
                    })),
                }
            }
            "mail.contact.respond" => {
                if rec.principal == ARCHIVE_IMPORTER_PRINCIPAL
                    || rec.principal.is_empty()
                    || !reply::is_name(&rec.principal)
                {
                    return Err(fault("invalid contact principal"));
                }
                let from = rec
                    .payload
                    .get("from")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| fault("missing respond `from`"))?;
                let to = rec
                    .payload
                    .get("to")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| fault("missing respond `to`"))?;
                if to != rec.principal || from.is_empty() || !reply::is_name(from) || from == to {
                    return Err(fault("invalid contact respond participants"));
                }
                let accept = rec
                    .payload
                    .get("accept")
                    .and_then(JsonValue::as_bool)
                    .ok_or_else(|| fault("missing bool `accept`"))?;
                let status_raw = rec
                    .payload
                    .get("status")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| fault("missing respond `status`"))?;
                let (expected_status, expected_changed) = if accept {
                    let Some(existing) = self.link(from, to) else {
                        return Err(fault(
                            "mail.contact.respond(accept=true) without prior contact link",
                        ));
                    };
                    (
                        ContactStatus::Approved,
                        existing.status != ContactStatus::Approved,
                    )
                } else {
                    match self.link(from, to) {
                        Some(existing) => (
                            ContactStatus::Blocked,
                            existing.status != ContactStatus::Blocked,
                        ),
                        None => (ContactStatus::Blocked, true),
                    }
                };
                if status_raw != expected_status.as_str() {
                    return Err(fault("contact respond status does not match store state"));
                }
                let expected_receipt = JsonValue::obj(vec![
                    ("from", JsonValue::str_val(from)),
                    ("to", JsonValue::str_val(to)),
                    ("status", JsonValue::str_val(expected_status.as_str())),
                    ("approved", JsonValue::Bool(accept)),
                    ("changed", JsonValue::Bool(expected_changed)),
                ]);
                if rec.payload.get("receipt") != Some(&expected_receipt) {
                    return Err(fault("respond receipt does not match store state"));
                }
                let kept_reason = self
                    .link(from, to)
                    .map(|existing| existing.reason.clone())
                    .unwrap_or_default();
                Ok(ContactChange::UpsertLink(ContactLink {
                    from: from.to_owned(),
                    to: to.to_owned(),
                    status: expected_status,
                    reason: kept_reason,
                }))
            }
            _ => Ok(ContactChange::None),
        }
    }

    /// Commit a validated [`ContactChange`] returned by [`Self::check`]. Cannot fail.
    pub fn take(&mut self, change: ContactChange) {
        match change {
            ContactChange::None => {}
            ContactChange::LiveCommittedMail { sender, recipient } => {
                self.live_committed_mail.insert((sender, recipient));
            }
            ContactChange::SetPolicy { principal, policy } => {
                self.policies.insert(principal, policy);
            }
            ContactChange::UpsertLink(link) => {
                self.links
                    .insert((link.from.clone(), link.to.clone()), link);
            }
        }
    }

    /// Project one verified Witness record into the contact store, refusing any
    /// contact record that the live state machine could not have written
    /// (`PlaneError::ChainTampered`). Leaves `self` unchanged on error.
    pub fn apply(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let change = self.check(rec)?;
        self.take(change);
        Ok(())
    }

    /// Decide whether `sender` may deliver a live `mail.send` or `mail.reply` to
    /// `recipient`. Self-mail is always allowed; an explicit `blocked` link wins
    /// under every policy including `open`; under `auto`, only an `approved` link
    /// or a prior live committed letter from `recipient` to `sender` allows delivery.
    pub(crate) fn check_delivery(
        &self,
        sender: &str,
        recipient: &str,
    ) -> Result<(), WorkflowError> {
        if sender == recipient {
            return Ok(());
        }
        let link_status = self.link_status(sender, recipient);
        if link_status == Some(ContactStatus::Blocked) {
            return Err(contact_blocked_error());
        }
        let allowed = match self.policy_of(recipient) {
            ContactPolicy::Open => true,
            ContactPolicy::Auto => {
                link_status == Some(ContactStatus::Approved)
                    || self.recipient_previously_sent_live(recipient, sender)
            }
            ContactPolicy::ContactsOnly => link_status == Some(ContactStatus::Approved),
            ContactPolicy::BlockAll => false,
        };
        if allowed {
            Ok(())
        } else {
            Err(contact_blocked_error())
        }
    }

    /// List `principal`'s contact policy and a bounded page of its outgoing and
    /// incoming contact links (ordered deterministically: outgoing by `to`, then
    /// incoming by `from`). Writes no Witness record and omits raw sequence numbers.
    pub(crate) fn list(
        &self,
        principal: &str,
        args: &JsonValue,
    ) -> Result<JsonValue, WorkflowError> {
        let limit = crate::mail::parse_limit(args)?;
        let start = args.get("cursor").and_then(JsonValue::as_u64).unwrap_or(0);

        let mut all: Vec<(bool, &ContactLink)> = Vec::new();
        for link in self.links.values() {
            if link.from == principal {
                all.push((true, link));
            }
        }
        for link in self.links.values() {
            if link.to == principal {
                all.push((false, link));
            }
        }

        let mut outgoing = Vec::new();
        let mut incoming = Vec::new();
        let mut count: u64 = 0;
        let mut truncated = false;
        let mut page_wire_bytes: usize = 0;
        let mut page_mcp_bytes: usize = 0;
        let start_idx = usize::try_from(start).unwrap_or(usize::MAX);

        for (is_outgoing, link) in all.into_iter().skip(start_idx) {
            if (count as usize) >= limit {
                truncated = true;
                break;
            }
            let mut row = JsonValue::obj(vec![
                ("from", JsonValue::str_val(link.from.as_str())),
                ("to", JsonValue::str_val(link.to.as_str())),
                ("status", JsonValue::str_val(link.status.as_str())),
                ("reason", reply::untrusted(&link.reason, &link.from)),
            ]);
            let (mut row_wire, mut row_mcp) = crate::mail::row_wire_and_mcp_bytes(&row);
            let fits_budget = |w: usize, m: usize| {
                page_wire_bytes.saturating_add(w) <= crate::mail::MAX_PAGE_BYTES
                    && page_mcp_bytes.saturating_add(m) <= crate::mail::MAX_PAGE_MCP_BYTES
            };
            if !fits_budget(row_wire, row_mcp) {
                if count > 0 {
                    truncated = true;
                    break;
                }
                if let JsonValue::Object(fields) = &mut row {
                    fields.insert(
                        "reason".to_owned(),
                        EpistemicValue::Unknown {
                            reason: format!(
                                "contact link reason ({row_wire} encoded bytes) exceeds single-page reply budget ({} bytes)",
                                crate::mail::MAX_PAGE_BYTES
                            ),
                        }
                        .to_json(),
                    );
                }
                (row_wire, row_mcp) = crate::mail::row_wire_and_mcp_bytes(&row);
            }
            page_wire_bytes = page_wire_bytes.saturating_add(row_wire);
            page_mcp_bytes = page_mcp_bytes.saturating_add(row_mcp);
            if is_outgoing {
                outgoing.push(row);
            } else {
                incoming.push(row);
            }
            count = count.saturating_add(1);
        }

        let next_cursor = start.saturating_add(count);
        Ok(JsonValue::obj(vec![
            ("principal", JsonValue::str_val(principal)),
            (
                "policy",
                JsonValue::str_val(self.policy_of(principal).as_str()),
            ),
            ("outgoing", JsonValue::Array(outgoing)),
            ("incoming", JsonValue::Array(incoming)),
            ("count", JsonValue::from(count)),
            ("truncated", JsonValue::Bool(truncated)),
            ("next_cursor", JsonValue::from(next_cursor)),
        ]))
    }
}

pub(crate) fn contact_blocked_error() -> WorkflowError {
    WorkflowError::new("CONTACT_BLOCKED", CONTACT_BLOCKED_MESSAGE, JsonValue::Null)
}

pub(crate) fn contact_request_not_found_error() -> WorkflowError {
    WorkflowError::new(
        "CONTACT_REQUEST_NOT_FOUND",
        "contact request not found",
        JsonValue::Null,
    )
}

impl HostedState {
    fn contact_refusal(
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        e: &WorkflowError,
    ) -> JsonValue {
        Self::err_envelope(
            request_id,
            posture,
            surface,
            e.code,
            &e.message,
            e.details.clone(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_mail_contact_policy(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        caller: &Caller,
        args: &JsonValue,
    ) -> Option<JsonValue> {
        let principal = caller.principal.as_str();
        let explicit_idem = args
            .get("idempotency_key")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty());
        let req_digest = request_digest(Method::MailContactPolicy.contract(), args);
        if let Some(reply) = self.check_keyed_op_reply(
            request_id,
            posture,
            surface,
            caller,
            Method::MailContactPolicy,
            explicit_idem,
            &req_digest,
        ) {
            return Some(reply);
        }
        let Some(policy) = args
            .get("policy")
            .and_then(JsonValue::as_str)
            .and_then(ContactPolicy::parse)
        else {
            return Some(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "unknown contact policy; expected one of `open`, `auto`, `contacts_only`, `block_all`",
                JsonValue::Null,
            ));
        };
        let previous = self.atlas.contacts.policy_of(principal);
        let changed = previous != policy;
        let receipt = JsonValue::obj(vec![
            ("principal", JsonValue::str_val(principal)),
            ("policy", JsonValue::str_val(policy.as_str())),
            ("previous_policy", JsonValue::str_val(previous.as_str())),
            ("changed", JsonValue::Bool(changed)),
        ]);
        let mut fields = vec![
            ("method", JsonValue::str_val("mail.contact.policy")),
            ("principal", JsonValue::str_val(principal)),
            ("policy", JsonValue::str_val(policy.as_str())),
            ("receipt", receipt.clone()),
        ];
        if let Some(idem) = explicit_idem {
            fields.push(("idempotency_key", JsonValue::str_val(idem)));
            fields.push(("request_digest", JsonValue::str_val(req_digest.as_str())));
        }
        if let Err(e) = self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpCommit,
            JsonValue::obj(fields),
        ) {
            return Some(Self::record_error(request_id, posture, surface, &e));
        }
        if self.faults.interrupt_after_commit_op.as_deref() == Some(op_id) {
            self.faults.interrupt_after_commit_op = None;
            return None;
        }
        Some(Self::ok_envelope(request_id, posture, surface, receipt))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_mail_contact_request(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        caller: &Caller,
        args: &JsonValue,
    ) -> Option<JsonValue> {
        let principal = caller.principal.as_str();
        let explicit_idem = args
            .get("idempotency_key")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty());
        let req_digest = request_digest(Method::MailContactRequest.contract(), args);
        if let Some(reply) = self.check_keyed_op_reply(
            request_id,
            posture,
            surface,
            caller,
            Method::MailContactRequest,
            explicit_idem,
            &req_digest,
        ) {
            return Some(reply);
        }
        let Some(to) = args
            .get("to")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty() && reply::is_name(s))
        else {
            return Some(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing or invalid contact target `to`",
                JsonValue::Null,
            ));
        };
        if to == principal {
            return Some(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "cannot request contact with yourself; self-mail is always allowed",
                JsonValue::Null,
            ));
        }
        let reason = args.get("reason").and_then(JsonValue::as_str).unwrap_or("");
        if reason.len() > MAX_CONTACT_REASON_BYTES {
            return Some(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                &format!("`reason` exceeds maximum length of {MAX_CONTACT_REASON_BYTES} bytes"),
                JsonValue::Null,
            ));
        }
        let (status, effective_reason, changed) = match self.atlas.contacts.link(principal, to) {
            Some(existing) if existing.status == ContactStatus::Approved => {
                (ContactStatus::Approved, existing.reason.clone(), false)
            }
            Some(existing) if existing.status == ContactStatus::Blocked => {
                (ContactStatus::Blocked, existing.reason.clone(), false)
            }
            Some(existing) => (
                ContactStatus::Pending,
                reason.to_owned(),
                existing.reason != reason,
            ),
            None => (ContactStatus::Pending, reason.to_owned(), true),
        };
        if let Err(e) = self.refuse_protected([reason, effective_reason.as_str()]) {
            return Some(Self::contact_refusal(request_id, posture, surface, &e));
        }
        let receipt = JsonValue::obj(vec![
            ("from", JsonValue::str_val(principal)),
            ("to", JsonValue::str_val(to)),
            ("status", JsonValue::str_val(status.as_str())),
            ("reason", JsonValue::str_val(effective_reason.as_str())),
            ("changed", JsonValue::Bool(changed)),
        ]);
        let mut fields = vec![
            ("method", JsonValue::str_val("mail.contact.request")),
            ("from", JsonValue::str_val(principal)),
            ("to", JsonValue::str_val(to)),
            ("status", JsonValue::str_val(status.as_str())),
            ("reason", JsonValue::str_val(effective_reason.as_str())),
            ("receipt", receipt.clone()),
        ];
        if let Some(idem) = explicit_idem {
            fields.push(("idempotency_key", JsonValue::str_val(idem)));
            fields.push(("request_digest", JsonValue::str_val(req_digest.as_str())));
        }
        if let Err(e) = self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpCommit,
            JsonValue::obj(fields),
        ) {
            return Some(Self::record_error(request_id, posture, surface, &e));
        }
        if self.faults.interrupt_after_commit_op.as_deref() == Some(op_id) {
            self.faults.interrupt_after_commit_op = None;
            return None;
        }
        Some(Self::ok_envelope(request_id, posture, surface, receipt))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_mail_contact_respond(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        caller: &Caller,
        args: &JsonValue,
    ) -> Option<JsonValue> {
        let principal = caller.principal.as_str();
        let explicit_idem = args
            .get("idempotency_key")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty());
        let req_digest = request_digest(Method::MailContactRespond.contract(), args);
        if let Some(reply) = self.check_keyed_op_reply(
            request_id,
            posture,
            surface,
            caller,
            Method::MailContactRespond,
            explicit_idem,
            &req_digest,
        ) {
            return Some(reply);
        }
        let Some(from) = args
            .get("from")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty() && reply::is_name(s))
        else {
            return Some(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing or invalid contact requester `from`",
                JsonValue::Null,
            ));
        };
        if from == principal {
            return Some(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "cannot respond to contact with yourself; self-mail is always allowed",
                JsonValue::Null,
            ));
        }
        let Some(accept) = args.get("accept").and_then(JsonValue::as_bool) else {
            return Some(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing bool `accept`",
                JsonValue::Null,
            ));
        };
        let (status, changed) = if accept {
            let Some(existing) = self.atlas.contacts.link(from, principal) else {
                let err = contact_request_not_found_error();
                return Some(Self::contact_refusal(request_id, posture, surface, &err));
            };
            (
                ContactStatus::Approved,
                existing.status != ContactStatus::Approved,
            )
        } else {
            match self.atlas.contacts.link(from, principal) {
                Some(existing) => (
                    ContactStatus::Blocked,
                    existing.status != ContactStatus::Blocked,
                ),
                None => (ContactStatus::Blocked, true),
            }
        };
        let receipt = JsonValue::obj(vec![
            ("from", JsonValue::str_val(from)),
            ("to", JsonValue::str_val(principal)),
            ("status", JsonValue::str_val(status.as_str())),
            ("approved", JsonValue::Bool(accept)),
            ("changed", JsonValue::Bool(changed)),
        ]);
        let mut fields = vec![
            ("method", JsonValue::str_val("mail.contact.respond")),
            ("from", JsonValue::str_val(from)),
            ("to", JsonValue::str_val(principal)),
            ("accept", JsonValue::Bool(accept)),
            ("status", JsonValue::str_val(status.as_str())),
            ("receipt", receipt.clone()),
        ];
        if let Some(idem) = explicit_idem {
            fields.push(("idempotency_key", JsonValue::str_val(idem)));
            fields.push(("request_digest", JsonValue::str_val(req_digest.as_str())));
        }
        if let Err(e) = self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpCommit,
            JsonValue::obj(fields),
        ) {
            return Some(Self::record_error(request_id, posture, surface, &e));
        }
        if self.faults.interrupt_after_commit_op.as_deref() == Some(op_id) {
            self.faults.interrupt_after_commit_op = None;
            return None;
        }
        Some(Self::ok_envelope(request_id, posture, surface, receipt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{FosUnixClient, HostedServer, McpUnixClient};
    use crate::migration::{ImportOptions, import_mail_archive};
    use crate::witness::{HostedWitness, ProfileJail, settle_tests};
    use depotd::blake3_hex;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Barrier};
    use std::thread;

    struct TestProfile {
        root: PathBuf,
        jail: ProfileJail,
    }

    impl TestProfile {
        fn new(label: &str) -> Self {
            let root = crate::witness::short_test_dir(label);
            drop(fs::remove_dir_all(&root));
            fs::create_dir_all(&root).unwrap();
            let jail = ProfileJail::open(&root).unwrap();
            Self { root, jail }
        }

        fn serve(&self) -> HostedServer {
            HostedServer::start(self.jail.clone()).unwrap()
        }
    }

    impl Drop for TestProfile {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.root));
        }
    }

    struct PlanOpIdsGuard;

    impl PlanOpIdsGuard {
        fn new() -> Self {
            settle_tests::plan_op_ids();
            settle_tests::CLOCK.set(Some(1_790_000_000_000));
            Self
        }
    }

    impl Drop for PlanOpIdsGuard {
        fn drop(&mut self) {
            settle_tests::CLOCK.set(None);
            settle_tests::random_op_ids();
        }
    }

    fn text(s: &str) -> JsonValue {
        JsonValue::str_val(s)
    }

    fn err_code(reply: &JsonValue) -> &str {
        if reply.get("ok") == Some(&JsonValue::Bool(true)) {
            return "ok";
        }
        reply
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str)
            .unwrap_or("<missing>")
    }

    fn str_field<'a>(v: &'a JsonValue, key: &str) -> &'a str {
        v.get(key)
            .and_then(JsonValue::as_str)
            .unwrap_or_else(|| panic!("missing str `{key}` in {v:?}"))
    }

    fn u64_field(v: &JsonValue, key: &str) -> u64 {
        v.get(key)
            .and_then(JsonValue::as_u64)
            .unwrap_or_else(|| panic!("missing u64 `{key}` in {v:?}"))
    }

    fn mcp_env(rpc: &JsonValue) -> &JsonValue {
        rpc.get("result")
            .and_then(|r| r.get("structuredContent"))
            .unwrap_or_else(|| panic!("missing MCP structuredContent: {rpc:?}"))
    }

    fn mail_files(root: &Path) -> Vec<String> {
        let mail_dir = root.join("mail");
        let Ok(entries) = fs::read_dir(&mail_dir) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        names
    }

    fn assert_known_untrusted(val: &JsonValue, expected_text: &str, expected_origin: &str) {
        assert_eq!(val.get("state"), Some(&text("Known")), "{val:?}");
        let inner = val.get("value").expect("Known value");
        assert_eq!(
            inner.get("untrusted"),
            Some(&text(expected_text)),
            "{val:?}"
        );
        assert_eq!(inner.get("origin"), Some(&text(expected_origin)), "{val:?}");
        assert_eq!(inner.get("label"), Some(&text("Internal")), "{val:?}");
    }

    /// Hand-written truth table over all 4 contact policies (`open`, `auto`,
    /// `contacts_only`, `block_all`) x all relationships (stranger, pending, approved,
    /// blocked after request, blocked without request, sender's own earlier live letter,
    /// recipient's earlier live letter, recipient's earlier live letter + block,
    /// reverse approval only, imported archive letter only, uncommitted delivery only,
    /// and self-mail) for BOTH `mail.send` and `mail.reply`.
    #[test]
    fn fos_lvb12_contact_policy_full_matrix_send_and_reply() {
        let policies = ["open", "auto", "contacts_only", "block_all"];
        // (case_name, [open, auto, contacts_only, block_all])
        let send_matrix: [(&str, [bool; 4]); 14] = [
            ("stranger", [true, false, false, false]),
            ("pending", [true, false, false, false]),
            ("approved", [true, true, true, false]),
            ("blocked", [false, false, false, false]),
            ("blocked_without_request", [false, false, false, false]),
            ("sender_sent_earlier_live", [true, false, false, false]),
            ("recipient_sent_earlier_live", [true, true, false, false]),
            ("recipient_sent_then_blocked", [false, false, false, false]),
            ("recipient_replied_earlier_live", [true, true, false, false]),
            (
                "recipient_replied_then_blocked",
                [false, false, false, false],
            ),
            ("reverse_approved_only", [true, false, false, false]),
            ("imported_archive_only", [true, false, false, false]),
            ("uncommitted_intent_only", [true, false, false, false]),
            ("self_mail", [true, true, true, true]),
        ];

        for (p_idx, policy) in policies.iter().enumerate() {
            for (case, expected_row) in &send_matrix {
                let expected_allow = expected_row[p_idx];
                let profile = TestProfile::new(&format!("mtx-{p_idx}-{case}"));

                if *case == "imported_archive_only" {
                    // Seed an archive-imported letter claiming `bob -> alice` BEFORE server starts.
                    let archive = crate::witness::short_test_dir(&format!("mtx-imp-{p_idx}"));
                    drop(fs::remove_dir_all(&archive));
                    let msg_dir = archive.join("projects/demo/messages/2026/12");
                    fs::create_dir_all(&msg_dir).unwrap();
                    let raw = concat!(
                        "---json\n",
                        "{\n",
                        "  \"id\": 101,\n",
                        "  \"from\": \"bob\",\n",
                        "  \"to\": [\"alice\"],\n",
                        "  \"cc\": [],\n",
                        "  \"bcc\": [],\n",
                        "  \"subject\": \"old archive\",\n",
                        "  \"created\": \"2026-12-22T04:16:18.000000Z\",\n",
                        "  \"thread_id\": null,\n",
                        "  \"topic\": null,\n",
                        "  \"project\": \"/srv/demo\",\n",
                        "  \"project_slug\": \"demo\",\n",
                        "  \"importance\": \"normal\",\n",
                        "  \"ack_required\": false,\n",
                        "  \"attachments\": []\n",
                        "}\n",
                        "---\n",
                        "archived body\n"
                    );
                    fs::write(
                        msg_dir.join("2026-12-22T04-16-18Z__old-archive__101.md"),
                        raw.as_bytes(),
                    )
                    .unwrap();
                    import_mail_archive(&profile.root, &archive, &ImportOptions::default())
                        .unwrap();
                    drop(fs::remove_dir_all(&archive));
                }

                if *case == "uncommitted_intent_only" {
                    // Seed an interrupted bob -> alice send (OpIntent + MailIntent + MailDeliver,
                    // NO OpCommit) directly in Witness before server starts.
                    let mut w = HostedWitness::open(&profile.jail, "witness.log").unwrap();
                    let op = "op-bob-uncommitted";
                    let mid = crate::atlas::live_mail_message_id("bob", op);
                    let body_digest = blake3_hex(b"halfway");
                    let content_digest = crate::atlas::mail_content_digest("half", &body_digest);
                    w.append(
                        op,
                        "bob",
                        WitnessKind::OpIntent,
                        JsonValue::obj(vec![
                            ("method", text("mail.send")),
                            ("recipient", text("alice")),
                            ("idempotency_key", text("k-half")),
                            ("mail_content_digest", text(&content_digest)),
                        ]),
                    )
                    .unwrap();
                    w.append(
                        op,
                        "bob",
                        WitnessKind::MailIntent,
                        JsonValue::obj(vec![
                            ("message_id", text(&mid)),
                            ("recipient", text("alice")),
                            ("idempotency_key", text("k-half")),
                        ]),
                    )
                    .unwrap();
                    w.append(
                        op,
                        "bob",
                        WitnessKind::MailDeliver,
                        JsonValue::obj(vec![
                            ("message_id", text(&mid)),
                            ("recipient", text("alice")),
                            ("idempotency_key", text("k-half")),
                            ("subject", text("half")),
                            ("body_digest", text(&body_digest)),
                        ]),
                    )
                    .unwrap();
                }

                let server = profile.serve();
                let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
                let recipient = if *case == "self_mail" { "alice" } else { "bob" };

                // Set up relationship while both principals are still on default `open`.
                match *case {
                    "stranger"
                    | "imported_archive_only"
                    | "uncommitted_intent_only"
                    | "self_mail" => {}
                    "pending" => {
                        let r = fos
                            .call(
                                "alice",
                                true,
                                "op-setup-req",
                                "mail.contact.request",
                                JsonValue::obj(vec![("to", text("bob")), ("reason", text("hi"))]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r), "ok", "{r:?}");
                    }
                    "approved" => {
                        let r1 = fos
                            .call(
                                "alice",
                                true,
                                "op-setup-req",
                                "mail.contact.request",
                                JsonValue::obj(vec![("to", text("bob"))]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r1), "ok", "{r1:?}");
                        let r2 = fos
                            .call(
                                "bob",
                                true,
                                "op-setup-resp",
                                "mail.contact.respond",
                                JsonValue::obj(vec![
                                    ("from", text("alice")),
                                    ("accept", JsonValue::Bool(true)),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r2), "ok", "{r2:?}");
                    }
                    "blocked" => {
                        let r1 = fos
                            .call(
                                "alice",
                                true,
                                "op-setup-req",
                                "mail.contact.request",
                                JsonValue::obj(vec![("to", text("bob"))]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r1), "ok", "{r1:?}");
                        let r2 = fos
                            .call(
                                "bob",
                                true,
                                "op-setup-resp",
                                "mail.contact.respond",
                                JsonValue::obj(vec![
                                    ("from", text("alice")),
                                    ("accept", JsonValue::Bool(false)),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r2), "ok", "{r2:?}");
                    }
                    "blocked_without_request" => {
                        let r = fos
                            .call(
                                "bob",
                                true,
                                "op-setup-block",
                                "mail.contact.respond",
                                JsonValue::obj(vec![
                                    ("from", text("alice")),
                                    ("accept", JsonValue::Bool(false)),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r), "ok", "{r:?}");
                    }
                    "sender_sent_earlier_live" => {
                        let r = fos
                            .call(
                                "alice",
                                true,
                                "op-setup-send",
                                "mail.send",
                                JsonValue::obj(vec![
                                    ("recipient", text("bob")),
                                    ("idempotency_key", text("k-prior-a2b")),
                                    ("subject", text("prior")),
                                    ("body", text("from alice")),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r), "ok", "{r:?}");
                    }
                    "recipient_sent_earlier_live" => {
                        let r = fos
                            .call(
                                "bob",
                                true,
                                "op-setup-send",
                                "mail.send",
                                JsonValue::obj(vec![
                                    ("recipient", text("alice")),
                                    ("idempotency_key", text("k-prior-b2a")),
                                    ("subject", text("prior")),
                                    ("body", text("from bob")),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r), "ok", "{r:?}");
                    }
                    "recipient_sent_then_blocked" => {
                        let r1 = fos
                            .call(
                                "bob",
                                true,
                                "op-setup-send",
                                "mail.send",
                                JsonValue::obj(vec![
                                    ("recipient", text("alice")),
                                    ("idempotency_key", text("k-prior-b2a")),
                                    ("subject", text("prior")),
                                    ("body", text("from bob")),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r1), "ok", "{r1:?}");
                        let r2 = fos
                            .call(
                                "bob",
                                true,
                                "op-setup-block",
                                "mail.contact.respond",
                                JsonValue::obj(vec![
                                    ("from", text("alice")),
                                    ("accept", JsonValue::Bool(false)),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r2), "ok", "{r2:?}");
                    }
                    "recipient_replied_earlier_live" => {
                        let r1 = fos
                            .call(
                                "alice",
                                true,
                                "op-setup-a2b",
                                "mail.send",
                                JsonValue::obj(vec![
                                    ("recipient", text("bob")),
                                    ("idempotency_key", text("k-prior-a2b-r")),
                                    ("subject", text("seed")),
                                    ("body", text("from alice")),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r1), "ok", "{r1:?}");
                        let mid = str_field(r1.get("data").unwrap(), "message_id").to_owned();
                        let r2 = fos
                            .call(
                                "bob",
                                true,
                                "op-setup-b2a-rpl",
                                "mail.reply",
                                JsonValue::obj(vec![
                                    ("message_id", text(&mid)),
                                    ("body", text("reply from bob")),
                                    ("idempotency_key", text("k-prior-b2a-rpl")),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r2), "ok", "{r2:?}");
                    }
                    "recipient_replied_then_blocked" => {
                        let r1 = fos
                            .call(
                                "alice",
                                true,
                                "op-setup-a2b",
                                "mail.send",
                                JsonValue::obj(vec![
                                    ("recipient", text("bob")),
                                    ("idempotency_key", text("k-prior-a2b-rb")),
                                    ("subject", text("seed")),
                                    ("body", text("from alice")),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r1), "ok", "{r1:?}");
                        let mid = str_field(r1.get("data").unwrap(), "message_id").to_owned();
                        let r2 = fos
                            .call(
                                "bob",
                                true,
                                "op-setup-b2a-rpl",
                                "mail.reply",
                                JsonValue::obj(vec![
                                    ("message_id", text(&mid)),
                                    ("body", text("reply from bob")),
                                    ("idempotency_key", text("k-prior-b2a-rb")),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r2), "ok", "{r2:?}");
                        let r3 = fos
                            .call(
                                "bob",
                                true,
                                "op-setup-block",
                                "mail.contact.respond",
                                JsonValue::obj(vec![
                                    ("from", text("alice")),
                                    ("accept", JsonValue::Bool(false)),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r3), "ok", "{r3:?}");
                    }
                    "reverse_approved_only" => {
                        // Approve `bob -> alice`, NOT `alice -> bob`.
                        let r1 = fos
                            .call(
                                "bob",
                                true,
                                "op-setup-rev-req",
                                "mail.contact.request",
                                JsonValue::obj(vec![("to", text("alice"))]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r1), "ok", "{r1:?}");
                        let r2 = fos
                            .call(
                                "alice",
                                true,
                                "op-setup-rev-resp",
                                "mail.contact.respond",
                                JsonValue::obj(vec![
                                    ("from", text("bob")),
                                    ("accept", JsonValue::Bool(true)),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&r2), "ok", "{r2:?}");
                    }
                    other => panic!("unhandled matrix case `{other}`"),
                }

                // Apply recipient's target policy.
                let pol = fos
                    .call(
                        recipient,
                        true,
                        "op-set-pol",
                        "mail.contact.policy",
                        JsonValue::obj(vec![("policy", text(policy))]),
                    )
                    .unwrap();
                assert_eq!(err_code(&pol), "ok", "{pol:?}");

                // Probe `mail.send` from `alice` to `recipient`.
                let res = fos
                    .call(
                        "alice",
                        true,
                        "op-probe-send",
                        "mail.send",
                        JsonValue::obj(vec![
                            ("recipient", text(recipient)),
                            ("idempotency_key", text("k-probe")),
                            ("subject", text("probe")),
                            ("body", text("probe body")),
                        ]),
                    )
                    .unwrap();
                if expected_allow {
                    assert_eq!(
                        err_code(&res),
                        "ok",
                        "policy={policy} case={case} should ALLOW: {res:?}"
                    );
                } else {
                    assert_eq!(
                        err_code(&res),
                        "CONTACT_BLOCKED",
                        "policy={policy} case={case} should BLOCK: {res:?}"
                    );
                    assert_eq!(reply::exit_code(&res), 5, "policy={policy} case={case}");
                }
                assert!(server.shutdown().unwrap());
            }
        }

        // Now verify `mail.reply` over the full 4 policies x 5 link states
        // (`none`, `pending`, `approved`, `blocked`, `blocked_without_request`) = 20 rows,
        // plus self-reply under all 4 policies.
        // Because `bob` sent `parent` to `alice`, `recipient_previously_sent_live("bob", "alice")`
        // is true: under `auto`, every non-blocked link state allows the reply; under
        // `contacts_only`, only `approved` allows it; under `block_all`, all fail; under
        // `open`, explicit blocks still fail.
        let reply_matrix: [(&str, [bool; 4]); 5] = [
            // (link_state, [open, auto, contacts_only, block_all])
            ("none", [true, true, false, false]),
            ("pending", [true, true, false, false]),
            ("approved", [true, true, true, false]),
            ("blocked", [false, false, false, false]),
            ("blocked_without_request", [false, false, false, false]),
        ];
        for (p_idx, policy) in policies.iter().enumerate() {
            for (link_state, expected_row) in &reply_matrix {
                let expected_allow = expected_row[p_idx];
                let profile = TestProfile::new(&format!("rpl-{p_idx}-{link_state}"));
                let server = profile.serve();
                let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
                let parent = fos
                    .call(
                        "bob",
                        true,
                        "op-parent",
                        "mail.send",
                        JsonValue::obj(vec![
                            ("recipient", text("alice")),
                            ("idempotency_key", text("k-parent")),
                            ("subject", text("hello")),
                            ("body", text("from bob")),
                        ]),
                    )
                    .unwrap();
                assert_eq!(err_code(&parent), "ok", "{parent:?}");
                let parent_id = str_field(parent.get("data").unwrap(), "message_id").to_owned();

                match *link_state {
                    "none" => {}
                    "pending" => {
                        let req = fos
                            .call(
                                "alice",
                                true,
                                "op-req",
                                "mail.contact.request",
                                JsonValue::obj(vec![("to", text("bob"))]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&req), "ok", "{req:?}");
                    }
                    "approved" => {
                        let req = fos
                            .call(
                                "alice",
                                true,
                                "op-req",
                                "mail.contact.request",
                                JsonValue::obj(vec![("to", text("bob"))]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&req), "ok", "{req:?}");
                        let resp = fos
                            .call(
                                "bob",
                                true,
                                "op-resp",
                                "mail.contact.respond",
                                JsonValue::obj(vec![
                                    ("from", text("alice")),
                                    ("accept", JsonValue::Bool(true)),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&resp), "ok", "{resp:?}");
                    }
                    "blocked" => {
                        let req = fos
                            .call(
                                "alice",
                                true,
                                "op-req",
                                "mail.contact.request",
                                JsonValue::obj(vec![("to", text("bob"))]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&req), "ok", "{req:?}");
                        let resp = fos
                            .call(
                                "bob",
                                true,
                                "op-resp",
                                "mail.contact.respond",
                                JsonValue::obj(vec![
                                    ("from", text("alice")),
                                    ("accept", JsonValue::Bool(false)),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&resp), "ok", "{resp:?}");
                    }
                    "blocked_without_request" => {
                        let resp = fos
                            .call(
                                "bob",
                                true,
                                "op-resp",
                                "mail.contact.respond",
                                JsonValue::obj(vec![
                                    ("from", text("alice")),
                                    ("accept", JsonValue::Bool(false)),
                                ]),
                            )
                            .unwrap();
                        assert_eq!(err_code(&resp), "ok", "{resp:?}");
                    }
                    other => panic!("unhandled reply link state `{other}`"),
                }

                let pol = fos
                    .call(
                        "bob",
                        true,
                        "op-pol",
                        "mail.contact.policy",
                        JsonValue::obj(vec![("policy", text(policy))]),
                    )
                    .unwrap();
                assert_eq!(err_code(&pol), "ok", "{pol:?}");

                let rep = fos
                    .call(
                        "alice",
                        true,
                        "op-reply",
                        "mail.reply",
                        JsonValue::obj(vec![
                            ("message_id", text(&parent_id)),
                            ("body", text("reply body")),
                            ("idempotency_key", text("k-rep")),
                        ]),
                    )
                    .unwrap();
                if expected_allow {
                    assert_eq!(
                        err_code(&rep),
                        "ok",
                        "reply policy={policy} link={link_state} should ALLOW: {rep:?}"
                    );
                } else {
                    assert_eq!(
                        err_code(&rep),
                        "CONTACT_BLOCKED",
                        "reply policy={policy} link={link_state} should BLOCK: {rep:?}"
                    );
                    assert_eq!(reply::exit_code(&rep), 5);
                }
                assert!(server.shutdown().unwrap());
            }
        }

        // Self-reply stays allowed under all 4 policies including `block_all`.
        for (p_idx, policy) in policies.iter().enumerate() {
            let profile = TestProfile::new(&format!("mtx-sr-{p_idx}"));
            let server = profile.serve();
            let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
            let p = fos
                .call(
                    "alice",
                    true,
                    "op-self-pol",
                    "mail.contact.policy",
                    JsonValue::obj(vec![("policy", text(policy))]),
                )
                .unwrap();
            assert_eq!(err_code(&p), "ok", "{p:?}");
            let s = fos
                .call(
                    "alice",
                    true,
                    "op-self-send",
                    "mail.send",
                    JsonValue::obj(vec![
                        ("recipient", text("alice")),
                        ("idempotency_key", text("k-self-1")),
                        ("subject", text("note")),
                        ("body", text("self")),
                    ]),
                )
                .unwrap();
            assert_eq!(err_code(&s), "ok", "{s:?}");
            let mid = str_field(s.get("data").unwrap(), "message_id").to_owned();
            let r = fos
                .call(
                    "alice",
                    true,
                    "op-self-reply",
                    "mail.reply",
                    JsonValue::obj(vec![
                        ("message_id", text(&mid)),
                        ("body", text("self reply")),
                        ("idempotency_key", text("k-self-2")),
                    ]),
                )
                .unwrap();
            assert_eq!(err_code(&r), "ok", "self-reply policy={policy}: {r:?}");
            assert!(server.shutdown().unwrap());
        }

        // Raising policy to `block_all` and lowering it back to `contacts_only` / `auto`
        // must preserve existing unrevoked `Approved` links without re-approving.
        let profile = TestProfile::new("mtx-block-all-preserve");
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let parent = fos
            .call(
                "bob",
                true,
                "op-ba-parent",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("alice")),
                    ("idempotency_key", text("k-ba-parent")),
                    ("subject", text("parent")),
                    ("body", text("hello")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&parent), "ok", "{parent:?}");
        let parent_id = str_field(parent.get("data").unwrap(), "message_id").to_owned();
        assert_eq!(
            err_code(
                &fos.call(
                    "alice",
                    true,
                    "op-ba-req",
                    "mail.contact.request",
                    JsonValue::obj(vec![("to", text("bob"))]),
                )
                .unwrap()
            ),
            "ok"
        );
        assert_eq!(
            err_code(
                &fos.call(
                    "bob",
                    true,
                    "op-ba-acc",
                    "mail.contact.respond",
                    JsonValue::obj(vec![
                        ("from", text("alice")),
                        ("accept", JsonValue::Bool(true)),
                    ]),
                )
                .unwrap()
            ),
            "ok"
        );
        assert_eq!(
            err_code(
                &fos.call(
                    "bob",
                    true,
                    "op-ba-co1",
                    "mail.contact.policy",
                    JsonValue::obj(vec![("policy", text("contacts_only"))]),
                )
                .unwrap()
            ),
            "ok"
        );
        assert_eq!(
            err_code(
                &fos.call(
                    "alice",
                    true,
                    "op-ba-s1",
                    "mail.send",
                    JsonValue::obj(vec![
                        ("recipient", text("bob")),
                        ("idempotency_key", text("k-ba-s1")),
                        ("subject", text("s1")),
                        ("body", text("b1")),
                    ]),
                )
                .unwrap()
            ),
            "ok"
        );
        // Raise to `block_all`: both send and reply are blocked.
        assert_eq!(
            err_code(
                &fos.call(
                    "bob",
                    true,
                    "op-ba-raise",
                    "mail.contact.policy",
                    JsonValue::obj(vec![("policy", text("block_all"))]),
                )
                .unwrap()
            ),
            "ok"
        );
        assert_eq!(
            err_code(
                &fos.call(
                    "alice",
                    true,
                    "op-ba-s-blk",
                    "mail.send",
                    JsonValue::obj(vec![
                        ("recipient", text("bob")),
                        ("idempotency_key", text("k-ba-s-blk")),
                        ("subject", text("s")),
                        ("body", text("b")),
                    ]),
                )
                .unwrap()
            ),
            "CONTACT_BLOCKED"
        );
        assert_eq!(
            err_code(
                &fos.call(
                    "alice",
                    true,
                    "op-ba-r-blk",
                    "mail.reply",
                    JsonValue::obj(vec![
                        ("message_id", text(&parent_id)),
                        ("body", text("r")),
                        ("idempotency_key", text("k-ba-r-blk")),
                    ]),
                )
                .unwrap()
            ),
            "CONTACT_BLOCKED"
        );
        // Lower back to `contacts_only` without re-approving: approval still holds.
        assert_eq!(
            err_code(
                &fos.call(
                    "bob",
                    true,
                    "op-ba-lower-co",
                    "mail.contact.policy",
                    JsonValue::obj(vec![("policy", text("contacts_only"))]),
                )
                .unwrap()
            ),
            "ok"
        );
        let bob_list = fos
            .call(
                "bob",
                true,
                "op-ba-list",
                "mail.contact.list",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        let bob_inc = bob_list
            .get("data")
            .unwrap()
            .get("incoming")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(bob_inc.len(), 1);
        assert_eq!(str_field(&bob_inc[0], "from"), "alice");
        assert_eq!(str_field(&bob_inc[0], "status"), "approved");
        assert_eq!(
            err_code(
                &fos.call(
                    "alice",
                    true,
                    "op-ba-s2",
                    "mail.send",
                    JsonValue::obj(vec![
                        ("recipient", text("bob")),
                        ("idempotency_key", text("k-ba-s2")),
                        ("subject", text("s2")),
                        ("body", text("b2")),
                    ]),
                )
                .unwrap()
            ),
            "ok"
        );
        assert_eq!(
            err_code(
                &fos.call(
                    "alice",
                    true,
                    "op-ba-r2",
                    "mail.reply",
                    JsonValue::obj(vec![
                        ("message_id", text(&parent_id)),
                        ("body", text("r2")),
                        ("idempotency_key", text("k-ba-r2")),
                    ]),
                )
                .unwrap()
            ),
            "ok"
        );
        assert!(server.shutdown().unwrap());
    }

    /// Refused `mail.send` and `mail.reply` write ZERO `.body` files and ZERO Witness
    /// records (`wrote: "none"`). After approval, delivery succeeds; `mail.contact.request`
    /// never fabricates an inbox message.
    #[test]
    fn fos_lvb12_contact_refusal_writes_zero_bodies_and_zero_witness_records() {
        let profile = TestProfile::new("zero-side-effects");
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());

        // Bob sends Alice one parent letter while open, then locks down to `contacts_only`.
        let parent = fos
            .call(
                "bob",
                true,
                "op-b-parent",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("alice")),
                    ("idempotency_key", text("k-b-parent")),
                    ("subject", text("hi")),
                    ("body", text("hello alice")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&parent), "ok", "{parent:?}");
        let parent_id = str_field(parent.get("data").unwrap(), "message_id").to_owned();

        // Introduce alice first so her refusal does not append a SessionRegister record.
        fos.introduce("alice").unwrap();
        let pol = fos
            .call(
                "bob",
                true,
                "op-b-pol",
                "mail.contact.policy",
                JsonValue::obj(vec![("policy", text("contacts_only"))]),
            )
            .unwrap();
        assert_eq!(err_code(&pol), "ok", "{pol:?}");

        let log_path = profile.root.join("witness.log");
        let log_bytes_before = fs::read(&log_path).unwrap();
        let files_before = mail_files(&profile.root);

        let refused_send = fos
            .call(
                "alice",
                true,
                "op-a-blocked-send",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-a-blocked")),
                    ("subject", text("blocked")),
                    ("body", text("must not land on disk")),
                ]),
            )
            .unwrap();
        assert_eq!(
            err_code(&refused_send),
            "CONTACT_BLOCKED",
            "{refused_send:?}"
        );
        assert_eq!(reply::exit_code(&refused_send), 5);
        assert_eq!(
            refused_send.get("error").and_then(|e| e.get("wrote")),
            Some(&text("none"))
        );
        assert!(
            refused_send
                .get("error")
                .and_then(|e| e.get("evidence"))
                .is_none(),
            "CONTACT_BLOCKED must omit evidence: {refused_send:?}"
        );

        let refused_reply = fos
            .call(
                "alice",
                true,
                "op-a-blocked-reply",
                "mail.reply",
                JsonValue::obj(vec![
                    ("message_id", text(&parent_id)),
                    ("body", text("blocked reply must not land")),
                    ("idempotency_key", text("k-a-blocked-rep")),
                ]),
            )
            .unwrap();
        assert_eq!(
            err_code(&refused_reply),
            "CONTACT_BLOCKED",
            "{refused_reply:?}"
        );
        assert_eq!(reply::exit_code(&refused_reply), 5);
        assert_eq!(
            refused_reply.get("error").and_then(|e| e.get("wrote")),
            Some(&text("none"))
        );
        assert!(
            refused_reply
                .get("error")
                .and_then(|e| e.get("evidence"))
                .is_none(),
            "CONTACT_BLOCKED on mail.reply must omit evidence: {refused_reply:?}"
        );

        assert_eq!(
            fs::read(&log_path).unwrap(),
            log_bytes_before,
            "refused send and reply must write zero bytes to witness.log"
        );
        assert_eq!(
            mail_files(&profile.root),
            files_before,
            "refused send and reply must write zero .body or temp files"
        );

        // Request contact -> must NOT create any inbox message for Bob.
        let req = fos
            .call(
                "alice",
                true,
                "op-a-req",
                "mail.contact.request",
                JsonValue::obj(vec![("to", text("bob")), ("reason", text("collab"))]),
            )
            .unwrap();
        assert_eq!(err_code(&req), "ok", "{req:?}");
        let bob_inbox = fos
            .call(
                "bob",
                true,
                "op-b-inbox",
                "mail.inbox",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(
            u64_field(bob_inbox.get("data").unwrap(), "count"),
            0,
            "mail.contact.request must not fabricate an inbox message: {bob_inbox:?}"
        );

        // Approve -> Alice's send now lands on disk and in Bob's inbox.
        let resp = fos
            .call(
                "bob",
                true,
                "op-b-approve",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(true)),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&resp), "ok", "{resp:?}");
        let ok_send = fos
            .call(
                "alice",
                true,
                "op-a-ok-send",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-a-ok")),
                    ("subject", text("approved")),
                    ("body", text("now delivered")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&ok_send), "ok", "{ok_send:?}");
        assert_eq!(mail_files(&profile.root).len(), files_before.len() + 1);
        assert!(server.shutdown().unwrap());
    }

    /// `CONTACT_BLOCKED` wire bytes are identical across `auto`, `contacts_only`,
    /// `block_all`, explicit `blocked` under `open`, and an ended session (disclosing
    /// neither policy nor registration). An unconfigured name defaults to `open`, and
    /// `respond(accept=true)` gives identical `CONTACT_REQUEST_NOT_FOUND` for unknown
    /// and registered non-requesters.
    #[test]
    fn fos_lvb12_uniform_contact_blocked_bytes_across_policies_and_unknown_principals() {
        let profile = TestProfile::new("uniform-refusal");
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        fos.introduce("alice").unwrap();

        // Have each reply-blocking target send alice one parent letter before locking down,
        // so `mail.reply` uniformity can also be verified across policies, explicit block,
        // ended session, and pending requests. (Excluded: `bob_auto`/`bob_pending_auto`
        // because sending a live letter to alice permits alice under `auto`.)
        let reply_targets = [
            "bob_contacts",
            "bob_pending_co",
            "bob_block_all",
            "bob_open_blocked",
            "bob_ended",
        ];
        let mut parent_ids = std::collections::BTreeMap::new();
        for target in reply_targets {
            let sent = fos
                .call(
                    target,
                    true,
                    &format!("op-parent-{target}"),
                    "mail.send",
                    JsonValue::obj(vec![
                        ("recipient", text("alice")),
                        ("idempotency_key", text(&format!("k-parent-{target}"))),
                        ("subject", text("parent")),
                        ("body", text("hi")),
                    ]),
                )
                .unwrap();
            assert_eq!(err_code(&sent), "ok", "{target}: {sent:?}");
            parent_ids.insert(
                target,
                str_field(sent.get("data").unwrap(), "message_id").to_owned(),
            );
        }

        for (who, policy) in [
            ("bob_auto", "auto"),
            ("bob_pending_auto", "auto"),
            ("bob_contacts", "contacts_only"),
            ("bob_pending_co", "contacts_only"),
            ("bob_block_all", "block_all"),
            ("bob_ended", "block_all"),
        ] {
            let r = fos
                .call(
                    who,
                    true,
                    &format!("op-pol-{who}"),
                    "mail.contact.policy",
                    JsonValue::obj(vec![("policy", text(policy))]),
                )
                .unwrap();
            assert_eq!(err_code(&r), "ok", "{r:?}");
        }
        // Leave pending requests from alice on `bob_pending_co` and `bob_pending_auto`.
        for who in ["bob_pending_co", "bob_pending_auto"] {
            assert_eq!(
                err_code(
                    &fos.call(
                        "alice",
                        true,
                        &format!("op-req-pend-{who}"),
                        "mail.contact.request",
                        JsonValue::obj(vec![("to", text(who)), ("reason", text("waiting"))]),
                    )
                    .unwrap()
                ),
                "ok"
            );
        }
        // Approve alice on bob_block_all (block_all must still refuse identically).
        assert_eq!(
            err_code(
                &fos.call(
                    "alice",
                    true,
                    "op-req-ba",
                    "mail.contact.request",
                    JsonValue::obj(vec![("to", text("bob_block_all"))]),
                )
                .unwrap()
            ),
            "ok"
        );
        assert_eq!(
            err_code(
                &fos.call(
                    "bob_block_all",
                    true,
                    "op-resp-ba",
                    "mail.contact.respond",
                    JsonValue::obj(vec![
                        ("from", text("alice")),
                        ("accept", JsonValue::Bool(true)),
                    ]),
                )
                .unwrap()
            ),
            "ok"
        );
        // bob_open_blocked stays on default `open` and explicitly blocks alice.
        assert_eq!(
            err_code(
                &fos.call(
                    "bob_open_blocked",
                    true,
                    "op-block-open",
                    "mail.contact.respond",
                    JsonValue::obj(vec![
                        ("from", text("alice")),
                        ("accept", JsonValue::Bool(false)),
                    ]),
                )
                .unwrap()
            ),
            "ok"
        );
        // End bob_ended's session so it has no live session.
        assert_eq!(
            err_code(
                &fos.call(
                    "bob_ended",
                    true,
                    "op-end-bob",
                    "session.end",
                    JsonValue::obj(vec![]),
                )
                .unwrap()
            ),
            "ok"
        );

        let targets = [
            "bob_auto",
            "bob_pending_auto",
            "bob_contacts",
            "bob_pending_co",
            "bob_block_all",
            "bob_open_blocked",
            "bob_ended",
        ];
        let mut wires = Vec::new();
        for target in targets {
            let rep = fos
                .call_with_id(
                    "req-same",
                    "alice",
                    true,
                    "op-same-blocked",
                    "mail.send",
                    JsonValue::obj(vec![
                        ("recipient", text(target)),
                        ("idempotency_key", text("k-same")),
                        ("subject", text("s")),
                        ("body", text("b")),
                    ]),
                )
                .unwrap();
            assert_eq!(err_code(&rep), "CONTACT_BLOCKED", "{target}: {rep:?}");
            let wire = reply::to_wire(&rep);
            for leak in [
                target,
                "contacts_only",
                "block_all",
                "auto",
                "blocked",
                "pending",
                "ended",
            ] {
                assert!(
                    !wire.contains(leak),
                    "CONTACT_BLOCKED leaked `{leak}`: {wire}"
                );
            }
            wires.push(wire);
        }
        for (i, w) in wires.iter().enumerate().skip(1) {
            assert_eq!(
                w, &wires[0],
                "refusal bytes for `{}` differed from `{}`",
                targets[i], targets[0]
            );
        }

        // Uniform `mail.reply` refusal bytes across `contacts_only`, pending request,
        // approved+`block_all`, explicit block under `open`, and ended session.
        let mut reply_wires = Vec::new();
        for target in reply_targets {
            let rep = fos
                .call_with_id(
                    "req-same-reply",
                    "alice",
                    true,
                    "op-same-reply-blocked",
                    "mail.reply",
                    JsonValue::obj(vec![
                        ("message_id", text(&parent_ids[target])),
                        ("body", text("reply")),
                        ("idempotency_key", text("k-same-reply")),
                    ]),
                )
                .unwrap();
            assert_eq!(err_code(&rep), "CONTACT_BLOCKED", "reply {target}: {rep:?}");
            assert_eq!(reply::exit_code(&rep), 5);
            assert_eq!(
                rep.get("error").and_then(|e| e.get("wrote")),
                Some(&text("none"))
            );
            assert!(
                rep.get("error").and_then(|e| e.get("evidence")).is_none(),
                "reply CONTACT_BLOCKED must omit evidence: {rep:?}"
            );
            let wire = reply::to_wire(&rep);
            for leak in [
                target,
                "contacts_only",
                "block_all",
                "auto",
                "blocked",
                "pending",
                "ended",
            ] {
                assert!(
                    !wire.contains(leak),
                    "reply CONTACT_BLOCKED leaked `{leak}`: {wire}"
                );
            }
            reply_wires.push(wire);
        }
        for (i, w) in reply_wires.iter().enumerate().skip(1) {
            assert_eq!(
                w, &reply_wires[0],
                "reply refusal bytes for `{}` differed from `{}`",
                reply_targets[i], reply_targets[0]
            );
        }

        // An unconfigured unknown principal still defaults to `open`.
        let to_unknown = fos
            .call(
                "alice",
                true,
                "op-send-unknown",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("never_registered")),
                    ("idempotency_key", text("k-unk")),
                    ("subject", text("s")),
                    ("body", text("b")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&to_unknown), "ok", "{to_unknown:?}");

        // `respond(accept=true)` for an unknown principal matches a registered non-requester byte-for-byte.
        let r_unk = fos
            .call_with_id(
                "req-nf",
                "bob_auto",
                true,
                "op-nf",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("ghost_principal")),
                    ("accept", JsonValue::Bool(true)),
                ]),
            )
            .unwrap();
        let r_reg = fos
            .call_with_id(
                "req-nf",
                "bob_auto",
                true,
                "op-nf",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(true)),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&r_unk), "CONTACT_REQUEST_NOT_FOUND", "{r_unk:?}");
        assert_eq!(reply::exit_code(&r_unk), 3);
        assert_eq!(
            reply::to_wire(&r_unk),
            reply::to_wire(&r_reg),
            "unknown and registered non-requester refusals must match byte-for-byte"
        );
        assert!(server.shutdown().unwrap());
    }

    /// Concurrent `mail.send` and `mail.contact.policy(block_all)` over real `nerve.sock`
    /// serialize cleanly through the profile turn lock: Witness record order decides the
    /// outcome, nothing interleaves between `OpIntent` and `OpCommit`, explicit `"open"`
    /// entries still permit delivery (rejecting `contains_key` shortcuts), stale in-memory
    /// policies and links refresh before checking, both `mail.send` and `mail.reply` serialize
    /// against both `mail.contact.policy` and `mail.contact.respond`, and a blocked call
    /// leaves zero records and zero extra `.body` files.
    #[test]
    fn fos_lvb12_concurrent_send_and_policy_change_serialized_in_witness() {
        let verify_round = |label: &str,
                            profile: &TestProfile,
                            send_op: &str,
                            pol_op: &str,
                            send_rep: &JsonValue,
                            pol_rep: &JsonValue,
                            pol_is_blocking: bool,
                            baseline_files: usize,
                            require_outcome: Option<&str>| {
            assert_eq!(err_code(pol_rep), "ok", "{label}: {pol_rep:?}");
            let records = HostedWitness::verify_and_read_all(&profile.jail, "witness.log").unwrap();
            let pol_seq = records
                .iter()
                .find(|r| r.op_id == pol_op && r.kind == WitnessKind::OpCommit)
                .map(|r| r.seq)
                .expect("contact mutation commit must exist");
            let seq_of = |kind: WitnessKind| {
                records
                    .iter()
                    .find(|r| r.op_id == send_op && r.kind == kind)
                    .map(|r| r.seq)
            };
            let send_intent_seq = seq_of(WitnessKind::OpIntent);
            let files = mail_files(&profile.root);

            let actual = err_code(send_rep);
            if let Some(expected) = require_outcome {
                assert_eq!(
                    actual, expected,
                    "{label}: expected `{expected}`, got `{actual}`: {send_rep:?}"
                );
            }
            match actual {
                "ok" => {
                    let s_intent = send_intent_seq.expect("delivered mail must have OpIntent");
                    let s_alloc = seq_of(WitnessKind::MailIntent)
                        .expect("delivered mail must have MailIntent");
                    let s_deliver = seq_of(WitnessKind::MailDeliver)
                        .expect("delivered mail must have MailDeliver");
                    let s_commit =
                        seq_of(WitnessKind::OpCommit).expect("delivered mail must have OpCommit");
                    assert!(
                        s_intent < s_alloc && s_alloc < s_deliver && s_deliver < s_commit,
                        "{label}: malformed delivery record order ({s_intent}, {s_alloc}, {s_deliver}, {s_commit})"
                    );
                    if pol_is_blocking {
                        assert!(
                            s_commit < pol_seq,
                            "{label}: blocking change ({pol_seq}) committed before or during delivery ({s_intent}..={s_commit})"
                        );
                    }
                    let interleaved: Vec<_> = records
                        .iter()
                        .filter(|r| r.seq > s_intent && r.seq < s_commit && r.op_id != send_op)
                        .collect();
                    assert!(
                        interleaved.is_empty(),
                        "{label}: foreign records interleaved between OpIntent ({s_intent}) and OpCommit ({s_commit}): {interleaved:?}"
                    );
                    assert_eq!(
                        files.len(),
                        baseline_files + 1,
                        "{label}: expected one additional body file: {files:?}"
                    );
                }
                "CONTACT_BLOCKED" => {
                    assert!(
                        pol_is_blocking,
                        "{label}: explicit open policy must not refuse delivery"
                    );
                    assert!(
                        !records.iter().any(|r| r.op_id == send_op),
                        "{label}: refused delivery must have no Witness records"
                    );
                    assert_eq!(
                        files.len(),
                        baseline_files,
                        "{label}: refused delivery must leave no extra body files: {files:?}"
                    );
                }
                other => panic!("{label}: unexpected delivery result `{other}`: {send_rep:?}"),
            }
        };

        let wait_for_waiters = |srv: &HostedServer, want: usize| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while srv.turn_waiters() < want {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for {want} turn waiters (got {})",
                    srv.turn_waiters()
                );
                thread::sleep(std::time::Duration::from_millis(2));
            }
        };

        let spawn_send = |sock_path: PathBuf, op: String| {
            thread::spawn(move || {
                let mut client = FosUnixClient::new(sock_path);
                client
                    .call(
                        "alice",
                        true,
                        &op,
                        "mail.send",
                        JsonValue::obj(vec![
                            ("recipient", text("bob")),
                            ("idempotency_key", text("k-race")),
                            ("subject", text("race")),
                            ("body", text("concurrent body")),
                        ]),
                    )
                    .unwrap()
            })
        };
        let spawn_reply = |sock_path: PathBuf, op: String, parent_id: String| {
            thread::spawn(move || {
                let mut client = FosUnixClient::new(sock_path);
                client
                    .call(
                        "alice",
                        true,
                        &op,
                        "mail.reply",
                        JsonValue::obj(vec![
                            ("message_id", text(&parent_id)),
                            ("body", text("concurrent reply")),
                            ("idempotency_key", text("k-race-reply")),
                        ]),
                    )
                    .unwrap()
            })
        };
        let spawn_pol = |sock_path: PathBuf, op: String, pol: &'static str| {
            thread::spawn(move || {
                let mut client = FosUnixClient::new(sock_path);
                client
                    .call(
                        "bob",
                        true,
                        &op,
                        "mail.contact.policy",
                        JsonValue::obj(vec![("policy", text(pol))]),
                    )
                    .unwrap()
            })
        };
        let spawn_block_respond = |sock_path: PathBuf, op: String| {
            thread::spawn(move || {
                let mut client = FosUnixClient::new(sock_path);
                client
                    .call(
                        "bob",
                        true,
                        &op,
                        "mail.contact.respond",
                        JsonValue::obj(vec![
                            ("from", text("alice")),
                            ("accept", JsonValue::Bool(false)),
                        ]),
                    )
                    .unwrap()
            })
        };

        // Truly concurrent overlapping control rounds: `bob` first records an explicit
        // `open` policy (so `self.policies.contains_key("bob") == true`), then both
        // `mail.send` and `mail.contact.policy` are queued in flight simultaneously while
        // the server state lock is held, releasing them into deterministic turn order.
        for (label, send_first, racing_policy, pol_is_blocking, required) in [
            ("control-send-first", true, "block_all", true, "ok"),
            (
                "control-policy-first",
                false,
                "block_all",
                true,
                "CONTACT_BLOCKED",
            ),
            ("control-send-first-co", true, "contacts_only", true, "ok"),
            (
                "control-co-first",
                false,
                "contacts_only",
                true,
                "CONTACT_BLOCKED",
            ),
            ("control-send-first-auto", true, "auto", true, "ok"),
            ("control-auto-first", false, "auto", true, "CONTACT_BLOCKED"),
            ("control-open-vs-open", false, "open", false, "ok"),
        ] {
            let profile = TestProfile::new(label);
            let server = profile.serve();
            let sock = server.nerve_socket().to_path_buf();
            let mut setup = FosUnixClient::new(sock.clone());
            setup.introduce("alice").unwrap();
            setup.introduce("bob").unwrap();
            let init_open = setup
                .call(
                    "bob",
                    true,
                    &format!("op-{label}-init-open"),
                    "mail.contact.policy",
                    JsonValue::obj(vec![("policy", text("open"))]),
                )
                .unwrap();
            assert_eq!(
                err_code(&init_open),
                "ok",
                "{label} init open: {init_open:?}"
            );

            let send_op = format!("op-{label}-send");
            let pol_op = format!("op-{label}-pol");
            let busy = server.state().lock().unwrap();
            let (t_send, t_pol) = if send_first {
                let ts = spawn_send(sock.clone(), send_op.clone());
                wait_for_waiters(&server, 1);
                let tp = spawn_pol(sock, pol_op.clone(), racing_policy);
                wait_for_waiters(&server, 2);
                (ts, tp)
            } else {
                let tp = spawn_pol(sock.clone(), pol_op.clone(), racing_policy);
                wait_for_waiters(&server, 1);
                let ts = spawn_send(sock, send_op.clone());
                wait_for_waiters(&server, 2);
                (ts, tp)
            };
            drop(busy);
            let send_rep = t_send.join().unwrap();
            let pol_rep = t_pol.join().unwrap();
            assert!(server.shutdown().unwrap());
            verify_round(
                label,
                &profile,
                &send_op,
                &pol_op,
                &send_rep,
                &pol_rep,
                pol_is_blocking,
                0,
                Some(required),
            );
        }

        // Concurrent `mail.send` vs `mail.contact.policy(contacts_only)` when `alice -> bob`
        // holds an unapproved `Pending` link: `Pending` must not satisfy `contacts_only`.
        for (label, send_first, required) in [
            ("ctrl-pending-send-first-co", true, "ok"),
            ("ctrl-pending-co-first", false, "CONTACT_BLOCKED"),
        ] {
            let profile = TestProfile::new(label);
            let server = profile.serve();
            let sock = server.nerve_socket().to_path_buf();
            let mut setup = FosUnixClient::new(sock.clone());
            setup.introduce("alice").unwrap();
            setup.introduce("bob").unwrap();
            assert_eq!(
                err_code(
                    &setup
                        .call(
                            "bob",
                            true,
                            &format!("op-{label}-init-open"),
                            "mail.contact.policy",
                            JsonValue::obj(vec![("policy", text("open"))]),
                        )
                        .unwrap()
                ),
                "ok"
            );
            assert_eq!(
                err_code(
                    &setup
                        .call(
                            "alice",
                            true,
                            &format!("op-{label}-req"),
                            "mail.contact.request",
                            JsonValue::obj(vec![("to", text("bob"))]),
                        )
                        .unwrap()
                ),
                "ok"
            );
            let send_op = format!("op-{label}-send");
            let pol_op = format!("op-{label}-pol");
            let busy = server.state().lock().unwrap();
            let (t_send, t_pol) = if send_first {
                let ts = spawn_send(sock.clone(), send_op.clone());
                wait_for_waiters(&server, 1);
                let tp = spawn_pol(sock, pol_op.clone(), "contacts_only");
                wait_for_waiters(&server, 2);
                (ts, tp)
            } else {
                let tp = spawn_pol(sock.clone(), pol_op.clone(), "contacts_only");
                wait_for_waiters(&server, 1);
                let ts = spawn_send(sock, send_op.clone());
                wait_for_waiters(&server, 2);
                (ts, tp)
            };
            drop(busy);
            let send_rep = t_send.join().unwrap();
            let pol_rep = t_pol.join().unwrap();
            assert!(server.shutdown().unwrap());
            verify_round(
                label,
                &profile,
                &send_op,
                &pol_op,
                &send_rep,
                &pol_rep,
                true,
                0,
                Some(required),
            );
        }

        // Deterministic overlapping control rounds covering `mail.reply` vs
        // `mail.contact.policy(block_all)`, `mail.send` vs `mail.contact.respond(accept=false)`,
        // and `mail.reply` vs `mail.contact.respond(accept=false)`.
        for (label, is_reply, use_respond, delivery_first, required) in [
            ("ctrl-reply-vs-pol-ok", true, false, true, "ok"),
            (
                "ctrl-pol-vs-reply-blk",
                true,
                false,
                false,
                "CONTACT_BLOCKED",
            ),
            ("ctrl-send-vs-resp-ok", false, true, true, "ok"),
            (
                "ctrl-resp-vs-send-blk",
                false,
                true,
                false,
                "CONTACT_BLOCKED",
            ),
            ("ctrl-reply-vs-resp-ok", true, true, true, "ok"),
            (
                "ctrl-resp-vs-reply-blk",
                true,
                true,
                false,
                "CONTACT_BLOCKED",
            ),
        ] {
            let profile = TestProfile::new(label);
            let server = profile.serve();
            let sock = server.nerve_socket().to_path_buf();
            let mut setup = FosUnixClient::new(sock.clone());
            setup.introduce("alice").unwrap();
            setup.introduce("bob").unwrap();
            let parent_id = if is_reply {
                let seed = setup
                    .call(
                        "bob",
                        true,
                        &format!("op-{label}-seed"),
                        "mail.send",
                        JsonValue::obj(vec![
                            ("recipient", text("alice")),
                            ("idempotency_key", text(&format!("k-{label}-seed"))),
                            ("subject", text("seed")),
                            ("body", text("parent")),
                        ]),
                    )
                    .unwrap();
                assert_eq!(err_code(&seed), "ok", "{label} seed: {seed:?}");
                Some(str_field(seed.get("data").unwrap(), "message_id").to_owned())
            } else {
                None
            };
            if use_respond {
                assert_eq!(
                    err_code(
                        &setup
                            .call(
                                "bob",
                                true,
                                &format!("op-{label}-co"),
                                "mail.contact.policy",
                                JsonValue::obj(vec![("policy", text("contacts_only"))]),
                            )
                            .unwrap()
                    ),
                    "ok"
                );
                assert_eq!(
                    err_code(
                        &setup
                            .call(
                                "alice",
                                true,
                                &format!("op-{label}-req"),
                                "mail.contact.request",
                                JsonValue::obj(vec![("to", text("bob"))]),
                            )
                            .unwrap()
                    ),
                    "ok"
                );
                assert_eq!(
                    err_code(
                        &setup
                            .call(
                                "bob",
                                true,
                                &format!("op-{label}-acc"),
                                "mail.contact.respond",
                                JsonValue::obj(vec![
                                    ("from", text("alice")),
                                    ("accept", JsonValue::Bool(true)),
                                ]),
                            )
                            .unwrap()
                    ),
                    "ok"
                );
            } else {
                assert_eq!(
                    err_code(
                        &setup
                            .call(
                                "bob",
                                true,
                                &format!("op-{label}-open"),
                                "mail.contact.policy",
                                JsonValue::obj(vec![("policy", text("open"))]),
                            )
                            .unwrap()
                    ),
                    "ok"
                );
            }

            let send_op = format!("op-{label}-mail");
            let act_op = format!("op-{label}-act");
            let busy = server.state().lock().unwrap();
            let (t_mail, t_act) = if delivery_first {
                let tm = match parent_id.clone() {
                    Some(pid) => spawn_reply(sock.clone(), send_op.clone(), pid),
                    None => spawn_send(sock.clone(), send_op.clone()),
                };
                wait_for_waiters(&server, 1);
                let ta = if use_respond {
                    spawn_block_respond(sock, act_op.clone())
                } else {
                    spawn_pol(sock, act_op.clone(), "block_all")
                };
                wait_for_waiters(&server, 2);
                (tm, ta)
            } else {
                let ta = if use_respond {
                    spawn_block_respond(sock.clone(), act_op.clone())
                } else {
                    spawn_pol(sock.clone(), act_op.clone(), "block_all")
                };
                wait_for_waiters(&server, 1);
                let tm = match parent_id.clone() {
                    Some(pid) => spawn_reply(sock, send_op.clone(), pid),
                    None => spawn_send(sock, send_op.clone()),
                };
                wait_for_waiters(&server, 2);
                (tm, ta)
            };
            drop(busy);
            let mail_rep = t_mail.join().unwrap();
            let act_rep = t_act.join().unwrap();
            assert!(server.shutdown().unwrap());
            verify_round(
                label,
                &profile,
                &send_op,
                &act_op,
                &mail_rep,
                &act_rep,
                true,
                usize::from(is_reply),
                Some(required),
            );
        }

        // Stale in-memory policy and link cache checks: another `HostedState` on the same
        // profile commits `block_all` (or `mail.contact.respond(accept=false)`) while
        // `state_a` still holds stale `Open` (or stale `Approved` link) in memory.
        // `state_a` must refresh under `lock_stores` before `OpIntent` and refuse both
        // `mail.send` and `mail.reply`.
        {
            let profile = TestProfile::new("control-stale-cache");
            let mut state_a = HostedState::open(profile.jail.clone()).unwrap();
            let mut state_b = HostedState::open(profile.jail.clone()).unwrap();
            let bob = Caller {
                operator: false,
                ..Caller::local("bob")
            };
            let alice = Caller {
                operator: false,
                ..Caller::local("alice")
            };
            assert_eq!(
                err_code(&state_a.dispatch_method_for_test(
                    &bob,
                    "op-stale-open",
                    "mail.contact.policy",
                    &JsonValue::obj(vec![("policy", text("open"))]),
                )),
                "ok"
            );
            assert_eq!(
                err_code(&state_b.dispatch_method_for_test(
                    &bob,
                    "op-stale-block",
                    "mail.contact.policy",
                    &JsonValue::obj(vec![("policy", text("block_all"))]),
                )),
                "ok"
            );
            assert_eq!(
                state_a.atlas.contacts.policy_of("bob"),
                ContactPolicy::Open,
                "state_a must still hold stale Open before serving alice"
            );
            let len_before = HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len();
            let refused = state_a.dispatch_method_for_test(
                &alice,
                "op-stale-send",
                "mail.send",
                &JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-stale")),
                    ("subject", text("stale")),
                    ("body", text("stale body")),
                ]),
            );
            assert_eq!(err_code(&refused), "CONTACT_BLOCKED", "{refused:?}");
            let len_after = HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len();
            assert_eq!(len_after, len_before);
            assert!(mail_files(&profile.root).is_empty());
        }
        {
            let profile = TestProfile::new("control-stale-co-pending");
            let mut state_a = HostedState::open(profile.jail.clone()).unwrap();
            let mut state_b = HostedState::open(profile.jail.clone()).unwrap();
            let bob = Caller {
                operator: false,
                ..Caller::local("bob")
            };
            let alice = Caller {
                operator: false,
                ..Caller::local("alice")
            };
            assert_eq!(
                err_code(&state_a.dispatch_method_for_test(
                    &bob,
                    "op-stco-open",
                    "mail.contact.policy",
                    &JsonValue::obj(vec![("policy", text("open"))]),
                )),
                "ok"
            );
            assert_eq!(
                err_code(&state_a.dispatch_method_for_test(
                    &alice,
                    "op-stco-req",
                    "mail.contact.request",
                    &JsonValue::obj(vec![("to", text("bob"))]),
                )),
                "ok"
            );
            assert_eq!(
                err_code(&state_b.dispatch_method_for_test(
                    &bob,
                    "op-stco-co",
                    "mail.contact.policy",
                    &JsonValue::obj(vec![("policy", text("contacts_only"))]),
                )),
                "ok"
            );
            assert_eq!(
                state_a.atlas.contacts.policy_of("bob"),
                ContactPolicy::Open,
                "state_a must still hold stale Open before serving alice"
            );
            assert_eq!(
                state_a
                    .atlas
                    .contacts
                    .link("alice", "bob")
                    .map(|l| l.status),
                Some(ContactStatus::Pending)
            );
            let len_before = HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len();
            let refused = state_a.dispatch_method_for_test(
                &alice,
                "op-stco-send",
                "mail.send",
                &JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-stco")),
                    ("subject", text("stale-co")),
                    ("body", text("stale pending body")),
                ]),
            );
            assert_eq!(err_code(&refused), "CONTACT_BLOCKED", "{refused:?}");
            let len_after = HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len();
            assert_eq!(len_after, len_before);
            assert!(mail_files(&profile.root).is_empty());
        }
        {
            let profile = TestProfile::new("control-stale-link-cache");
            let mut state_a = HostedState::open(profile.jail.clone()).unwrap();
            let mut state_b = HostedState::open(profile.jail.clone()).unwrap();
            let bob = Caller {
                operator: false,
                ..Caller::local("bob")
            };
            let alice = Caller {
                operator: false,
                ..Caller::local("alice")
            };
            let seed = state_a.dispatch_method_for_test(
                &bob,
                "op-stlink-seed",
                "mail.send",
                &JsonValue::obj(vec![
                    ("recipient", text("alice")),
                    ("idempotency_key", text("k-stlink-seed")),
                    ("subject", text("seed")),
                    ("body", text("seed body")),
                ]),
            );
            assert_eq!(err_code(&seed), "ok", "{seed:?}");
            let parent_id = str_field(seed.get("data").unwrap(), "message_id").to_owned();
            assert_eq!(
                err_code(&state_a.dispatch_method_for_test(
                    &bob,
                    "op-stlink-co",
                    "mail.contact.policy",
                    &JsonValue::obj(vec![("policy", text("contacts_only"))]),
                )),
                "ok"
            );
            assert_eq!(
                err_code(&state_a.dispatch_method_for_test(
                    &alice,
                    "op-stlink-req",
                    "mail.contact.request",
                    &JsonValue::obj(vec![("to", text("bob"))]),
                )),
                "ok"
            );
            assert_eq!(
                err_code(&state_a.dispatch_method_for_test(
                    &bob,
                    "op-stlink-acc",
                    "mail.contact.respond",
                    &JsonValue::obj(vec![
                        ("from", text("alice")),
                        ("accept", JsonValue::Bool(true)),
                    ]),
                )),
                "ok"
            );
            assert_eq!(
                err_code(&state_b.dispatch_method_for_test(
                    &bob,
                    "op-stlink-blk",
                    "mail.contact.respond",
                    &JsonValue::obj(vec![
                        ("from", text("alice")),
                        ("accept", JsonValue::Bool(false)),
                    ]),
                )),
                "ok"
            );
            assert_eq!(
                state_a
                    .atlas
                    .contacts
                    .link("alice", "bob")
                    .map(|l| l.status),
                Some(ContactStatus::Approved),
                "state_a must still hold stale Approved link before serving alice"
            );
            let len_before = HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len();
            let refused_send = state_a.dispatch_method_for_test(
                &alice,
                "op-stlink-send",
                "mail.send",
                &JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-stlink-send")),
                    ("subject", text("stale-link")),
                    ("body", text("stale body")),
                ]),
            );
            assert_eq!(
                err_code(&refused_send),
                "CONTACT_BLOCKED",
                "{refused_send:?}"
            );
            let refused_reply = state_a.dispatch_method_for_test(
                &alice,
                "op-stlink-reply",
                "mail.reply",
                &JsonValue::obj(vec![
                    ("message_id", text(&parent_id)),
                    ("body", text("stale reply")),
                    ("idempotency_key", text("k-stlink-reply")),
                ]),
            );
            assert_eq!(
                err_code(&refused_reply),
                "CONTACT_BLOCKED",
                "{refused_reply:?}"
            );
            let len_after = HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len();
            assert_eq!(len_after, len_before);
            assert_eq!(mail_files(&profile.root).len(), 1);
        }

        // Interrupted after `OpIntent`, followed by `block_all`: retries must not resume
        // delivery past `block_all` (they return `UNRESOLVED_OP_REQUIRES_RECONCILE`), and
        // any fresh send returns `CONTACT_BLOCKED`.
        {
            let profile = TestProfile::new("control-interrupted-intent");
            let server = profile.serve();
            let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
            fos.introduce("alice").unwrap();
            fos.introduce("bob").unwrap();
            assert_eq!(
                err_code(
                    &fos.call(
                        "bob",
                        true,
                        "op-mid-open",
                        "mail.contact.policy",
                        JsonValue::obj(vec![("policy", text("open"))]),
                    )
                    .unwrap()
                ),
                "ok"
            );
            let mid_args = JsonValue::obj(vec![
                ("recipient", text("bob")),
                ("idempotency_key", text("k-mid")),
                ("subject", text("mid")),
                ("body", text("mid body")),
            ]);
            server
                .state()
                .lock()
                .unwrap()
                .faults_mut()
                .interrupt_after_intent_op = Some("op-mid-send".to_owned());
            assert!(matches!(
                fos.call("alice", true, "op-mid-send", "mail.send", mid_args.clone()),
                Err(PlaneError::TransportInterrupted(_))
            ));
            assert_eq!(
                err_code(
                    &fos.call(
                        "bob",
                        true,
                        "op-mid-block",
                        "mail.contact.policy",
                        JsonValue::obj(vec![("policy", text("block_all"))]),
                    )
                    .unwrap()
                ),
                "ok"
            );
            let retry_same = fos
                .call("alice", true, "op-mid-send", "mail.send", mid_args.clone())
                .unwrap();
            assert_eq!(
                err_code(&retry_same),
                "UNRESOLVED_OP_REQUIRES_RECONCILE",
                "{retry_same:?}"
            );
            let retry_key = fos
                .call("alice", true, "op-mid-send-2", "mail.send", mid_args)
                .unwrap();
            assert_eq!(
                err_code(&retry_key),
                "UNRESOLVED_OP_REQUIRES_RECONCILE",
                "{retry_key:?}"
            );
            let fresh_after = fos
                .call(
                    "alice",
                    true,
                    "op-after-mid",
                    "mail.send",
                    JsonValue::obj(vec![
                        ("recipient", text("bob")),
                        ("idempotency_key", text("k-after-mid")),
                        ("subject", text("after")),
                        ("body", text("after body")),
                    ]),
                )
                .unwrap();
            assert_eq!(err_code(&fresh_after), "CONTACT_BLOCKED", "{fresh_after:?}");
            let records = HostedWitness::verify_and_read_all(&profile.jail, "witness.log").unwrap();
            assert!(
                records
                    .iter()
                    .any(|r| r.op_id == "op-mid-send" && r.kind == WitnessKind::OpIntent)
            );
            assert!(
                !records.iter().any(|r| {
                    r.op_id == "op-mid-send"
                        && matches!(
                            r.kind,
                            WitnessKind::MailIntent
                                | WitnessKind::MailDeliver
                                | WitnessKind::OpCommit
                        )
                }),
                "interrupted send must not commit after block_all"
            );
            assert!(!records.iter().any(|r| r.op_id == "op-after-mid"));
            assert!(server.shutdown().unwrap());
        }

        for round in 0..12usize {
            let profile = TestProfile::new(&format!("race-{round}"));
            let server = profile.serve();
            let sock = server.nerve_socket().to_path_buf();
            let mut init = FosUnixClient::new(sock.clone());
            init.introduce("alice").unwrap();
            init.introduce("bob").unwrap();
            assert_eq!(
                err_code(
                    &init
                        .call(
                            "bob",
                            true,
                            &format!("op-race-init-open-{round}"),
                            "mail.contact.policy",
                            JsonValue::obj(vec![("policy", text("open"))]),
                        )
                        .unwrap()
                ),
                "ok"
            );

            let barrier = Arc::new(Barrier::new(2));
            let b_send = Arc::clone(&barrier);
            let sock_send = sock.clone();
            let send_op = format!("op-race-send-{round}");
            let send_op_t = send_op.clone();
            let t_send = thread::spawn(move || {
                let mut client = FosUnixClient::new(sock_send);
                b_send.wait();
                client
                    .call(
                        "alice",
                        true,
                        &send_op_t,
                        "mail.send",
                        JsonValue::obj(vec![
                            ("recipient", text("bob")),
                            ("idempotency_key", text("k-race")),
                            ("subject", text("race")),
                            ("body", text("concurrent body")),
                        ]),
                    )
                    .unwrap()
            });

            let b_pol = Arc::clone(&barrier);
            let pol_op = format!("op-race-pol-{round}");
            let pol_op_t = pol_op.clone();
            let t_pol = thread::spawn(move || {
                let mut client = FosUnixClient::new(sock);
                b_pol.wait();
                client
                    .call(
                        "bob",
                        true,
                        &pol_op_t,
                        "mail.contact.policy",
                        JsonValue::obj(vec![("policy", text("block_all"))]),
                    )
                    .unwrap()
            });

            let send_rep = t_send.join().unwrap();
            let pol_rep = t_pol.join().unwrap();
            assert!(server.shutdown().unwrap());
            verify_round(
                &format!("round {round}"),
                &profile,
                &send_op,
                &pol_op,
                &send_rep,
                &pol_rep,
                true,
                0,
                None,
            );
        }

        // Barrier races covering `mail.reply` vs `mail.contact.policy(block_all)`,
        // `mail.send` vs `mail.contact.respond(accept=false)`, and
        // `mail.reply` vs `mail.contact.respond(accept=false)`.
        for (tag, is_reply, use_respond) in [
            ("reply-vs-pol", true, false),
            ("send-vs-resp", false, true),
            ("reply-vs-resp", true, true),
        ] {
            for round in 0..6usize {
                let label = format!("race-{tag}-{round}");
                let profile = TestProfile::new(&label);
                let server = profile.serve();
                let sock = server.nerve_socket().to_path_buf();
                let mut init = FosUnixClient::new(sock.clone());
                init.introduce("alice").unwrap();
                init.introduce("bob").unwrap();
                let parent_id = if is_reply {
                    let seed = init
                        .call(
                            "bob",
                            true,
                            &format!("op-{label}-seed"),
                            "mail.send",
                            JsonValue::obj(vec![
                                ("recipient", text("alice")),
                                ("idempotency_key", text(&format!("k-{label}-seed"))),
                                ("subject", text("seed")),
                                ("body", text("parent")),
                            ]),
                        )
                        .unwrap();
                    assert_eq!(err_code(&seed), "ok", "{label} seed: {seed:?}");
                    Some(str_field(seed.get("data").unwrap(), "message_id").to_owned())
                } else {
                    None
                };
                if use_respond {
                    assert_eq!(
                        err_code(
                            &init
                                .call(
                                    "bob",
                                    true,
                                    &format!("op-{label}-co"),
                                    "mail.contact.policy",
                                    JsonValue::obj(vec![("policy", text("contacts_only"))]),
                                )
                                .unwrap()
                        ),
                        "ok"
                    );
                    assert_eq!(
                        err_code(
                            &init
                                .call(
                                    "alice",
                                    true,
                                    &format!("op-{label}-req"),
                                    "mail.contact.request",
                                    JsonValue::obj(vec![("to", text("bob"))]),
                                )
                                .unwrap()
                        ),
                        "ok"
                    );
                    assert_eq!(
                        err_code(
                            &init
                                .call(
                                    "bob",
                                    true,
                                    &format!("op-{label}-acc"),
                                    "mail.contact.respond",
                                    JsonValue::obj(vec![
                                        ("from", text("alice")),
                                        ("accept", JsonValue::Bool(true)),
                                    ]),
                                )
                                .unwrap()
                        ),
                        "ok"
                    );
                } else {
                    assert_eq!(
                        err_code(
                            &init
                                .call(
                                    "bob",
                                    true,
                                    &format!("op-{label}-open"),
                                    "mail.contact.policy",
                                    JsonValue::obj(vec![("policy", text("open"))]),
                                )
                                .unwrap()
                        ),
                        "ok"
                    );
                }

                let barrier = Arc::new(Barrier::new(2));
                let b_mail = Arc::clone(&barrier);
                let sock_mail = sock.clone();
                let mail_op = format!("op-{label}-mail");
                let mail_op_t = mail_op.clone();
                let t_mail = thread::spawn(move || {
                    let mut client = FosUnixClient::new(sock_mail);
                    b_mail.wait();
                    match parent_id {
                        Some(pid) => client
                            .call(
                                "alice",
                                true,
                                &mail_op_t,
                                "mail.reply",
                                JsonValue::obj(vec![
                                    ("message_id", text(&pid)),
                                    ("body", text("concurrent reply")),
                                    ("idempotency_key", text("k-race-reply")),
                                ]),
                            )
                            .unwrap(),
                        None => client
                            .call(
                                "alice",
                                true,
                                &mail_op_t,
                                "mail.send",
                                JsonValue::obj(vec![
                                    ("recipient", text("bob")),
                                    ("idempotency_key", text("k-race")),
                                    ("subject", text("race")),
                                    ("body", text("concurrent body")),
                                ]),
                            )
                            .unwrap(),
                    }
                });

                let b_act = Arc::clone(&barrier);
                let act_op = format!("op-{label}-act");
                let act_op_t = act_op.clone();
                let t_act = thread::spawn(move || {
                    let mut client = FosUnixClient::new(sock);
                    b_act.wait();
                    if use_respond {
                        client
                            .call(
                                "bob",
                                true,
                                &act_op_t,
                                "mail.contact.respond",
                                JsonValue::obj(vec![
                                    ("from", text("alice")),
                                    ("accept", JsonValue::Bool(false)),
                                ]),
                            )
                            .unwrap()
                    } else {
                        client
                            .call(
                                "bob",
                                true,
                                &act_op_t,
                                "mail.contact.policy",
                                JsonValue::obj(vec![("policy", text("block_all"))]),
                            )
                            .unwrap()
                    }
                });

                let mail_rep = t_mail.join().unwrap();
                let act_rep = t_act.join().unwrap();
                assert!(server.shutdown().unwrap());
                verify_round(
                    &label,
                    &profile,
                    &mail_op,
                    &act_op,
                    &mail_rep,
                    &act_rep,
                    true,
                    usize::from(is_reply),
                    None,
                );
            }
        }
    }

    /// Policies, links, single-`OpCommit` persistence, and `idempotency_key` replay/conflict
    /// survive server restarts. An exact `mail.send` retry still replays after policy tightens
    /// or the sender is blocked, whereas a new key is refused.
    #[test]
    fn fos_lvb12_contact_state_and_idempotency_survive_restarts() {
        let profile = TestProfile::new("contact-restarts");

        // 1. Alice sends Bob and replies to Bob while both are open.
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let first_send = fos
            .call(
                "alice",
                true,
                "op-send-1",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-send-1")),
                    ("subject", text("initial")),
                    ("body", text("hello")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&first_send), "ok", "{first_send:?}");
        let msg1 = str_field(first_send.get("data").unwrap(), "message_id").to_owned();
        let bob_parent = fos
            .call(
                "bob",
                true,
                "op-bob-parent",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("alice")),
                    ("idempotency_key", text("k-bob-parent")),
                    ("subject", text("thread")),
                    ("body", text("from bob")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&bob_parent), "ok", "{bob_parent:?}");
        let parent_id = str_field(bob_parent.get("data").unwrap(), "message_id").to_owned();
        let first_reply = fos
            .call(
                "alice",
                true,
                "op-reply-1",
                "mail.reply",
                JsonValue::obj(vec![
                    ("message_id", text(&parent_id)),
                    ("body", text("initial reply")),
                    ("idempotency_key", text("k-reply-1")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&first_reply), "ok", "{first_reply:?}");
        let reply1 = str_field(first_reply.get("data").unwrap(), "message_id").to_owned();
        assert!(server.shutdown().unwrap());

        // 2. Restart -> Bob sets `contacts_only` with explicit key. Verify exactly 1 OpCommit.
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let before_pol = HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
            .unwrap()
            .len();
        fos.introduce("bob").unwrap();
        let before_pol_after_intro =
            HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len();
        assert!(before_pol_after_intro >= before_pol);
        let pol = fos
            .call(
                "bob",
                true,
                "op-pol-1",
                "mail.contact.policy",
                JsonValue::obj(vec![
                    ("policy", text("contacts_only")),
                    ("idempotency_key", text("k-pol-1")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&pol), "ok", "{pol:?}");
        let after_pol = HostedWitness::verify_and_read_all(&profile.jail, "witness.log").unwrap();
        assert_eq!(
            after_pol.len(),
            before_pol_after_intro + 1,
            "mail.contact.policy must write exactly one OpCommit (no OpIntent, no request.done)"
        );
        assert_eq!(after_pol.last().unwrap().kind, WitnessKind::OpCommit);
        assert!(server.shutdown().unwrap());

        // 3. Restart -> change Bob's policy to `open` BEFORE replaying `k-pol-1` to prove
        //    replay returns the historical `contacts_only` receipt without re-applying it,
        //    then return Bob to `contacts_only` and verify `mail.send` & `mail.reply` replay vs block.
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let pol_open = fos
            .call(
                "bob",
                true,
                "op-pol-open",
                "mail.contact.policy",
                JsonValue::obj(vec![
                    ("policy", text("open")),
                    ("idempotency_key", text("k-pol-open")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&pol_open), "ok", "{pol_open:?}");
        let log_len = HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
            .unwrap()
            .len();
        let pol_replay = fos
            .call(
                "bob",
                true,
                "op-pol-1-retry",
                "mail.contact.policy",
                JsonValue::obj(vec![
                    ("policy", text("contacts_only")),
                    ("idempotency_key", text("k-pol-1")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&pol_replay), "ok", "{pol_replay:?}");
        assert_eq!(
            pol_replay.get("data").and_then(|d| d.get("replayed")),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            str_field(pol_replay.get("data").unwrap(), "policy"),
            "contacts_only"
        );
        let bob_list_after_replay = fos
            .call(
                "bob",
                true,
                "op-bob-list-after-replay",
                "mail.contact.list",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(
            str_field(bob_list_after_replay.get("data").unwrap(), "policy"),
            "open",
            "replaying `k-pol-1` must not re-apply old `contacts_only` policy over live `open`"
        );
        let pol_conflict = fos
            .call(
                "bob",
                true,
                "op-pol-1-conflict",
                "mail.contact.policy",
                JsonValue::obj(vec![
                    ("policy", text("auto")),
                    ("idempotency_key", text("k-pol-1")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&pol_conflict), "IDEMPOTENCY_CONFLICT");
        assert_eq!(
            HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len(),
            log_len,
            "replay and conflict must append zero Witness records"
        );
        let pol_back = fos
            .call(
                "bob",
                true,
                "op-pol-back-co",
                "mail.contact.policy",
                JsonValue::obj(vec![
                    ("policy", text("contacts_only")),
                    ("idempotency_key", text("k-pol-back-co")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&pol_back), "ok", "{pol_back:?}");

        // Exact retry of alice's earlier `mail.send` and `mail.reply` still replay with
        // zero Witness writes; new keys are blocked.
        let len_before_send_replay = server.state().lock().unwrap().witness_len_for_test();
        let send_replay = fos
            .call(
                "alice",
                true,
                "op-send-1-retry",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-send-1")),
                    ("subject", text("initial")),
                    ("body", text("hello")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&send_replay), "ok", "{send_replay:?}");
        assert_eq!(
            str_field(send_replay.get("data").unwrap(), "message_id"),
            msg1
        );
        assert_eq!(
            send_replay.get("data").and_then(|d| d.get("replayed")),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            server.state().lock().unwrap().witness_len_for_test(),
            len_before_send_replay,
            "already-acked mail.send replay must write zero Witness records"
        );
        let send_new_blocked = fos
            .call(
                "alice",
                true,
                "op-send-2",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-send-2")),
                    ("subject", text("new")),
                    ("body", text("blocked now")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&send_new_blocked), "CONTACT_BLOCKED");

        let reply_replay = fos
            .call(
                "alice",
                true,
                "op-reply-1-retry",
                "mail.reply",
                JsonValue::obj(vec![
                    ("message_id", text(&parent_id)),
                    ("body", text("initial reply")),
                    ("idempotency_key", text("k-reply-1")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&reply_replay), "ok", "{reply_replay:?}");
        assert_eq!(
            str_field(reply_replay.get("data").unwrap(), "message_id"),
            reply1
        );
        assert_eq!(
            reply_replay.get("data").and_then(|d| d.get("replayed")),
            Some(&JsonValue::Bool(true))
        );
        let reply_new_blocked = fos
            .call(
                "alice",
                true,
                "op-reply-2",
                "mail.reply",
                JsonValue::obj(vec![
                    ("message_id", text(&parent_id)),
                    ("body", text("blocked reply")),
                    ("idempotency_key", text("k-reply-2")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&reply_new_blocked), "CONTACT_BLOCKED");

        // 4. Alice requests contact -> update pending reason in between -> restart ->
        //    key replay returns historical receipt without reverting live state or writing.
        let before_req = HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
            .unwrap()
            .len();
        let req = fos
            .call(
                "alice",
                true,
                "op-req-1",
                "mail.contact.request",
                JsonValue::obj(vec![
                    ("to", text("bob")),
                    ("reason", text("pair up")),
                    ("idempotency_key", text("k-req-1")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&req), "ok", "{req:?}");
        assert_eq!(
            HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len(),
            before_req + 1,
            "mail.contact.request must write exactly one OpCommit"
        );
        // Change the pending link's reason before restart so replaying `k-req-1` must return
        // its historical `"pair up"` receipt while leaving live state at `"updated reason"`.
        let req_update = fos
            .call(
                "alice",
                true,
                "op-req-1-update",
                "mail.contact.request",
                JsonValue::obj(vec![
                    ("to", text("bob")),
                    ("reason", text("updated reason")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&req_update), "ok", "{req_update:?}");
        assert_eq!(
            str_field(req_update.get("data").unwrap(), "reason"),
            "updated reason"
        );
        assert!(server.shutdown().unwrap());

        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let len_before_req_replay =
            HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len();
        let req_replay = fos
            .call(
                "alice",
                true,
                "op-req-1-retry",
                "mail.contact.request",
                JsonValue::obj(vec![
                    ("to", text("bob")),
                    ("reason", text("pair up")),
                    ("idempotency_key", text("k-req-1")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&req_replay), "ok", "{req_replay:?}");
        let req_replay_data = req_replay.get("data").unwrap();
        assert_eq!(
            req_replay_data.get("replayed"),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            str_field(req_replay_data, "reason"),
            "pair up",
            "k-req-1 replay must return historical reason, not live updated reason"
        );
        let alice_list_after_req_replay = fos
            .call(
                "alice",
                true,
                "op-alice-list-req-replay",
                "mail.contact.list",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&alice_list_after_req_replay), "ok");
        let alice_out = alice_list_after_req_replay
            .get("data")
            .and_then(|d| d.get("outgoing"))
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(alice_out.len(), 1);
        assert_known_untrusted(
            alice_out[0].get("reason").unwrap(),
            "updated reason",
            "alice",
        );
        let req_conflict = fos
            .call(
                "alice",
                true,
                "op-req-1-conflict",
                "mail.contact.request",
                JsonValue::obj(vec![
                    ("to", text("bob")),
                    ("reason", text("different")),
                    ("idempotency_key", text("k-req-1")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&req_conflict), "IDEMPOTENCY_CONFLICT");
        assert_eq!(
            HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len(),
            len_before_req_replay,
            "k-req-1 replay and conflict must append zero Witness records"
        );

        // 5. Bob approves -> blocks in between -> restart -> key replay returns historical
        //    `approved` receipt without lifting the live `blocked` status or writing.
        let before_resp = HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
            .unwrap()
            .len();
        let resp = fos
            .call(
                "bob",
                true,
                "op-resp-1",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(true)),
                    ("idempotency_key", text("k-resp-1")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&resp), "ok", "{resp:?}");
        assert_eq!(
            HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len(),
            before_resp + 1,
            "mail.contact.respond must write exactly one OpCommit"
        );
        // Flip the link to `blocked` before restart so replaying `k-resp-1` proves it
        // returns historical `approved` without mutating live `blocked` state.
        let resp_flip = fos
            .call(
                "bob",
                true,
                "op-resp-1-flip",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(false)),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&resp_flip), "ok", "{resp_flip:?}");
        assert_eq!(
            str_field(resp_flip.get("data").unwrap(), "status"),
            "blocked"
        );
        assert!(server.shutdown().unwrap());

        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let len_before_resp_replay =
            HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len();
        let resp_replay = fos
            .call(
                "bob",
                true,
                "op-resp-1-retry",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(true)),
                    ("idempotency_key", text("k-resp-1")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&resp_replay), "ok", "{resp_replay:?}");
        let resp_replay_data = resp_replay.get("data").unwrap();
        assert_eq!(
            resp_replay_data.get("replayed"),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(str_field(resp_replay_data, "status"), "approved");
        assert_eq!(
            resp_replay_data.get("approved"),
            Some(&JsonValue::Bool(true))
        );
        let bob_list_after_resp_replay = fos
            .call(
                "bob",
                true,
                "op-bob-list-resp-replay",
                "mail.contact.list",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&bob_list_after_resp_replay), "ok");
        let bob_inc = bob_list_after_resp_replay
            .get("data")
            .and_then(|d| d.get("incoming"))
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(bob_inc.len(), 1);
        assert_eq!(
            str_field(&bob_inc[0], "status"),
            "blocked",
            "replaying k-resp-1 must not overwrite live blocked status"
        );
        let resp_conflict = fos
            .call(
                "bob",
                true,
                "op-resp-1-conflict",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(false)),
                    ("idempotency_key", text("k-resp-1")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&resp_conflict), "IDEMPOTENCY_CONFLICT");
        assert_eq!(
            HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len(),
            len_before_resp_replay,
            "k-resp-1 replay and conflict must append zero Witness records"
        );
        // Re-approve Alice before `op-send-3`.
        let resp_reapprove = fos
            .call(
                "bob",
                true,
                "op-resp-reapprove",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(true)),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&resp_reapprove), "ok", "{resp_reapprove:?}");

        let ok_send = fos
            .call(
                "alice",
                true,
                "op-send-3",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-send-3")),
                    ("subject", text("after approve")),
                    ("body", text("approved body")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&ok_send), "ok", "{ok_send:?}");
        let msg3 = str_field(ok_send.get("data").unwrap(), "message_id").to_owned();

        // Bob revokes (blocks) -> restart -> replay of k-send-3 succeeds, new k-send-4 blocked.
        let revoke = fos
            .call(
                "bob",
                true,
                "op-resp-revoke",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(false)),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&revoke), "ok", "{revoke:?}");
        assert!(server.shutdown().unwrap());

        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let len_before_replay3 = server.state().lock().unwrap().witness_len_for_test();
        let replay3 = fos
            .call(
                "alice",
                true,
                "op-send-3-retry",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-send-3")),
                    ("subject", text("after approve")),
                    ("body", text("approved body")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&replay3), "ok", "{replay3:?}");
        assert_eq!(str_field(replay3.get("data").unwrap(), "message_id"), msg3);
        assert_eq!(
            server.state().lock().unwrap().witness_len_for_test(),
            len_before_replay3,
            "already-acked mail.send replay after block must write zero Witness records"
        );
        let send4 = fos
            .call(
                "alice",
                true,
                "op-send-4",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-send-4")),
                    ("subject", text("after revoke")),
                    ("body", text("blocked")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&send4), "CONTACT_BLOCKED");

        // Exact `mail.reply` retry still replays after block with zero writes; new key is blocked.
        let len_before_reply_replay = server.state().lock().unwrap().witness_len_for_test();
        let reply_after_block = fos
            .call(
                "alice",
                true,
                "op-reply-1-after-block",
                "mail.reply",
                JsonValue::obj(vec![
                    ("message_id", text(&parent_id)),
                    ("body", text("initial reply")),
                    ("idempotency_key", text("k-reply-1")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&reply_after_block), "ok", "{reply_after_block:?}");
        assert_eq!(
            str_field(reply_after_block.get("data").unwrap(), "message_id"),
            reply1
        );
        assert_eq!(
            reply_after_block
                .get("data")
                .and_then(|d| d.get("replayed")),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            server.state().lock().unwrap().witness_len_for_test(),
            len_before_reply_replay,
            "already-acked mail.reply replay after block must write zero Witness records"
        );
        let reply3_blocked = fos
            .call(
                "alice",
                true,
                "op-reply-3",
                "mail.reply",
                JsonValue::obj(vec![
                    ("message_id", text(&parent_id)),
                    ("body", text("blocked after revoke")),
                    ("idempotency_key", text("k-reply-3")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&reply3_blocked), "CONTACT_BLOCKED");

        // 6. `interrupt_after_commit_op`: lost replies after commit on all three contact
        //    mutations recover cleanly on same-`op_id` retry (before and after restart) with
        //    `request_compared: true`, `IDEMPOTENCY_CONFLICT` on conflicting args, and zero
        //    extra Witness records.
        let lost_cases: [(&str, &str, &str, JsonValue, JsonValue, &str, &str); 3] = [
            (
                "erin",
                "op-lost-pol",
                "mail.contact.policy",
                JsonValue::obj(vec![("policy", text("auto"))]),
                JsonValue::obj(vec![("policy", text("block_all"))]),
                "policy",
                "auto",
            ),
            (
                "alice",
                "op-lost-req",
                "mail.contact.request",
                JsonValue::obj(vec![("to", text("erin")), ("reason", text("lost-req"))]),
                JsonValue::obj(vec![("to", text("erin")), ("reason", text("other-req"))]),
                "status",
                "pending",
            ),
            (
                "erin",
                "op-lost-resp",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(true)),
                ]),
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(false)),
                ]),
                "status",
                "approved",
            ),
        ];
        for (who, op_id, method, args, conflict_args, check_field, check_val) in &lost_cases {
            server
                .state()
                .lock()
                .unwrap()
                .faults_mut()
                .interrupt_after_commit_op = Some((*op_id).to_owned());
            let dropped = fos.call(who, true, op_id, method, args.clone());
            assert!(
                matches!(dropped, Err(PlaneError::TransportInterrupted(_))),
                "{method} must drop connection after commit: {dropped:?}"
            );
            let committed_len = server.state().lock().unwrap().witness_len_for_test();
            let recovered = fos.call(who, true, op_id, method, args.clone()).unwrap();
            assert_eq!(err_code(&recovered), "ok", "{method}: {recovered:?}");
            let data = recovered.get("data").unwrap();
            assert_eq!(data.get("replayed"), Some(&JsonValue::Bool(true)));
            assert_eq!(data.get("effect_repeated"), Some(&JsonValue::Bool(false)));
            assert_eq!(
                data.get("request_compared"),
                Some(&JsonValue::Bool(true)),
                "{method} must compare request_digest_v1 on same-op_id replay: {recovered:?}"
            );
            assert_eq!(str_field(data, check_field), *check_val);
            let conflict = fos
                .call(who, true, op_id, method, conflict_args.clone())
                .unwrap();
            assert_eq!(
                err_code(&conflict),
                "IDEMPOTENCY_CONFLICT",
                "{method} same op_id with different args must conflict: {conflict:?}"
            );
            assert_eq!(
                server.state().lock().unwrap().witness_len_for_test(),
                committed_len,
                "{method} same-op_id recovery and conflict must append zero Witness records"
            );
        }
        assert!(server.shutdown().unwrap());

        // Restart and verify same-`op_id` recovery and conflict stay intact from Witness.
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let after_restart_len = server.state().lock().unwrap().witness_len_for_test();
        for (who, op_id, method, args, conflict_args, check_field, check_val) in &lost_cases {
            let recovered = fos.call(who, true, op_id, method, args.clone()).unwrap();
            assert_eq!(
                err_code(&recovered),
                "ok",
                "restart {method}: {recovered:?}"
            );
            let data = recovered.get("data").unwrap();
            assert_eq!(data.get("replayed"), Some(&JsonValue::Bool(true)));
            assert_eq!(
                data.get("request_compared"),
                Some(&JsonValue::Bool(true)),
                "restart {method} must still compare request_digest_v1: {recovered:?}"
            );
            assert_eq!(str_field(data, check_field), *check_val);
            let conflict = fos
                .call(who, true, op_id, method, conflict_args.clone())
                .unwrap();
            assert_eq!(
                err_code(&conflict),
                "IDEMPOTENCY_CONFLICT",
                "restart {method} same op_id with different args must conflict: {conflict:?}"
            );
        }
        assert_eq!(
            server.state().lock().unwrap().witness_len_for_test(),
            after_restart_len,
            "post-restart same-op_id replays and conflicts must append zero Witness records"
        );
        assert!(server.shutdown().unwrap());
    }

    /// Unknown policies refused (never coerced to `auto`), self-contact refused,
    /// `MAX_CONTACT_REASON_BYTES` boundary + `EXFIL_REFUSED` enforced, re-request
    /// state transitions (`pending`/`approved`/`blocked`), block without request +
    /// unblock, asker visibility vs hidden policy/third-party links, and `list` pagination.
    #[test]
    fn fos_lvb12_contact_request_respond_bounds_and_list_pagination() {
        let profile = TestProfile::new("contact-bounds-page");
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());

        // Unknown policies fail closed (never coerced to `auto`).
        for bad in ["bogus", "AUTO", "strict", ""] {
            let r = fos
                .call(
                    "alice",
                    true,
                    &format!("op-bad-pol-{}", bad.len()),
                    "mail.contact.policy",
                    JsonValue::obj(vec![("policy", text(bad))]),
                )
                .unwrap();
            assert_eq!(err_code(&r), "INVALID_ARGUMENT", "policy `{bad}`: {r:?}");
            assert_eq!(reply::exit_code(&r), 2);
        }
        // Policy must still be default `open`.
        let list0 = fos
            .call(
                "alice",
                true,
                "op-list-0",
                "mail.contact.list",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(
            str_field(list0.get("data").unwrap(), "policy"),
            "open",
            "bad policy must not mutate state"
        );
        assert_eq!(
            list0
                .get("meta")
                .and_then(|m| m.get("anchor"))
                .and_then(|a| a.get("state")),
            Some(&text("Unknown")),
            "non-operator contact list must keep scoped anchor"
        );

        // Self-contact refused.
        for (op, method, args) in [
            (
                "op-self-req",
                "mail.contact.request",
                vec![("to", text("alice"))],
            ),
            (
                "op-self-resp-t",
                "mail.contact.respond",
                vec![("from", text("alice")), ("accept", JsonValue::Bool(true))],
            ),
            (
                "op-self-resp-f",
                "mail.contact.respond",
                vec![("from", text("alice")), ("accept", JsonValue::Bool(false))],
            ),
        ] {
            let r = fos
                .call("alice", true, op, method, JsonValue::obj(args))
                .unwrap();
            assert_eq!(err_code(&r), "INVALID_ARGUMENT", "{op}: {r:?}");
        }

        // `reason` exact MAX_CONTACT_REASON_BYTES accepted; +1 refused; secret refused with EXFIL_REFUSED.
        let exact_reason = "r".repeat(MAX_CONTACT_REASON_BYTES);
        let too_long_reason = "r".repeat(MAX_CONTACT_REASON_BYTES + 1);
        let r_long = fos
            .call(
                "alice",
                true,
                "op-reason-long",
                "mail.contact.request",
                JsonValue::obj(vec![
                    ("to", text("bob")),
                    ("reason", text(&too_long_reason)),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&r_long), "INVALID_ARGUMENT", "{r_long:?}");

        let r_exfil = fos
            .call(
                "alice",
                true,
                "op-reason-exfil",
                "mail.contact.request",
                JsonValue::obj(vec![
                    ("to", text("bob")),
                    ("reason", text("leak -----BEGIN PRIVATE KEY----- here")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&r_exfil), "EXFIL_REFUSED", "{r_exfil:?}");

        let r_exact = fos
            .call(
                "alice",
                true,
                "op-reason-exact",
                "mail.contact.request",
                JsonValue::obj(vec![("to", text("bob")), ("reason", text(&exact_reason))]),
            )
            .unwrap();
        assert_eq!(err_code(&r_exact), "ok", "{r_exact:?}");
        assert_eq!(
            r_exact.get("data").and_then(|d| d.get("changed")),
            Some(&JsonValue::Bool(true))
        );

        // Re-request while pending updates `reason` (changed=true); same reason gives changed=false.
        let r_upd = fos
            .call(
                "alice",
                true,
                "op-req-upd",
                "mail.contact.request",
                JsonValue::obj(vec![("to", text("bob")), ("reason", text("short reason"))]),
            )
            .unwrap();
        assert_eq!(err_code(&r_upd), "ok", "{r_upd:?}");
        assert_eq!(
            r_upd.get("data").and_then(|d| d.get("changed")),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            str_field(r_upd.get("data").unwrap(), "reason"),
            "short reason"
        );
        let r_same = fos
            .call(
                "alice",
                true,
                "op-req-same",
                "mail.contact.request",
                JsonValue::obj(vec![("to", text("bob")), ("reason", text("short reason"))]),
            )
            .unwrap();
        assert_eq!(
            r_same.get("data").and_then(|d| d.get("changed")),
            Some(&JsonValue::Bool(false))
        );

        // Approve -> re-request keeps `approved` and original reason (`changed=false`).
        assert_eq!(
            err_code(
                &fos.call(
                    "bob",
                    true,
                    "op-bob-pol-co",
                    "mail.contact.policy",
                    JsonValue::obj(vec![("policy", text("contacts_only"))]),
                )
                .unwrap()
            ),
            "ok"
        );
        assert_eq!(
            err_code(
                &fos.call(
                    "bob",
                    true,
                    "op-bob-acc",
                    "mail.contact.respond",
                    JsonValue::obj(vec![
                        ("from", text("alice")),
                        ("accept", JsonValue::Bool(true)),
                    ]),
                )
                .unwrap()
            ),
            "ok"
        );
        let r_after_app = fos
            .call(
                "alice",
                true,
                "op-req-after-app",
                "mail.contact.request",
                JsonValue::obj(vec![("to", text("bob")), ("reason", text("ignored"))]),
            )
            .unwrap();
        assert_eq!(err_code(&r_after_app), "ok", "{r_after_app:?}");
        let d_app = r_after_app.get("data").unwrap();
        assert_eq!(str_field(d_app, "status"), "approved");
        assert_eq!(d_app.get("changed"), Some(&JsonValue::Bool(false)));
        assert_eq!(str_field(d_app, "reason"), "short reason");

        // Submitting a secret in `reason` when the link is ALREADY
        // `approved` must still fail closed with `EXFIL_REFUSED` (`wrote: "none"`) and zero writes.
        let len_before_app_exfil = server.state().lock().unwrap().witness_len_for_test();
        let r_app_exfil = fos
            .call(
                "alice",
                true,
                "op-req-app-exfil",
                "mail.contact.request",
                JsonValue::obj(vec![
                    ("to", text("bob")),
                    ("reason", text("leak -----BEGIN PRIVATE KEY----- here")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&r_app_exfil), "EXFIL_REFUSED", "{r_app_exfil:?}");
        assert_eq!(
            r_app_exfil.get("error").and_then(|e| e.get("wrote")),
            Some(&text("none"))
        );
        assert_eq!(
            server.state().lock().unwrap().witness_len_for_test(),
            len_before_app_exfil,
            "EXFIL_REFUSED on already-approved link must write zero Witness records"
        );

        // Block without prior request -> re-request keeps `blocked` (`changed=false`),
        // repeating `accept=false` gives `changed=false`, lifting with `accept=true` approves.
        let b_stranger = fos
            .call(
                "carol",
                true,
                "op-c-block-a",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(false)),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&b_stranger), "ok", "{b_stranger:?}");
        assert_eq!(
            str_field(b_stranger.get("data").unwrap(), "status"),
            "blocked"
        );
        assert_eq!(
            b_stranger.get("data").and_then(|d| d.get("changed")),
            Some(&JsonValue::Bool(true))
        );
        let b_again = fos
            .call(
                "carol",
                true,
                "op-c-block-a-2",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(false)),
                ]),
            )
            .unwrap();
        assert_eq!(
            b_again.get("data").and_then(|d| d.get("changed")),
            Some(&JsonValue::Bool(false))
        );
        let r_after_blk = fos
            .call(
                "alice",
                true,
                "op-req-after-blk",
                "mail.contact.request",
                JsonValue::obj(vec![("to", text("carol")), ("reason", text("please"))]),
            )
            .unwrap();
        let d_blk = r_after_blk.get("data").unwrap();
        assert_eq!(str_field(d_blk, "status"), "blocked");
        assert_eq!(d_blk.get("changed"), Some(&JsonValue::Bool(false)));
        assert_eq!(str_field(d_blk, "reason"), "");

        // Submitting a secret in `reason` when the link is ALREADY
        // `blocked` must also fail closed with `EXFIL_REFUSED` (`wrote: "none"`) and zero writes.
        let len_before_blk_exfil = server.state().lock().unwrap().witness_len_for_test();
        let r_blk_exfil = fos
            .call(
                "alice",
                true,
                "op-req-blk-exfil",
                "mail.contact.request",
                JsonValue::obj(vec![
                    ("to", text("carol")),
                    ("reason", text("leak -----BEGIN PRIVATE KEY----- here")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&r_blk_exfil), "EXFIL_REFUSED", "{r_blk_exfil:?}");
        assert_eq!(
            r_blk_exfil.get("error").and_then(|e| e.get("wrote")),
            Some(&text("none"))
        );
        assert_eq!(
            server.state().lock().unwrap().witness_len_for_test(),
            len_before_blk_exfil,
            "EXFIL_REFUSED on already-blocked link must write zero Witness records"
        );

        // Add third-party link (`dave -> bob`) which Alice must never see,
        // plus 1 more outgoing (`alice -> dave`) and 2 incoming (`erin -> alice`, `frank -> alice`)
        // so Alice has 5 total links (3 outgoing: bob, carol, dave; 2 incoming: erin, frank).
        for (op, from, to, reason) in [
            ("op-d-b", "dave", "bob", "third party"),
            ("op-a-d", "alice", "dave", "to dave"),
            ("op-e-a", "erin", "alice", "from erin"),
            ("op-f-a", "frank", "alice", "from frank"),
        ] {
            assert_eq!(
                err_code(
                    &fos.call(
                        from,
                        true,
                        op,
                        "mail.contact.request",
                        JsonValue::obj(vec![("to", text(to)), ("reason", text(reason))]),
                    )
                    .unwrap()
                ),
                "ok"
            );
        }

        // Invalid limits refused.
        for bad_lim in [0i64, 201i64] {
            let r = fos
                .call(
                    "alice",
                    true,
                    &format!("op-bad-lim-{bad_lim}"),
                    "mail.contact.list",
                    JsonValue::obj(vec![("limit", JsonValue::Int(bad_lim))]),
                )
                .unwrap();
            assert_eq!(err_code(&r), "INVALID_ARGUMENT", "limit={bad_lim}: {r:?}");
        }

        // Paginate Alice's 5 links with limit=2: pages of 2, 2, 1.
        let p1 = fos
            .call(
                "alice",
                true,
                "op-p1",
                "mail.contact.list",
                JsonValue::obj(vec![("limit", JsonValue::Int(2))]),
            )
            .unwrap();
        let d1 = p1.get("data").unwrap();
        assert_eq!(u64_field(d1, "count"), 2);
        assert_eq!(d1.get("truncated"), Some(&JsonValue::Bool(true)));
        assert_eq!(u64_field(d1, "next_cursor"), 2);
        let out1 = d1.get("outgoing").unwrap().as_array().unwrap();
        assert_eq!(out1.len(), 2);
        assert_eq!(str_field(&out1[0], "to"), "bob");
        assert_eq!(str_field(&out1[0], "status"), "approved");
        assert_known_untrusted(out1[0].get("reason").unwrap(), "short reason", "alice");
        assert_eq!(str_field(&out1[1], "to"), "carol");
        assert_eq!(str_field(&out1[1], "status"), "blocked");
        assert_known_untrusted(out1[1].get("reason").unwrap(), "", "alice");
        assert!(d1.get("incoming").unwrap().as_array().unwrap().is_empty());

        let p2 = fos
            .call(
                "alice",
                true,
                "op-p2",
                "mail.contact.list",
                JsonValue::obj(vec![("cursor", text("2")), ("limit", JsonValue::Int(2))]),
            )
            .unwrap();
        let d2 = p2.get("data").unwrap();
        assert_eq!(u64_field(d2, "count"), 2);
        assert_eq!(d2.get("truncated"), Some(&JsonValue::Bool(true)));
        assert_eq!(u64_field(d2, "next_cursor"), 4);
        let out2 = d2.get("outgoing").unwrap().as_array().unwrap();
        let inc2 = d2.get("incoming").unwrap().as_array().unwrap();
        assert_eq!(out2.len(), 1);
        assert_eq!(str_field(&out2[0], "to"), "dave");
        assert_known_untrusted(out2[0].get("reason").unwrap(), "to dave", "alice");
        assert_eq!(inc2.len(), 1);
        assert_eq!(str_field(&inc2[0], "from"), "erin");
        assert_known_untrusted(inc2[0].get("reason").unwrap(), "from erin", "erin");

        let p3 = fos
            .call(
                "alice",
                true,
                "op-p3",
                "mail.contact.list",
                JsonValue::obj(vec![("cursor", text("4")), ("limit", JsonValue::Int(2))]),
            )
            .unwrap();
        let d3 = p3.get("data").unwrap();
        assert_eq!(u64_field(d3, "count"), 1);
        assert_eq!(d3.get("truncated"), Some(&JsonValue::Bool(false)));
        assert_eq!(u64_field(d3, "next_cursor"), 5);
        let inc3 = d3.get("incoming").unwrap().as_array().unwrap();
        assert_eq!(inc3.len(), 1);
        assert_eq!(str_field(&inc3[0], "from"), "frank");
        assert_known_untrusted(inc3[0].get("reason").unwrap(), "from frank", "frank");

        // Past-end cursor returns empty page.
        let p4 = fos
            .call(
                "alice",
                true,
                "op-p4",
                "mail.contact.list",
                JsonValue::obj(vec![("cursor", text("99")), ("limit", JsonValue::Int(2))]),
            )
            .unwrap();
        let d4 = p4.get("data").unwrap();
        assert_eq!(u64_field(d4, "count"), 0);
        assert_eq!(d4.get("truncated"), Some(&JsonValue::Bool(false)));
        assert_eq!(u64_field(d4, "next_cursor"), 99);

        // Alice's full list never discloses Bob's `contacts_only` policy or `dave -> bob`.
        let all_wire = format!(
            "{}{}{}",
            reply::to_wire(&p1),
            reply::to_wire(&p2),
            reply::to_wire(&p3)
        );
        assert!(!all_wire.contains("contacts_only"), "{all_wire}");
        assert!(!all_wire.contains("third party"), "{all_wire}");

        // Carol lifting her own block on Alice approves the link.
        let lift = fos
            .call(
                "carol",
                true,
                "op-c-unblock",
                "mail.contact.respond",
                JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("accept", JsonValue::Bool(true)),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&lift), "ok", "{lift:?}");
        assert_eq!(str_field(lift.get("data").unwrap(), "status"), "approved");
        assert_eq!(
            lift.get("data").and_then(|d| d.get("changed")),
            Some(&JsonValue::Bool(true))
        );
        assert!(server.shutdown().unwrap());
    }

    /// `#60301` §5: `mail.contact.list` stops before `limit` when `MAX_PAGE_BYTES` is
    /// reached (paging cleanly through all links within `MAX_REPLY_FRAME_BYTES`), and
    /// degrades a synthetic oversized single row's `reason` to `Unknown` rather than
    /// exceeding the reply frame cap.
    #[test]
    fn fos_lvb12_contact_list_byte_budget_truncation_and_oversized_fallback() {
        let profile = TestProfile::new("contact-list-bytes");
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());

        // Each `MAX_CONTACT_REASON_BYTES` control-char reason JSON-escapes to ~24.7 KiB,
        // so 16 links (~395 KiB) exceed `MAX_PAGE_BYTES` (349_525 B) well below `limit=50`.
        let ctrl_reason = "\x01".repeat(MAX_CONTACT_REASON_BYTES);
        let mut expected_peers = Vec::new();
        for i in 0..16_u64 {
            let peer = format!("peer_{i:02}");
            let r = fos
                .call(
                    "alice",
                    true,
                    &format!("op-bb-{i:02}"),
                    "mail.contact.request",
                    JsonValue::obj(vec![("to", text(&peer)), ("reason", text(&ctrl_reason))]),
                )
                .unwrap();
            assert_eq!(err_code(&r), "ok", "peer {peer}: {r:?}");
            expected_peers.push(peer);
        }

        let mut cursor = 0_u64;
        let mut seen = Vec::new();
        let mut pages = 0_u64;
        loop {
            let mut args = vec![("limit", JsonValue::Int(50))];
            if cursor > 0 {
                args.push(("cursor", JsonValue::str_val(cursor.to_string())));
            }
            let rep = fos
                .call(
                    "alice",
                    true,
                    &format!("op-bb-list-{pages}"),
                    "mail.contact.list",
                    JsonValue::obj(args),
                )
                .unwrap();
            assert_eq!(err_code(&rep), "ok", "page {pages}: {rep:?}");
            let wire = reply::to_wire(&rep);
            assert!(
                wire.len() <= crate::bus::MAX_REPLY_FRAME_BYTES,
                "page {pages} exceeded MAX_REPLY_FRAME_BYTES ({} bytes)",
                wire.len()
            );
            let data = rep.get("data").unwrap();
            let count = u64_field(data, "count");
            let truncated = data.get("truncated").and_then(JsonValue::as_bool).unwrap();
            let next = u64_field(data, "next_cursor");
            assert!(count > 0, "page {pages} made no progress");
            if pages == 0 {
                assert!(
                    count < 16 && truncated,
                    "first page must truncate on byte budget before all 16 links (count={count}, truncated={truncated})"
                );
            }
            for row in data.get("outgoing").unwrap().as_array().unwrap() {
                seen.push(str_field(row, "to").to_owned());
                assert_known_untrusted(row.get("reason").unwrap(), &ctrl_reason, "alice");
            }
            assert_eq!(next, cursor + count);
            cursor = next;
            pages += 1;
            if !truncated {
                break;
            }
        }
        assert!(
            pages >= 2,
            "expected byte-budget pagination across >=2 pages"
        );
        assert_eq!(seen, expected_peers);
        assert!(server.shutdown().unwrap());

        // C.7 (`MAX_PAGE_MCP_BYTES` triggers before `MAX_PAGE_BYTES`): 42 valid links with
        // `"\"".repeat(4050)` fit under `MAX_PAGE_BYTES` on the wire while exceeding
        // `MAX_PAGE_MCP_BYTES` after MCP double-escaping. Compute both totals directly
        // instead of hardcoding them.
        {
            let mcp_profile = TestProfile::new("contact-list-mcp-bytes");
            let mcp_server = mcp_profile.serve();
            let mut mcp_fos = FosUnixClient::new(mcp_server.nerve_socket().to_path_buf());
            let quote_reason = "\"".repeat(4050);
            let mut mcp_peers = Vec::new();
            let mut total_wire: usize = 0;
            let mut total_mcp: usize = 0;
            let mut expected_first_page: u64 = 0;
            let mut page0_mcp: usize = 0;
            let mut page0_full = false;
            for i in 0..42_u64 {
                let peer = format!("mcp_{i:02}");
                let r = mcp_fos
                    .call(
                        "alice",
                        true,
                        &format!("op-mcp-bb-{i:02}"),
                        "mail.contact.request",
                        JsonValue::obj(vec![("to", text(&peer)), ("reason", text(&quote_reason))]),
                    )
                    .unwrap();
                assert_eq!(err_code(&r), "ok", "peer {peer}: {r:?}");
                let row = JsonValue::obj(vec![
                    ("from", text("alice")),
                    ("to", text(&peer)),
                    ("status", text("pending")),
                    ("reason", reply::untrusted(&quote_reason, "alice")),
                ]);
                let wire_text = row.to_canonical_string();
                let mcp_escaped = JsonValue::str_val(&wire_text).to_canonical_string();
                let w = wire_text.len().saturating_add(1);
                let m = w
                    .saturating_add(mcp_escaped.len().saturating_sub(2))
                    .saturating_add(1);
                total_wire = total_wire.saturating_add(w);
                total_mcp = total_mcp.saturating_add(m);
                if !page0_full {
                    if page0_mcp.saturating_add(m) <= crate::mail::MAX_PAGE_MCP_BYTES {
                        page0_mcp = page0_mcp.saturating_add(m);
                        expected_first_page += 1;
                    } else {
                        page0_full = true;
                    }
                }
                mcp_peers.push(peer);
            }
            assert!(
                total_wire <= crate::mail::MAX_PAGE_BYTES,
                "42 quote links must fit MAX_PAGE_BYTES ({total_wire} > {})",
                crate::mail::MAX_PAGE_BYTES
            );
            assert!(
                total_mcp > crate::mail::MAX_PAGE_MCP_BYTES,
                "42 quote links must exceed MAX_PAGE_MCP_BYTES ({total_mcp} <= {})",
                crate::mail::MAX_PAGE_MCP_BYTES
            );
            assert!(
                expected_first_page > 0 && expected_first_page < 42,
                "expected MCP budget split inside 42 links, got {expected_first_page}"
            );

            let mut cursor = 0_u64;
            let mut seen_mcp = Vec::new();
            let mut mcp_pages = 0_u64;
            loop {
                let mut args = vec![("limit", JsonValue::Int(50))];
                if cursor > 0 {
                    args.push(("cursor", JsonValue::str_val(cursor.to_string())));
                }
                let rep = mcp_fos
                    .call(
                        "alice",
                        true,
                        &format!("op-mcp-list-{mcp_pages}"),
                        "mail.contact.list",
                        JsonValue::obj(args),
                    )
                    .unwrap();
                assert_eq!(err_code(&rep), "ok", "mcp page {mcp_pages}: {rep:?}");
                let data = rep.get("data").unwrap();
                let count = u64_field(data, "count");
                let truncated = data.get("truncated").and_then(JsonValue::as_bool).unwrap();
                let next = u64_field(data, "next_cursor");
                if mcp_pages == 0 {
                    assert_eq!(
                        count, expected_first_page,
                        "first page must stop on MAX_PAGE_MCP_BYTES before MAX_PAGE_BYTES"
                    );
                    assert!(truncated, "first page must set truncated=true on MCP cap");
                }
                for row in data.get("outgoing").unwrap().as_array().unwrap() {
                    seen_mcp.push(str_field(row, "to").to_owned());
                    assert_known_untrusted(row.get("reason").unwrap(), &quote_reason, "alice");
                }
                assert_eq!(next, cursor + count);
                cursor = next;
                mcp_pages += 1;
                if !truncated {
                    break;
                }
            }
            assert!(mcp_pages >= 2);
            assert_eq!(seen_mcp, mcp_peers);

            // Paginate the same 42 quote-heavy outgoing links over real `mcp.sock`,
            // asserting every JSON-RPC frame stays within `MAX_REPLY_FRAME_BYTES`.
            let mut mcp_client = McpUnixClient::new(&mcp_server);
            let mut cursor = 0_u64;
            let mut seen_mcp_sock = Vec::new();
            let mut mcp_sock_pages = 0_u64;
            loop {
                let mut args = vec![("limit", JsonValue::Int(50))];
                if cursor > 0 {
                    args.push(("cursor", JsonValue::from(cursor)));
                }
                let rpc = mcp_client
                    .call_tool(
                        "alice",
                        true,
                        &format!("op-mcp-sock-out-{mcp_sock_pages}"),
                        "fos_mail_contact_list",
                        JsonValue::obj(args),
                    )
                    .unwrap();
                assert!(
                    rpc.to_canonical_string().len() <= crate::bus::MAX_REPLY_FRAME_BYTES,
                    "mcp.sock outgoing page {mcp_sock_pages} exceeded MAX_REPLY_FRAME_BYTES ({} bytes)",
                    rpc.to_canonical_string().len()
                );
                let env = mcp_env(&rpc);
                assert_eq!(
                    err_code(env),
                    "ok",
                    "mcp.sock outgoing page {mcp_sock_pages}: {env:?}"
                );
                let data = env.get("data").unwrap();
                let count = u64_field(data, "count");
                let truncated = data.get("truncated").and_then(JsonValue::as_bool).unwrap();
                let next = u64_field(data, "next_cursor");
                if mcp_sock_pages == 0 {
                    assert_eq!(count, expected_first_page);
                    assert!(truncated);
                }
                for row in data.get("outgoing").unwrap().as_array().unwrap() {
                    seen_mcp_sock.push(str_field(row, "to").to_owned());
                    assert_known_untrusted(row.get("reason").unwrap(), &quote_reason, "alice");
                }
                assert_eq!(next, cursor + count);
                cursor = next;
                mcp_sock_pages += 1;
                if !truncated {
                    break;
                }
            }
            assert!(mcp_sock_pages >= 2);
            assert_eq!(seen_mcp_sock, mcp_peers);

            // Also verify 42 quote-heavy incoming links to `"target"` paginate under
            // `MAX_PAGE_MCP_BYTES` over both `nerve.sock` and `mcp.sock`, with every raw
            // frame within `MAX_REPLY_FRAME_BYTES`.
            let mut inc_peers = Vec::new();
            let mut inc_total_wire: usize = 0;
            let mut inc_total_mcp: usize = 0;
            let mut inc_expected_first_page: u64 = 0;
            let mut inc_page0_mcp: usize = 0;
            let mut inc_page0_full = false;
            for i in 0..42_u64 {
                let sender = format!("inc_{i:02}");
                let r = mcp_fos
                    .call(
                        &sender,
                        true,
                        &format!("op-inc-bb-{i:02}"),
                        "mail.contact.request",
                        JsonValue::obj(vec![
                            ("to", text("target")),
                            ("reason", text(&quote_reason)),
                        ]),
                    )
                    .unwrap();
                assert_eq!(err_code(&r), "ok", "incoming sender {sender}: {r:?}");
                let row = JsonValue::obj(vec![
                    ("from", text(&sender)),
                    ("to", text("target")),
                    ("status", text("pending")),
                    ("reason", reply::untrusted(&quote_reason, &sender)),
                ]);
                let (w, m) = crate::mail::row_wire_and_mcp_bytes(&row);
                inc_total_wire = inc_total_wire.saturating_add(w);
                inc_total_mcp = inc_total_mcp.saturating_add(m);
                if !inc_page0_full {
                    if inc_page0_mcp.saturating_add(m) <= crate::mail::MAX_PAGE_MCP_BYTES {
                        inc_page0_mcp = inc_page0_mcp.saturating_add(m);
                        inc_expected_first_page += 1;
                    } else {
                        inc_page0_full = true;
                    }
                }
                inc_peers.push(sender);
            }
            assert!(inc_total_wire <= crate::mail::MAX_PAGE_BYTES);
            assert!(inc_total_mcp > crate::mail::MAX_PAGE_MCP_BYTES);
            assert!(inc_expected_first_page > 0 && inc_expected_first_page < 42);

            for over_mcp in [false, true] {
                let mut cursor = 0_u64;
                let mut seen_inc = Vec::new();
                let mut inc_pages = 0_u64;
                loop {
                    let mut args = vec![("limit", JsonValue::Int(50))];
                    if cursor > 0 {
                        args.push(("cursor", JsonValue::from(cursor)));
                    }
                    let env_owned;
                    let env = if over_mcp {
                        let rpc = mcp_client
                            .call_tool(
                                "target",
                                true,
                                &format!("op-mcp-sock-inc-{inc_pages}"),
                                "fos_mail_contact_list",
                                JsonValue::obj(args),
                            )
                            .unwrap();
                        assert!(
                            rpc.to_canonical_string().len() <= crate::bus::MAX_REPLY_FRAME_BYTES,
                            "mcp.sock incoming page {inc_pages} exceeded MAX_REPLY_FRAME_BYTES"
                        );
                        env_owned = mcp_env(&rpc).clone();
                        &env_owned
                    } else {
                        env_owned = mcp_fos
                            .call(
                                "target",
                                true,
                                &format!("op-nerve-inc-{inc_pages}"),
                                "mail.contact.list",
                                JsonValue::obj(args),
                            )
                            .unwrap();
                        assert!(
                            reply::to_wire(&env_owned).len() <= crate::bus::MAX_REPLY_FRAME_BYTES,
                            "nerve.sock incoming page {inc_pages} exceeded MAX_REPLY_FRAME_BYTES"
                        );
                        &env_owned
                    };
                    assert_eq!(
                        err_code(env),
                        "ok",
                        "incoming over_mcp={over_mcp} page {inc_pages}: {env:?}"
                    );
                    let data = env.get("data").unwrap();
                    let count = u64_field(data, "count");
                    let truncated = data.get("truncated").and_then(JsonValue::as_bool).unwrap();
                    let next = u64_field(data, "next_cursor");
                    if inc_pages == 0 {
                        assert_eq!(count, inc_expected_first_page);
                        assert!(truncated);
                    }
                    assert!(
                        data.get("outgoing").unwrap().as_array().unwrap().is_empty(),
                        "target has no outgoing links"
                    );
                    for row in data.get("incoming").unwrap().as_array().unwrap() {
                        let from = str_field(row, "from").to_owned();
                        assert_eq!(str_field(row, "to"), "target");
                        assert_known_untrusted(row.get("reason").unwrap(), &quote_reason, &from);
                        seen_inc.push(from);
                    }
                    assert_eq!(next, cursor + count);
                    cursor = next;
                    inc_pages += 1;
                    if !truncated {
                        break;
                    }
                }
                assert!(inc_pages >= 2);
                assert_eq!(seen_inc, inc_peers);
            }

            // Mixed principal `"hub"` holding BOTH 21 quote-heavy outgoing links AND 21
            // quote-heavy incoming links: outgoing rows must precede incoming rows and
            // both directions must share one `MAX_PAGE_MCP_BYTES` page budget across the
            // outgoing-to-incoming boundary on both `nerve.sock` and `mcp.sock`.
            let mut mixed_expected_order: Vec<(&'static str, String)> = Vec::new();
            let mut mixed_total_wire: usize = 0;
            let mut mixed_total_mcp: usize = 0;
            let mut mixed_first_page: u64 = 0;
            let mut mixed_page0_mcp: usize = 0;
            let mut mixed_page0_full = false;
            for i in 0..21_u64 {
                let peer = format!("ho_{i:02}");
                let r = mcp_fos
                    .call(
                        "hub",
                        true,
                        &format!("op-hub-out-{i:02}"),
                        "mail.contact.request",
                        JsonValue::obj(vec![("to", text(&peer)), ("reason", text(&quote_reason))]),
                    )
                    .unwrap();
                assert_eq!(err_code(&r), "ok", "hub outgoing {peer}: {r:?}");
                let row = JsonValue::obj(vec![
                    ("from", text("hub")),
                    ("to", text(&peer)),
                    ("status", text("pending")),
                    ("reason", reply::untrusted(&quote_reason, "hub")),
                ]);
                let (w, m) = crate::mail::row_wire_and_mcp_bytes(&row);
                mixed_total_wire = mixed_total_wire.saturating_add(w);
                mixed_total_mcp = mixed_total_mcp.saturating_add(m);
                if !mixed_page0_full {
                    if mixed_page0_mcp.saturating_add(m) <= crate::mail::MAX_PAGE_MCP_BYTES {
                        mixed_page0_mcp = mixed_page0_mcp.saturating_add(m);
                        mixed_first_page += 1;
                    } else {
                        mixed_page0_full = true;
                    }
                }
                mixed_expected_order.push(("out", peer));
            }
            for i in 0..21_u64 {
                let sender = format!("hi_{i:02}");
                let r = mcp_fos
                    .call(
                        &sender,
                        true,
                        &format!("op-hub-in-{i:02}"),
                        "mail.contact.request",
                        JsonValue::obj(vec![("to", text("hub")), ("reason", text(&quote_reason))]),
                    )
                    .unwrap();
                assert_eq!(err_code(&r), "ok", "hub incoming {sender}: {r:?}");
                let row = JsonValue::obj(vec![
                    ("from", text(&sender)),
                    ("to", text("hub")),
                    ("status", text("pending")),
                    ("reason", reply::untrusted(&quote_reason, &sender)),
                ]);
                let (w, m) = crate::mail::row_wire_and_mcp_bytes(&row);
                mixed_total_wire = mixed_total_wire.saturating_add(w);
                mixed_total_mcp = mixed_total_mcp.saturating_add(m);
                if !mixed_page0_full {
                    if mixed_page0_mcp.saturating_add(m) <= crate::mail::MAX_PAGE_MCP_BYTES {
                        mixed_page0_mcp = mixed_page0_mcp.saturating_add(m);
                        mixed_first_page += 1;
                    } else {
                        mixed_page0_full = true;
                    }
                }
                mixed_expected_order.push(("in", sender));
            }
            assert!(
                mixed_total_wire <= crate::mail::MAX_PAGE_BYTES,
                "42 mixed quote links must fit MAX_PAGE_BYTES ({mixed_total_wire})"
            );
            assert!(
                mixed_total_mcp > crate::mail::MAX_PAGE_MCP_BYTES,
                "42 mixed quote links must exceed MAX_PAGE_MCP_BYTES ({mixed_total_mcp})"
            );
            assert!(
                mixed_first_page > 21 && mixed_first_page < 42,
                "mixed page 0 must span all 21 outgoing rows plus part of incoming (got {mixed_first_page})"
            );

            for over_mcp in [false, true] {
                let mut cursor = 0_u64;
                let mut seen_mixed: Vec<(&'static str, String)> = Vec::new();
                let mut mixed_pages = 0_u64;
                loop {
                    let mut args = vec![("limit", JsonValue::Int(50))];
                    if cursor > 0 {
                        args.push(("cursor", JsonValue::from(cursor)));
                    }
                    let env_owned;
                    let env = if over_mcp {
                        let rpc = mcp_client
                            .call_tool(
                                "hub",
                                true,
                                &format!("op-mcp-sock-hub-{mixed_pages}"),
                                "fos_mail_contact_list",
                                JsonValue::obj(args),
                            )
                            .unwrap();
                        assert!(
                            rpc.to_canonical_string().len() <= crate::bus::MAX_REPLY_FRAME_BYTES,
                            "mcp.sock mixed page {mixed_pages} exceeded MAX_REPLY_FRAME_BYTES"
                        );
                        env_owned = mcp_env(&rpc).clone();
                        &env_owned
                    } else {
                        env_owned = mcp_fos
                            .call(
                                "hub",
                                true,
                                &format!("op-nerve-hub-{mixed_pages}"),
                                "mail.contact.list",
                                JsonValue::obj(args),
                            )
                            .unwrap();
                        assert!(
                            reply::to_wire(&env_owned).len() <= crate::bus::MAX_REPLY_FRAME_BYTES,
                            "nerve.sock mixed page {mixed_pages} exceeded MAX_REPLY_FRAME_BYTES"
                        );
                        &env_owned
                    };
                    assert_eq!(
                        err_code(env),
                        "ok",
                        "mixed over_mcp={over_mcp} page {mixed_pages}: {env:?}"
                    );
                    let data = env.get("data").unwrap();
                    let count = u64_field(data, "count");
                    let truncated = data.get("truncated").and_then(JsonValue::as_bool).unwrap();
                    let next = u64_field(data, "next_cursor");
                    let out_rows = data.get("outgoing").unwrap().as_array().unwrap();
                    let in_rows = data.get("incoming").unwrap().as_array().unwrap();
                    assert_eq!(
                        (out_rows.len() + in_rows.len()) as u64,
                        count,
                        "mixed count must match outgoing + incoming rows"
                    );
                    if mixed_pages == 0 {
                        assert_eq!(count, mixed_first_page);
                        assert!(truncated);
                        assert_eq!(
                            out_rows.len(),
                            21,
                            "all 21 outgoing rows must precede incoming rows on page 0"
                        );
                        assert_eq!(
                            in_rows.len() as u64,
                            mixed_first_page - 21,
                            "incoming rows must share page 0 budget with outgoing rows"
                        );
                    } else {
                        assert!(
                            out_rows.is_empty(),
                            "later mixed pages must hold only remaining incoming rows"
                        );
                    }
                    for row in out_rows {
                        let to = str_field(row, "to").to_owned();
                        assert_eq!(str_field(row, "from"), "hub");
                        assert_known_untrusted(row.get("reason").unwrap(), &quote_reason, "hub");
                        seen_mixed.push(("out", to));
                    }
                    for row in in_rows {
                        let from = str_field(row, "from").to_owned();
                        assert_eq!(str_field(row, "to"), "hub");
                        assert_known_untrusted(row.get("reason").unwrap(), &quote_reason, &from);
                        seen_mixed.push(("in", from));
                    }
                    assert_eq!(next, cursor + count);
                    cursor = next;
                    mixed_pages += 1;
                    if !truncated {
                        break;
                    }
                }
                assert!(mixed_pages >= 2);
                assert_eq!(seen_mixed, mixed_expected_order);
            }

            // `oper.sock` does not expose `mail.contact.list` (outside `FOR_OPERATORS`).
            let person = crate::terminal::Terminal::beside(mcp_server.operator_socket());
            let mut oper = FosUnixClient::new(person.door().to_owned());
            let oper_refusal = oper
                .call(
                    "op",
                    true,
                    "op-oper-contact-list",
                    "mail.contact.list",
                    JsonValue::obj(vec![]),
                )
                .unwrap();
            assert_eq!(
                err_code(&oper_refusal),
                "WRONG_CHANNEL",
                "oper.sock must refuse mail.contact.list: {oper_refusal:?}"
            );
            assert!(mcp_server.shutdown().unwrap());
        }

        // Defensive single-row `Unknown` reason fallback: valid links are capped at
        // `MAX_CONTACT_REASON_BYTES` (~25 KiB wire worst case < `MAX_PAGE_BYTES`), so
        // test the fallback directly on `ContactStore::list` with a synthetic huge link.
        let mut store = ContactStore::default();
        store.links.insert(
            ("alice".to_owned(), "giant".to_owned()),
            ContactLink {
                from: "alice".to_owned(),
                to: "giant".to_owned(),
                status: ContactStatus::Pending,
                reason: "a".repeat(crate::mail::MAX_PAGE_BYTES + 1024),
            },
        );
        let page = store.list("alice", &JsonValue::obj(vec![])).unwrap();
        assert_eq!(u64_field(&page, "count"), 1);
        assert_eq!(page.get("truncated"), Some(&JsonValue::Bool(false)));
        let rows = page.get("outgoing").unwrap().as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].get("reason").and_then(|r| r.get("state")),
            Some(&text("Unknown")),
            "oversized single row must degrade reason to Unknown: {rows:?}"
        );

        // Shared `MAX_PAGE_BYTES` wire budget across outgoing -> incoming boundary when
        // MCP budget alone would not split: 8 outgoing + 8 incoming control-char links
        // fit under `MAX_PAGE_MCP_BYTES` together while exceeding `MAX_PAGE_BYTES`.
        let mut wire_store = ContactStore::default();
        let mut wire_total_w: usize = 0;
        let mut wire_total_m: usize = 0;
        let mut wire_first_page: u64 = 0;
        let mut wire_p0_w: usize = 0;
        let mut wire_p0_full = false;
        let mut wire_expected: Vec<(&'static str, String)> = Vec::new();
        for i in 0..8_u64 {
            let peer = format!("wo_{i:02}");
            wire_store.links.insert(
                ("hub_wire".to_owned(), peer.clone()),
                ContactLink {
                    from: "hub_wire".to_owned(),
                    to: peer.clone(),
                    status: ContactStatus::Pending,
                    reason: ctrl_reason.clone(),
                },
            );
            let row = JsonValue::obj(vec![
                ("from", text("hub_wire")),
                ("to", text(&peer)),
                ("status", text("pending")),
                ("reason", reply::untrusted(&ctrl_reason, "hub_wire")),
            ]);
            let (w, m) = crate::mail::row_wire_and_mcp_bytes(&row);
            wire_total_w = wire_total_w.saturating_add(w);
            wire_total_m = wire_total_m.saturating_add(m);
            if !wire_p0_full {
                if wire_p0_w.saturating_add(w) <= crate::mail::MAX_PAGE_BYTES {
                    wire_p0_w = wire_p0_w.saturating_add(w);
                    wire_first_page += 1;
                } else {
                    wire_p0_full = true;
                }
            }
            wire_expected.push(("out", peer));
        }
        for i in 0..8_u64 {
            let sender = format!("wi_{i:02}");
            wire_store.links.insert(
                (sender.clone(), "hub_wire".to_owned()),
                ContactLink {
                    from: sender.clone(),
                    to: "hub_wire".to_owned(),
                    status: ContactStatus::Pending,
                    reason: ctrl_reason.clone(),
                },
            );
            let row = JsonValue::obj(vec![
                ("from", text(&sender)),
                ("to", text("hub_wire")),
                ("status", text("pending")),
                ("reason", reply::untrusted(&ctrl_reason, &sender)),
            ]);
            let (w, m) = crate::mail::row_wire_and_mcp_bytes(&row);
            wire_total_w = wire_total_w.saturating_add(w);
            wire_total_m = wire_total_m.saturating_add(m);
            if !wire_p0_full {
                if wire_p0_w.saturating_add(w) <= crate::mail::MAX_PAGE_BYTES {
                    wire_p0_w = wire_p0_w.saturating_add(w);
                    wire_first_page += 1;
                } else {
                    wire_p0_full = true;
                }
            }
            wire_expected.push(("in", sender));
        }
        assert!(wire_total_w > crate::mail::MAX_PAGE_BYTES);
        assert!(wire_total_m <= crate::mail::MAX_PAGE_MCP_BYTES);
        assert!(wire_first_page > 8 && wire_first_page < 16);

        let mut wire_cursor = 0_u64;
        let mut wire_seen: Vec<(&'static str, String)> = Vec::new();
        let mut wire_pages = 0_u64;
        loop {
            let mut args = vec![("limit", JsonValue::Int(50))];
            if wire_cursor > 0 {
                args.push(("cursor", JsonValue::from(wire_cursor)));
            }
            let page = wire_store.list("hub_wire", &JsonValue::obj(args)).unwrap();
            let count = u64_field(&page, "count");
            let truncated = page.get("truncated").and_then(JsonValue::as_bool).unwrap();
            let out_rows = page.get("outgoing").unwrap().as_array().unwrap();
            let in_rows = page.get("incoming").unwrap().as_array().unwrap();
            if wire_pages == 0 {
                assert_eq!(count, wire_first_page);
                assert!(truncated);
                assert_eq!(out_rows.len(), 8);
                assert_eq!(in_rows.len() as u64, wire_first_page - 8);
            } else {
                assert!(out_rows.is_empty());
            }
            for row in out_rows {
                wire_seen.push(("out", str_field(row, "to").to_owned()));
            }
            for row in in_rows {
                wire_seen.push(("in", str_field(row, "from").to_owned()));
            }
            wire_cursor = u64_field(&page, "next_cursor");
            wire_pages += 1;
            if !truncated {
                break;
            }
        }
        assert!(wire_pages >= 2);
        assert_eq!(wire_seen, wire_expected);
    }

    /// Two-world byte-for-byte isolation (`plan_op_ids`): `carol` sees byte-identical
    /// `atlas.query`, `session.replay`, `mail.contact.list`, `anchor.export-verify`,
    /// `workspace.atlas`, `workspace.situation`, `capsule.assemble`, and `plane.doctor`
    /// with or without `alice`/`bob` contact policies, requests, responses, and blocks.
    #[test]
    fn fos_lvb12_third_principal_two_world_isolation() {
        let non_op = |who: &str| {
            let mut c = crate::session::Caller::local(who);
            c.operator = false;
            c
        };
        let ws_holder = TestProfile::new("iso-shared-ws");
        let ws_path = fs::canonicalize(&ws_holder.root).unwrap();

        let run_world = |label: &str,
                         with_ab_contacts: bool|
         -> (Vec<(&'static str, String)>, Vec<String>, Vec<String>) {
            let _plan = PlanOpIdsGuard::new();
            let carol_file = ws_path.join("carol.txt");
            if carol_file.exists() {
                fs::remove_file(&carol_file).unwrap();
            }
            let profile = TestProfile::new(label);
            crate::workflow::workspace_init(&profile.root, &ws_path, 1000, 2, 1).unwrap();
            let mut state =
                HostedState::open_with_workspace(profile.jail.clone(), ws_path.clone()).unwrap();
            state.faults_mut().lease_clock_ms = Some(1_790_000_000_000);
            let alice = non_op("alice");
            let bob = non_op("bob");
            let carol = non_op("carol");

            if with_ab_contacts {
                let r = state.dispatch_method_for_test(
                    &bob,
                    "op-bob-pol",
                    "mail.contact.policy",
                    &JsonValue::obj(vec![("policy", text("contacts_only"))]),
                );
                assert_eq!(err_code(&r), "ok", "{r:?}");
                let r = state.dispatch_method_for_test(
                    &alice,
                    "op-a-req-b",
                    "mail.contact.request",
                    &JsonValue::obj(vec![("to", text("bob")), ("reason", text("secret-ab"))]),
                );
                assert_eq!(err_code(&r), "ok", "{r:?}");
                let r = state.dispatch_method_for_test(
                    &bob,
                    "op-b-resp-a",
                    "mail.contact.respond",
                    &JsonValue::obj(vec![
                        ("from", text("alice")),
                        ("accept", JsonValue::Bool(true)),
                    ]),
                );
                assert_eq!(err_code(&r), "ok", "{r:?}");
                let r = state.dispatch_method_for_test(
                    &bob,
                    "op-b-blk-dave",
                    "mail.contact.respond",
                    &JsonValue::obj(vec![
                        ("from", text("dave")),
                        ("accept", JsonValue::Bool(false)),
                    ]),
                );
                assert_eq!(err_code(&r), "ok", "{r:?}");
            }

            let mut views = Vec::new();
            let lease = state.dispatch_method_for_test(
                &carol,
                "op-c-lease",
                "lease.acquire",
                &JsonValue::obj(vec![("path", text("carol.txt"))]),
            );
            assert_eq!(err_code(&lease), "ok", "{lease:?}");
            views.push(("lease.acquire", reply::to_wire(&lease)));

            let carve = state.dispatch_method_for_test(
                &carol,
                "op-c-carve",
                "workspace.budget.carve",
                &JsonValue::obj(vec![
                    ("agent", text("carol")),
                    ("amount", JsonValue::from(20_u64)),
                ]),
            );
            assert_eq!(err_code(&carve), "ok", "{carve:?}");
            views.push(("workspace.budget.carve", reply::to_wire(&carve)));

            let edit = state.dispatch_method_for_test(
                &carol,
                "op-c-edit",
                "workspace.edit",
                &JsonValue::obj(vec![
                    ("path", text("carol.txt")),
                    ("content", text("hello")),
                    ("cost", JsonValue::from(1_u64)),
                    ("idempotency_key", text("k-carol-edit")),
                ]),
            );
            assert_eq!(err_code(&edit), "ok", "{edit:?}");
            views.push(("workspace.edit", reply::to_wire(&edit)));

            let anchor = state.dispatch_method_for_test(
                &carol,
                "op-c-anchor",
                "anchor.capture",
                &JsonValue::obj(vec![("anchor_id", text("a-carol"))]),
            );
            assert_eq!(err_code(&anchor), "ok", "{anchor:?}");
            let carol_cut_seq = u64_field(anchor.get("data").unwrap(), "cut_seq");
            views.push(("anchor.capture", reply::to_wire(&anchor)));

            for (name, op, method, args) in [
                (
                    "atlas.query",
                    "op-c-atlas",
                    "atlas.query",
                    JsonValue::obj(vec![]),
                ),
                (
                    "session.replay",
                    "op-c-replay",
                    "session.replay",
                    JsonValue::obj(vec![]),
                ),
                (
                    "mail.contact.list",
                    "op-c-list",
                    "mail.contact.list",
                    JsonValue::obj(vec![]),
                ),
                (
                    "anchor.as-of",
                    "op-c-asof",
                    "anchor.as-of",
                    JsonValue::obj(vec![
                        ("cut_seq", JsonValue::from(carol_cut_seq)),
                        ("table", text("atlas")),
                    ]),
                ),
                (
                    "anchor.as-of.future",
                    "op-c-asof-fut",
                    "anchor.as-of",
                    JsonValue::obj(vec![
                        ("cut_seq", JsonValue::from(carol_cut_seq.saturating_add(99))),
                        ("table", text("atlas")),
                    ]),
                ),
                (
                    "anchor.verify",
                    "op-c-verify",
                    "anchor.verify",
                    JsonValue::obj(vec![("anchor_id", text("a-carol"))]),
                ),
                (
                    "anchor.export-verify",
                    "op-c-exp",
                    "anchor.export-verify",
                    JsonValue::obj(vec![]),
                ),
                (
                    "audit.checkpoint",
                    "op-c-ckpt",
                    "audit.checkpoint",
                    JsonValue::obj(vec![]),
                ),
                (
                    "audit.cert.use.carol",
                    "op-c-use-carol",
                    "audit.cert.use",
                    JsonValue::obj(vec![("root_principal", text("carol"))]),
                ),
                (
                    "audit.cert.use.alice",
                    "op-c-use-alice",
                    "audit.cert.use",
                    JsonValue::obj(vec![("root_principal", text("alice"))]),
                ),
                (
                    "audit.cert.non-use.carol.ws",
                    "op-c-nu-carol-ws",
                    "audit.cert.non-use",
                    JsonValue::obj(vec![
                        ("root_principal", text("carol")),
                        ("protected_subtree", text("/workspace")),
                    ]),
                ),
                (
                    "audit.cert.non-use.alice.mail",
                    "op-c-nu-alice-mail",
                    "audit.cert.non-use",
                    JsonValue::obj(vec![
                        ("root_principal", text("alice")),
                        ("protected_subtree", text("/mail/bob")),
                    ]),
                ),
                (
                    "audit.cert.non-use.bob.mail",
                    "op-c-nu-bob-mail",
                    "audit.cert.non-use",
                    JsonValue::obj(vec![
                        ("root_principal", text("bob")),
                        ("protected_subtree", text("/mail/alice")),
                    ]),
                ),
                (
                    "workspace.edit.status",
                    "op-c-edit-status",
                    "workspace.edit.status",
                    JsonValue::obj(vec![("idempotency_key", text("k-carol-edit"))]),
                ),
                (
                    "workspace.atlas",
                    "op-c-ws-atlas",
                    "workspace.atlas",
                    JsonValue::obj(vec![]),
                ),
                (
                    "workspace.situation",
                    "op-c-ws-sit",
                    "workspace.situation",
                    JsonValue::obj(vec![]),
                ),
                (
                    "capsule.assemble",
                    "op-c-cap",
                    "capsule.assemble",
                    JsonValue::obj(vec![("clearance", text("public"))]),
                ),
                (
                    "plane.doctor",
                    "op-c-doc",
                    "plane.doctor",
                    JsonValue::obj(vec![]),
                ),
                (
                    "op.reconcile.pol",
                    "op-c-rec-pol",
                    "op.reconcile",
                    JsonValue::obj(vec![("op_id", text("op-bob-pol"))]),
                ),
                (
                    "op.reconcile.req",
                    "op-c-rec-req",
                    "op.reconcile",
                    JsonValue::obj(vec![("op_id", text("op-a-req-b"))]),
                ),
                (
                    "op.reconcile.resp",
                    "op-c-rec-resp",
                    "op.reconcile",
                    JsonValue::obj(vec![("op_id", text("op-b-resp-a"))]),
                ),
                (
                    "op.reconcile.blk",
                    "op-c-rec-blk",
                    "op.reconcile",
                    JsonValue::obj(vec![("op_id", text("op-b-blk-dave"))]),
                ),
                (
                    "atlas.rebuild",
                    "op-c-rebuild",
                    "atlas.rebuild",
                    JsonValue::obj(vec![]),
                ),
            ] {
                let rep = state.dispatch_method_for_test(&carol, op, method, &args);
                assert_eq!(err_code(&rep), "ok", "{label} {name}: {rep:?}");
                if name == "anchor.as-of" {
                    assert_eq!(
                        rep.get("data").and_then(|d| d.get("outcome")),
                        Some(&text("Verified")),
                        "{label} anchor.as-of must verify carol's cut: {rep:?}"
                    );
                }
                if name == "anchor.as-of.future" {
                    assert_eq!(
                        rep.get("data").and_then(|d| d.get("reason_kind")),
                        Some(&text("FutureCut")),
                        "{label} future anchor.as-of must report FutureCut: {rep:?}"
                    );
                }
                if name == "anchor.verify" {
                    assert_eq!(
                        rep.get("data").and_then(|d| d.get("verified")),
                        Some(&JsonValue::Bool(true)),
                        "{label} anchor.verify must verify carol's anchor: {rep:?}"
                    );
                }
                if name == "workspace.edit.status" {
                    assert_eq!(
                        rep.get("data").and_then(|d| d.get("replayed")),
                        Some(&JsonValue::Bool(true)),
                        "{label} workspace.edit.status must return saved receipt: {rep:?}"
                    );
                }
                if name == "atlas.query" {
                    let data = rep.get("data").unwrap();
                    assert!(
                        data.get("contact_policies").is_none()
                            && data.get("contact_links").is_none(),
                        "{label} scoped atlas.query must omit contact fields (not null): {data:?}"
                    );
                }
                if name == "workspace.atlas" {
                    let atlas_obj = rep.get("data").and_then(|d| d.get("atlas")).unwrap();
                    assert!(
                        atlas_obj.get("contact_policies").is_none()
                            && atlas_obj.get("contact_links").is_none(),
                        "{label} scoped workspace.atlas must omit contact fields: {atlas_obj:?}"
                    );
                }
                if name.starts_with("op.reconcile.") {
                    assert_eq!(
                        rep.get("data")
                            .and_then(|d| d.get("status"))
                            .and_then(JsonValue::as_str),
                        Some("NotFound"),
                        "{label} {name} must return NotFound to carol: {rep:?}"
                    );
                }
                if name == "atlas.rebuild" {
                    assert_eq!(
                        rep.get("data").and_then(|d| d.get("matched_live_cut")),
                        Some(&JsonValue::Bool(true)),
                        "{label} carol atlas.rebuild must match live cut: {rep:?}"
                    );
                }
                if name == "capsule.assemble" {
                    assert_eq!(
                        rep.get("data").and_then(|d| d.get("receipt_verified")),
                        Some(&JsonValue::Bool(true)),
                        "{label} capsule.assemble must verify: {rep:?}"
                    );
                }
                views.push((name, reply::to_wire(&rep)));
            }

            if with_ab_contacts {
                // Operator `atlas.query` and `workspace.atlas` include `contact_policies`
                // and `contact_links` in key order, carrying `reason_digest` and never the
                // raw reason text in the Atlas view.
                let op_q = state.dispatch_method_for_test(
                    &Caller::local("op"),
                    "op-operator-atlas",
                    "atlas.query",
                    &JsonValue::obj(vec![]),
                );
                assert_eq!(err_code(&op_q), "ok", "{op_q:?}");
                let op_wire = reply::to_wire(&op_q);
                assert!(
                    !op_wire.contains("secret-ab"),
                    "operator atlas.query must carry reason_digest, never raw reason text: {op_wire}"
                );
                let op_data = op_q.get("data").unwrap();
                let expected_policies = JsonValue::Array(vec![JsonValue::obj(vec![
                    ("principal", text("bob")),
                    ("policy", text("contacts_only")),
                ])]);
                let expected_links = JsonValue::Array(vec![
                    JsonValue::obj(vec![
                        ("from", text("alice")),
                        ("to", text("bob")),
                        ("status", text("approved")),
                        ("reason_digest", text(&blake3_hex(b"secret-ab"))),
                    ]),
                    JsonValue::obj(vec![
                        ("from", text("dave")),
                        ("to", text("bob")),
                        ("status", text("blocked")),
                        ("reason_digest", text(&blake3_hex(b""))),
                    ]),
                ]);
                assert_eq!(
                    op_data.get("contact_policies"),
                    Some(&expected_policies),
                    "{op_data:?}"
                );
                assert_eq!(
                    op_data.get("contact_links"),
                    Some(&expected_links),
                    "{op_data:?}"
                );

                let op_wa = state.dispatch_method_for_test(
                    &Caller::local("op"),
                    "op-operator-ws-atlas",
                    "workspace.atlas",
                    &JsonValue::obj(vec![]),
                );
                assert_eq!(err_code(&op_wa), "ok", "{op_wa:?}");
                let op_wa_atlas = op_wa.get("data").and_then(|d| d.get("atlas")).unwrap();
                assert!(
                    !op_wa_atlas.to_canonical_string().contains("secret-ab"),
                    "operator workspace.atlas view must carry reason_digest, not raw reason: {op_wa_atlas:?}"
                );
                assert_eq!(
                    op_wa_atlas.get("contact_policies"),
                    Some(&expected_policies),
                    "{op_wa_atlas:?}"
                );
                assert_eq!(
                    op_wa_atlas.get("contact_links"),
                    Some(&expected_links),
                    "{op_wa_atlas:?}"
                );

                // Even a linked peer (`alice`, who shares a contact link with `bob`) must
                // not read `bob`'s `PrincipalOnly` policy or `dave -> bob` across
                // `op.reconcile`, `atlas.query`, `workspace.atlas`, or `mail.contact.list`.
                // `atlas.query` lists both operations of the pair for her. `op.reconcile`
                // finds only her own one (`op-a-req-b`) and not bob's (`op-b-resp-a`).
                for (hidden_op, tag) in [
                    ("op-bob-pol", "op-a-rec-bob-pol"),
                    ("op-b-blk-dave", "op-a-rec-dave-blk"),
                ] {
                    let rec = state.dispatch_method_for_test(
                        &alice,
                        tag,
                        "op.reconcile",
                        &JsonValue::obj(vec![("op_id", text(hidden_op))]),
                    );
                    assert_eq!(err_code(&rec), "ok", "{hidden_op}: {rec:?}");
                    assert_eq!(
                        rec.get("data")
                            .and_then(|d| d.get("status"))
                            .and_then(JsonValue::as_str),
                        Some("NotFound"),
                        "linked peer alice must not reconcile hidden `{hidden_op}`: {rec:?}"
                    );
                }
                for (pair_op, tag, expected) in [
                    ("op-a-req-b", "op-a-rec-req", "Committed"),
                    ("op-b-resp-a", "op-a-rec-resp", "NotFound"),
                ] {
                    let rec = state.dispatch_method_for_test(
                        &alice,
                        tag,
                        "op.reconcile",
                        &JsonValue::obj(vec![("op_id", text(pair_op))]),
                    );
                    assert_eq!(err_code(&rec), "ok", "{pair_op}: {rec:?}");
                    assert_eq!(
                        rec.get("data")
                            .and_then(|d| d.get("status"))
                            .and_then(JsonValue::as_str),
                        Some(expected),
                        "linked peer alice reconciles only her own pair op: `{pair_op}`: {rec:?}"
                    );
                }
                let alice_q = state.dispatch_method_for_test(
                    &alice,
                    "op-a-atlas-iso",
                    "atlas.query",
                    &JsonValue::obj(vec![]),
                );
                assert_eq!(err_code(&alice_q), "ok", "{alice_q:?}");
                let alice_q_data = alice_q.get("data").unwrap();
                assert!(
                    alice_q_data.get("contact_policies").is_none()
                        && alice_q_data.get("contact_links").is_none(),
                    "linked peer alice atlas.query must omit contact tables: {alice_q_data:?}"
                );
                let alice_q_wire = reply::to_wire(&alice_q);
                assert!(
                    !alice_q_wire.contains("op-bob-pol")
                        && !alice_q_wire.contains("op-b-blk-dave")
                        && !alice_q_wire.contains("dave"),
                    "linked peer alice atlas.query leaked hidden contact info: {alice_q_wire}"
                );

                let alice_wa = state.dispatch_method_for_test(
                    &alice,
                    "op-a-ws-atlas-iso",
                    "workspace.atlas",
                    &JsonValue::obj(vec![]),
                );
                assert_eq!(err_code(&alice_wa), "ok", "{alice_wa:?}");
                let alice_wa_atlas = alice_wa.get("data").and_then(|d| d.get("atlas")).unwrap();
                assert!(
                    alice_wa_atlas.get("contact_policies").is_none()
                        && alice_wa_atlas.get("contact_links").is_none(),
                    "linked peer alice workspace.atlas must omit contact tables: {alice_wa_atlas:?}"
                );
                let alice_wa_wire = reply::to_wire(&alice_wa);
                assert!(
                    !alice_wa_wire.contains("op-bob-pol")
                        && !alice_wa_wire.contains("op-b-blk-dave")
                        && !alice_wa_wire.contains("dave"),
                    "linked peer alice workspace.atlas leaked hidden contact info: {alice_wa_wire}"
                );

                let alice_list = state.dispatch_method_for_test(
                    &alice,
                    "op-a-contact-list-iso",
                    "mail.contact.list",
                    &JsonValue::obj(vec![]),
                );
                assert_eq!(err_code(&alice_list), "ok", "{alice_list:?}");
                let alice_list_data = alice_list.get("data").unwrap();
                assert_eq!(str_field(alice_list_data, "policy"), "open");
                assert_eq!(u64_field(alice_list_data, "count"), 1);
                assert!(
                    !reply::to_wire(&alice_list).contains("dave"),
                    "alice mail.contact.list must not expose dave -> bob"
                );
            } else {
                // When no contact policies or links exist, operator replies still include
                // empty `[]` arrays for `slots`, `contact_policies`, and `contact_links`.
                let empty = JsonValue::Array(Vec::new());
                let op_q = state.dispatch_method_for_test(
                    &Caller::local("op"),
                    "op-operator-atlas-empty",
                    "atlas.query",
                    &JsonValue::obj(vec![]),
                );
                assert_eq!(err_code(&op_q), "ok", "{op_q:?}");
                let op_data = op_q.get("data").unwrap();
                assert_eq!(op_data.get("slots"), Some(&empty));
                assert_eq!(op_data.get("contact_policies"), Some(&empty));
                assert_eq!(op_data.get("contact_links"), Some(&empty));

                let op_wa = state.dispatch_method_for_test(
                    &Caller::local("op"),
                    "op-operator-ws-atlas-empty",
                    "workspace.atlas",
                    &JsonValue::obj(vec![]),
                );
                assert_eq!(err_code(&op_wa), "ok", "{op_wa:?}");
                let op_wa_atlas = op_wa.get("data").and_then(|d| d.get("atlas")).unwrap();
                assert_eq!(op_wa_atlas.get("slots"), Some(&empty));
                assert_eq!(op_wa_atlas.get("contact_policies"), Some(&empty));
                assert_eq!(op_wa_atlas.get("contact_links"), Some(&empty));
            }

            let op_ids_for = |who: &crate::session::Caller, st: &mut HostedState| -> Vec<String> {
                let q = st.dispatch_method_for_test(
                    who,
                    &format!("op-q-{}", who.principal),
                    "atlas.query",
                    &JsonValue::obj(vec![]),
                );
                let mut ids: Vec<String> = q
                    .get("data")
                    .and_then(|d| d.get("operations"))
                    .and_then(JsonValue::as_array)
                    .unwrap()
                    .iter()
                    .filter_map(|o| {
                        o.get("op_id")
                            .and_then(JsonValue::as_str)
                            .map(str::to_owned)
                    })
                    .collect();
                ids.sort();
                ids
            };
            let alice_ops = op_ids_for(&alice, &mut state);
            let bob_ops = op_ids_for(&bob, &mut state);

            (views, alice_ops, bob_ops)
        };

        let (clean_views, _, _) = run_world("iso-clean", false);
        let (busy_views, alice_ops, bob_ops) = run_world("iso-busy", true);

        for ((name_a, wire_a), (name_b, wire_b)) in clean_views.iter().zip(busy_views.iter()) {
            assert_eq!(name_a, name_b);
            assert_eq!(
                wire_a, wire_b,
                "carol's `{name_a}` changed when alice/bob mutated contacts"
            );
        }

        // Alice sees her own request and Bob's response to her, NOT Bob's policy or Bob's block of Dave.
        assert!(
            alice_ops.contains(&"op-a-req-b".to_owned()),
            "{alice_ops:?}"
        );
        assert!(
            alice_ops.contains(&"op-b-resp-a".to_owned()),
            "{alice_ops:?}"
        );
        assert!(
            !alice_ops.contains(&"op-bob-pol".to_owned()),
            "{alice_ops:?}"
        );
        assert!(
            !alice_ops.contains(&"op-b-blk-dave".to_owned()),
            "{alice_ops:?}"
        );

        // Bob sees his own policy, Alice's request, his response to Alice, and his block of Dave.
        for expected in ["op-bob-pol", "op-a-req-b", "op-b-resp-a", "op-b-blk-dave"] {
            assert!(bob_ops.contains(&expected.to_owned()), "{bob_ops:?}");
        }
    }

    /// Mail #60230 point 3: the same multi-principal contact table (all four policies,
    /// approved/pending/blocked/no-link, and prior live letter from recipient) gives the
    /// exact same `mail.send` and `mail.reply` answers before rebuild, after `atlas.rebuild`,
    /// after a full server restart, and after a post-restart `atlas.rebuild`.
    #[test]
    fn fos_lvb12_contact_table_identical_after_restart_and_atlas_rebuild() {
        let profile = TestProfile::new("rebuild-table");
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());

        // Recipients (for sender `alice`):
        // - `r_open_ok`:      open, no link                     -> send ALLOW, reply ALLOW
        // - `r_open_blk`:     open, blocked without request     -> send BLOCK, reply BLOCK
        // - `r_auto_none`:    auto, no link, no letter from rec -> send BLOCK
        // - `r_auto_sent`:    auto, no link, rec sent to alice  -> send ALLOW, reply ALLOW
        // - `r_auto_blk`:     auto, rec sent then blocked       -> send BLOCK, reply BLOCK
        // - `r_co_pend`:      contacts_only, pending            -> send BLOCK, reply BLOCK
        // - `r_co_app`:       contacts_only, approved           -> send ALLOW, reply ALLOW
        // - `r_block_all`:    block_all, approved               -> send BLOCK, reply BLOCK
        let mut parents: BTreeMap<&'static str, String> = BTreeMap::new();
        for rec in [
            "r_open_ok",
            "r_open_blk",
            "r_auto_sent",
            "r_auto_blk",
            "r_co_pend",
            "r_co_app",
            "r_block_all",
        ] {
            let m = fos
                .call(
                    rec,
                    true,
                    &format!("op-seed-{rec}"),
                    "mail.send",
                    JsonValue::obj(vec![
                        ("recipient", text("alice")),
                        ("idempotency_key", text(&format!("k-seed-{rec}"))),
                        ("subject", text("seed")),
                        ("body", text("from rec")),
                    ]),
                )
                .unwrap();
            assert_eq!(err_code(&m), "ok", "{rec}: {m:?}");
            parents.insert(
                rec,
                str_field(m.get("data").unwrap(), "message_id").to_owned(),
            );
        }

        // Links from `alice`.
        for rec in ["r_co_pend", "r_co_app", "r_block_all"] {
            assert_eq!(
                err_code(
                    &fos.call(
                        "alice",
                        true,
                        &format!("op-req-{rec}"),
                        "mail.contact.request",
                        JsonValue::obj(vec![("to", text(rec))]),
                    )
                    .unwrap()
                ),
                "ok"
            );
        }
        for rec in ["r_co_app", "r_block_all"] {
            assert_eq!(
                err_code(
                    &fos.call(
                        rec,
                        true,
                        &format!("op-acc-{rec}"),
                        "mail.contact.respond",
                        JsonValue::obj(vec![
                            ("from", text("alice")),
                            ("accept", JsonValue::Bool(true)),
                        ]),
                    )
                    .unwrap()
                ),
                "ok"
            );
        }
        for rec in ["r_open_blk", "r_auto_blk"] {
            assert_eq!(
                err_code(
                    &fos.call(
                        rec,
                        true,
                        &format!("op-blk-{rec}"),
                        "mail.contact.respond",
                        JsonValue::obj(vec![
                            ("from", text("alice")),
                            ("accept", JsonValue::Bool(false)),
                        ]),
                    )
                    .unwrap()
                ),
                "ok"
            );
        }
        for (rec, pol) in [
            ("r_open_ok", "open"),
            ("r_open_blk", "open"),
            ("r_auto_none", "auto"),
            ("r_auto_sent", "auto"),
            ("r_auto_blk", "auto"),
            ("r_co_pend", "contacts_only"),
            ("r_co_app", "contacts_only"),
            ("r_block_all", "block_all"),
        ] {
            assert_eq!(
                err_code(
                    &fos.call(
                        rec,
                        true,
                        &format!("op-pol-{rec}"),
                        "mail.contact.policy",
                        JsonValue::obj(vec![("policy", text(pol))]),
                    )
                    .unwrap()
                ),
                "ok"
            );
        }

        let expected_send: [(&str, bool); 8] = [
            ("r_open_ok", true),
            ("r_open_blk", false),
            ("r_auto_none", false),
            ("r_auto_sent", true),
            ("r_auto_blk", false),
            ("r_co_pend", false),
            ("r_co_app", true),
            ("r_block_all", false),
        ];
        let expected_reply: [(&str, bool); 7] = [
            ("r_open_ok", true),
            ("r_open_blk", false),
            ("r_auto_sent", true),
            ("r_auto_blk", false),
            ("r_co_pend", false),
            ("r_co_app", true),
            ("r_block_all", false),
        ];

        let check_phase = |phase: &str,
                           fos: &mut FosUnixClient,
                           send_exp: &[(&str, bool)],
                           reply_exp: &[(&str, bool)]| {
            for &(rec, want_ok) in send_exp {
                let r = fos
                    .call(
                        "alice",
                        true,
                        &format!("op-s-{phase}-{rec}"),
                        "mail.send",
                        JsonValue::obj(vec![
                            ("recipient", text(rec)),
                            ("idempotency_key", text(&format!("k-s-{phase}-{rec}"))),
                            ("subject", text("check")),
                            ("body", text(phase)),
                        ]),
                    )
                    .unwrap();
                let want_code = if want_ok { "ok" } else { "CONTACT_BLOCKED" };
                assert_eq!(
                    err_code(&r),
                    want_code,
                    "phase={phase} send -> {rec}: {r:?}"
                );
            }
            for &(rec, want_ok) in reply_exp {
                let mid = &parents[rec];
                let r = fos
                    .call(
                        "alice",
                        true,
                        &format!("op-r-{phase}-{rec}"),
                        "mail.reply",
                        JsonValue::obj(vec![
                            ("message_id", text(mid)),
                            ("body", text(phase)),
                            ("idempotency_key", text(&format!("k-r-{phase}-{rec}"))),
                        ]),
                    )
                    .unwrap();
                let want_code = if want_ok { "ok" } else { "CONTACT_BLOCKED" };
                assert_eq!(
                    err_code(&r),
                    want_code,
                    "phase={phase} reply -> {rec}: {r:?}"
                );
            }
        };

        // Phase 1: live before rebuild.
        check_phase("live", &mut fos, &expected_send, &expected_reply);

        // Phase 2: tamper in-memory `atlas.contacts` and verify that non-operator `alice`
        // receives her own scoped `cut_digest` with `matched_live_cut: true` (contact tables
        // are outside her scoped view), while an operator over `oper.sock` receives the
        // whole-log `cut_digest`, observes `matched_live_cut: false`, replaces `self.atlas`
        // from Witness, and persists `atlas.view` to disk.
        let person = crate::terminal::Terminal::beside(server.operator_socket());
        let mut oper = FosUnixClient::new(person.door().to_owned());
        // The operator's first call introduces a session, and `alice` sees every session. So the
        // operator asks first, and nothing visible changes between her query and her rebuild.
        let oper_q_pre = oper
            .call(
                "op",
                true,
                "op-oper-atlas-pre",
                "atlas.query",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&oper_q_pre), "ok", "{oper_q_pre:?}");
        let oper_whole_digest = str_field(oper_q_pre.get("data").unwrap(), "cut_digest").to_owned();
        let alice_q_pre = fos
            .call(
                "alice",
                true,
                "op-alice-atlas-pre",
                "atlas.query",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&alice_q_pre), "ok", "{alice_q_pre:?}");
        let alice_scoped_digest =
            str_field(alice_q_pre.get("data").unwrap(), "cut_digest").to_owned();
        assert_ne!(
            alice_scoped_digest, oper_whole_digest,
            "scoped agent cut_digest must differ from operator whole-log cut_digest"
        );

        let seq_before_rb1 = HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
            .unwrap()
            .last()
            .map(|r| r.seq);
        {
            let mut st = server.state().lock().unwrap();
            st.atlas.contacts = ContactStore::default();
            assert_eq!(
                st.atlas.contacts.policy_of("r_co_pend"),
                ContactPolicy::Open
            );
        }
        let rb1_alice = fos
            .call(
                "alice",
                true,
                "op-rb-1-alice",
                "atlas.rebuild",
                JsonValue::obj(vec![("dry_run", JsonValue::Bool(true))]),
            )
            .unwrap();
        assert_eq!(err_code(&rb1_alice), "ok", "{rb1_alice:?}");
        assert_eq!(
            rb1_alice
                .get("data")
                .and_then(|d| d.get("matched_live_cut")),
            Some(&JsonValue::Bool(true)),
            "hidden contact wipe must not flip non-operator matched_live_cut: {rb1_alice:?}"
        );
        assert_eq!(
            str_field(rb1_alice.get("data").unwrap(), "cut_digest"),
            alice_scoped_digest,
            "non-operator atlas.rebuild must return scoped cut_digest: {rb1_alice:?}"
        );
        let rb1 = oper
            .call(
                "op",
                true,
                "op-rb-1",
                "atlas.rebuild",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&rb1), "ok", "{rb1:?}");
        assert_eq!(
            rb1.get("data").and_then(|d| d.get("matched_live_cut")),
            Some(&JsonValue::Bool(false)),
            "wiping live contacts behind the log's back must yield matched_live_cut=false for operator: {rb1:?}"
        );
        assert_eq!(
            str_field(rb1.get("data").unwrap(), "cut_digest"),
            oper_whole_digest,
            "operator atlas.rebuild must return whole-log cut_digest: {rb1:?}"
        );
        assert_eq!(
            server
                .state()
                .lock()
                .unwrap()
                .atlas
                .contacts
                .policy_of("r_co_pend"),
            ContactPolicy::ContactsOnly,
            "atlas.rebuild must restore in-memory contacts from Witness"
        );
        assert_eq!(
            crate::atlas::HostedAtlas::saved_seq(&profile.jail, "atlas.view"),
            seq_before_rb1,
            "atlas.rebuild must persist atlas.view through witness head prior to request.done"
        );

        // Mutating only a single link's `reason` behind the log's back must keep
        // non-operator `matched_live_cut: true` while changing operator `cut_digest`
        // (`reason_digest`), yielding `matched_live_cut: false` for the operator and
        // restoring the original reason.
        {
            let mut st = server.state().lock().unwrap();
            let link = st
                .atlas
                .contacts
                .links
                .get_mut(&("alice".to_owned(), "r_co_pend".to_owned()))
                .expect("pending link must exist");
            link.reason = "tampered-behind-log".to_owned();
        }
        let rb_reason_alice = fos
            .call(
                "alice",
                true,
                "op-rb-reason-alice",
                "atlas.rebuild",
                JsonValue::obj(vec![("dry_run", JsonValue::Bool(true))]),
            )
            .unwrap();
        assert_eq!(err_code(&rb_reason_alice), "ok", "{rb_reason_alice:?}");
        assert_eq!(
            rb_reason_alice
                .get("data")
                .and_then(|d| d.get("matched_live_cut")),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            str_field(rb_reason_alice.get("data").unwrap(), "cut_digest"),
            alice_scoped_digest
        );
        let rb_reason = oper
            .call(
                "op",
                true,
                "op-rb-reason",
                "atlas.rebuild",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&rb_reason), "ok", "{rb_reason:?}");
        assert_eq!(
            rb_reason
                .get("data")
                .and_then(|d| d.get("matched_live_cut")),
            Some(&JsonValue::Bool(false)),
            "mutating a link reason behind the log's back must yield matched_live_cut=false for operator: {rb_reason:?}"
        );
        assert_ne!(
            str_field(rb_reason.get("data").unwrap(), "cut_digest"),
            alice_scoped_digest
        );
        assert_eq!(
            server
                .state()
                .lock()
                .unwrap()
                .atlas
                .contacts
                .link("alice", "r_co_pend")
                .map(|l| l.reason.as_str()),
            Some("")
        );

        // Mutating only a single policy behind the log's back (leaving all links intact)
        // keeps non-operator `matched_live_cut: true` while yielding `matched_live_cut: false`
        // for the operator and restoring the policy.
        {
            let mut st = server.state().lock().unwrap();
            st.atlas
                .contacts
                .policies
                .insert("r_co_pend".to_owned(), ContactPolicy::Open);
        }
        let rb_policy_alice = fos
            .call(
                "alice",
                true,
                "op-rb-policy-alice",
                "atlas.rebuild",
                JsonValue::obj(vec![("dry_run", JsonValue::Bool(true))]),
            )
            .unwrap();
        assert_eq!(err_code(&rb_policy_alice), "ok", "{rb_policy_alice:?}");
        assert_eq!(
            rb_policy_alice
                .get("data")
                .and_then(|d| d.get("matched_live_cut")),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            str_field(rb_policy_alice.get("data").unwrap(), "cut_digest"),
            alice_scoped_digest
        );
        let rb_policy = oper
            .call(
                "op",
                true,
                "op-rb-policy",
                "atlas.rebuild",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&rb_policy), "ok", "{rb_policy:?}");
        assert_eq!(
            rb_policy
                .get("data")
                .and_then(|d| d.get("matched_live_cut")),
            Some(&JsonValue::Bool(false)),
            "mutating only one policy behind the log's back must yield matched_live_cut=false for operator: {rb_policy:?}"
        );
        assert_ne!(
            str_field(rb_policy.get("data").unwrap(), "cut_digest"),
            alice_scoped_digest
        );
        assert_eq!(
            server
                .state()
                .lock()
                .unwrap()
                .atlas
                .contacts
                .policy_of("r_co_pend"),
            ContactPolicy::ContactsOnly
        );

        // Mutating only a single link's `status` behind the log's back (leaving its reason
        // and all policies intact) keeps non-operator `matched_live_cut: true` while
        // yielding `matched_live_cut: false` for the operator and restoring it.
        {
            let mut st = server.state().lock().unwrap();
            let link = st
                .atlas
                .contacts
                .links
                .get_mut(&("alice".to_owned(), "r_co_pend".to_owned()))
                .expect("pending link must exist");
            link.status = ContactStatus::Approved;
        }
        let rb_status_alice = fos
            .call(
                "alice",
                true,
                "op-rb-status-alice",
                "atlas.rebuild",
                JsonValue::obj(vec![("dry_run", JsonValue::Bool(true))]),
            )
            .unwrap();
        assert_eq!(err_code(&rb_status_alice), "ok", "{rb_status_alice:?}");
        assert_eq!(
            rb_status_alice
                .get("data")
                .and_then(|d| d.get("matched_live_cut")),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            str_field(rb_status_alice.get("data").unwrap(), "cut_digest"),
            alice_scoped_digest
        );
        let rb_status = oper
            .call(
                "op",
                true,
                "op-rb-status",
                "atlas.rebuild",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&rb_status), "ok", "{rb_status:?}");
        assert_eq!(
            rb_status
                .get("data")
                .and_then(|d| d.get("matched_live_cut")),
            Some(&JsonValue::Bool(false)),
            "mutating only one link status behind the log's back must yield matched_live_cut=false for operator: {rb_status:?}"
        );
        assert_ne!(
            str_field(rb_status.get("data").unwrap(), "cut_digest"),
            alice_scoped_digest
        );
        assert_eq!(
            server
                .state()
                .lock()
                .unwrap()
                .atlas
                .contacts
                .link("alice", "r_co_pend")
                .map(|l| l.status),
            Some(ContactStatus::Pending)
        );

        // Positive control for non-operator `matched_live_cut: false`: mutating a visible
        // session row behind the log's back must flip `alice`'s `matched_live_cut` to
        // `false`, return `alice`'s scoped `cut_digest`, and restore the session alias.
        let orig_alice_alias = {
            let mut st = server.state().lock().unwrap();
            let sess = st
                .atlas
                .sessions
                .values_mut()
                .find(|s| s.principal == "alice")
                .expect("alice session must exist");
            let prev = sess.alias.clone();
            sess.alias = "drifted-visible-alias".to_owned();
            prev
        };
        let rb_visible = fos
            .call(
                "alice",
                true,
                "op-rb-visible-drift",
                "atlas.rebuild",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&rb_visible), "ok", "{rb_visible:?}");
        assert_eq!(
            rb_visible
                .get("data")
                .and_then(|d| d.get("matched_live_cut")),
            Some(&JsonValue::Bool(false)),
            "mutating a visible session row must yield matched_live_cut=false for alice: {rb_visible:?}"
        );
        assert_eq!(
            str_field(rb_visible.get("data").unwrap(), "cut_digest"),
            alice_scoped_digest,
            "visible-drift rebuild for alice must still return scoped cut_digest: {rb_visible:?}"
        );
        assert_eq!(
            server
                .state()
                .lock()
                .unwrap()
                .atlas
                .sessions
                .values()
                .find(|s| s.principal == "alice")
                .map(|s| s.alias.as_str()),
            Some(orig_alice_alias.as_str())
        );

        // Untampered agent `atlas.query` omits both contact fields (never null).
        let alice_q = fos
            .call(
                "alice",
                true,
                "op-alice-atlas",
                "atlas.query",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&alice_q), "ok", "{alice_q:?}");
        let alice_data = alice_q.get("data").unwrap();
        assert!(
            alice_data.get("contact_policies").is_none()
                && alice_data.get("contact_links").is_none(),
            "agent atlas.query must omit contact fields: {alice_data:?}"
        );
        drop(oper);
        drop(person);
        check_phase("after-rebuild", &mut fos, &expected_send, &expected_reply);
        assert!(server.shutdown().unwrap());

        // Phase 3: after full server restart.
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        check_phase("after-restart", &mut fos, &expected_send, &expected_reply);

        // Phase 4: after post-restart `atlas.rebuild` (no tampering -> matched_live_cut=true,
        // returning `alice`'s scoped `cut_digest`, not the operator whole-log `cut_digest`).
        let person_p4 = crate::terminal::Terminal::beside(server.operator_socket());
        let mut oper_p4 = FosUnixClient::new(person_p4.door().to_owned());
        let oper_q_p4 = oper_p4
            .call(
                "op",
                true,
                "op-oper-atlas-p4",
                "atlas.query",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&oper_q_p4), "ok", "{oper_q_p4:?}");
        let oper_p4_digest = str_field(oper_q_p4.get("data").unwrap(), "cut_digest").to_owned();
        let alice_q_p4 = fos
            .call(
                "alice",
                true,
                "op-alice-atlas-p4",
                "atlas.query",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&alice_q_p4), "ok", "{alice_q_p4:?}");
        let alice_p4_digest = str_field(alice_q_p4.get("data").unwrap(), "cut_digest").to_owned();
        assert_ne!(alice_p4_digest, oper_p4_digest);
        drop(oper_p4);
        drop(person_p4);

        let rb2 = fos
            .call(
                "alice",
                true,
                "op-rb-2",
                "atlas.rebuild",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&rb2), "ok", "{rb2:?}");
        assert_eq!(
            rb2.get("data").and_then(|d| d.get("matched_live_cut")),
            Some(&JsonValue::Bool(true)),
            "untampered post-restart rebuild must report matched_live_cut=true: {rb2:?}"
        );
        assert_eq!(
            str_field(rb2.get("data").unwrap(), "cut_digest"),
            alice_p4_digest,
            "post-restart agent rebuild must return scoped cut_digest: {rb2:?}"
        );
        check_phase(
            "after-restart-rebuild",
            &mut fos,
            &expected_send,
            &expected_reply,
        );

        // Uniform `mail.reply` refusal bytes across explicit block under `open`, explicit
        // block under `auto`, `contacts_only`, and `block_all`.
        let reply_blocked_targets = ["r_open_blk", "r_auto_blk", "r_co_pend", "r_block_all"];
        let mut reply_wires = Vec::new();
        for rec in reply_blocked_targets {
            let r = fos
                .call_with_id(
                    "req-rpl-uniform",
                    "alice",
                    true,
                    "op-rpl-uniform",
                    "mail.reply",
                    JsonValue::obj(vec![
                        ("message_id", text(&parents[rec])),
                        ("body", text("same")),
                        ("idempotency_key", text("k-rpl-uniform")),
                    ]),
                )
                .unwrap();
            assert_eq!(err_code(&r), "CONTACT_BLOCKED", "{rec}: {r:?}");
            reply_wires.push(reply::to_wire(&r));
        }
        for (i, w) in reply_wires.iter().enumerate().skip(1) {
            assert_eq!(
                w, &reply_wires[0],
                "mail.reply refusal bytes differed for `{}` vs `{}`",
                reply_blocked_targets[i], reply_blocked_targets[0]
            );
        }

        // Phase 5: policy-only change (`r_open_ok`: open -> block_all) survives full server
        // restart and matches Witness on post-restart `atlas.rebuild`.
        assert_eq!(
            err_code(
                &fos.call(
                    "r_open_ok",
                    true,
                    "op-pol-change-r-open-ok",
                    "mail.contact.policy",
                    JsonValue::obj(vec![("policy", text("block_all"))]),
                )
                .unwrap()
            ),
            "ok"
        );
        assert!(server.shutdown().unwrap());
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let expected_send_after_pol: [(&str, bool); 8] = [
            ("r_open_ok", false),
            ("r_open_blk", false),
            ("r_auto_none", false),
            ("r_auto_sent", true),
            ("r_auto_blk", false),
            ("r_co_pend", false),
            ("r_co_app", true),
            ("r_block_all", false),
        ];
        let expected_reply_after_pol: [(&str, bool); 7] = [
            ("r_open_ok", false),
            ("r_open_blk", false),
            ("r_auto_sent", true),
            ("r_auto_blk", false),
            ("r_co_pend", false),
            ("r_co_app", true),
            ("r_block_all", false),
        ];
        check_phase(
            "after-policy-restart",
            &mut fos,
            &expected_send_after_pol,
            &expected_reply_after_pol,
        );
        let rb_pol_restart = fos
            .call(
                "alice",
                true,
                "op-rb-pol-restart",
                "atlas.rebuild",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&rb_pol_restart), "ok", "{rb_pol_restart:?}");
        assert_eq!(
            rb_pol_restart
                .get("data")
                .and_then(|d| d.get("matched_live_cut")),
            Some(&JsonValue::Bool(true)),
            "post-restart rebuild after policy-only change must match live cut: {rb_pol_restart:?}"
        );

        // Phase 6: link status-only change (`r_co_app` blocks `alice`, policy untouched)
        // survives full server restart and matches Witness on post-restart `atlas.rebuild`.
        assert_eq!(
            err_code(
                &fos.call(
                    "r_co_app",
                    true,
                    "op-status-change-r-co-app",
                    "mail.contact.respond",
                    JsonValue::obj(vec![
                        ("from", text("alice")),
                        ("accept", JsonValue::Bool(false)),
                    ]),
                )
                .unwrap()
            ),
            "ok"
        );
        assert!(server.shutdown().unwrap());
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let expected_send_after_status: [(&str, bool); 8] = [
            ("r_open_ok", false),
            ("r_open_blk", false),
            ("r_auto_none", false),
            ("r_auto_sent", true),
            ("r_auto_blk", false),
            ("r_co_pend", false),
            ("r_co_app", false),
            ("r_block_all", false),
        ];
        let expected_reply_after_status: [(&str, bool); 7] = [
            ("r_open_ok", false),
            ("r_open_blk", false),
            ("r_auto_sent", true),
            ("r_auto_blk", false),
            ("r_co_pend", false),
            ("r_co_app", false),
            ("r_block_all", false),
        ];
        check_phase(
            "after-status-restart",
            &mut fos,
            &expected_send_after_status,
            &expected_reply_after_status,
        );
        let rb_status_restart = fos
            .call(
                "alice",
                true,
                "op-rb-status-restart",
                "atlas.rebuild",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&rb_status_restart), "ok", "{rb_status_restart:?}");
        assert_eq!(
            rb_status_restart
                .get("data")
                .and_then(|d| d.get("matched_live_cut")),
            Some(&JsonValue::Bool(true)),
            "post-restart rebuild after status-only change must match live cut: {rb_status_restart:?}"
        );
        assert!(server.shutdown().unwrap());
    }

    /// `fos-lvb12`: a keyed repetition under a new `op_id`
    /// returns `replayed: true` and must never emit `request.done`, even when
    /// something else changes a log in the same call (`self.log_ends() != ends`),
    /// so the plane reopens cleanly afterward.
    #[test]
    fn fos_lvb12_keyed_replay_with_concurrent_log_write_skips_request_done_and_reopens() {
        let _guard = PlanOpIdsGuard::new();
        let profile = TestProfile::new("lvb12-replay-keep-receipt");
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        for who in ["alice", "bob"] {
            fos.introduce(who).unwrap();
        }

        // Initial keyed contact mutations (`policy`, `request`, `respond`) + `mail.send`.
        let pol_args = JsonValue::obj(vec![
            ("policy", text("contacts_only")),
            ("idempotency_key", text("k-1b-pol")),
        ]);
        assert_eq!(
            err_code(
                &fos.call(
                    "bob",
                    true,
                    "op-1b-pol",
                    "mail.contact.policy",
                    pol_args.clone()
                )
                .unwrap()
            ),
            "ok"
        );
        let req_args = JsonValue::obj(vec![
            ("to", text("bob")),
            ("reason", text("pair")),
            ("idempotency_key", text("k-1b-req")),
        ]);
        assert_eq!(
            err_code(
                &fos.call(
                    "alice",
                    true,
                    "op-1b-req",
                    "mail.contact.request",
                    req_args.clone()
                )
                .unwrap()
            ),
            "ok"
        );
        let resp_args = JsonValue::obj(vec![
            ("from", text("alice")),
            ("accept", JsonValue::Bool(true)),
            ("idempotency_key", text("k-1b-resp")),
        ]);
        assert_eq!(
            err_code(
                &fos.call(
                    "bob",
                    true,
                    "op-1b-resp",
                    "mail.contact.respond",
                    resp_args.clone()
                )
                .unwrap()
            ),
            "ok"
        );
        let send_args = JsonValue::obj(vec![
            ("recipient", text("bob")),
            ("idempotency_key", text("k-1b-send")),
            ("subject", text("hi")),
            ("body", text("body")),
        ]);
        // Drop the initial `mail.send` between `OpCommit` and `MailAck` so the keyed
        // replay genuinely appends the single missing `MailAck` (`self.log_ends() != ends`
        // with zero fault hooks during replay) while `keep_receipt` still skips `request.done`.
        server
            .state()
            .lock()
            .unwrap()
            .faults_mut()
            .drop_next_mail_ack = true;
        assert!(matches!(
            fos.call("alice", true, "op-1b-send", "mail.send", send_args.clone()),
            Err(PlaneError::TransportInterrupted(_))
        ));

        // Repeat each contact mutation under a fresh `op_id` while `bump_log_on_op`
        // appends an unrelated log record inside `serve` (`self.log_ends() != ends`).
        for (who, method, replay_op, args) in [
            ("bob", "mail.contact.policy", "op-1b-pol-rep", pol_args),
            ("alice", "mail.contact.request", "op-1b-req-rep", req_args),
            ("bob", "mail.contact.respond", "op-1b-resp-rep", resp_args),
        ] {
            server.state().lock().unwrap().faults_mut().bump_log_on_op = Some(replay_op.to_owned());
            let rep = fos.call(who, true, replay_op, method, args).unwrap();
            assert_eq!(err_code(&rep), "ok", "{method}: {rep:?}");
            assert_eq!(
                rep.get("data").and_then(|d| d.get("replayed")),
                Some(&JsonValue::Bool(true)),
                "{method}: {rep:?}"
            );
            let warnings = rep
                .get("warnings")
                .and_then(JsonValue::as_array)
                .expect("warnings array");
            assert!(
                warnings.is_empty(),
                "{method} replay must not fail keep_receipt or warn: {rep:?}"
            );
        }

        // Native live case with zero fault hooks during replay: `mail.send` keyed replay
        // under a fresh `op_id` writes the missing `MailAck` under original `"op-1b-send"`
        // (`self.log_ends() != ends`) and returns `replayed: true`.
        let send_rep = fos
            .call("alice", true, "op-1b-send-rep", "mail.send", send_args)
            .unwrap();
        assert_eq!(err_code(&send_rep), "ok", "{send_rep:?}");
        assert_eq!(
            send_rep.get("data").and_then(|d| d.get("replayed")),
            Some(&JsonValue::Bool(true))
        );
        assert!(
            send_rep
                .get("warnings")
                .and_then(JsonValue::as_array)
                .is_some_and(<[_]>::is_empty),
            "{send_rep:?}"
        );

        // Positive control for `keep_receipt`: a non-replayed method without its own
        // `OpCommit` receipt (`atlas.rebuild`) MUST still record `request.done`.
        let rb = fos
            .call(
                "alice",
                true,
                "op-1b-rebuild",
                "atlas.rebuild",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&rb), "ok", "{rb:?}");
        assert!(server.shutdown().unwrap());

        // No `request.done` was written for any of the replay op_ids, the missing `MailAck`
        // carries the ORIGINAL `op-1b-send` id, and `op-1b-rebuild` DID record `request.done`.
        let records = HostedWitness::verify_and_read_all(&profile.jail, "witness.log").unwrap();
        for replay_op in [
            "op-1b-pol-rep",
            "op-1b-req-rep",
            "op-1b-resp-rep",
            "op-1b-send-rep",
        ] {
            assert!(
                !records.iter().any(|r| {
                    r.op_id == replay_op
                        && r.kind == WitnessKind::SessionEvent
                        && r.payload.get("event").and_then(JsonValue::as_str)
                            == Some("request.done")
                }),
                "replayed op `{replay_op}` must not write request.done"
            );
        }
        assert!(
            records
                .iter()
                .any(|r| r.op_id == "op-1b-send" && r.kind == WitnessKind::MailAck),
            "missing MailAck must be recorded under original op_id `op-1b-send`"
        );
        assert!(
            !records.iter().any(|r| r.op_id == "op-1b-send-rep"),
            "no Witness record may carry the replay op_id `op-1b-send-rep`"
        );
        assert!(
            records.iter().any(|r| {
                r.op_id == "op-1b-rebuild"
                    && r.kind == WitnessKind::SessionEvent
                    && r.payload.get("event").and_then(JsonValue::as_str) == Some("request.done")
                    && r.payload.get("method").and_then(JsonValue::as_str) == Some("atlas.rebuild")
            }),
            "non-replayed atlas.rebuild must still write request.done via keep_receipt"
        );
        let rebuilt = crate::atlas::HostedAtlas::rebuild_from_records(&records).unwrap();
        assert_eq!(
            rebuilt.contacts.policy_of("bob"),
            ContactPolicy::ContactsOnly
        );
        assert_eq!(
            rebuilt.contacts.link_status("alice", "bob"),
            Some(ContactStatus::Approved)
        );

        let reopened = profile.serve();
        let mut fos2 = FosUnixClient::new(reopened.nerve_socket().to_path_buf());
        let bob_list = fos2
            .call(
                "bob",
                true,
                "op-1b-list",
                "mail.contact.list",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(err_code(&bob_list), "ok", "{bob_list:?}");
        assert_eq!(
            str_field(bob_list.get("data").unwrap(), "policy"),
            "contacts_only"
        );
        assert!(reopened.shutdown().unwrap());
    }

    /// `fos-lvb12`: `ContactStore::check` and `take` swallow no doubled record:
    /// 1. Calling `ContactStore::apply` twice on the same transition record fails as
    ///    `ChainTampered` instead of silently returning `Ok(())`.
    /// 2. If `HostedAtlas::apply` fails AFTER `contacts.check` (e.g. colliding `op_id`
    ///    with a different method on `OpCommit`), neither `HostedAtlas` nor
    ///    `HostedAtlas.contacts` is mutated, and a clean record at the same `seq` succeeds.
    #[test]
    fn fos_lvb12_contact_store_check_take_no_swallow_and_atomic_atlas_apply() {
        let make_rec = |seq: u64,
                        prev_hash: &str,
                        op_id: &str,
                        principal: &str,
                        kind: WitnessKind,
                        payload: JsonValue| {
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
        };

        let pol_payload = JsonValue::obj(vec![
            ("method", text("mail.contact.policy")),
            ("principal", text("bob")),
            ("policy", text("contacts_only")),
            (
                "receipt",
                JsonValue::obj(vec![
                    ("principal", text("bob")),
                    ("policy", text("contacts_only")),
                    ("previous_policy", text("open")),
                    ("changed", JsonValue::Bool(true)),
                ]),
            ),
        ]);
        let rec1 = make_rec(
            1,
            crate::witness::GENESIS_HASH,
            "op-pol-1",
            "bob",
            WitnessKind::OpCommit,
            pol_payload.clone(),
        );

        let mut store = ContactStore::default();
        store.apply(&rec1).unwrap();
        assert_eq!(store.policy_of("bob"), ContactPolicy::ContactsOnly);
        // Second call on the exact same record must NOT be swallowed by `seq <= applied_seq`.
        assert!(
            matches!(store.apply(&rec1), Err(PlaneError::ChainTampered(_))),
            "duplicate ContactStore::apply must fail closed instead of swallowing"
        );

        // Seed an atlas with an existing OpIntent (`op-clash`, method `lease.acquire`).
        let mut atlas = crate::atlas::HostedAtlas::empty();
        let intent = make_rec(
            1,
            crate::witness::GENESIS_HASH,
            "op-clash",
            "bob",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![("method", text("lease.acquire"))]),
        );
        atlas.apply(&intent).unwrap();
        let snapshot = atlas.clone();

        // A valid `mail.contact.policy` payload under colliding `op-clash` passes
        // `contacts.check`, then fails `HostedAtlas::apply`'s principal/method match.
        let colliding_commit = make_rec(
            2,
            &intent.record_hash,
            "op-clash",
            "bob",
            WitnessKind::OpCommit,
            pol_payload.clone(),
        );
        assert!(
            matches!(
                atlas.apply(&colliding_commit),
                Err(PlaneError::ChainTampered(_))
            ),
            "colliding op_id must fail HostedAtlas::apply"
        );
        assert_eq!(
            atlas, snapshot,
            "failed HostedAtlas::apply must leave both atlas and atlas.contacts unchanged"
        );

        // A forged `OpCommit` `mail.send` (no prior delivery) passes `contacts.check`, then
        // fails `check_mail_receipt`: neither `atlas` nor `atlas.contacts` may mutate.
        let forged_mail_commit = make_rec(
            2,
            &intent.record_hash,
            "op-mail-forged",
            "alice",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", text("mail.send")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("message_id", text("msg_forged")),
                        ("sender", text("alice")),
                        ("recipient", text("bob")),
                        ("idempotency_key", text("k-forged")),
                        ("body_digest", text(&blake3_hex(b"forged"))),
                        ("delivered_count", JsonValue::Int(1)),
                        ("replayed", JsonValue::Bool(false)),
                    ]),
                ),
            ]),
        );
        assert!(
            matches!(
                atlas.apply(&forged_mail_commit),
                Err(PlaneError::ChainTampered(_))
            ),
            "forged mail.send OpCommit without delivery must fail check_mail_receipt"
        );
        assert_eq!(
            atlas, snapshot,
            "failed check_mail_receipt must leave atlas and atlas.contacts unchanged"
        );

        // A `mail.contact.policy` `OpCommit` with a fresh `op_id` but colliding `of_request`
        // passes `contacts.check` and principal/method checks, then fails `check_begin_request`.
        let colliding_of_request = make_rec(
            2,
            &intent.record_hash,
            "op-pol-of-req",
            "bob",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", text("mail.contact.policy")),
                ("principal", text("bob")),
                ("policy", text("contacts_only")),
                (
                    "of_request",
                    JsonValue::obj(vec![
                        ("op_id", text("op-clash")),
                        ("principal", text("bob")),
                        ("method", text("mail.contact.policy")),
                        ("digest", text(&blake3_hex(b"req"))),
                    ]),
                ),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("principal", text("bob")),
                        ("policy", text("contacts_only")),
                        ("previous_policy", text("open")),
                        ("changed", JsonValue::Bool(true)),
                    ]),
                ),
            ]),
        );
        assert!(
            matches!(
                atlas.apply(&colliding_of_request),
                Err(PlaneError::ChainTampered(_))
            ),
            "colliding of_request must fail check_begin_request"
        );
        assert_eq!(
            atlas, snapshot,
            "failed check_begin_request must leave atlas and atlas.contacts unchanged"
        );

        // Applying a clean `mail.contact.policy` at the same `seq = 2` now succeeds.
        let clean_commit = make_rec(
            2,
            &intent.record_hash,
            "op-pol-clean",
            "bob",
            WitnessKind::OpCommit,
            pol_payload,
        );
        atlas.apply(&clean_commit).unwrap();
        assert_eq!(atlas.contacts.policy_of("bob"), ContactPolicy::ContactsOnly);
    }

    /// `fos-lvb12`: repeating an already-acked `mail.send` or `mail.reply` under
    /// a fresh `op_id` writes zero Witness records; when the sender's `MailAck` is missing
    /// (crash between `OpCommit` and `MailAck`), the first repetition writes `MailAck`
    /// exactly once under the ORIGINAL request's `op_id`, and subsequent repetitions write
    /// nothing.
    #[test]
    fn fos_lvb12_mail_send_and_reply_repetition_writes_nothing_or_original_op_ack_once() {
        let profile = TestProfile::new("lvb12-a1-mail-rep");
        let server = profile.serve();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        for who in ["alice", "bob"] {
            fos.introduce(who).unwrap();
        }

        // Bob sends Alice a parent message so Alice can exercise `mail.reply` as well.
        let parent = fos
            .call(
                "bob",
                true,
                "op-a1-parent",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", text("alice")),
                    ("idempotency_key", text("k-a1-parent")),
                    ("subject", text("parent")),
                    ("body", text("hello alice")),
                ]),
            )
            .unwrap();
        assert_eq!(err_code(&parent), "ok", "{parent:?}");
        let parent_id = str_field(parent.get("data").unwrap(), "message_id").to_owned();

        let cases: [(&str, &str, JsonValue, &str, JsonValue); 2] = [
            (
                "mail.send",
                "op-a1-send-acked",
                JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-a1-send-acked")),
                    ("subject", text("s1")),
                    ("body", text("b1")),
                ]),
                "op-a1-send-unacked",
                JsonValue::obj(vec![
                    ("recipient", text("bob")),
                    ("idempotency_key", text("k-a1-send-unacked")),
                    ("subject", text("s2")),
                    ("body", text("b2")),
                ]),
            ),
            (
                "mail.reply",
                "op-a1-reply-acked",
                JsonValue::obj(vec![
                    ("message_id", text(&parent_id)),
                    ("idempotency_key", text("k-a1-reply-acked")),
                    ("body", text("r1")),
                ]),
                "op-a1-reply-unacked",
                JsonValue::obj(vec![
                    ("message_id", text(&parent_id)),
                    ("idempotency_key", text("k-a1-reply-unacked")),
                    ("body", text("r2")),
                ]),
            ),
        ];

        for (method, acked_op, acked_args, unacked_op, unacked_args) in cases {
            // 1. Acknowledgement already present: repetitions under fresh op_ids write 0 records.
            let initial = fos
                .call("alice", true, acked_op, method, acked_args.clone())
                .unwrap();
            assert_eq!(err_code(&initial), "ok", "{method} initial: {initial:?}");
            let acked_msg_id = str_field(initial.get("data").unwrap(), "message_id").to_owned();
            let before_acked = HostedWitness::verify_and_read_all(&profile.jail, "witness.log")
                .unwrap()
                .len();

            for idx in 1..=2usize {
                let rep_op = format!("{acked_op}-rep-{idx}");
                let rep = fos
                    .call("alice", true, &rep_op, method, acked_args.clone())
                    .unwrap();
                assert_eq!(err_code(&rep), "ok", "{method} acked rep {idx}: {rep:?}");
                let data = rep.get("data").unwrap();
                assert_eq!(str_field(data, "message_id"), acked_msg_id);
                assert_eq!(data.get("replayed"), Some(&JsonValue::Bool(true)));
                assert_eq!(data.get("acked"), Some(&JsonValue::Bool(true)));
                let after =
                    HostedWitness::verify_and_read_all(&profile.jail, "witness.log").unwrap();
                assert_eq!(
                    after.len(),
                    before_acked,
                    "{method} repetition #{idx} of already-acked letter must write 0 records"
                );
                assert!(
                    !after.iter().any(|r| r.op_id == rep_op),
                    "{method} replay op_id `{rep_op}` must not appear in witness.log"
                );
            }

            // 2. Acknowledgement missing (crash between OpCommit and MailAck): first
            //    repetition writes 1 `MailAck` under ORIGINAL `unacked_op`, second writes 0.
            server
                .state()
                .lock()
                .unwrap()
                .faults_mut()
                .interrupt_after_commit_op = Some(unacked_op.to_owned());
            let dropped = fos.call("alice", true, unacked_op, method, unacked_args.clone());
            assert!(
                matches!(dropped, Err(PlaneError::TransportInterrupted(_))),
                "{method} must drop between OpCommit and MailAck: {dropped:?}"
            );

            let records_missing =
                HostedWitness::verify_and_read_all(&profile.jail, "witness.log").unwrap();
            let before_missing = records_missing.len();
            let atlas_missing =
                crate::atlas::HostedAtlas::rebuild_from_records(&records_missing).unwrap();
            let unacked_msg = atlas_missing
                .mail
                .values()
                .find(|m| !m.acked)
                .expect("unacked letter must exist after post-commit crash");
            let unacked_msg_id = unacked_msg.message_id.clone();

            let rep1_op = format!("{unacked_op}-rep-1");
            let rep1 = fos
                .call("alice", true, &rep1_op, method, unacked_args.clone())
                .unwrap();
            assert_eq!(err_code(&rep1), "ok", "{method} missing-ack rep1: {rep1:?}");
            let d1 = rep1.get("data").unwrap();
            assert_eq!(str_field(d1, "message_id"), unacked_msg_id);
            assert_eq!(d1.get("replayed"), Some(&JsonValue::Bool(true)));
            assert_eq!(d1.get("acked"), Some(&JsonValue::Bool(true)));

            let records_after_rep1 =
                HostedWitness::verify_and_read_all(&profile.jail, "witness.log").unwrap();
            assert_eq!(
                records_after_rep1.len(),
                before_missing + 1,
                "{method} first repetition with missing ack must write exactly 1 record"
            );
            let added = records_after_rep1.last().unwrap();
            assert_eq!(added.kind, WitnessKind::MailAck);
            assert_eq!(
                added.op_id, unacked_op,
                "{method} missing MailAck must carry ORIGINAL op_id `{unacked_op}`, not `{rep1_op}`"
            );
            assert_eq!(
                added.payload.get("message_id").and_then(JsonValue::as_str),
                Some(unacked_msg_id.as_str())
            );
            assert!(
                !records_after_rep1.iter().any(|r| r.op_id == rep1_op),
                "{method} replay op_id `{rep1_op}` must not appear in witness.log"
            );
            let atlas_after_rep1 =
                crate::atlas::HostedAtlas::rebuild_from_records(&records_after_rep1).unwrap();
            assert!(
                atlas_after_rep1.mail[&unacked_msg_id].acked,
                "{method} letter must be acked after first repetition"
            );

            // Second repetition now sees `acked == true` and writes 0 records.
            let rep2_op = format!("{unacked_op}-rep-2");
            let rep2 = fos
                .call("alice", true, &rep2_op, method, unacked_args)
                .unwrap();
            assert_eq!(err_code(&rep2), "ok", "{method} missing-ack rep2: {rep2:?}");
            let records_after_rep2 =
                HostedWitness::verify_and_read_all(&profile.jail, "witness.log").unwrap();
            assert_eq!(
                records_after_rep2.len(),
                before_missing + 1,
                "{method} second repetition after ack completion must write 0 records"
            );
            assert!(
                !records_after_rep2.iter().any(|r| r.op_id == rep2_op),
                "{method} replay op_id `{rep2_op}` must not appear in witness.log"
            );
        }
        assert!(server.shutdown().unwrap());
    }
}
