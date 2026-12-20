//! `AGT.05 G1` (`fos-clac1`: `fos-bcuw`, `fos-3mhu`, `fos-rnc7`, `fos-r3oy`):
//! Session service (`sessiond`): scoped per-session principals and independent
//! execution zones, per-session causal journals invariant under timestamp
//! interleaving, clearance-enforced prompt redaction in `replay` / `explain`,
//! and §23.6 local handoff fencing (`§23.6`, `§22.10`, `FOS-INV-02`,
//! `FOS-INV-14`, `FOS-INV-25`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    Starting,
    Active,
    Suspended,
    Closing,
    Closed,
    Quarantined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalEventKind {
    Start,
    PromptRef,
    ToolCall,
    EffectDenied,
    Checkpoint,
    Handoff,
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    OutOfMemory,
    InvalidConfig,
    SessionNotFound,
    SessionClosed,
    HandleIsolationDenied,
    AlreadyHandedOff,
    BudgetOvercommitted,
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub session_id: u64,
    pub principal_id: u64,
    pub delegating_principal: u64,
    pub alias_hash: u64,
    pub exec_zone_id: u64,
    pub declared_model_hash: u64,
    pub broker_requested_model_hash: u64,
    pub parent_session_id: Option<u64>,
    pub handed_over_from: Option<u64>,
    pub handed_over_to: Option<u64>,
    pub total_budget_units: u64,
    pub unresolved_reserved_units: u64,
    pub state: SessionState,
    pub last_seq: u64,
    pub last_causal_hash: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ZoneHandle {
    handle_id: u64,
    owner_session_id: u64,
    owner_exec_zone_id: u64,
}

struct PromptBlob {
    prompt_id: u64,
    label_level: u8,
    content_digest: u64,
    bytes: FallibleVec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalEntry {
    pub session_id: u64,
    pub session_seq: u64,
    pub prev_session_seq: u64,
    pub prev_causal_hash: u64,
    pub entry_hash: u64,
    pub timestamp_tick: u64,
    pub kind: JournalEventKind,
    pub reason_code: u32,
    pub prompt_id: Option<u64>,
    pub self_reported: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayedEventView {
    pub session_seq: u64,
    pub kind: JournalEventKind,
    pub reason_code: u32,
    pub prompt_withheld: bool,
    pub prompt_bytes_exposed: usize,
    pub prompt_digest: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExplainSummary {
    pub session_id: u64,
    pub state: SessionState,
    pub last_denial_reason: Option<u32>,
    pub withheld_prompt_count: usize,
    pub total_events: usize,
}

fn mix_u64(mut acc: u64, v: u64) -> u64 {
    acc ^= v.wrapping_add(0x9E37_79B9_7F4A_7C15);
    acc = acc.rotate_left(27).wrapping_mul(0x94D0_49BB_1331_11EB);
    acc ^ (acc >> 31)
}

fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h = 0x5E55_1010_CAFE_BABEu64;
    for &b in bytes {
        h = mix_u64(h, u64::from(b));
    }
    h
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_hash(
    prev_hash: u64,
    session_id: u64,
    session_seq: u64,
    timestamp_tick: u64,
    kind: JournalEventKind,
    reason_code: u32,
    prompt_id: Option<u64>,
    self_reported: bool,
) -> u64 {
    let mut h = mix_u64(prev_hash, session_id);
    h = mix_u64(h, session_seq);
    h = mix_u64(h, timestamp_tick);
    h = mix_u64(h, kind as u64);
    h = mix_u64(h, u64::from(reason_code));
    h = mix_u64(h, u64::from(prompt_id.is_some()));
    h = mix_u64(h, prompt_id.unwrap_or(0));
    mix_u64(h, u64::from(self_reported))
}

/// `AGT.05 G1` Hosted Session Runtime (`sessiond`).
pub struct SessionRuntime {
    next_session_id: u64,
    next_principal_id: u64,
    next_zone_id: u64,
    next_handle_id: u64,
    next_prompt_id: u64,
    sessions: FallibleVec<SessionRecord>,
    handles: FallibleVec<ZoneHandle>,
    prompts: FallibleVec<PromptBlob>,
    journal: FallibleVec<JournalEntry>,
}

impl SessionRuntime {
    pub const fn new() -> Self {
        Self {
            next_session_id: 1,
            next_principal_id: 100,
            next_zone_id: 1000,
            next_handle_id: 1,
            next_prompt_id: 1,
            sessions: FallibleVec::new(),
            handles: FallibleVec::new(),
            prompts: FallibleVec::new(),
            journal: FallibleVec::new(),
        }
    }

    pub fn session(&self, session_id: u64) -> Option<SessionRecord> {
        self.sessions
            .as_slice()
            .iter()
            .find(|s| s.session_id == session_id)
            .copied()
    }

    /// `fos-bcuw`: Register a new session; even when `alias_hash` matches an existing session,
    /// ALWAYS mints a brand-new unique `principal_id` AND an isolated `exec_zone_id`!
    #[allow(clippy::too_many_arguments)]
    pub fn register_session(
        &mut self,
        delegating_principal: u64,
        alias_hash: u64,
        declared_model_hash: u64,
        broker_requested_model_hash: u64,
        total_budget_units: u64,
        budget: &mut AllocBudget,
    ) -> Result<SessionRecord, SessionError> {
        if delegating_principal == 0 {
            return Err(SessionError::InvalidConfig);
        }
        let session_id = self.next_session_id;
        let principal_id = self.next_principal_id;
        let exec_zone_id = self.next_zone_id;
        let genesis_hash = mix_u64(session_id, principal_id);
        let rec = SessionRecord {
            session_id,
            principal_id,
            delegating_principal,
            alias_hash,
            exec_zone_id,
            declared_model_hash,
            broker_requested_model_hash,
            parent_session_id: None,
            handed_over_from: None,
            handed_over_to: None,
            total_budget_units,
            unresolved_reserved_units: 0,
            state: SessionState::Active,
            last_seq: 0,
            last_causal_hash: genesis_hash,
        };
        self.sessions
            .try_push(rec, budget)
            .map_err(|_| SessionError::OutOfMemory)?;
        self.next_session_id += 1;
        self.next_principal_id += 1;
        self.next_zone_id += 1;
        Ok(rec)
    }

    /// Mint a handle inside `session_id`'s isolated execution zone (`fos-bcuw`).
    pub fn mint_zone_handle(
        &mut self,
        session_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, SessionError> {
        let sess = self.session(session_id).ok_or(SessionError::SessionNotFound)?;
        if sess.state != SessionState::Active {
            return Err(SessionError::SessionClosed);
        }
        let hid = self.next_handle_id;
        self.handles
            .try_push(
                ZoneHandle {
                    handle_id: hid,
                    owner_session_id: sess.session_id,
                    owner_exec_zone_id: sess.exec_zone_id,
                },
                budget,
            )
            .map_err(|_| SessionError::OutOfMemory)?;
        self.next_handle_id += 1;
        Ok(hid)
    }

    /// `fos-bcuw`: Verify handle isolation across sessions & execution zones — reusing an alias
    /// NEVER allows session B's zone to access or inherit session A's handle!
    pub fn access_zone_handle(
        &self,
        caller_session_id: u64,
        handle_id: u64,
    ) -> Result<(), SessionError> {
        let sess = self
            .session(caller_session_id)
            .ok_or(SessionError::SessionNotFound)?;
        if sess.state != SessionState::Active {
            return Err(SessionError::SessionClosed);
        }
        let Some(h) = self
            .handles
            .as_slice()
            .iter()
            .find(|h| h.handle_id == handle_id)
        else {
            return Err(SessionError::HandleIsolationDenied);
        };
        if h.owner_session_id != sess.session_id || h.owner_exec_zone_id != sess.exec_zone_id {
            return Err(SessionError::HandleIsolationDenied);
        }
        Ok(())
    }

    /// Store a labelled Depot prompt blob separate from journal metadata (`fos-rnc7`).
    pub fn store_labelled_prompt(
        &mut self,
        label_level: u8,
        prompt_bytes: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<u64, SessionError> {
        let mut copy = FallibleVec::new();
        copy.try_extend_from_slice(prompt_bytes, budget)
            .map_err(|_| SessionError::OutOfMemory)?;
        let pid = self.next_prompt_id;
        let digest = hash_bytes(prompt_bytes);
        self.prompts
            .try_push(
                PromptBlob {
                    prompt_id: pid,
                    label_level,
                    content_digest: digest,
                    bytes: copy,
                },
                budget,
            )
            .map_err(|_| SessionError::OutOfMemory)?;
        self.next_prompt_id += 1;
        Ok(pid)
    }

    /// `fos-3mhu`: Append a typed event to `session_id`'s Witness journal, strictly chaining
    /// `(prev_session_seq, prev_causal_hash)` to THIS session's own prior event even when other
    /// sessions interleave events at the EXACT same `timestamp_tick`!
    #[allow(clippy::too_many_arguments)]
    pub fn append_journal_event(
        &mut self,
        session_id: u64,
        timestamp_tick: u64,
        kind: JournalEventKind,
        reason_code: u32,
        prompt_id: Option<u64>,
        self_reported: bool,
        budget: &mut AllocBudget,
    ) -> Result<JournalEntry, SessionError> {
        let Some(spos) = self
            .sessions
            .as_slice()
            .iter()
            .position(|s| s.session_id == session_id)
        else {
            return Err(SessionError::SessionNotFound);
        };
        let sess = self.sessions.as_slice()[spos];
        if sess.state != SessionState::Active {
            return Err(SessionError::SessionClosed);
        }
        if let Some(pid) = prompt_id
            && !self.prompts.as_slice().iter().any(|p| p.prompt_id == pid)
        {
            return Err(SessionError::InvalidConfig);
        }
        let next_seq = sess
            .last_seq
            .checked_add(1)
            .ok_or(SessionError::InvalidConfig)?;
        let prev_hash = sess.last_causal_hash;
        let h = compute_entry_hash(
            prev_hash,
            session_id,
            next_seq,
            timestamp_tick,
            kind,
            reason_code,
            prompt_id,
            self_reported,
        );
        let entry = JournalEntry {
            session_id,
            session_seq: next_seq,
            prev_session_seq: sess.last_seq,
            prev_causal_hash: prev_hash,
            entry_hash: h,
            timestamp_tick,
            kind,
            reason_code,
            prompt_id,
            self_reported,
        };
        self.journal
            .try_push(entry, budget)
            .map_err(|_| SessionError::OutOfMemory)?;
        if let Some(sm) = self.sessions.get_mut(spos) {
            sm.last_seq = next_seq;
            sm.last_causal_hash = h;
        }
        Ok(entry)
    }

    pub fn session_journal(
        &self,
        session_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<JournalEntry>, SessionError> {
        let mut out = FallibleVec::new();
        for &e in self.journal.as_slice() {
            if e.session_id == session_id {
                out.try_push(e, budget)
                    .map_err(|_| SessionError::OutOfMemory)?;
            }
        }
        Ok(out)
    }

    /// `fos-rnc7`: Replay a session's ordered journal under `caller_clearance`.
    /// Prompts with `label_level > caller_clearance` are strictly withheld (`prompt_withheld = true`,
    /// `prompt_bytes_exposed = 0`) while reproducing the EXACT event order and denial reasons!
    pub fn replay_session(
        &self,
        session_id: u64,
        caller_clearance: u8,
        budget: &mut AllocBudget,
    ) -> Result<FallibleVec<ReplayedEventView>, SessionError> {
        if self.session(session_id).is_none() {
            return Err(SessionError::SessionNotFound);
        }
        let mut out = FallibleVec::new();
        for &e in self.journal.as_slice() {
            if e.session_id != session_id {
                continue;
            }
            let (withheld, exposed_len, digest) = if let Some(pid) = e.prompt_id {
                if let Some(blob) = self.prompts.as_slice().iter().find(|p| p.prompt_id == pid) {
                    if caller_clearance >= blob.label_level {
                        (false, blob.bytes.len(), Some(blob.content_digest))
                    } else {
                        (true, 0, None)
                    }
                } else {
                    (true, 0, None)
                }
            } else {
                (false, 0, None)
            };
            out.try_push(
                ReplayedEventView {
                    session_seq: e.session_seq,
                    kind: e.kind,
                    reason_code: e.reason_code,
                    prompt_withheld: withheld,
                    prompt_bytes_exposed: exposed_len,
                    prompt_digest: digest,
                },
                budget,
            )
            .map_err(|_| SessionError::OutOfMemory)?;
        }
        Ok(out)
    }

    /// `fos-rnc7`: Explain a session's denial/state under `caller_clearance` without exposing
    /// withheld prompt bytes!
    pub fn explain_session(
        &self,
        session_id: u64,
        caller_clearance: u8,
        budget: &mut AllocBudget,
    ) -> Result<ExplainSummary, SessionError> {
        let sess = self.session(session_id).ok_or(SessionError::SessionNotFound)?;
        let views = self.replay_session(session_id, caller_clearance, budget)?;
        let mut last_denial = None;
        let mut withheld = 0usize;
        for v in views.as_slice() {
            if v.kind == JournalEventKind::EffectDenied {
                last_denial = Some(v.reason_code);
            }
            if v.prompt_withheld {
                withheld += 1;
            }
        }
        Ok(ExplainSummary {
            session_id,
            state: sess.state,
            last_denial_reason: last_denial,
            withheld_prompt_count: withheld,
            total_events: views.len(),
        })
    }

    /// Reserve unresolved budget units (e.g., 4 of 10 in §23.6) prior to handoff.
    pub fn set_unresolved_reservation(
        &mut self,
        session_id: u64,
        unresolved: u64,
    ) -> Result<(), SessionError> {
        let Some(pos) = self
            .sessions
            .as_slice()
            .iter()
            .position(|s| s.session_id == session_id)
        else {
            return Err(SessionError::SessionNotFound);
        };
        let sess = self.sessions.as_slice()[pos];
        if sess.state != SessionState::Active {
            return Err(SessionError::SessionClosed);
        }
        if unresolved > sess.total_budget_units {
            return Err(SessionError::BudgetOvercommitted);
        }
        if let Some(sm) = self.sessions.get_mut(pos) {
            sm.unresolved_reserved_units = unresolved;
        }
        Ok(())
    }

    /// `§23.6` local handoff: fences & closes predecessor, grants successor AT MOST
    /// `total_budget_units - unresolved_reserved_units` (e.g. <= 6 when 4 of 10 are unresolved!),
    /// mints a fresh principal and execution zone, and allows at most ONE successor!
    pub fn handoff_session(
        &mut self,
        predecessor_id: u64,
        requested_successor_budget: u64,
        budget: &mut AllocBudget,
    ) -> Result<SessionRecord, SessionError> {
        let Some(ppos) = self
            .sessions
            .as_slice()
            .iter()
            .position(|s| s.session_id == predecessor_id)
        else {
            return Err(SessionError::SessionNotFound);
        };
        let pred = self.sessions.as_slice()[ppos];
        if pred.handed_over_to.is_some() {
            return Err(SessionError::AlreadyHandedOff);
        }
        if pred.state != SessionState::Active {
            return Err(SessionError::SessionClosed);
        }
        let max_transferable = pred
            .total_budget_units
            .saturating_sub(pred.unresolved_reserved_units);
        if requested_successor_budget > max_transferable {
            return Err(SessionError::BudgetOvercommitted);
        }
        let succ_id = self.next_session_id;
        let succ_principal = self.next_principal_id;
        let succ_zone = self.next_zone_id;
        let succ = SessionRecord {
            session_id: succ_id,
            principal_id: succ_principal,
            delegating_principal: pred.delegating_principal,
            alias_hash: pred.alias_hash,
            exec_zone_id: succ_zone,
            declared_model_hash: pred.declared_model_hash,
            broker_requested_model_hash: pred.broker_requested_model_hash,
            parent_session_id: pred.parent_session_id,
            handed_over_from: Some(predecessor_id),
            handed_over_to: None,
            total_budget_units: requested_successor_budget,
            unresolved_reserved_units: 0,
            state: SessionState::Active,
            last_seq: 0,
            last_causal_hash: mix_u64(succ_id, succ_principal),
        };
        self.sessions
            .try_push(succ, budget)
            .map_err(|_| SessionError::OutOfMemory)?;
        if let Some(pm) = self.sessions.get_mut(ppos) {
            pm.state = SessionState::Closed;
            pm.handed_over_to = Some(succ_id);
        }
        self.next_session_id += 1;
        self.next_principal_id += 1;
        self.next_zone_id += 1;
        Ok(succ)
    }

    /// Independent `AGT.05` invariant oracle:
    /// - Unique `principal_id` and `exec_zone_id` across ALL sessions (even on alias reuse!).
    /// - Strict per-session causal hash chain (recomputed over every field) across interleaved timestamps!
    /// - Budget reservation and handoff fencing conservation (`§23.6`).
    pub fn verify_invariants(&self) -> Result<(), SessionError> {
        let ss = self.sessions.as_slice();
        for e in self.journal.as_slice() {
            if !ss.iter().any(|s| s.session_id == e.session_id) {
                return Err(SessionError::InvariantViolation(
                    "orphan journal entry references unknown session_id",
                ));
            }
        }
        for (i, a) in ss.iter().enumerate() {
            if a.unresolved_reserved_units > a.total_budget_units {
                return Err(SessionError::InvariantViolation(
                    "session unresolved_reserved_units exceeded total_budget_units",
                ));
            }
            for b in &ss[(i + 1)..] {
                if a.principal_id == b.principal_id || a.exec_zone_id == b.exec_zone_id {
                    return Err(SessionError::InvariantViolation(
                        "two sessions shared principal_id or exec_zone_id (fos-bcuw)",
                    ));
                }
                if a.handed_over_from.is_some() && a.handed_over_from == b.handed_over_from {
                    return Err(SessionError::InvariantViolation(
                        "two successor sessions claimed the same handoff predecessor",
                    ));
                }
            }
            if let Some(succ_id) = a.handed_over_to {
                if a.state != SessionState::Closed {
                    return Err(SessionError::InvariantViolation(
                        "handed-over predecessor session remained non-Closed",
                    ));
                }
                let Some(succ) = ss.iter().find(|s| s.session_id == succ_id) else {
                    return Err(SessionError::InvariantViolation(
                        "handoff predecessor points to missing successor session",
                    ));
                };
                if succ.handed_over_from != Some(a.session_id) {
                    return Err(SessionError::InvariantViolation(
                        "handoff successor back-pointer mismatch",
                    ));
                }
                let max_transfer = a
                    .total_budget_units
                    .saturating_sub(a.unresolved_reserved_units);
                if succ.total_budget_units > max_transfer {
                    return Err(SessionError::InvariantViolation(
                        "handoff successor budget exceeded transferable predecessor budget",
                    ));
                }
            }
            if let Some(pred_id) = a.handed_over_from {
                let Some(pred) = ss.iter().find(|s| s.session_id == pred_id) else {
                    return Err(SessionError::InvariantViolation(
                        "handoff successor points to missing predecessor session",
                    ));
                };
                if pred.handed_over_to != Some(a.session_id) {
                    return Err(SessionError::InvariantViolation(
                        "handoff predecessor forward-pointer mismatch",
                    ));
                }
            }
            // Verify strict per-session causal predecessor chain & recomputed entry hash (`fos-3mhu`)!
            let mut expected_seq = 0u64;
            let mut expected_hash = mix_u64(a.session_id, a.principal_id);
            for e in self.journal.as_slice() {
                if e.session_id != a.session_id {
                    continue;
                }
                let recomputed = compute_entry_hash(
                    expected_hash,
                    e.session_id,
                    e.session_seq,
                    e.timestamp_tick,
                    e.kind,
                    e.reason_code,
                    e.prompt_id,
                    e.self_reported,
                );
                if e.prev_session_seq != expected_seq
                    || e.session_seq != expected_seq + 1
                    || e.prev_causal_hash != expected_hash
                    || e.entry_hash != recomputed
                {
                    return Err(SessionError::InvariantViolation(
                        "session journal causal chain broken, tampered, or cross-linked (fos-3mhu)",
                    ));
                }
                expected_seq = e.session_seq;
                expected_hash = recomputed;
            }
            if expected_seq != a.last_seq || expected_hash != a.last_causal_hash {
                return Err(SessionError::InvariantViolation(
                    "session head diverged from journal tail",
                ));
            }
        }
        Ok(())
    }
}

impl Default for SessionRuntime {
    fn default() -> Self {
        Self::new()
    }
}
