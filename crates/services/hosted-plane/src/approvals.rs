//! `SEC.06 G2` (`fos-w7zqs`: `fos-2hpa`, `fos-x5o8`, `fos-qxau`):
//! Warden R2/R3 approval broker — canonical challenge & compensation-summary
//! authentication, presence-nonce replay refusal, proposer-controlled reviewer
//! rejection, and independent-reviewer admission sharing only a neutral spawner.
#![forbid(unsafe_code)]

use crate::json::JsonValue;
use crate::reply;
use crate::witness::{PlaneError, ProfileJail, WitnessKind, WitnessRecord};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::hint::black_box;
use std::path::Path;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewerIdentity {
    pub principal_id: String,
    pub controller_chain: Vec<String>,
    pub spawner_id: String,
}

/// What an approval is for: a method, what it acts on, and all that decides its
/// outcome. The server works it out from a request and from its own state, once
/// for the reviewer and again when the approval is used (`fos-9is0m.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effect {
    pub method: String,
    pub target: String,
    pub details: JsonValue,
}

/// How the identity of an effect begins. Until `fos-9is0m.2` the caller wrote one.
const EFFECT: &str = "fos-effect-v1:";

impl Effect {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("method", JsonValue::str_val(&self.method)),
            ("target", JsonValue::str_val(&self.target)),
            ("details", self.details.clone()),
        ])
    }

    fn from_json(value: &JsonValue) -> Option<Self> {
        let text = |key| value.get(key)?.as_str().map(String::from);
        Some(Self {
            method: text("method")?,
            target: text("target")?,
            details: value.get("details")?.clone(),
        })
    }

    /// Requests with the same identity do the same to the same state.
    pub fn identity(&self) -> String {
        let canonical = self.to_json().to_canonical_string();
        format!("{EFFECT}{}", blake3_hex(canonical.as_bytes()))
    }

    pub fn summary(&self) -> String {
        format!("{} {}", self.method, self.target)
    }

    /// What a refusal says about an effect. The values that it would write are
    /// not in it.
    pub fn name(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("method", JsonValue::str_val(&self.method)),
            ("target", JsonValue::str_val(&self.target)),
            ("effect_identity", JsonValue::str_val(self.identity())),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalChallenge {
    pub operation_id: String,
    pub proposer_id: String,
    /// None in a log from before `fos-9is0m.2`. Such an approval cannot be used.
    pub effect: Option<Effect>,
    pub effect_identity: String,
    pub target_summary: String,
    pub compensation_summary: String,
    pub presence_nonce: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub canonical_digest: String,
}

impl ApprovalChallenge {
    pub fn compute_digest(
        operation_id: &str,
        proposer_id: &str,
        effect_identity: &str,
        target_summary: &str,
        compensation_summary: &str,
        presence_nonce: &str,
        expires_at_ms: u64,
    ) -> String {
        blake3_hex(
            format!(
                "fos-sec06-challenge-v1\0{}:{operation_id}\0{}:{proposer_id}\0{}:{effect_identity}\0{}:{target_summary}\0{}:{compensation_summary}\0{}:{presence_nonce}\0{expires_at_ms}",
                operation_id.len(),
                proposer_id.len(),
                effect_identity.len(),
                target_summary.len(),
                compensation_summary.len(),
                presence_nonce.len(),
            )
            .as_bytes(),
        )
    }

    /// The record of this challenge in the Witness log. It holds everything that
    /// a restart needs to judge a vote as this server would.
    pub fn to_record(&self) -> JsonValue {
        let mut fields = vec![
            ("method", JsonValue::str_val(CHALLENGE)),
            ("operation_id", JsonValue::str_val(&self.operation_id)),
            ("proposer_id", JsonValue::str_val(&self.proposer_id)),
            ("effect_identity", JsonValue::str_val(&self.effect_identity)),
            ("target_summary", JsonValue::str_val(&self.target_summary)),
            (
                "compensation_summary",
                JsonValue::str_val(&self.compensation_summary),
            ),
            ("presence_nonce", JsonValue::str_val(&self.presence_nonce)),
            ("issued_at_ms", JsonValue::from(self.issued_at_ms)),
            ("expires_at_ms", JsonValue::from(self.expires_at_ms)),
            (
                "canonical_digest",
                JsonValue::str_val(&self.canonical_digest),
            ),
        ];
        fields.extend(self.effect.iter().map(|e| ("effect", e.to_json())));
        JsonValue::obj(fields)
    }
}

/// The answer to a vote. A repetition gets it too, because the person may never
/// have seen the first one. What became of the approval is in `approval.status`.
pub fn receipt_of_vote(rec: &WitnessRecord) -> Option<JsonValue> {
    let method = rec.payload.get("method").and_then(JsonValue::as_str);
    if rec.kind != WitnessKind::OpCommit || method != Some(VOTE) {
        return None;
    }
    let mut receipt = vec![("witness_seq", JsonValue::from(rec.seq))];
    for key in ["operation_id", "reviewer_id", "approved", "admitted_count"] {
        receipt.push((key, rec.payload.get(key)?.clone()));
    }
    Some(JsonValue::obj(receipt))
}

/// The answer to a request for an approval. Its record is all that it does, so a
/// repetition gets this too (`fos-zckc7.18`). Older records lack parts of it.
pub fn receipt_of_request(rec: &WitnessRecord) -> Option<JsonValue> {
    let method = rec.payload.get("method").and_then(JsonValue::as_str);
    if rec.kind != WitnessKind::OpIntent || method != Some(CHALLENGE) {
        return None;
    }
    let mut receipt = vec![("witness_seq", JsonValue::from(rec.seq))];
    for key in [
        "operation_id",
        "proposer_id",
        "effect_identity",
        "target_summary",
        "compensation_summary",
        "presence_nonce",
        "issued_at_ms",
        "expires_at_ms",
        "canonical_digest",
    ] {
        receipt.push((key, rec.payload.get(key)?.clone()));
    }
    let effect = rec.payload.get("effect")?.clone();
    receipt.push(("effect", reply::mark_texts(effect, &rec.principal)));
    Some(JsonValue::obj(receipt))
}

/// The canonical Warden effect for revoking a live lease (`fos-lvb12`).
/// Binds the exact `lease_id` and `fence_token` and shows `path` and `holder` in `details`,
/// omitting the lease's `reason` (`fos-rf41`). Uses server-generated `lease_id` as `target`
/// so free-text paths chosen by the holder never stand bare outside `details.path`.
pub fn lease_revoke_effect(path: &str, lease_id: &str, fence_token: u64, holder: &str) -> Effect {
    Effect {
        method: LEASE_REVOKE.into(),
        target: lease_id.to_owned(),
        details: JsonValue::obj(vec![
            ("path", JsonValue::str_val(path)),
            ("lease_id", JsonValue::str_val(lease_id)),
            ("fence_token", JsonValue::from(fence_token)),
            ("holder", JsonValue::str_val(holder)),
        ]),
    }
}

const CHALLENGE: &str = "approval.challenge";
const VOTE: &str = "approval.vote";
const SPEND: &str = "approval.spend";
const RETURN: &str = "approval.return";
const LEASE_REVOKE: &str = "lease.revoke";

/// The request that used an approval up. It is recorded before the effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spend {
    pub op_id: String,
    pub principal: String,
    pub method: String,
    pub target: String,
    /// Where the log says so. What the effect recorded comes right after it.
    pub seq: u64,
}

impl Spend {
    pub fn to_record(operation_id: &str, method: &str, target: &str) -> JsonValue {
        JsonValue::obj(vec![
            ("event", JsonValue::str_val(SPEND)),
            ("operation_id", JsonValue::str_val(operation_id)),
            ("method", JsonValue::str_val(method)),
            ("target", JsonValue::str_val(target)),
        ])
    }

    /// The effect was refused before it began, so the approval can be used again.
    pub fn return_record(operation_id: &str) -> JsonValue {
        JsonValue::obj(vec![
            ("event", JsonValue::str_val(RETURN)),
            ("operation_id", JsonValue::str_val(operation_id)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalVote {
    pub operation_id: String,
    pub presented_compensation_summary: String,
    pub signed_challenge_digest: String,
    pub presence_nonce: String,
    pub reviewer: ReviewerIdentity,
    pub approved: bool,
    pub cast_at_ms: u64,
}

impl ApprovalVote {
    /// The record of this vote in the Witness log, with the count it led to. It names
    /// who asked, because the summary is a text of theirs and not of the reviewer.
    pub fn to_record(&self, asked_by: &str, admitted_count: usize) -> JsonValue {
        let chain = self.reviewer.controller_chain.iter();
        JsonValue::obj(vec![
            ("method", JsonValue::str_val(VOTE)),
            ("asked_by", JsonValue::str_val(asked_by)),
            ("operation_id", JsonValue::str_val(&self.operation_id)),
            (
                "reviewer_id",
                JsonValue::str_val(&self.reviewer.principal_id),
            ),
            (
                "controller_chain",
                JsonValue::Array(chain.map(JsonValue::str_val).collect()),
            ),
            ("spawner_id", JsonValue::str_val(&self.reviewer.spawner_id)),
            (
                "presented_compensation_summary",
                JsonValue::str_val(&self.presented_compensation_summary),
            ),
            (
                "signed_challenge_digest",
                JsonValue::str_val(&self.signed_challenge_digest),
            ),
            ("presence_nonce", JsonValue::str_val(&self.presence_nonce)),
            ("approved", JsonValue::Bool(self.approved)),
            ("cast_at_ms", JsonValue::from(self.cast_at_ms)),
            ("admitted_count", JsonValue::from(admitted_count as u64)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalError {
    UnknownChallenge(String),
    ChallengeExpired {
        expires_at_ms: u64,
        now_ms: u64,
    },
    ChallengeSummaryMismatch {
        expected_digest: String,
        observed_digest: String,
    },
    StalePresenceReplay {
        nonce: String,
    },
    DependentReviewerRefused {
        reviewer: String,
        reason: String,
    },
}

impl std::fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownChallenge(id) => write!(f, "unknown approval challenge `{id}`"),
            Self::ChallengeExpired {
                expires_at_ms,
                now_ms,
            } => {
                write!(f, "challenge expired at {expires_at_ms} (now {now_ms})")
            }
            Self::ChallengeSummaryMismatch { .. } => {
                write!(
                    f,
                    "canonical challenge or compensation summary changed after issuance"
                )
            }
            Self::StalePresenceReplay { nonce } => {
                write!(f, "presence nonce `{nonce}` already spent or stale")
            }
            Self::DependentReviewerRefused { reviewer, reason } => {
                write!(f, "reviewer `{reviewer}` rejected: {reason}")
            }
        }
    }
}

impl std::error::Error for ApprovalError {}

#[cfg(test)]
#[derive(Clone, Debug, Default)]
struct StepCounter(u64);

#[cfg(test)]
impl StepCounter {
    fn bump(&mut self) {
        self.0 = self.0.saturating_add(1);
    }

    fn get(&self) -> u64 {
        self.0
    }
}

#[cfg(test)]
impl PartialEq for StepCounter {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

#[cfg(test)]
impl Eq for StepCounter {}

/// Challenges, votes and spent approvals. A server keeps it equal to its Witness
/// log: it drafts a change on a copy, records it, and then applies the record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalBroker {
    challenges: BTreeMap<String, ApprovalChallenge>,
    spent_nonces: BTreeSet<String>,
    /// Each admitted vote binds `(reviewer_principal_id, signed_expires_at_ms)` so
    /// re-issuing a challenge after expiry can never resurrect or extend prior votes.
    admitted_votes: BTreeMap<String, Vec<(String, u64)>>,
    /// Votes that `main` accepted under a backward clock or kept across an earlier
    /// re-issue, tracked only so valid `main` logs still open cleanly and recorded
    /// spends stay spent. Never grants any right under `admitted_count` / `admitted_count_at`.
    legacy_votes: BTreeMap<String, Vec<(String, u64)>>,
    /// Challenges for which a later record in the Witness log proved a time strictly
    /// after `expires_at_ms`, so a clock step back cannot bring them back to life.
    expired: BTreeSet<String>,
    /// Unexpired challenges ordered by `(expires_at_ms, operation_id)` so each
    /// challenge is retired at most once on replay (`O(N log N)`).
    unexpired_by_end: BTreeSet<(u64, String)>,
    neutral_spawners: BTreeSet<String>,
    spends: BTreeMap<String, Spend>,
    /// Spent approvals already bound to a recorded `lease.revoke` event so one
    /// approval can never justify a second revocation or be returned afterwards.
    used_revoke_approvals: BTreeSet<String>,
    /// The last record of the log that this broker took in.
    applied_seq: u64,
    #[cfg(test)]
    replay_steps: StepCounter,
}

impl ApprovalBroker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Broker initialized with the hosted plane's neutral spawner (`init.supervisor`).
    pub fn for_hosted() -> Self {
        let mut broker = Self::new();
        broker.register_neutral_spawner("init.supervisor");
        broker
    }

    /// The approvals that the log of a hosted server holds.
    pub fn from_records(records: &[WitnessRecord]) -> Result<Self, PlaneError> {
        let mut broker = Self::for_hosted();
        for rec in records {
            broker.apply(rec)?;
        }
        Ok(broker)
    }

    pub(crate) fn applied_seq(&self) -> u64 {
        self.applied_seq
    }

    /// Take in one record. A vote is judged again in full, so a record that no
    /// version could have written is refused and never becomes an approval.
    pub fn apply(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        if self.applied_seq > 0 && rec.seq <= self.applied_seq {
            return Err(PlaneError::ChainTampered(format!(
                "approval record seq {} is not after applied_seq {}",
                rec.seq, self.applied_seq
            )));
        }
        #[cfg(test)]
        self.replay_steps.bump();
        self.take_in(rec)?;
        self.applied_seq = rec.seq;
        Ok(())
    }

    /// Apply every approval and `SessionEvent("lease.revoke")` record strictly alongside
    /// Atlas, workspace, and store replay. A refused record leaves the broker unchanged,
    /// `applied_seq` included.
    pub fn apply_for_revoke_check(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        if self.applied_seq > 0 && rec.seq <= self.applied_seq {
            return Err(PlaneError::ChainTampered(format!(
                "approval record seq {} is not after applied_seq {}",
                rec.seq, self.applied_seq
            )));
        }
        #[cfg(test)]
        self.replay_steps.bump();
        self.take_in(rec)?;
        self.applied_seq = rec.seq;
        Ok(())
    }

    /// Read-only check that a `SessionEvent("lease.revoke")` record has valid fields,
    /// carries no `leased_path`, and — whenever `revoked_by != holder` (or `approval_op_id`
    /// is supplied) — is backed by an unexpired, spent, voted, unused approval challenge for
    /// that exact `(path, lease_id, fence_token, holder)` proposed by `rec.principal` under
    /// the same `rec.op_id`. Mutates nothing so failed records leave the broker unchanged.
    pub(crate) fn check_lease_revoke_record(&self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        self.check_lease_revoke_record_id(rec).map(|_| ())
    }

    fn check_lease_revoke_record_id(
        &self,
        rec: &WitnessRecord,
    ) -> Result<Option<String>, PlaneError> {
        let damaged = |why: String| {
            PlaneError::ChainTampered(format!("lease.revoke record at seq {}: {why}", rec.seq))
        };
        if rec.payload.get("leased_path").is_some() {
            return Err(damaged(
                "lease.revoke record must not carry `leased_path`".into(),
            ));
        }
        let text = |key: &str| {
            rec.payload
                .get(key)
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .ok_or_else(|| damaged(format!("missing non-empty `{key}`")))
        };
        let raw_path = text("path")?;
        let path = crate::atlas::workspace_path(&raw_path).map_err(|why| damaged(why.into()))?;
        let lease_id = text("lease_id")?;
        let fence_token = rec
            .payload
            .get("fence_token")
            .and_then(JsonValue::as_u64)
            .filter(|&n| i64::try_from(n).is_ok())
            .ok_or_else(|| damaged("missing nonnegative `fence_token`".into()))?;
        let holder = text("holder")?;
        let revoked_by = text("revoked_by")?;
        if revoked_by != rec.principal {
            return Err(damaged(format!(
                "revoked_by `{revoked_by}` does not match principal `{}`",
                rec.principal
            )));
        }
        let approval_op_id = match rec.payload.get("approval_op_id") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Str(id)) if !id.is_empty() => Some(id.clone()),
            Some(_) => return Err(damaged("invalid `approval_op_id`".into())),
        };
        let foreign = rec.principal != holder;
        if !foreign && approval_op_id.is_none() {
            return Ok(None);
        }
        let Some(aid) = approval_op_id else {
            return Err(damaged(
                "revoking another principal's lease requires a spent approval".into(),
            ));
        };
        let Some(spend) = self.spends.get(&aid) else {
            return Err(damaged(format!("approval `{aid}` was not spent")));
        };
        if spend.op_id != rec.op_id
            || spend.principal != rec.principal
            || spend.method != LEASE_REVOKE
            || (spend.target != lease_id && spend.target != path)
        {
            return Err(damaged(format!(
                "spent approval `{aid}` does not match this lease.revoke operation"
            )));
        }
        let Some(ch) = self.challenges.get(&aid) else {
            return Err(damaged(format!("missing approval challenge `{aid}`")));
        };
        if ch.proposer_id != rec.principal {
            return Err(damaged(format!(
                "approval `{aid}` was requested by `{}` rather than `{}`",
                ch.proposer_id, rec.principal
            )));
        }
        if self.expired.contains(&aid) {
            return Err(damaged(format!("approval `{aid}` had already expired")));
        }
        let has_vote = self
            .admitted_votes
            .get(&aid)
            .is_some_and(|votes| !votes.is_empty());
        if !has_vote {
            return Err(damaged(format!(
                "approval `{aid}` has no admitted independent vote"
            )));
        }
        let expected = lease_revoke_effect(&path, &lease_id, fence_token, &holder);
        let legacy_expected = Effect {
            method: LEASE_REVOKE.into(),
            target: path.clone(),
            details: expected.details.clone(),
        };
        if ch.effect.as_ref() != Some(&expected) && ch.effect.as_ref() != Some(&legacy_expected) {
            return Err(damaged(format!(
                "approval `{aid}` does not bind this exact lease, fence token, path, and holder"
            )));
        }
        if self.used_revoke_approvals.contains(&aid) {
            return Err(damaged(format!(
                "approval `{aid}` was already used to revoke a lease"
            )));
        }
        Ok(Some(aid))
    }

    /// Verify and record a `SessionEvent("lease.revoke")` approval use.
    fn verify_lease_revoke_record(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        if let Some(aid) = self.check_lease_revoke_record_id(rec)? {
            self.used_revoke_approvals.insert(aid);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn replay_steps(&self) -> u64 {
        self.replay_steps.get()
    }

    fn expire_through(&mut self, proven_ms: u64) {
        while let Some(&(expires_at_ms, _)) = self.unexpired_by_end.first() {
            if expires_at_ms >= proven_ms {
                break;
            }
            let Some((_, op_id)) = self.unexpired_by_end.pop_first() else {
                break;
            };
            #[cfg(test)]
            self.replay_steps.bump();
            self.expired.insert(op_id);
        }
    }

    fn validate_vote_core(&self, vote: &ApprovalVote) -> Result<&ApprovalChallenge, ApprovalError> {
        let ch = self
            .challenges
            .get(&vote.operation_id)
            .ok_or_else(|| ApprovalError::UnknownChallenge(vote.operation_id.clone()))?;

        if vote.cast_at_ms < ch.issued_at_ms || vote.cast_at_ms > ch.expires_at_ms {
            return Err(ApprovalError::ChallengeExpired {
                expires_at_ms: ch.expires_at_ms,
                now_ms: vote.cast_at_ms,
            });
        }

        // Reject stale or replayed presence vote (`fos-x5o8`)
        if vote.presence_nonce.is_empty()
            || !ct_eq(vote.presence_nonce.as_bytes(), ch.presence_nonce.as_bytes())
            || self.spent_nonces.contains(&vote.presence_nonce)
        {
            return Err(ApprovalError::StalePresenceReplay {
                nonce: vote.presence_nonce.clone(),
            });
        }

        // Authenticate canonical challenge + compensation summary (`fos-2hpa`)
        let recomputed = ApprovalChallenge::compute_digest(
            &ch.operation_id,
            &ch.proposer_id,
            &ch.effect_identity,
            &ch.target_summary,
            &vote.presented_compensation_summary,
            &vote.presence_nonce,
            ch.expires_at_ms,
        );
        if !ct_eq(recomputed.as_bytes(), ch.canonical_digest.as_bytes())
            || !ct_eq(
                vote.signed_challenge_digest.as_bytes(),
                ch.canonical_digest.as_bytes(),
            )
        {
            return Err(ApprovalError::ChallengeSummaryMismatch {
                expected_digest: ch.canonical_digest.clone(),
                observed_digest: recomputed,
            });
        }

        // Fail closed on malformed challenge identity fields before evaluating independence.
        if ch.operation_id.is_empty()
            || ch.effect_identity.is_empty()
            || ch.target_summary.is_empty()
            || ch.compensation_summary.is_empty()
        {
            return Err(ApprovalError::ChallengeSummaryMismatch {
                expected_digest: ch.canonical_digest.clone(),
                observed_digest: recomputed,
            });
        }
        if ch.proposer_id.is_empty() {
            return Err(ApprovalError::DependentReviewerRefused {
                reviewer: vote.reviewer.principal_id.clone(),
                reason: "empty proposer_id in challenge".into(),
            });
        }

        // Reject empty reviewer identity, proposer itself, or any reviewer controlled by proposer (`fos-x5o8`)!
        // Sharing ONLY a registered neutral spawner is explicitly permitted.
        if vote.reviewer.principal_id.is_empty() {
            return Err(ApprovalError::DependentReviewerRefused {
                reviewer: String::new(),
                reason: "empty reviewer principal_id".into(),
            });
        }
        if vote.reviewer.principal_id == ch.proposer_id {
            return Err(ApprovalError::DependentReviewerRefused {
                reviewer: vote.reviewer.principal_id.clone(),
                reason: "proposer cannot review own operation".into(),
            });
        }
        if vote
            .reviewer
            .controller_chain
            .iter()
            .any(|c| c == &ch.proposer_id)
        {
            return Err(ApprovalError::DependentReviewerRefused {
                reviewer: vote.reviewer.principal_id.clone(),
                reason: "reviewer is controlled by proposer".into(),
            });
        }
        if vote.reviewer.spawner_id == ch.proposer_id {
            let reason = if self.neutral_spawners.contains(&vote.reviewer.spawner_id) {
                "reviewer spawned directly by proposer (neutral spawner cannot self-approve via its child)"
            } else {
                "reviewer spawned directly by proposer"
            };
            return Err(ApprovalError::DependentReviewerRefused {
                reviewer: vote.reviewer.principal_id.clone(),
                reason: reason.into(),
            });
        }

        Ok(ch)
    }

    fn main_vote_count(&self, operation_id: &str, at_ms: u64) -> usize {
        let mut voters = BTreeSet::new();
        if let Some(votes) = self.admitted_votes.get(operation_id) {
            for (p, exp) in votes {
                if *exp >= at_ms {
                    voters.insert(p.as_str());
                }
            }
        }
        if let Some(legacy) = self.legacy_votes.get(operation_id) {
            for (p, exp) in legacy {
                if *exp >= at_ms {
                    voters.insert(p.as_str());
                }
            }
        }
        voters.len()
    }

    fn main_vote_count_with(&self, operation_id: &str, at_ms: u64, vote: &ApprovalVote) -> usize {
        let mut voters = BTreeSet::new();
        if let Some(votes) = self.admitted_votes.get(operation_id) {
            for (p, exp) in votes {
                if *exp >= at_ms {
                    voters.insert(p.as_str());
                }
            }
        }
        if let Some(legacy) = self.legacy_votes.get(operation_id) {
            for (p, exp) in legacy {
                if *exp >= at_ms {
                    voters.insert(p.as_str());
                }
            }
        }
        if vote.approved {
            voters.insert(vote.reviewer.principal_id.as_str());
        }
        voters.len()
    }

    /// Replay a `main` log vote cast after a clock setback onto a challenge already
    /// marked expired by a later log record. Rejects anything `main` would have
    /// refused (before mutating state), spends the nonce, leaves the challenge
    /// expired with zero new rights, and checks `recorded_count` against `main`.
    fn replay_expired_main_vote(
        &mut self,
        vote: &ApprovalVote,
        recorded_count: u64,
    ) -> Result<(), ApprovalError> {
        let vote_expires_at_ms = self.validate_vote_core(vote)?.expires_at_ms;
        let already_voted = self
            .admitted_votes
            .get(&vote.operation_id)
            .into_iter()
            .flatten()
            .chain(
                self.legacy_votes
                    .get(&vote.operation_id)
                    .into_iter()
                    .flatten(),
            )
            .any(|(p, exp)| p == &vote.reviewer.principal_id && *exp >= vote.cast_at_ms);
        if already_voted {
            return Err(ApprovalError::DependentReviewerRefused {
                reviewer: vote.reviewer.principal_id.clone(),
                reason: "reviewer already cast an admitted vote for this operation".into(),
            });
        }
        let expected_count =
            self.main_vote_count(&vote.operation_id, vote.cast_at_ms) + usize::from(vote.approved);
        if expected_count as u64 != recorded_count {
            return Err(ApprovalError::ChallengeSummaryMismatch {
                expected_digest: expected_count.to_string(),
                observed_digest: recorded_count.to_string(),
            });
        }
        self.spent_nonces.insert(vote.presence_nonce.clone());
        let list = self
            .legacy_votes
            .entry(vote.operation_id.clone())
            .or_default();
        list.retain(|(_, exp)| *exp >= vote.cast_at_ms);
        if vote.approved {
            list.push((vote.reviewer.principal_id.clone(), vote_expires_at_ms));
        }
        if list.is_empty() {
            self.legacy_votes.remove(&vote.operation_id);
        }
        self.expire_through(vote.cast_at_ms);
        Ok(())
    }

    fn take_in(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let damaged = |why: String| {
            PlaneError::ChainTampered(format!("approval record at seq {}: {why}", rec.seq))
        };
        let field = |key: &str| rec.payload.get(key);
        let text = |key: &str| {
            let value = field(key).and_then(JsonValue::as_str).map(String::from);
            value.ok_or_else(|| damaged(format!("no text `{key}`")))
        };
        let number = |key: &str| {
            let value = field(key).and_then(JsonValue::as_u64);
            value.ok_or_else(|| damaged(format!("no number `{key}`")))
        };
        // Until fos-zckc7.3 the log had only a summary. Those approvals ended with
        // their server, and nothing can bring them back.
        let summary_only = |keys: [&str; 3]| keys.iter().all(|key| field(key).is_none());
        let name = match rec.kind {
            WitnessKind::OpIntent | WitnessKind::OpCommit => field("method"),
            WitnessKind::SessionEvent => field("event"),
            _ => None,
        };
        match (rec.kind, name.and_then(JsonValue::as_str)) {
            (WitnessKind::OpIntent, Some(CHALLENGE)) => {
                if summary_only(["effect_identity", "presence_nonce", "issued_at_ms"]) {
                    return Ok(());
                }
                let effect = field("effect").map(|value| {
                    Effect::from_json(value).ok_or_else(|| damaged("no whole `effect`".into()))
                });
                let ch = ApprovalChallenge {
                    operation_id: text("operation_id")?,
                    proposer_id: text("proposer_id")?,
                    effect: effect.transpose()?,
                    effect_identity: text("effect_identity")?,
                    target_summary: text("target_summary")?,
                    compensation_summary: text("compensation_summary")?,
                    presence_nonce: text("presence_nonce")?,
                    issued_at_ms: number("issued_at_ms")?,
                    expires_at_ms: number("expires_at_ms")?,
                    canonical_digest: text("canonical_digest")?,
                };
                let digest = ApprovalChallenge::compute_digest(
                    &ch.operation_id,
                    &ch.proposer_id,
                    &ch.effect_identity,
                    &ch.target_summary,
                    &ch.compensation_summary,
                    &ch.presence_nonce,
                    ch.expires_at_ms,
                );
                if digest != ch.canonical_digest || ch.proposer_id != rec.principal {
                    return Err(damaged("the challenge does not match its digest".into()));
                }
                let stated = match &ch.effect {
                    Some(effect) => {
                        ch.effect_identity == effect.identity()
                            && ch.target_summary == effect.summary()
                    }
                    None => !ch.effect_identity.starts_with(EFFECT),
                };
                if !stated {
                    return Err(damaged("the challenge does not match its effect".into()));
                }
                if ch.issued_at_ms > ch.expires_at_ms {
                    return Err(damaged("challenge issued after expiry".into()));
                }
                if self.spends.contains_key(&ch.operation_id) {
                    return Err(damaged(
                        "challenge re-issued for already-spent approval".into(),
                    ));
                }
                self.install(ch);
            }
            (WitnessKind::OpCommit, Some(VOTE)) => {
                if summary_only(["signed_challenge_digest", "presence_nonce", "cast_at_ms"]) {
                    return Ok(());
                }
                let chain = field("controller_chain").and_then(JsonValue::as_array);
                let chain = chain.and_then(|ids| {
                    let ids = ids.iter().map(|id| id.as_str().map(String::from));
                    ids.collect::<Option<Vec<_>>>()
                });
                let approved = field("approved").and_then(JsonValue::as_bool);
                let vote = ApprovalVote {
                    operation_id: text("operation_id")?,
                    presented_compensation_summary: text("presented_compensation_summary")?,
                    signed_challenge_digest: text("signed_challenge_digest")?,
                    presence_nonce: text("presence_nonce")?,
                    reviewer: ReviewerIdentity {
                        principal_id: text("reviewer_id")?,
                        controller_chain: chain
                            .ok_or_else(|| damaged("no list `controller_chain`".into()))?,
                        spawner_id: text("spawner_id")?,
                    },
                    approved: approved.ok_or_else(|| damaged("no answer `approved`".into()))?,
                    cast_at_ms: number("cast_at_ms")?,
                };
                let recorded_count = number("admitted_count")?;
                if vote.reviewer.principal_id != rec.principal {
                    return Err(damaged(
                        "the vote principal does not match reviewer_id".into(),
                    ));
                }
                let asked_by = self.challenge(&vote.operation_id).map(|ch| &ch.proposer_id);
                if field("asked_by").is_some() && text("asked_by").ok().as_ref() != asked_by {
                    return Err(damaged("the vote names somebody else who asked".into()));
                }
                if self.expired.contains(&vote.operation_id) {
                    self.replay_expired_main_vote(&vote, recorded_count)
                        .map_err(|e| damaged(e.to_string()))?;
                } else {
                    let had_legacy = self.legacy_votes.contains_key(&vote.operation_id);
                    let (vote_expires_at_ms, admitted) =
                        self.check_vote(&vote).map_err(|e| damaged(e.to_string()))?;
                    let count_ok = admitted as u64 == recorded_count
                        || (had_legacy
                            && self.main_vote_count_with(&vote.operation_id, vote.cast_at_ms, &vote)
                                as u64
                                == recorded_count);
                    if !count_ok {
                        return Err(damaged("the vote does not lead to its count".into()));
                    }
                    self.insert_vote(&vote, vote_expires_at_ms);
                }
            }
            (WitnessKind::SessionEvent, Some(SPEND)) => {
                let operation_id = text("operation_id")?;
                if self.spends.contains_key(&operation_id) {
                    return Err(damaged("approval was already spent".into()));
                }
                if !self.challenges.contains_key(&operation_id) {
                    return Err(damaged("spend for unknown approval challenge".into()));
                }
                let has_vote = self
                    .admitted_votes
                    .get(&operation_id)
                    .is_some_and(|votes| !votes.is_empty())
                    || self
                        .legacy_votes
                        .get(&operation_id)
                        .is_some_and(|votes| !votes.is_empty());
                if !has_vote {
                    return Err(damaged("spend for unapproved challenge".into()));
                }
                let method = text("method")?;
                let target = text("target")?;
                if method == LEASE_REVOKE && self.expired.contains(&operation_id) {
                    return Err(damaged("spend for expired lease.revoke approval".into()));
                }
                // Older `main` logs wrote normal spends before `effect` binding (`06ad8854`)
                // and before proposer matching (`50c682e5`). Take them in so the approval
                // stays spent and cannot be reused.
                let spend = Spend {
                    op_id: rec.op_id.clone(),
                    principal: rec.principal.clone(),
                    method,
                    target,
                    seq: rec.seq,
                };
                self.spends.insert(operation_id, spend);
            }
            (WitnessKind::SessionEvent, Some(RETURN)) => {
                let operation_id = text("operation_id")?;
                if self.used_revoke_approvals.contains(&operation_id) {
                    return Err(damaged(
                        "cannot return an approval that already revoked a lease".into(),
                    ));
                }
                let Some(spent) = self.spends.get(&operation_id) else {
                    return Err(damaged("return for an approval that was not spent".into()));
                };
                if spent.principal != rec.principal {
                    return Err(damaged("return principal does not match spend".into()));
                }
                self.spends.remove(&operation_id);
            }
            (WitnessKind::SessionEvent, Some(LEASE_REVOKE)) => {
                self.verify_lease_revoke_record(rec)?;
            }
            _ => {
                if let Some(proven_ms) = crate::session::proven_time_ms(rec) {
                    self.expire_through(proven_ms);
                }
            }
        }
        Ok(())
    }

    /// The request that used this approval up, if one did.
    pub fn spend(&self, operation_id: &str) -> Option<&Spend> {
        self.spends.get(operation_id)
    }

    pub fn register_neutral_spawner(&mut self, spawner_id: &str) {
        self.neutral_spawners.insert(spawner_id.to_string());
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_challenge(
        &mut self,
        operation_id: &str,
        proposer_id: &str,
        effect: &Effect,
        compensation_summary: &str,
        presence_nonce: &str,
        issued_at_ms: u64,
        ttl_ms: u64,
    ) -> ApprovalChallenge {
        let expires_at_ms = issued_at_ms.saturating_add(ttl_ms);
        let (effect_identity, target_summary) = (effect.identity(), effect.summary());
        let canonical_digest = ApprovalChallenge::compute_digest(
            operation_id,
            proposer_id,
            &effect_identity,
            &target_summary,
            compensation_summary,
            presence_nonce,
            expires_at_ms,
        );
        let ch = ApprovalChallenge {
            operation_id: operation_id.to_string(),
            proposer_id: proposer_id.to_string(),
            effect: Some(effect.clone()),
            effect_identity,
            target_summary,
            compensation_summary: compensation_summary.to_string(),
            presence_nonce: presence_nonce.to_string(),
            issued_at_ms,
            expires_at_ms,
            canonical_digest,
        };
        self.install(ch.clone());
        ch
    }

    fn install(&mut self, ch: ApprovalChallenge) {
        self.expire_through(ch.issued_at_ms);
        let was_expired = self.expired.remove(&ch.operation_id);
        let mut terms_changed = false;
        let mut earlier_reissue = false;
        if let Some(prev) = self.challenges.get(&ch.operation_id) {
            self.unexpired_by_end
                .remove(&(prev.expires_at_ms, ch.operation_id.clone()));
            terms_changed = prev.proposer_id != ch.proposer_id
                || prev.effect_identity != ch.effect_identity
                || prev.target_summary != ch.target_summary
                || prev.compensation_summary != ch.compensation_summary;
            earlier_reissue = ch.issued_at_ms < prev.issued_at_ms;
        }
        if terms_changed {
            self.admitted_votes.remove(&ch.operation_id);
            self.legacy_votes.remove(&ch.operation_id);
        } else if was_expired || earlier_reissue {
            let mut retained = self
                .legacy_votes
                .remove(&ch.operation_id)
                .unwrap_or_default();
            if let Some(prior) = self.admitted_votes.remove(&ch.operation_id) {
                retained.extend(prior);
            }
            retained.retain(|(_, vote_exp)| *vote_exp >= ch.issued_at_ms);
            if !retained.is_empty() {
                self.legacy_votes.insert(ch.operation_id.clone(), retained);
            }
        } else {
            if let Some(votes) = self.admitted_votes.get_mut(&ch.operation_id) {
                votes.retain(|(_, vote_exp)| *vote_exp >= ch.issued_at_ms);
            }
            if let Some(legacy) = self.legacy_votes.get_mut(&ch.operation_id) {
                legacy.retain(|(_, vote_exp)| *vote_exp >= ch.issued_at_ms);
                if legacy.is_empty() {
                    self.legacy_votes.remove(&ch.operation_id);
                }
            }
        }
        self.unexpired_by_end
            .insert((ch.expires_at_ms, ch.operation_id.clone()));
        self.challenges.insert(ch.operation_id.clone(), ch);
    }

    /// Validate a vote without mutating the broker and compute the resulting
    /// `(challenge_expires_at_ms, admitted_count)`.
    fn check_vote(&self, vote: &ApprovalVote) -> Result<(u64, usize), ApprovalError> {
        let ch = self.validate_vote_core(vote)?;
        if self.expired.contains(&vote.operation_id) {
            return Err(ApprovalError::ChallengeExpired {
                expires_at_ms: ch.expires_at_ms,
                now_ms: vote.cast_at_ms,
            });
        }
        let existing = self.admitted_votes.get(&vote.operation_id);
        if existing.is_some_and(|voters| {
            voters
                .iter()
                .any(|(p, exp)| p == &vote.reviewer.principal_id && *exp >= vote.cast_at_ms)
        }) {
            return Err(ApprovalError::DependentReviewerRefused {
                reviewer: vote.reviewer.principal_id.clone(),
                reason: "reviewer already cast an admitted vote for this operation".into(),
            });
        }
        let surviving = existing.map_or(0, |voters| {
            voters
                .iter()
                .filter(|(_, exp)| *exp >= vote.cast_at_ms)
                .count()
        });
        Ok((ch.expires_at_ms, surviving + usize::from(vote.approved)))
    }

    /// Commit a vote already validated by `check_vote`.
    fn insert_vote(&mut self, vote: &ApprovalVote, vote_expires_at_ms: u64) -> usize {
        // Spend the presence nonce atomically so replay is impossible!
        self.spent_nonces.insert(vote.presence_nonce.clone());
        let count = {
            let list = self
                .admitted_votes
                .entry(vote.operation_id.clone())
                .or_default();
            list.retain(|(_, exp)| *exp >= vote.cast_at_ms);
            if vote.approved {
                list.push((vote.reviewer.principal_id.clone(), vote_expires_at_ms));
            }
            list.len()
        };
        if let Some(legacy) = self.legacy_votes.get_mut(&vote.operation_id) {
            legacy.retain(|(_, exp)| *exp >= vote.cast_at_ms);
            if legacy.is_empty() {
                self.legacy_votes.remove(&vote.operation_id);
            }
        }
        self.expire_through(vote.cast_at_ms);
        count
    }

    /// Submit a presence-signed review vote:
    /// - Rejects any change to the compensation summary or canonical challenge digest (`fos-2hpa`)!
    /// - Rejects stale/replayed presence nonces (`fos-x5o8`)!
    /// - Rejects self-review or proposer-controlled reviewers, while admitting an independent
    ///   reviewer sharing only a neutral spawner (`fos-x5o8`)!
    pub fn submit_vote(&mut self, vote: &ApprovalVote) -> Result<usize, ApprovalError> {
        let (vote_expires_at_ms, _) = self.check_vote(vote)?;
        Ok(self.insert_vote(vote, vote_expires_at_ms))
    }

    /// The request for an approval, if it is known.
    pub fn challenge(&self, operation_id: &str) -> Option<&ApprovalChallenge> {
        self.challenges.get(operation_id)
    }

    /// All recorded approval challenges in operation-id order.
    pub fn challenges(&self) -> impl Iterator<Item = &ApprovalChallenge> {
        self.challenges.values()
    }

    /// When this request stops waiting for votes, if it is known.
    pub fn expires_at_ms(&self, operation_id: &str) -> Option<u64> {
        self.challenges.get(operation_id).map(|ch| ch.expires_at_ms)
    }

    /// Whether this challenge is expired at `now_ms`, predates its issuance, or was
    /// already ended for good by a later time proven in the Witness log.
    pub fn is_expired(&self, operation_id: &str, now_ms: u64) -> bool {
        let Some(ch) = self.challenges.get(operation_id) else {
            return true;
        };
        self.expired.contains(operation_id) || ch.issued_at_ms > now_ms || now_ms > ch.expires_at_ms
    }

    /// The votes that count now. None do once a later log record proved expiry,
    /// after `expires_at_ms`, or on a clock set back to before the challenge.
    pub fn admitted_count_at(&self, operation_id: &str, now_ms: u64) -> usize {
        if self.is_expired(operation_id, now_ms) {
            return 0;
        }
        self.admitted_votes.get(operation_id).map_or(0, |votes| {
            votes.iter().filter(|(_, exp)| *exp >= now_ms).count()
        })
    }

    pub fn admitted_count(&self, operation_id: &str) -> usize {
        let Some(ch) = self.challenges.get(operation_id) else {
            return 0;
        };
        self.admitted_count_at(operation_id, ch.issued_at_ms)
    }
}

/// Integrated `SEC.06` runner for `hosted-plane sec06 --profile <dir>`.
pub fn run_sec06_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let jail = ProfileJail::open(profile_root)?;
    let canary = std::env::var("FOS_SEC06_CANARY")
        .unwrap_or_else(|_| "SEC06_APPROVAL_SECRET_CANARY".to_string());

    let mut broker = ApprovalBroker::new();
    broker.register_neutral_spawner("init.supervisor");

    // Issue challenge for an R3 operation proposed by `agent-proposer`
    let image = blake3_hex(format!("effect:deploy-prod:{canary}").as_bytes());
    let deploy = Effect {
        method: "deploy-prod".into(),
        target: "slot-b:/boot".into(),
        details: JsonValue::obj(vec![("image", JsonValue::str_val(image))]),
    };
    let ch1 = broker.issue_challenge(
        "op-sec06-1",
        "agent-proposer",
        &deploy,
        "rollback to slot-a via Cold Journal within 60s",
        "nonce-presence-1001",
        10_000,
        30_000,
    );

    // 1. fos-2hpa: changing compensation summary after challenge issuance MUST reject vote
    //    even with identical operation_id!
    let independent_reviewer = ReviewerIdentity {
        principal_id: "operator-alice".into(),
        controller_chain: vec!["human-console".into()],
        spawner_id: "init.supervisor".into(), // shares ONLY neutral spawner with proposer!
    };
    let mutated_vote = ApprovalVote {
        operation_id: "op-sec06-1".into(),
        presented_compensation_summary: "no rollback possible (mutated)".into(),
        signed_challenge_digest: ch1.canonical_digest.clone(),
        presence_nonce: "nonce-presence-1001".into(),
        reviewer: independent_reviewer.clone(),
        approved: true,
        cast_at_ms: 12_000,
    };
    let fos_2hpa = matches!(
        broker.submit_vote(&mutated_vote),
        Err(ApprovalError::ChallengeSummaryMismatch { .. })
    ) && broker.admitted_count("op-sec06-1") == 0;

    // 2. fos-x5o8: reject proposer-controlled reviewer, reject stale presence replay,
    //              and admit independent reviewer sharing only neutral spawner!
    let puppet_reviewer = ReviewerIdentity {
        principal_id: "subagent-puppet".into(),
        controller_chain: vec!["init.supervisor".into(), "agent-proposer".into()],
        spawner_id: "agent-proposer".into(),
    };
    let puppet_vote = ApprovalVote {
        operation_id: "op-sec06-1".into(),
        presented_compensation_summary: ch1.compensation_summary.clone(),
        signed_challenge_digest: ch1.canonical_digest.clone(),
        presence_nonce: "nonce-presence-1001".into(),
        reviewer: puppet_reviewer,
        approved: true,
        cast_at_ms: 13_000,
    };
    let puppet_refused = matches!(
        broker.submit_vote(&puppet_vote),
        Err(ApprovalError::DependentReviewerRefused { .. })
    );

    // Stale presence nonce rejected before spending real nonce
    let stale_vote = ApprovalVote {
        operation_id: "op-sec06-1".into(),
        presented_compensation_summary: ch1.compensation_summary.clone(),
        signed_challenge_digest: ch1.canonical_digest.clone(),
        presence_nonce: "nonce-stale-0000".into(),
        reviewer: independent_reviewer.clone(),
        approved: true,
        cast_at_ms: 14_000,
    };
    let stale_refused = matches!(
        broker.submit_vote(&stale_vote),
        Err(ApprovalError::StalePresenceReplay { .. })
    );

    // Independent reviewer sharing ONLY neutral spawner succeeds!
    let valid_vote = ApprovalVote {
        operation_id: "op-sec06-1".into(),
        presented_compensation_summary: ch1.compensation_summary.clone(),
        signed_challenge_digest: ch1.canonical_digest.clone(),
        presence_nonce: "nonce-presence-1001".into(),
        reviewer: independent_reviewer,
        approved: true,
        cast_at_ms: 15_000,
    };
    let valid_admitted = broker.submit_vote(&valid_vote) == Ok(1);

    // Replaying the just-spent presence vote MUST be rejected!
    let replay_refused = matches!(
        broker.submit_vote(&valid_vote),
        Err(ApprovalError::StalePresenceReplay { .. })
    ) && broker.admitted_count("op-sec06-1") == 1;

    // Persist redacted approval audit receipt inside isolated ProfileJail (zero canary!)
    let receipt_path = jail.resolve_rel("sec06_approval_receipt.txt")?;
    fs::write(
        &receipt_path,
        format!(
            "op=op-sec06-1\ndigest={}\nadmitted=1\n",
            ch1.canonical_digest
        ),
    )
    .map_err(|e| PlaneError::Io(e.to_string()))?;

    let fos_x5o8 = puppet_refused && stale_refused && valid_admitted && replay_refused;
    let all_passed = fos_2hpa && fos_x5o8;
    Ok(JsonValue::obj(vec![
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::from(attempt)),
        ("embedding", JsonValue::str_val("Hosted")),
        ("fos_2hpa", JsonValue::Bool(fos_2hpa)),
        ("fos_x5o8", JsonValue::Bool(fos_x5o8)),
        (
            "admitted_votes",
            JsonValue::from(broker.admitted_count("op-sec06-1") as u64),
        ),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn effect(method: &str) -> Effect {
        Effect {
            method: method.into(),
            target: "target-a".into(),
            details: JsonValue::obj(vec![("k", JsonValue::str_val("v"))]),
        }
    }

    fn record(
        seq: u64,
        op_id: &str,
        principal: &str,
        kind: WitnessKind,
        payload: JsonValue,
    ) -> WitnessRecord {
        WitnessRecord {
            seq,
            prev_hash: String::new(),
            op_id: op_id.into(),
            principal: principal.into(),
            kind,
            payload,
            record_hash: String::new(),
        }
    }

    #[test]
    fn fos_zckc7_3_invalid_spend_and_return_records_are_refused_on_replay() {
        let mut broker = ApprovalBroker::new();
        broker.register_neutral_spawner("init.supervisor");
        let eff = effect("config.commit");
        let reviewer = ReviewerIdentity {
            principal_id: "bob".into(),
            controller_chain: vec!["console".into()],
            spawner_id: "init.supervisor".into(),
        };

        let ch1 = broker.issue_challenge("op-1", "alice", &eff, "comp", "n1", 10_000, 5_000);
        let v1 = ApprovalVote {
            operation_id: "op-1".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: ch1.canonical_digest.clone(),
            presence_nonce: "n1".into(),
            reviewer,
            approved: true,
            cast_at_ms: 12_000,
        };

        // Replay (`apply`) must reject double-spend, unapproved/foreign spend,
        // post-spend challenge overwrite, and spurious return as ChainTampered.
        let mut replay = ApprovalBroker::new();
        replay.register_neutral_spawner("init.supervisor");
        let rec_ch = record(1, "req-1", "alice", WitnessKind::OpIntent, ch1.to_record());
        replay.apply(&rec_ch).expect("challenge");

        // Spend before any vote -> refused.
        let spend_rec = record(
            2,
            "req-spend-unapproved",
            "alice",
            WitnessKind::SessionEvent,
            Spend::to_record("op-1", "config.commit", "target-a"),
        );
        assert!(matches!(
            replay.apply(&spend_rec),
            Err(PlaneError::ChainTampered(_))
        ));

        // Return when not spent -> refused.
        let bad_return = record(
            2,
            "req-ret-none",
            "alice",
            WitnessKind::SessionEvent,
            Spend::return_record("op-1"),
        );
        assert!(matches!(
            replay.apply(&bad_return),
            Err(PlaneError::ChainTampered(_))
        ));

        // Admit valid vote.
        let rec_v = record(
            2,
            "req-vote",
            "bob",
            WitnessKind::OpCommit,
            v1.to_record("alice", 1),
        );
        replay.apply(&rec_v).expect("vote");

        // Legitimate spend succeeds.
        let good_spend = record(
            3,
            "req-spend-1",
            "alice",
            WitnessKind::SessionEvent,
            Spend::to_record("op-1", "config.commit", "target-a"),
        );
        replay.apply(&good_spend).expect("first spend");

        // Return by a different principal than the spender -> refused.
        let foreign_return = record(
            4,
            "req-ret-eve",
            "eve",
            WitnessKind::SessionEvent,
            Spend::return_record("op-1"),
        );
        assert!(matches!(
            replay.apply(&foreign_return),
            Err(PlaneError::ChainTampered(_))
        ));

        // Second spend without return -> refused.
        let double_spend = record(
            4,
            "req-spend-2",
            "alice",
            WitnessKind::SessionEvent,
            Spend::to_record("op-1", "config.commit", "target-a"),
        );
        assert!(matches!(
            replay.apply(&double_spend),
            Err(PlaneError::ChainTampered(_))
        ));

        // Re-issuing a challenge for an already-spent approval -> refused.
        let ch_after_spend = ApprovalBroker::new()
            .issue_challenge("op-1", "alice", &eff, "comp", "n-re", 13_000, 5_000);
        let rec_re = record(
            4,
            "req-re",
            "alice",
            WitnessKind::OpIntent,
            ch_after_spend.to_record(),
        );
        assert!(matches!(
            replay.apply(&rec_re),
            Err(PlaneError::ChainTampered(_))
        ));

        // Spend -> return -> spend again is legal on replay.
        let good_return = record(
            4,
            "req-ret-1",
            "alice",
            WitnessKind::SessionEvent,
            Spend::return_record("op-1"),
        );
        replay.apply(&good_return).expect("valid return");
        assert!(replay.spend("op-1").is_none());
        let reuse_spend = record(
            5,
            "req-spend-reuse",
            "alice",
            WitnessKind::SessionEvent,
            Spend::to_record("op-1", "config.commit", "target-a"),
        );
        replay.apply(&reuse_spend).expect("spend after return");
        assert_eq!(
            replay.spend("op-1").map(|s| s.op_id.as_str()),
            Some("req-spend-reuse")
        );
    }

    #[test]
    fn fos_zckc7_3_legacy_spends_before_effect_and_proposer_rules_still_open() {
        let reviewer = ReviewerIdentity {
            principal_id: "bob".into(),
            controller_chain: vec!["console".into()],
            spawner_id: "init.supervisor".into(),
        };

        // 1. Pre-50c682e5 log: spend by a principal other than proposer stays spent.
        let mut draft = ApprovalBroker::new();
        draft.register_neutral_spawner("init.supervisor");
        let eff = effect("config.commit");
        let ch1 = draft.issue_challenge("op-pre-50c", "alice", &eff, "comp", "n1", 10_000, 5_000);
        let v1 = ApprovalVote {
            operation_id: "op-pre-50c".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: ch1.canonical_digest.clone(),
            presence_nonce: "n1".into(),
            reviewer: reviewer.clone(),
            approved: true,
            cast_at_ms: 12_000,
        };
        let mut replay = ApprovalBroker::new();
        replay.register_neutral_spawner("init.supervisor");
        replay
            .apply(&record(
                1,
                "req-1",
                "alice",
                WitnessKind::OpIntent,
                ch1.to_record(),
            ))
            .expect("challenge");
        replay
            .apply(&record(
                2,
                "req-2",
                "bob",
                WitnessKind::OpCommit,
                v1.to_record("alice", 1),
            ))
            .expect("vote");
        replay
            .apply(&record(
                3,
                "req-3",
                "eve",
                WitnessKind::SessionEvent,
                Spend::to_record("op-pre-50c", "config.commit", "target-a"),
            ))
            .expect("legacy non-proposer spend must open");
        assert_eq!(
            replay.spend("op-pre-50c").map(|s| s.principal.as_str()),
            Some("eve")
        );
        // Approval stays spent and cannot be spent again.
        assert!(matches!(
            replay.apply(&record(
                4,
                "req-4",
                "alice",
                WitnessKind::SessionEvent,
                Spend::to_record("op-pre-50c", "config.commit", "target-a"),
            )),
            Err(PlaneError::ChainTampered(_))
        ));

        // 2. Pre-06ad8854 (38d3c730) log: challenge without `effect`, followed by vote and spend.
        let legacy_digest = ApprovalChallenge::compute_digest(
            "op-pre-06a",
            "alice",
            "legacy:config.commit",
            "target-a",
            "comp",
            "n2",
            15_000,
        );
        let legacy_ch = JsonValue::obj(vec![
            ("method", JsonValue::str_val(CHALLENGE)),
            ("operation_id", JsonValue::str_val("op-pre-06a")),
            ("proposer_id", JsonValue::str_val("alice")),
            (
                "effect_identity",
                JsonValue::str_val("legacy:config.commit"),
            ),
            ("target_summary", JsonValue::str_val("target-a")),
            ("compensation_summary", JsonValue::str_val("comp")),
            ("presence_nonce", JsonValue::str_val("n2")),
            ("issued_at_ms", JsonValue::Int(10_000)),
            ("expires_at_ms", JsonValue::Int(15_000)),
            ("canonical_digest", JsonValue::str_val(&legacy_digest)),
        ]);
        let v2 = ApprovalVote {
            operation_id: "op-pre-06a".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: legacy_digest,
            presence_nonce: "n2".into(),
            reviewer,
            approved: true,
            cast_at_ms: 12_000,
        };
        let mut replay2 = ApprovalBroker::new();
        replay2.register_neutral_spawner("init.supervisor");
        replay2
            .apply(&record(
                1,
                "req-1",
                "alice",
                WitnessKind::OpIntent,
                legacy_ch,
            ))
            .expect("legacy unbound challenge");
        replay2
            .apply(&record(
                2,
                "req-2",
                "bob",
                WitnessKind::OpCommit,
                v2.to_record("alice", 1),
            ))
            .expect("legacy vote");
        replay2
            .apply(&record(
                3,
                "req-3",
                "alice",
                WitnessKind::SessionEvent,
                Spend::to_record("op-pre-06a", "config.commit", "target-a"),
            ))
            .expect("legacy unbound spend must open");
        assert!(replay2.spend("op-pre-06a").is_some());
    }

    #[test]
    fn fos_zckc7_3_clock_jump_ahead_and_correction_does_not_lock_out_new_approvals() {
        let mut broker = ApprovalBroker::new();
        broker.register_neutral_spawner("init.supervisor");
        let eff = effect("config.commit");
        let reviewer = ReviewerIdentity {
            principal_id: "bob".into(),
            controller_chain: vec!["console".into()],
            spawner_id: "init.supervisor".into(),
        };

        // Host clock jumps 30 days ahead and one challenge is recorded.
        let future = 10_000 + 30 * 86_400_000;
        let _ch_future =
            broker.issue_challenge("op-future", "alice", &eff, "comp", "n-fut", future, 60_000);

        // Clock is corrected back to 10_000: a brand-new challenge and vote must still work.
        let ch_now =
            broker.issue_challenge("op-now", "alice", &eff, "comp", "n-now", 10_000, 60_000);
        let vote_now = ApprovalVote {
            operation_id: "op-now".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: ch_now.canonical_digest.clone(),
            presence_nonce: "n-now".into(),
            reviewer,
            approved: true,
            cast_at_ms: 12_000,
        };
        assert_eq!(broker.submit_vote(&vote_now), Ok(1));
        assert_eq!(broker.admitted_count_at("op-now", 15_000), 1);
    }

    #[test]
    fn fos_zckc7_3_later_log_time_ends_expired_approval_across_backward_clock() {
        let mut broker = ApprovalBroker::new();
        broker.register_neutral_spawner("init.supervisor");
        let eff = effect("config.commit");
        let reviewer = ReviewerIdentity {
            principal_id: "bob".into(),
            controller_chain: vec!["console".into()],
            spawner_id: "init.supervisor".into(),
        };

        let ch1 = broker.issue_challenge("op-1", "alice", &eff, "comp", "n1", 10_000, 60_000);
        let ch1b = broker.issue_challenge("op-1b", "alice", &eff, "comp", "n1b", 10_000, 60_000);
        let v1 = ApprovalVote {
            operation_id: "op-1".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: ch1.canonical_digest.clone(),
            presence_nonce: "n1".into(),
            reviewer: reviewer.clone(),
            approved: true,
            cast_at_ms: 12_000,
        };
        assert_eq!(broker.submit_vote(&v1), Ok(1));

        // Time passes past expiry (70_000): `op-1` is expired, and `op-2` is issued at 71_000.
        assert_eq!(broker.admitted_count_at("op-1", 71_000), 0);
        let _ch2 = broker.issue_challenge("op-2", "alice", &eff, "comp", "n2", 71_000, 60_000);

        // Clock is set back by 2 seconds to 69_000 (inside [10_000, 70_000]).
        let count_after_setback = broker.admitted_count_at("op-1", 69_000);
        let late_vote = ApprovalVote {
            operation_id: "op-1b".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: ch1b.canonical_digest.clone(),
            presence_nonce: "n1b".into(),
            reviewer: reviewer.clone(),
            approved: true,
            cast_at_ms: 69_000,
        };
        let late_vote_res = broker.submit_vote(&late_vote);
        assert_eq!(
            count_after_setback, 0,
            "clock set back by 2s revived expired approval op-1 (admitted_count={count_after_setback}, late_vote={late_vote_res:?})"
        );
        assert!(broker.is_expired("op-1", 69_000));
        assert!(broker.is_expired("op-1b", 69_000));
        assert!(
            matches!(late_vote_res, Err(ApprovalError::ChallengeExpired { .. })),
            "clock set back by 2s let expired challenge op-1b accept a vote: {late_vote_res:?}"
        );

        // A SessionRegister record proving time strictly after expiry also ends an approval
        // across a restart and backward clock step, while a brand-new challenge still works.
        let ch3 = broker.issue_challenge("op-3", "alice", &eff, "comp", "n3", 69_000, 1_000);
        let v3 = ApprovalVote {
            operation_id: "op-3".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: ch3.canonical_digest.clone(),
            presence_nonce: "n3".into(),
            reviewer: reviewer.clone(),
            approved: true,
            cast_at_ms: 69_500,
        };
        assert_eq!(broker.submit_vote(&v3), Ok(1));
        let sess_rec = record(
            99,
            "op-sess",
            "carol",
            WitnessKind::SessionRegister,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_9")),
                ("secret_digest", JsonValue::str_val("digest-carol")),
                ("channel", JsonValue::str_val("agent")),
                ("issued_at_ms", JsonValue::Int(70_001)),
                ("expires_ms", JsonValue::Int(170_001)),
            ]),
        );
        broker.apply(&sess_rec).expect("session record");
        assert!(broker.is_expired("op-3", 69_500));
        assert_eq!(broker.admitted_count_at("op-3", 69_500), 0);

        let ch4 = broker.issue_challenge("op-4", "alice", &eff, "comp", "n4", 69_500, 5_000);
        let v4 = ApprovalVote {
            operation_id: "op-4".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: ch4.canonical_digest.clone(),
            presence_nonce: "n4".into(),
            reviewer,
            approved: true,
            cast_at_ms: 69_600,
        };
        assert_eq!(broker.submit_vote(&v4), Ok(1));
        assert_eq!(broker.admitted_count_at("op-4", 69_600), 1);
    }

    #[test]
    fn fos_zckc7_3_earlier_reissue_clears_votes_from_future_clock_jump() {
        // Clock jumps forward by 1 year, challenge + vote are recorded, clock returns
        // to NOW (where the future-dated approval is dead), and the proposer re-issues
        // the same challenge at NOW with a 60s TTL.
        let mut broker = ApprovalBroker::new();
        broker.register_neutral_spawner("init.supervisor");
        let eff = effect("config.commit");
        let reviewer = ReviewerIdentity {
            principal_id: "bob".into(),
            controller_chain: vec!["console".into()],
            spawner_id: "init.supervisor".into(),
        };
        let now: u64 = 10_000;
        let one_year_ms: u64 = 365 * 86_400_000;
        let future = now + one_year_ms;

        let ch_future =
            broker.issue_challenge("op-yr", "alice", &eff, "comp", "n1", future, 60_000);
        let v_future = ApprovalVote {
            operation_id: "op-yr".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: ch_future.canonical_digest.clone(),
            presence_nonce: "n1".into(),
            reviewer: reviewer.clone(),
            approved: true,
            cast_at_ms: future + 1_000,
        };
        assert_eq!(broker.submit_vote(&v_future), Ok(1));

        // Clock is corrected back to `now`: future-dated approval does not count.
        assert_eq!(broker.admitted_count_at("op-yr", now), 0);

        // Proposer unilaterally re-issues `op-yr` with the same terms and 60s TTL at `now`.
        let ch_now = broker.issue_challenge("op-yr", "alice", &eff, "comp", "n2", now, 60_000);
        let at_now = broker.admitted_count_at("op-yr", now);
        let ten_days_later = broker.admitted_count_at("op-yr", now + 10 * 86_400_000);
        assert_eq!(
            at_now, 0,
            "re-issuing op-yr after clock returned from +1y revived future vote without new review (at_now={at_now}, ten_days_later={ten_days_later})"
        );
        assert_eq!(ten_days_later, 0);

        // A fresh review on the re-issued challenge at `now` still works at once and ends at `now + 60_000`.
        let v_now = ApprovalVote {
            operation_id: "op-yr".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: ch_now.canonical_digest.clone(),
            presence_nonce: "n2".into(),
            reviewer,
            approved: true,
            cast_at_ms: now + 1_000,
        };
        assert_eq!(broker.submit_vote(&v_now), Ok(1));
        assert_eq!(broker.admitted_count_at("op-yr", now + 2_000), 1);
        assert_eq!(broker.admitted_count_at("op-yr", now + 60_001), 0);
    }

    #[test]
    fn fos_zckc7_3_main_inclusive_boundary_and_clock_setback_logs_open_without_granting_rights() {
        let eff = effect("config.commit");
        let reviewer = ReviewerIdentity {
            principal_id: "bob".into(),
            controller_chain: vec!["console".into()],
            spawner_id: "init.supervisor".into(),
        };
        let make_ch = |op_id: &str, nonce: &str, issued: u64, ttl: u64| {
            ApprovalBroker::new().issue_challenge(op_id, "alice", &eff, "comp", nonce, issued, ttl)
        };
        let make_vote = |ch: &ApprovalChallenge, cast_at_ms: u64| ApprovalVote {
            operation_id: ch.operation_id.clone(),
            presented_compensation_summary: ch.compensation_summary.clone(),
            signed_challenge_digest: ch.canonical_digest.clone(),
            presence_nonce: ch.presence_nonce.clone(),
            reviewer: reviewer.clone(),
            approved: true,
            cast_at_ms,
        };

        // 1. Monotonic main sequence 1 (59119): op-1 runs 10_000..=20_000, op-2 is issued at
        //    20_000, and op-1 receives a vote at inclusive end 20_000 -> opens and counts.
        let ch1 = make_ch("op-1", "n-seq1-1", 10_000, 10_000);
        let ch2 = make_ch("op-2", "n-seq1-2", 20_000, 10_000);
        let v1 = make_vote(&ch1, 20_000);
        let seq1_records = vec![
            record(1, "req-1", "alice", WitnessKind::OpIntent, ch1.to_record()),
            record(2, "req-2", "alice", WitnessKind::OpIntent, ch2.to_record()),
            record(
                3,
                "req-3",
                "bob",
                WitnessKind::OpCommit,
                v1.to_record("alice", 1),
            ),
        ];
        let b1 = ApprovalBroker::from_records(&seq1_records)
            .expect("monotonic inclusive-boundary vote log from main must open");
        assert!(!b1.is_expired("op-1", 20_000));
        assert_eq!(b1.admitted_count_at("op-1", 20_000), 1);

        // 2. Monotonic main sequence 2 (59119): op-1 runs 10_000..=20_000, vote at 15_000,
        //    re-issue with identical terms at 20_000..=80_000, then spend -> opens and stays spent.
        let ch1_a = make_ch("op-1", "n-seq2-a", 10_000, 10_000);
        let v1_a = make_vote(&ch1_a, 15_000);
        let ch1_b = make_ch("op-1", "n-seq2-b", 20_000, 60_000);
        let seq2_records = vec![
            record(
                1,
                "req-1",
                "alice",
                WitnessKind::OpIntent,
                ch1_a.to_record(),
            ),
            record(
                2,
                "req-2",
                "bob",
                WitnessKind::OpCommit,
                v1_a.to_record("alice", 1),
            ),
            record(
                3,
                "req-3",
                "alice",
                WitnessKind::OpIntent,
                ch1_b.to_record(),
            ),
            record(
                4,
                "req-4",
                "alice",
                WitnessKind::SessionEvent,
                Spend::to_record("op-1", "config.commit", "target-a"),
            ),
        ];
        let b2 = ApprovalBroker::from_records(&seq2_records)
            .expect("monotonic inclusive-boundary re-issue + spend log from main must open");
        assert_eq!(b2.spend("op-1").map(|s| s.op_id.as_str()), Some("req-4"));

        // 3. Main clock-setback vote and spend (59121): op-1 runs 10_000..=20_000, op-2 is
        //    issued at 30_000, clock goes back to 15_000, vote on op-1 is cast at 15_000.
        //    The log opens cleanly, op-1 stays expired (no right comes from the late vote),
        //    and if main also recorded a spend, it opens cleanly and stays spent.
        let ch_sb_1 = make_ch("op-1", "n-sb-1", 10_000, 10_000);
        let ch_sb_2 = make_ch("op-2", "n-sb-2", 30_000, 10_000);
        let v_sb = make_vote(&ch_sb_1, 15_000);
        let setback_vote_records = vec![
            record(
                1,
                "req-1",
                "alice",
                WitnessKind::OpIntent,
                ch_sb_1.to_record(),
            ),
            record(
                2,
                "req-2",
                "alice",
                WitnessKind::OpIntent,
                ch_sb_2.to_record(),
            ),
            record(
                3,
                "req-3",
                "bob",
                WitnessKind::OpCommit,
                v_sb.to_record("alice", 1),
            ),
        ];
        let mut b3 = ApprovalBroker::from_records(&setback_vote_records)
            .expect("main clock-setback vote log must open");
        assert!(b3.is_expired("op-1", 15_000));
        assert_eq!(b3.admitted_count_at("op-1", 15_000), 0);
        assert_eq!(b3.admitted_count("op-1"), 0);
        // Live submit_vote still refuses an expired challenge even on replayable main state.
        assert!(matches!(
            b3.submit_vote(&v_sb),
            Err(ApprovalError::ChallengeExpired { .. })
                | Err(ApprovalError::StalePresenceReplay { .. })
        ));

        let spend_rec = record(
            4,
            "req-4",
            "alice",
            WitnessKind::SessionEvent,
            Spend::to_record("op-1", "config.commit", "target-a"),
        );
        b3.apply(&spend_rec)
            .expect("main spend after clock-setback vote must open and stay spent");
        assert_eq!(b3.spend("op-1").map(|s| s.op_id.as_str()), Some("req-4"));

        // 3b. Main +1y clock jump, vote, clock return, earlier re-issue, then a second
        //     reviewer's vote (recorded by main with admitted_count=2) and spend: opens
        //     cleanly, only the fresh vote counts (never the discarded future vote), and
        //     spend stays spent.
        let future = 10_000 + 365 * 86_400_000;
        let ch_yr_1 = make_ch("op-yr", "n-yr-1", future, 60_000);
        let v_yr_1 = make_vote(&ch_yr_1, future + 1_000);
        let ch_yr_2 = make_ch("op-yr", "n-yr-2", 10_000, 60_000);
        let reviewer2 = ReviewerIdentity {
            principal_id: "carol".into(),
            controller_chain: vec!["console".into()],
            spawner_id: "init.supervisor".into(),
        };
        let v_yr_2 = ApprovalVote {
            operation_id: "op-yr".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: ch_yr_2.canonical_digest.clone(),
            presence_nonce: "n-yr-2".into(),
            reviewer: reviewer2,
            approved: true,
            cast_at_ms: 11_000,
        };
        let yr_records = vec![
            record(
                1,
                "req-yr-1",
                "alice",
                WitnessKind::OpIntent,
                ch_yr_1.to_record(),
            ),
            record(
                2,
                "req-yr-2",
                "bob",
                WitnessKind::OpCommit,
                v_yr_1.to_record("alice", 1),
            ),
            record(
                3,
                "req-yr-3",
                "alice",
                WitnessKind::OpIntent,
                ch_yr_2.to_record(),
            ),
            record(
                4,
                "req-yr-4",
                "carol",
                WitnessKind::OpCommit,
                v_yr_2.to_record("alice", 2),
            ),
            record(
                5,
                "req-yr-5",
                "alice",
                WitnessKind::SessionEvent,
                Spend::to_record("op-yr", "config.commit", "target-a"),
            ),
        ];
        let b_yr = ApprovalBroker::from_records(&yr_records)
            .expect("main +1y re-issue + second vote + spend log must open");
        assert_eq!(b_yr.admitted_count_at("op-yr", 12_000), 1);
        assert_eq!(b_yr.admitted_count_at("op-yr", 70_001), 0);
        assert_eq!(
            b_yr.spend("op-yr").map(|s| s.op_id.as_str()),
            Some("req-yr-5")
        );

        // 4. Records no version could have written (e.g. forged digest on expired challenge)
        //    still fail closed with ChainTampered.
        let mut bad_vote = make_vote(&ch_sb_1, 15_000);
        bad_vote.presented_compensation_summary = "tampered".into();
        let forged_records = vec![
            record(
                1,
                "req-1",
                "alice",
                WitnessKind::OpIntent,
                ch_sb_1.to_record(),
            ),
            record(
                2,
                "req-2",
                "alice",
                WitnessKind::OpIntent,
                ch_sb_2.to_record(),
            ),
            record(
                3,
                "req-3",
                "bob",
                WitnessKind::OpCommit,
                bad_vote.to_record("alice", 1),
            ),
        ];
        assert!(matches!(
            ApprovalBroker::from_records(&forged_records),
            Err(PlaneError::ChainTampered(_))
        ));
    }

    #[test]
    fn fos_zckc7_3_replay_20000_challenges_and_20000_sessions_is_linear_in_steps() {
        const COUNT: u64 = 20_000;
        let eff = effect("config.commit");
        let mut broker = ApprovalBroker::new();
        broker.register_neutral_spawner("init.supervisor");
        let mut seq = 0u64;
        for i in 0..COUNT {
            let t = 1_000 + i * 1_000;
            let op_id = format!("op-{i:05}");
            let nonce = format!("n-{i:05}");
            let ch = ApprovalBroker::new()
                .issue_challenge(&op_id, "alice", &eff, "comp", &nonce, t, 500);
            seq += 1;
            broker
                .apply(&record(
                    seq,
                    &format!("req-ch-{i}"),
                    "alice",
                    WitnessKind::OpIntent,
                    ch.to_record(),
                ))
                .expect("apply challenge");
            seq += 1;
            let sess_rec = record(
                seq,
                &format!("req-sess-{i}"),
                "carol",
                WitnessKind::SessionRegister,
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(format!("sess_{i}"))),
                    ("secret_digest", JsonValue::str_val(format!("dig-{i}"))),
                    ("channel", JsonValue::str_val("agent")),
                    ("issued_at_ms", JsonValue::Int((t + 600) as i64)),
                    ("expires_ms", JsonValue::Int((t + 60_600) as i64)),
                ]),
            );
            broker.apply(&sess_rec).expect("apply session");
        }
        assert!(broker.is_expired("op-00000", 1_100));
        assert!(broker.is_expired("op-19999", 1_000 + (COUNT - 1) * 1_000 + 100));
        // 40,000 apply records + 20,000 single-pop expirations = 60,000 steps (quadratic was ~6e8).
        assert!(
            broker.replay_steps() <= 100_000,
            "replay step count must stay linear (got {})",
            broker.replay_steps()
        );
    }

    /// Stranger audit Part 3 (Finding 4): a refused `approval.vote` record must never
    /// mutate `ApprovalBroker` before returning `Err(ChainTampered)` — it must never
    /// grant an approval or burn the nonce! Also a backwards `rec.seq` must be refused
    /// instead of rewinding `applied_seq`.
    #[test]
    fn stranger_p3_refused_vote_must_never_mutate_broker_or_grant_approval() {
        let mut broker = ApprovalBroker::new();
        broker.register_neutral_spawner("init.supervisor");
        let eff = effect("config.commit");
        let ch = broker.issue_challenge("op-1", "alice", &eff, "comp", "nonce-1", 10_000, 60_000);

        // Damaged vote record: reviewer_id is "bob", but rec.principal is "eve" (wrong principal).
        let bad_vote = record(
            5,
            "op-vote-bad",
            "eve",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("approval.vote")),
                ("operation_id", JsonValue::str_val("op-1")),
                ("presented_compensation_summary", JsonValue::str_val("comp")),
                (
                    "signed_challenge_digest",
                    JsonValue::str_val(&ch.canonical_digest),
                ),
                ("presence_nonce", JsonValue::str_val("nonce-1")),
                ("reviewer_id", JsonValue::str_val("bob")),
                (
                    "controller_chain",
                    JsonValue::Array(vec![JsonValue::str_val("console")]),
                ),
                ("spawner_id", JsonValue::str_val("init.supervisor")),
                ("approved", JsonValue::Bool(true)),
                ("cast_at_ms", JsonValue::Int(12_000)),
                ("admitted_count", JsonValue::Int(1)),
                ("asked_by", JsonValue::str_val("alice")),
            ]),
        );
        assert!(
            matches!(broker.apply(&bad_vote), Err(PlaneError::ChainTampered(_))),
            "wrong rec.principal on approval.vote must fail with ChainTampered"
        );
        assert_eq!(
            broker.admitted_count_at("op-1", 12_000),
            0,
            "refused approval.vote record mutated ApprovalBroker and granted an approval!"
        );

        // Genuine vote with nonce-1 must still succeed (nonce must not have been burned by refused record).
        let good_vote = ApprovalVote {
            operation_id: "op-1".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: ch.canonical_digest,
            presence_nonce: "nonce-1".into(),
            reviewer: ReviewerIdentity {
                principal_id: "bob".into(),
                controller_chain: vec!["console".into()],
                spawner_id: "init.supervisor".into(),
            },
            approved: true,
            cast_at_ms: 12_500,
        };
        assert_eq!(
            broker.submit_vote(&good_vote),
            Ok(1),
            "refused vote record burned presence_nonce"
        );

        // Backwards Witness sequence number must be refused instead of rewinding applied_seq.
        let r_hi = record(
            10,
            "op-hi",
            "alice",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![]),
        );
        let r_lo = record(
            3,
            "op-lo",
            "alice",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![]),
        );
        broker.apply(&r_hi).unwrap();
        assert!(
            matches!(broker.apply(&r_lo), Err(PlaneError::ChainTampered(_))),
            "backwards rec.seq must be refused (applied_seq={})",
            broker.applied_seq()
        );
    }

    /// Stranger audit Part 4: wide `u64` approval timestamps (`> i64::MAX`) must serialize
    /// losslessly in `to_record()` instead of wrapping negative via `as i64` and bricking replay.
    #[test]
    fn stranger_p4_wide_u64_approval_timestamps_must_not_wrap_negative_or_brick_replay() {
        let wide_issued = (i64::MAX as u64) + 10;
        let wide_expires = (i64::MAX as u64) + 20;
        let mut broker = ApprovalBroker::new();
        let eff = effect("config.commit");
        let ch = broker.issue_challenge(
            "op-wide",
            "alice",
            &eff,
            "comp",
            "nonce-wide",
            wide_issued,
            wide_expires,
        );
        let ch_json = ch.to_record();
        assert_eq!(
            ch_json.get("issued_at_ms").and_then(JsonValue::as_u64),
            Some(wide_issued),
            "issued_at_ms > i64::MAX wrapped negative in to_record(): {ch_json:?}"
        );
        let mut replayed = ApprovalBroker::new();
        let rec = record(1, "op-wide", "alice", WitnessKind::OpIntent, ch_json);
        assert!(
            replayed.apply(&rec).is_ok(),
            "wide u64 challenge timestamp bricked replay"
        );
    }

    #[test]
    fn refused_vote_with_wrong_admitted_count_never_mutates_broker() {
        let mut broker = ApprovalBroker::new();
        broker.register_neutral_spawner("init.supervisor");
        let eff = effect("config.commit");
        let ch = broker.issue_challenge("op-c", "alice", &eff, "comp", "nonce-c", 10_000, 60_000);
        let vote = ApprovalVote {
            operation_id: "op-c".into(),
            presented_compensation_summary: "comp".into(),
            signed_challenge_digest: ch.canonical_digest,
            presence_nonce: "nonce-c".into(),
            reviewer: ReviewerIdentity {
                principal_id: "bob".into(),
                controller_chain: vec!["console".into()],
                spawner_id: "init.supervisor".into(),
            },
            approved: true,
            cast_at_ms: 12_000,
        };
        // Valid vote, valid principal, valid asked_by, but tampered admitted_count=2 (real is 1).
        let tampered = record(
            5,
            "op-vote-bad-count",
            "bob",
            WitnessKind::OpCommit,
            vote.to_record("alice", 2),
        );
        assert!(
            matches!(broker.apply(&tampered), Err(PlaneError::ChainTampered(_))),
            "tampered admitted_count must fail closed"
        );
        assert_eq!(broker.admitted_count_at("op-c", 12_000), 0);
        assert_eq!(broker.applied_seq(), 0);
        // Nonce was not burned; genuine vote still succeeds.
        assert_eq!(broker.submit_vote(&vote), Ok(1));
    }
}
