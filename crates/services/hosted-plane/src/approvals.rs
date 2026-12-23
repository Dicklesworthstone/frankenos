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
            ("issued_at_ms", JsonValue::Int(self.issued_at_ms as i64)),
            ("expires_at_ms", JsonValue::Int(self.expires_at_ms as i64)),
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
    let mut receipt = vec![("witness_seq", JsonValue::Int(rec.seq as i64))];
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
    let mut receipt = vec![("witness_seq", JsonValue::Int(rec.seq as i64))];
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

const CHALLENGE: &str = "approval.challenge";
const VOTE: &str = "approval.vote";
const SPEND: &str = "approval.spend";
const RETURN: &str = "approval.return";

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
            ("cast_at_ms", JsonValue::Int(self.cast_at_ms as i64)),
            ("admitted_count", JsonValue::Int(admitted_count as i64)),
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

/// Challenges, votes and spent approvals. A server keeps it equal to its Witness
/// log: it drafts a change on a copy, records it, and then applies the record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalBroker {
    challenges: BTreeMap<String, ApprovalChallenge>,
    spent_nonces: BTreeSet<String>,
    /// Each admitted vote binds `(reviewer_principal_id, signed_expires_at_ms)` so
    /// re-issuing a challenge after expiry can never resurrect or extend prior votes.
    admitted_votes: BTreeMap<String, Vec<(String, u64)>>,
    neutral_spawners: BTreeSet<String>,
    spends: BTreeMap<String, Spend>,
    /// The last record of the log that this broker took in.
    applied_seq: u64,
}

impl ApprovalBroker {
    pub fn new() -> Self {
        Self::default()
    }

    /// The approvals that the log of a hosted server holds.
    pub fn from_records(records: &[WitnessRecord]) -> Result<Self, PlaneError> {
        let mut broker = Self::new();
        broker.register_neutral_spawner("init.supervisor");
        for rec in records {
            broker.apply(rec)?;
        }
        Ok(broker)
    }

    pub(crate) fn applied_seq(&self) -> u64 {
        self.applied_seq
    }

    /// Take in one record. A vote is judged again in full, so a record that this
    /// broker would not have written is refused and never becomes an approval.
    pub fn apply(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        self.take_in(rec)?;
        self.applied_seq = rec.seq;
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
                let admitted = self.submit_vote(&vote);
                let admitted = admitted.map_err(|e| damaged(e.to_string()))?;
                if admitted as u64 != number("admitted_count")?
                    || vote.reviewer.principal_id != rec.principal
                {
                    return Err(damaged("the vote does not lead to its count".into()));
                }
                let asked_by = self.challenge(&vote.operation_id).map(|ch| &ch.proposer_id);
                if field("asked_by").is_some() && text("asked_by").ok().as_ref() != asked_by {
                    return Err(damaged("the vote names somebody else who asked".into()));
                }
            }
            (WitnessKind::SessionEvent, Some(SPEND)) => {
                let spend = Spend {
                    op_id: rec.op_id.clone(),
                    principal: rec.principal.clone(),
                    method: text("method")?,
                    target: text("target")?,
                    seq: rec.seq,
                };
                self.spends.insert(text("operation_id")?, spend);
            }
            (WitnessKind::SessionEvent, Some(RETURN)) => {
                self.spends.remove(&text("operation_id")?);
            }
            _ => {}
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
        let terms_changed = self.challenges.get(&ch.operation_id).is_some_and(|prev| {
            prev.proposer_id != ch.proposer_id
                || prev.effect_identity != ch.effect_identity
                || prev.target_summary != ch.target_summary
                || prev.compensation_summary != ch.compensation_summary
        });
        if terms_changed {
            self.admitted_votes.remove(&ch.operation_id);
        } else if let Some(votes) = self.admitted_votes.get_mut(&ch.operation_id) {
            votes.retain(|(_, vote_exp)| *vote_exp >= ch.issued_at_ms);
        }
        self.challenges.insert(ch.operation_id.clone(), ch);
    }

    /// Submit a presence-signed review vote:
    /// - Rejects any change to the compensation summary or canonical challenge digest (`fos-2hpa`)!
    /// - Rejects stale/replayed presence nonces (`fos-x5o8`)!
    /// - Rejects self-review or proposer-controlled reviewers, while admitting an independent
    ///   reviewer sharing only a neutral spawner (`fos-x5o8`)!
    pub fn submit_vote(&mut self, vote: &ApprovalVote) -> Result<usize, ApprovalError> {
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

        if self
            .admitted_votes
            .get(&vote.operation_id)
            .is_some_and(|voters| {
                voters
                    .iter()
                    .any(|(p, exp)| p == &vote.reviewer.principal_id && *exp >= vote.cast_at_ms)
            })
        {
            return Err(ApprovalError::DependentReviewerRefused {
                reviewer: vote.reviewer.principal_id.clone(),
                reason: "reviewer already cast an admitted vote for this operation".into(),
            });
        }

        let vote_expires_at_ms = ch.expires_at_ms;
        // Spend the presence nonce atomically so replay is impossible!
        self.spent_nonces.insert(vote.presence_nonce.clone());
        let list = self
            .admitted_votes
            .entry(vote.operation_id.clone())
            .or_default();
        list.retain(|(_, exp)| *exp >= vote.cast_at_ms);
        if vote.approved {
            list.push((vote.reviewer.principal_id.clone(), vote_expires_at_ms));
        }
        Ok(list.len())
    }

    /// The request for an approval, if it is known.
    pub fn challenge(&self, operation_id: &str) -> Option<&ApprovalChallenge> {
        self.challenges.get(operation_id)
    }

    /// When this request stops waiting for votes, if it is known.
    pub fn expires_at_ms(&self, operation_id: &str) -> Option<u64> {
        self.challenges.get(operation_id).map(|ch| ch.expires_at_ms)
    }

    /// The votes that count now. None do on a clock that was set back to before
    /// the challenge, because expiry cannot be judged on it.
    pub fn admitted_count_at(&self, operation_id: &str, now_ms: u64) -> usize {
        let challenge = self.challenges.get(operation_id);
        if challenge.is_none_or(|ch| ch.issued_at_ms > now_ms) {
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

    let attempt_i64 = i64::try_from(attempt)
        .map_err(|_| PlaneError::InvalidInput("attempt exceeds i64::MAX".into()))?;
    let fos_x5o8 = puppet_refused && stale_refused && valid_admitted && replay_refused;
    let all_passed = fos_2hpa && fos_x5o8;
    Ok(JsonValue::obj(vec![
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::Int(attempt_i64)),
        ("embedding", JsonValue::str_val("Hosted")),
        ("fos_2hpa", JsonValue::Bool(fos_2hpa)),
        ("fos_x5o8", JsonValue::Bool(fos_x5o8)),
        (
            "admitted_votes",
            JsonValue::Int(broker.admitted_count("op-sec06-1") as i64),
        ),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}
