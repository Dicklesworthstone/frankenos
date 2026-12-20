//! `SEC.06 G2` (`fos-w7zqs`: `fos-2hpa`, `fos-x5o8`, `fos-qxau`):
//! Warden R2/R3 approval broker — canonical challenge & compensation-summary
//! authentication, presence-nonce replay refusal, proposer-controlled reviewer
//! rejection, and independent-reviewer admission sharing only a neutral spawner.
#![forbid(unsafe_code)]

use crate::json::JsonValue;
use crate::witness::{PlaneError, ProfileJail};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalChallenge {
    pub operation_id: String,
    pub proposer_id: String,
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

#[derive(Debug, Default)]
pub struct ApprovalBroker {
    challenges: BTreeMap<String, ApprovalChallenge>,
    spent_nonces: BTreeSet<String>,
    /// Each admitted vote binds `(reviewer_principal_id, signed_expires_at_ms)` so
    /// re-issuing a challenge after expiry can never resurrect or extend prior votes.
    admitted_votes: BTreeMap<String, Vec<(String, u64)>>,
    neutral_spawners: BTreeSet<String>,
}

impl ApprovalBroker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_neutral_spawner(&mut self, spawner_id: &str) {
        self.neutral_spawners.insert(spawner_id.to_string());
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_challenge(
        &mut self,
        operation_id: &str,
        proposer_id: &str,
        effect_identity: &str,
        target_summary: &str,
        compensation_summary: &str,
        presence_nonce: &str,
        issued_at_ms: u64,
        ttl_ms: u64,
    ) -> ApprovalChallenge {
        let expires_at_ms = issued_at_ms.saturating_add(ttl_ms);
        let canonical_digest = ApprovalChallenge::compute_digest(
            operation_id,
            proposer_id,
            effect_identity,
            target_summary,
            compensation_summary,
            presence_nonce,
            expires_at_ms,
        );
        let ch = ApprovalChallenge {
            operation_id: operation_id.to_string(),
            proposer_id: proposer_id.to_string(),
            effect_identity: effect_identity.to_string(),
            target_summary: target_summary.to_string(),
            compensation_summary: compensation_summary.to_string(),
            presence_nonce: presence_nonce.to_string(),
            issued_at_ms,
            expires_at_ms,
            canonical_digest,
        };
        let terms_changed = self.challenges.get(operation_id).is_some_and(|prev| {
            prev.proposer_id != proposer_id
                || prev.effect_identity != effect_identity
                || prev.target_summary != target_summary
                || prev.compensation_summary != compensation_summary
        });
        if terms_changed {
            self.admitted_votes.remove(operation_id);
        } else if let Some(votes) = self.admitted_votes.get_mut(operation_id) {
            votes.retain(|(_, vote_exp)| *vote_exp >= issued_at_ms);
        }
        self.challenges.insert(operation_id.to_string(), ch.clone());
        ch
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

    pub fn admitted_count_at(&self, operation_id: &str, now_ms: u64) -> usize {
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
    let ch1 = broker.issue_challenge(
        "op-sec06-1",
        "agent-proposer",
        &blake3_hex(format!("effect:deploy-prod:{canary}").as_bytes()),
        "slot-b:/boot",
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
