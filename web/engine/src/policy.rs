//! The policy engines the kernel links, and the guest log's hash chain.
use crate::json::JsonValue;
use crate::{Reply, hex, list, n, name, num, obj, s, text};
use fos_frame_sync::AllocBudget;
use fos_nucleus_region::labels::{
    CAT_PUBLIC, CAT_REPO_FIRST_PARTY, CAT_SECRET_CRED, Clearance, InfoLabel, Integrity,
    LabelPolicyEngine, SinkPolicy, TAINT_EXTERNAL_TEXT, TAINT_NONE,
};
use fos_nucleus_region::warden::{
    ApprovalGrant, DecisionContext, EffectClass, EffectCommitment, EffectFamily, EffectIdentity,
    EffectProposal, ExecutionProvenance, IndependentReceiver, IntentLog, MediationPosture,
    ReceiptOutcome, RepoRefScope, ResolvedTarget, RetryResolution, StandingGrant, WardenEngine,
    compute_identity_hash,
};
use fos_refine::sha256::Sha256;

const SEC: u64 = 1_000_000_000;
const EXPIRES: u64 = 3_600 * SEC;

/// One repository push, described the way Warden sees it. The commit is part of its identity.
fn push(scope: RepoRefScope, commit: u64, key: u64) -> EffectProposal {
    let mut operation_key = [0u8; 32];
    operation_key[..8].copy_from_slice(&key.to_le_bytes());
    EffectProposal {
        identity: EffectIdentity {
            family: EffectFamily::RepoPublish,
            class: EffectClass::R2,
            session_principal: 42,
            session_id: 100,
            zone_id: 7,
            execution: ExecutionProvenance {
                principal_generation: 3,
                manifest_digest: [0xab; 32],
                execution_generation: 1,
                full_coverage: true,
            },
            target: ResolvedTarget::RepoRef {
                repo_id: 1,
                ref_scope: scope,
                ref_name_hash: scope as u64,
                expected_old_oid: 10,
                target_new_oid: commit,
            },
            commitment: EffectCommitment::FrozenEffect {
                payload_digest: [0xcd; 32],
                payload_size: 256,
            },
            broker_id: 9,
            contract_version: 1,
        },
        context: DecisionContext {
            region_id: 1,
            trace_id: 100,
            effective_label_conf: 1,
            effective_label_taint: 0,
            qty_bytes: 256,
            qty_calls: 1,
            qty_cost: 1,
            operation_key,
            has_compensation: true,
            deadline_ns: EXPIRES,
            policy_epoch: 11,
            decision_snapshot_seq: 1,
        },
    }
}

/// One agent, one standing grant for pushes to staging, one broker, and a remote that counts what
/// reaches it. Each step is `push`, `approve`, `settle` or `audit`.
pub fn warden(req: &JsonValue) -> Reply {
    let mut alloc = AllocBudget::unlimited();
    let mut eng = WardenEngine::new(11, 3, MediationPosture::HostedBrokeredEffects);
    // The log on this page has room for every push that a visitor makes, and never restarts.
    let epoch = 1;
    let log = IntentLog::Durable {
        epoch,
        room: u64::MAX,
    };
    eng.report_intent_log(log).map_err(|e| name(&e))?;
    let mut remote = IndependentReceiver::new();
    let uses = num(req, "uses")?;
    eng.register_standing_grant(
        StandingGrant {
            grant_id: 30,
            family: EffectFamily::RepoPublish,
            broker_id: 9,
            session_principal: 42,
            session_id: 100,
            zone_id: 7,
            repo_scope_filter: Some(RepoRefScope::Staging),
            max_conf: 1,
            forbidden_taint: 0xff,
            policy_epoch: 11,
            principal_generation: 3,
            requires_full_coverage: true,
            max_uses: uses,
            uses_remaining: uses,
            max_bytes: 1 << 20,
            bytes_remaining: 1 << 20,
            max_cost: 100,
            cost_remaining: 100,
            expires_ns: EXPIRES,
            revoked: false,
        },
        &mut alloc,
    )
    .map_err(|e| name(&e))?;
    let mut rows = Vec::new();
    let mut now = SEC;
    let mut approvals: u64 = 0;
    for step in list(req, "steps")? {
        now = now
            .checked_add(SEC / 10)
            .ok_or_else(|| "timestamp overflow".to_owned())?;
        let mut row: Vec<(&str, JsonValue)> = Vec::new();
        let proposal = || -> Result<EffectProposal, String> {
            let scope = match text(step, "ref")? {
                "staging" => RepoRefScope::Staging,
                "main" => RepoRefScope::MainBranch,
                other => return Err(format!("unknown ref {other}")),
            };
            Ok(push(
                scope,
                num(step, "commit")?,
                num(step, "key").unwrap_or(0),
            ))
        };
        let flag = |key: &str| step.get(key).and_then(JsonValue::as_bool) == Some(true);
        match text(step, "do")? {
            "audit" => eng.observe_audit_degraded(flag("degraded")),
            "approve" => {
                approvals = approvals
                    .checked_add(1)
                    .ok_or_else(|| "approval id overflow".to_owned())?;
                let grant_id = 100u64
                    .checked_add(approvals)
                    .ok_or_else(|| "grant id overflow".to_owned())?;
                let id = compute_identity_hash(&proposal()?.identity);
                eng.register_approval_grant(
                    ApprovalGrant {
                        grant_id,
                        approval_id: approvals,
                        identity_hash: id,
                        session_principal: 42,
                        session_id: 100,
                        zone_id: 7,
                        broker_id: 9,
                        policy_epoch: 11,
                        principal_generation: 3,
                        execution_generation: 1,
                        max_uses: 1,
                        uses_remaining: 1,
                        max_bytes: 4096,
                        bytes_remaining: 4096,
                        max_cost: 10,
                        cost_remaining: 10,
                        expires_ns: EXPIRES,
                        human_signed_display_verified: true,
                        revoked: false,
                    },
                    &mut alloc,
                )
                .map_err(|e| name(&e))?;
                row.push(("identity", s(hex(&id[..6]))));
            }
            "push" => {
                let p = proposal()?;
                let id = compute_identity_hash(&p.identity);
                row.push(("identity", s(hex(&id[..6]))));
                match eng.reserve_permit_and_intent(&p, now, &mut alloc) {
                    Err(e) => row.push(("refused", s(name(&e)))),
                    Ok(RetryResolution::ExistingIntent { intent_id, receipt }) => {
                        row.push(("existing", n(intent_id)));
                        let receipt = receipt.map_or(JsonValue::Null, |r| s(name(&r)));
                        row.push(("receipt", receipt));
                    }
                    Ok(RetryResolution::FreshReservation {
                        permit_id,
                        intent_id,
                    }) => {
                        let probe = now + 30 * SEC;
                        // The broker asks once before the log entry is on disk, and is refused.
                        let early = eng.broker_dispatch(
                            permit_id,
                            9,
                            now,
                            false,
                            probe,
                            &mut remote,
                            &mut alloc,
                        );
                        let early = early.err().map_or(JsonValue::Null, |e| s(name(&e)));
                        row.push(("early", early));
                        // The log has it, and says for which dispatch.
                        let mut kept = eng.intents().iter();
                        let kept = kept.find(|i| i.intent_id == intent_id);
                        let ack = kept.ok_or("no such intent")?.acknowledged_by(epoch);
                        eng.acknowledge_intent(ack).map_err(|e| name(&e))?;
                        let sent = eng.broker_dispatch(
                            permit_id,
                            9,
                            now,
                            flag("lost"),
                            probe,
                            &mut remote,
                            &mut alloc,
                        );
                        row.push(("intent", n(intent_id)));
                        let sent = sent.map_err(|e| name(&e))?;
                        row.push(("receipt", s(name(&sent.outcome))));
                    }
                }
            }
            "settle" => {
                let intent = num(step, "intent")?;
                let outcome = ReceiptOutcome::Confirmed;
                match eng.resolve_unknown_receipt(intent, outcome, now, &mut alloc) {
                    Ok(r) => row.push(("receipt", s(name(&r.outcome)))),
                    Err(e) => row.push(("refused", s(name(&e)))),
                }
            }
            other => return Err(format!("unknown step {other}")),
        }
        eng.verify_invariants(&remote)
            .map_err(|e| format!("{e:?}"))?;
        row.push(("arrived", n(remote.dispatches().len() as u64)));
        let now = eng.capture_snapshot(&mut alloc).map_err(|e| name(&e))?;
        let left = now
            .standing_grants
            .as_slice()
            .first()
            .map_or(0, |grant| grant.uses_remaining);
        row.push(("left", n(left)));
        rows.push(obj(row));
    }
    Ok(vec![("steps", JsonValue::Array(rows))])
}

/// An agent, the things it may read and the places it may send to. Reading raises its label.
pub fn labels(req: &JsonValue) -> Reply {
    const AGENT: u64 = 1;
    let mut alloc = AllocBudget::unlimited();
    let mut eng = LabelPolicyEngine::new(1);
    let start = InfoLabel::new(CAT_PUBLIC, Integrity::Agent, TAINT_NONE);
    let clearance = Clearance {
        max_conf: CAT_REPO_FIRST_PARTY | CAT_SECRET_CRED,
        min_integrity: Integrity::Untrusted,
        allowed_taint: TAINT_EXTERNAL_TEXT,
    };
    eng.add_node(AGENT, start, clearance, &mut alloc)
        .map_err(|e| name(&e))?;
    // The open web takes public data only. The staging branch takes your code but no secrets. The
    // main branch also refuses anything a stranger's text had a hand in.
    for (sink_id, max_conf, min_integrity, forbidden_taint) in [
        (1, CAT_PUBLIC, Integrity::Untrusted, TAINT_NONE),
        (2, CAT_REPO_FIRST_PARTY, Integrity::Untrusted, TAINT_NONE),
        (
            3,
            CAT_REPO_FIRST_PARTY,
            Integrity::Agent,
            TAINT_EXTERNAL_TEXT,
        ),
    ] {
        let sink = SinkPolicy {
            sink_id,
            max_conf,
            min_integrity,
            forbidden_taint,
            allows_endorsement: false,
        };
        eng.add_sink(sink, &mut alloc).map_err(|e| name(&e))?;
    }
    let mut rows = Vec::new();
    for step in list(req, "steps")? {
        let mut row = Vec::new();
        match (text(step, "do")?, text(step, "what")?) {
            ("read", what) => {
                let label = match what {
                    "repo" => InfoLabel::new(CAT_REPO_FIRST_PARTY, Integrity::Agent, TAINT_NONE),
                    "web" => InfoLabel::new(CAT_PUBLIC, Integrity::Untrusted, TAINT_EXTERNAL_TEXT),
                    "secret" => InfoLabel::new(CAT_SECRET_CRED, Integrity::Operator, TAINT_NONE),
                    other => return Err(format!("unknown source {other}")),
                };
                eng.private_read_and_propagate(AGENT, label, &mut alloc)
                    .map_err(|e| name(&e))?;
            }
            ("send", what) => {
                let sink = match what {
                    "web" => 1,
                    "staging" => 2,
                    "main" => 3,
                    other => return Err(format!("unknown sink {other}")),
                };
                if let Err(e) = eng.evaluate_sink(AGENT, sink, 0, None, &mut alloc) {
                    row.push(("refused", s(name(&e))));
                }
            }
            (other, _) => return Err(format!("unknown step {other}")),
        }
        eng.verify_invariants().map_err(|e| format!("{e:?}"))?;
        let now = eng.node(AGENT).map_err(|e| name(&e))?.effective_label;
        row.push(("conf", n(now.conf)));
        row.push(("integrity", s(name(&now.integrity))));
        row.push(("taint", n(u64::from(now.taint))));
        row.push(("sent", n(eng.sink_outputs_emitted())));
        rows.push(obj(row));
    }
    Ok(vec![("steps", JsonValue::Array(rows))])
}

/// The guest log's chain: each record is 32 bytes, and each hash also covers the hash before it.
/// The layout is the one `scripts/guest_console.py` checks against the guest's disk.
pub fn witness(req: &JsonValue) -> Reply {
    let mut link = [0u8; 32];
    let mut out = Vec::new();
    for rec in list(req, "records")? {
        let byte = |key| u8::try_from(num(rec, key)?).map_err(|e| e.to_string());
        let mut body = [0u8; 32];
        body[..8].copy_from_slice(b"FOSWIT01");
        let seq = u32::try_from(num(rec, "seq")?).map_err(|e| e.to_string())?;
        body[8..12].copy_from_slice(&seq.to_le_bytes());
        body[12] = byte("kind")?;
        body[14] = byte("decision")?;
        body[15] = byte("outcome")?;
        let target = text(rec, "target")?.as_bytes();
        let len = target.len().min(16);
        body[16..16 + len].copy_from_slice(&target[..len]);
        let mut h = Sha256::new();
        h.update(&link);
        h.update(&body);
        link = h.finalize();
        out.push(s(hex(&link[..8])));
    }
    Ok(vec![("hashes", JsonValue::Array(out))])
}
