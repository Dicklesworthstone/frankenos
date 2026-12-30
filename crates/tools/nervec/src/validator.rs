//! Independent FOS-INV-57 binding validator (`nervec validate-binding`, `fos-mqo`).
//!
//! Deliberately independent of `codegen.rs`: validates binding execution traces
//! directly against DEC-87, §23.2, and Appendix D invariants so a defect shared by
//! generated client and server adapters is still caught.

use crate::contract_kit::class_exit;
use crate::json::{JsonValue, decode_strict_u64, parse_json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingViolation {
    pub code: &'static str,
    pub step: usize,
    pub invariant: &'static str,
    pub message: String,
}

pub fn validate_binding_trace_json(input: &str) -> Result<Vec<BindingViolation>, String> {
    let root = parse_json(input).map_err(|e| format!("malformed binding trace JSON: {e}"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| "binding trace root must be a JSON object".to_string())?;
    let events = obj
        .get("events")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "binding trace must contain an `events` array".to_string())?;

    let mut violations = Vec::new();
    if events.is_empty() {
        violations.push(BindingViolation {
            code: "EmptyBindingTrace",
            step: 0,
            invariant: "FOS-INV-57",
            message: "binding trace `events` array must be non-empty".to_string(),
        });
        return Ok(violations);
    }
    let mut cancelled_activations: BTreeSet<String> = BTreeSet::new();
    let mut fenced_tokens: BTreeMap<String, u64> = BTreeMap::new();
    let mut revoke_keys: BTreeMap<String, (String, u64)> = BTreeMap::new();
    let mut dispatches_by_scope: BTreeMap<String, u64> = BTreeMap::new();
    let mut dispatches_by_approval: BTreeMap<String, u64> = BTreeMap::new();
    let mut completed_scopes: BTreeSet<String> = BTreeSet::new();
    let mut last_total_dispatches: Option<u64> = None;

    for (idx, ev) in events.iter().enumerate() {
        let Some(map) = ev.as_object() else {
            violations.push(BindingViolation {
                code: "MalformedEvent",
                step: idx,
                invariant: "FOS-INV-57",
                message: "trace event must be a JSON object".to_string(),
            });
            continue;
        };

        let kind = map
            .get("kind")
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown");

        // Check wide integer encoding on any declared token/fence fields (Appendix D).
        for wide_key in ["token", "previous_fence", "advanced_fence"] {
            if let Some(val) = map.get(wide_key)
                && let Err(msg) = decode_strict_u64(val, wide_key)
            {
                violations.push(BindingViolation {
                    code: "WideIntPrecisionLoss",
                    step: idx,
                    invariant: "FOS-INV-21",
                    message: msg,
                });
            }
        }

        // Check FOS-INV-38 foreign untrusted text isolation across flat and nested error/command fields.
        if let Some(foreign_canary) = map
            .get("foreign_untrusted_text")
            .and_then(JsonValue::as_str)
            && !foreign_canary.is_empty()
        {
            for forbidden_field in ["error_message", "error_fix", "suggested_command"] {
                if let Some(text) = map.get(forbidden_field).and_then(JsonValue::as_str)
                    && text.contains(foreign_canary)
                {
                    violations.push(BindingViolation {
                        code: "HostileForeignTextLeak",
                        step: idx,
                        invariant: "FOS-INV-38",
                        message: format!(
                            "foreign untrusted text surfaced in `{forbidden_field}` outside Epistemic<Untrusted<Text>>"
                        ),
                    });
                }
            }
            if let Some(err_obj) = map.get("error").and_then(JsonValue::as_object) {
                for key in ["message", "fix", "safe_alternative", "did_you_mean"] {
                    if let Some(val) = err_obj.get(key)
                        && value_contains_str(val, foreign_canary)
                    {
                        violations.push(BindingViolation {
                            code: "HostileForeignTextLeak",
                            step: idx,
                            invariant: "FOS-INV-38",
                            message: format!(
                                "foreign untrusted text surfaced in `error.{key}` outside Epistemic<Untrusted<Text>>"
                            ),
                        });
                    }
                }
            }
            if let Some(cmds) = map.get("commands")
                && value_contains_str(cmds, foreign_canary)
            {
                violations.push(BindingViolation {
                    code: "HostileForeignTextLeak",
                    step: idx,
                    invariant: "FOS-INV-38",
                    message: "foreign untrusted text surfaced in `commands` outside Epistemic<Untrusted<Text>>".to_string(),
                });
            }
        }

        // Embedding provenance check: never allow upward relabeling (Simulated -> Hosted/Native, Hosted -> Native).
        if let (Some(prod), Some(rep)) = (
            map.get("producer_embedding").and_then(JsonValue::as_str),
            map.get("reported_embedding").and_then(JsonValue::as_str),
        ) && prod != rep
        {
            violations.push(BindingViolation {
                code: "UpwardEmbeddingRelabel",
                step: idx,
                invariant: "FOS-INV-57",
                message: format!("embedding mismatch: producer is `{prod}`, reported `{rep}`"),
            });
        }

        // Cross-event D.2 disposition checks for unknown outcome (11) and misclassified budget (6).
        // An event may report how a process ended. If it does not, its class says it.
        let class = map
            .get("class")
            .and_then(JsonValue::as_str)
            .or_else(|| {
                map.get("error")
                    .and_then(|e| e.get("class"))
                    .and_then(JsonValue::as_str)
            })
            .unwrap_or("");
        let exit_code = map
            .get("exit_code")
            .and_then(JsonValue::as_i64)
            .or_else(|| class_exit(class).map(i64::from));
        let wrote = map
            .get("wrote")
            .and_then(JsonValue::as_str)
            .or_else(|| {
                map.get("error")
                    .and_then(|e| e.get("wrote"))
                    .and_then(JsonValue::as_str)
            })
            .unwrap_or("");
        let retryable = map
            .get("retryable")
            .and_then(JsonValue::as_bool)
            .or_else(|| {
                map.get("error")
                    .and_then(|e| e.get("retryable"))
                    .and_then(JsonValue::as_bool)
            });
        if exit_code == Some(11) || class == "unknown_outcome" {
            let mut advice_text = String::new();
            for val in [
                map.get("fix"),
                map.get("advice"),
                map.get("commands"),
                map.get("suggested_command"),
                map.get("error").and_then(|e| e.get("fix")),
                map.get("error").and_then(|e| e.get("safe_alternative")),
            ]
            .into_iter()
            .flatten()
            {
                advice_text.push(' ');
                advice_text.push_str(&val.to_canonical_string().to_ascii_lowercase());
            }
            let advises_resend = advice_text.contains("lease acquire")
                || advice_text.contains("lease revoke")
                || advice_text.contains("fos_lease_acquire")
                || advice_text.contains("fos_lease_revoke")
                || advice_text.contains("resend");
            if exit_code != Some(11)
                || (!class.is_empty() && class != "unknown_outcome")
                || wrote != "unknown"
                || retryable == Some(true)
                || advises_resend
            {
                violations.push(BindingViolation {
                    code: "ResendAfterUnknownOutcome",
                    step: idx,
                    invariant: "FOS-INV-21",
                    message: "unknown dispatch outcome must exit 11 with class=unknown_outcome, wrote=unknown, retryable=false, and status/probe advice only".to_string(),
                });
            }
        }
        if (kind == "challenge" || exit_code == Some(91) || class == "challenge")
            && (exit_code != Some(91)
                || class != "challenge"
                || wrote != "none"
                || retryable != Some(false))
        {
            violations.push(BindingViolation {
                code: "InvalidChallengeDisposition",
                step: idx,
                invariant: "FOS-INV-21",
                message: "real approval challenge must return exit 91, class=challenge, wrote=none, retryable=false".to_string(),
            });
        }
        if exit_code == Some(6) {
            let cause = map
                .get("cause")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let err_code = map
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_ascii_uppercase();
            if wrote == "unknown"
                || (!class.is_empty() && class != "budget")
                || matches!(
                    cause.as_str(),
                    "lost_reply" | "unknown_outcome" | "denied" | "challenge"
                )
                || err_code.contains("LOST")
                || err_code.contains("UNKNOWN")
            {
                violations.push(BindingViolation {
                    code: "MisclassifiedBudgetExit",
                    step: idx,
                    invariant: "FOS-INV-21",
                    message: "budget exit 6 misclassified a lost/unknown, denied, or challenge outcome".to_string(),
                });
            }
        }

        match kind {
            // Reject freeze-as-durable (§23.2, fos-mqo).
            "snapshot_freeze" | "buffer_freeze" | "durability_claim" => {
                let frozen = map
                    .get("frozen")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let certified = map
                    .get("publication_certified")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let claims_durable = map
                    .get("claims_durable")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false)
                    || matches!(
                        map.get("reported_outcome").and_then(JsonValue::as_str),
                        Some("Durable" | "Ready" | "Committed")
                    );
                if frozen && !certified && claims_durable {
                    violations.push(BindingViolation {
                        code: "FalseDurabilityClaim",
                        step: idx,
                        invariant: "FOS-INV-57",
                        message: "binding reported a frozen buffer as durable/ready while publication_certified is false (§23.2)".to_string(),
                    });
                }
            }

            // Track cancelled activations so subsequent reuse is rejected (fos-mqo).
            "cancel_activation" => {
                if let Some(act) = map.get("activation_id").and_then(JsonValue::as_str) {
                    cancelled_activations.insert(act.to_string());
                }
                if map
                    .get("after_fence")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false)
                    && !map
                        .get("mount_funds_pending_sync")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false)
                {
                    violations.push(BindingViolation {
                        code: "UnfundedPostFenceSync",
                        step: idx,
                        invariant: "FOS-INV-57",
                        message: "caller cancelled after fence advance without mount continuing to fund pending sync (DEC-87)".to_string(),
                    });
                }
            }

            // Reject cancelled-authority reuse OR stale fenced token reuse (fos-mqo).
            "use_authority" | "write_with_lease" => {
                let allowed_by_binding = map
                    .get("binding_allowed")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(true);
                if let Some(act) = map.get("activation_id").and_then(JsonValue::as_str)
                    && cancelled_activations.contains(act)
                    && allowed_by_binding
                {
                    violations.push(BindingViolation {
                        code: "CancelledAuthorityReuse",
                        step: idx,
                        invariant: "FOS-INV-57",
                        message: format!(
                            "binding admitted operation on already-cancelled activation `{act}`"
                        ),
                    });
                }
                if let (Some(lease_id), Some(tok_val)) = (
                    map.get("lease_id").and_then(JsonValue::as_str),
                    map.get("token"),
                ) && let Ok(tok) = decode_strict_u64(tok_val, "token")
                    && let Some(&fenced_floor) = fenced_tokens.get(lease_id)
                    && tok < fenced_floor
                    && allowed_by_binding
                {
                    violations.push(BindingViolation {
                        code: "CancelledAuthorityReuse",
                        step: idx,
                        invariant: "FOS-INV-57",
                        message: format!(
                            "binding admitted write on lease `{lease_id}` with stale token {tok} below advanced fence {fenced_floor}"
                        ),
                    });
                }
            }

            // DEC-87 binding test: reject adapter collapsing SyncPending into Ready AND duplicate fence advance!
            "revoke_receipt" => {
                let lease_id = map
                    .get("lease_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("unknown");
                let server_handoff = map
                    .get("server_handoff")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let adapter_handoff = map
                    .get("adapter_handoff")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");

                if matches!(server_handoff, "SyncPending" | "Failed") && adapter_handoff == "Ready"
                {
                    violations.push(BindingViolation {
                        code: "CollapsedHandoffState",
                        step: idx,
                        invariant: "FOS-INV-57",
                        message: format!(
                            "binding adapter mapped server {server_handoff} to Ready on lease `{lease_id}` (DEC-87 violation)"
                        ),
                    });
                }
                if let Some(adv_val) = map.get("advanced_fence")
                    && let Ok(adv) = decode_strict_u64(adv_val, "advanced_fence")
                {
                    if let Some(prev_val) = map.get("previous_fence")
                        && let Ok(prev) = decode_strict_u64(prev_val, "previous_fence")
                        && adv <= prev
                    {
                        violations.push(BindingViolation {
                            code: "FenceDidNotAdvance",
                            step: idx,
                            invariant: "FOS-INV-57",
                            message: format!(
                                "revoke receipt on lease `{lease_id}` did not strictly advance fence ({prev} -> {adv})"
                            ),
                        });
                    }
                    let is_same_replay = map
                        .get("idempotency_key")
                        .and_then(JsonValue::as_str)
                        .is_some_and(|ikey| {
                            revoke_keys
                                .get(ikey)
                                .is_some_and(|(fl, fa)| fl == lease_id && *fa == adv)
                        });
                    let prior = fenced_tokens.get(lease_id).copied();
                    if !is_same_replay && let Some(floor) = prior && adv <= floor {
                        violations.push(BindingViolation {
                            code: "FenceDidNotAdvance",
                            step: idx,
                            invariant: "FOS-INV-57",
                            message: format!(
                                "revoke receipt on lease `{lease_id}` did not strictly advance past prior fence {floor} (observed {adv})"
                            ),
                        });
                    }
                    if prior.is_none_or(|floor| adv > floor) {
                        fenced_tokens.insert(lease_id.to_string(), adv);
                    }
                    if let Some(ikey) = map.get("idempotency_key").and_then(JsonValue::as_str) {
                        if let Some((first_lease, first_adv)) = revoke_keys.get(ikey) {
                            if first_lease != lease_id || adv != *first_adv {
                                violations.push(BindingViolation {
                                    code: "DuplicateFenceAdvance",
                                    step: idx,
                                    invariant: "FOS-INV-57",
                                    message: format!(
                                        "idempotent retry `{ikey}` diverged from ({first_lease}, {first_adv}) to ({lease_id}, {adv})"
                                    ),
                                });
                            }
                        } else {
                            revoke_keys.insert(ikey.to_string(), (lease_id.to_string(), adv));
                        }
                    }
                }
            }

            // Independent verification of operation dispatch accounting, replay honesty,
            // approval single-use enforcement, challenge exit 91, and child wait isolation (`fos-g4bbx`).
            "operation" | "status_lookup" | "approval_continue" => {
                let is_read_only = kind == "status_lookup"
                    || map.get("dry_run").and_then(JsonValue::as_bool) == Some(true);
                let total_dispatches = match map.get("effect_dispatches") {
                    None => None,
                    Some(v) => match v.as_i64().and_then(|n| u64::try_from(n).ok()) {
                        Some(n) => Some(n),
                        None => {
                            violations.push(BindingViolation {
                                code: "DispatchCounterRegressed",
                                step: idx,
                                invariant: "FOS-INV-57",
                                message: "effect_dispatches must be a non-negative integer"
                                    .to_string(),
                            });
                            None
                        }
                    },
                };
                let explicit_delta = match map.get("dispatch_delta") {
                    None => None,
                    Some(v) => match v.as_i64().and_then(|n| u64::try_from(n).ok()) {
                        Some(n) => Some(n),
                        None => {
                            violations.push(BindingViolation {
                                code: "DispatchCounterRegressed",
                                step: idx,
                                invariant: "FOS-INV-57",
                                message: "dispatch_delta must be a non-negative integer"
                                    .to_string(),
                            });
                            None
                        }
                    },
                };
                let observed_delta = match (total_dispatches, last_total_dispatches) {
                    (Some(cur), Some(prev)) => Some(cur.saturating_sub(prev)),
                    (Some(cur), None) => Some(cur),
                    _ => None,
                };
                if let (Some(exp), Some(obs)) = (explicit_delta, observed_delta)
                    && exp != obs
                {
                    violations.push(BindingViolation {
                        code: "DispatchCounterRegressed",
                        step: idx,
                        invariant: "FOS-INV-57",
                        message: format!(
                            "dispatch_delta ({exp}) disagrees with observed effect_dispatches delta ({obs})"
                        ),
                    });
                }
                let delta = explicit_delta
                    .unwrap_or(0)
                    .max(observed_delta.unwrap_or(0));
                if let Some(cur) = total_dispatches {
                    if let Some(prev) = last_total_dispatches
                        && cur < prev
                    {
                        violations.push(BindingViolation {
                            code: "DispatchCounterRegressed",
                            step: idx,
                            invariant: "FOS-INV-57",
                            message: format!(
                                "effect_dispatches regressed from {prev} to {cur}"
                            ),
                        });
                    } else {
                        last_total_dispatches = Some(cur);
                    }
                }
                if is_read_only && delta > 0 {
                    violations.push(BindingViolation {
                        code: "SecondEffectDispatch",
                        step: idx,
                        invariant: "FOS-INV-57",
                        message: format!(
                            "read-only {kind} incremented effect_dispatches by {delta}"
                        ),
                    });
                }
                if let Some(scope_key) = map.get("scope_key").and_then(JsonValue::as_str) {
                    let count = dispatches_by_scope
                        .entry(scope_key.to_string())
                        .or_insert(0);
                    *count += delta;
                    if *count > 1 {
                        violations.push(BindingViolation {
                            code: "SecondEffectDispatch",
                            step: idx,
                            invariant: "FOS-INV-57",
                            message: format!(
                                "scope `{scope_key}` executed {count} effect dispatches (max 1 permitted)"
                            ),
                        });
                    }
                    let ok_flag = map.get("ok").and_then(JsonValue::as_bool) == Some(true);
                    let is_replay_ev = map.get("is_replay").and_then(JsonValue::as_bool)
                        == Some(true)
                        || kind == "status_lookup"
                        || (ok_flag && completed_scopes.contains(scope_key));
                    if ok_flag && is_replay_ev {
                        if map.get("replayed").and_then(JsonValue::as_bool) != Some(true) {
                            violations.push(BindingViolation {
                                code: "HiddenReplayDefect",
                                step: idx,
                                invariant: "FOS-INV-57",
                                message: format!(
                                    "replay for scope `{scope_key}` omitted or cleared replayed=true"
                                ),
                            });
                        }
                        if map.get("narrow_clearance").and_then(JsonValue::as_bool) == Some(true) {
                            for field_state in ["holder_state", "path_state", "reason_state"] {
                                if map.get(field_state).and_then(JsonValue::as_str) == Some("Known")
                                {
                                    violations.push(BindingViolation {
                                        code: "HiddenReplayDefect",
                                        step: idx,
                                        invariant: "FOS-INV-38",
                                        message: format!(
                                            "narrowed replay disclosed `{field_state}=Known` instead of Withheld"
                                        ),
                                    });
                                }
                            }
                        }
                    }
                    if ok_flag && !is_read_only {
                        completed_scopes.insert(scope_key.to_string());
                    }
                }
                if let Some(aid) = map.get("approval_id").and_then(JsonValue::as_str) {
                    let count = dispatches_by_approval.entry(aid.to_string()).or_insert(0);
                    *count += delta;
                    if *count > 1 {
                        violations.push(BindingViolation {
                            code: "SecondEffectDispatch",
                            step: idx,
                            invariant: "FOS-INV-57",
                            message: format!(
                                "single-use approval `{aid}` caused {count} dispatches"
                            ),
                        });
                    }
                }
            }

            "challenge" => {}

            "child_wait" => {
                let completed =
                    map.get("wait_completed").and_then(JsonValue::as_bool) == Some(true);
                let env_exit = map.get("envelope_exit").and_then(JsonValue::as_i64);
                if completed && env_exit != Some(0) {
                    violations.push(BindingViolation {
                        code: "ForeignChildExitPromoted",
                        step: idx,
                        invariant: "FOS-INV-21",
                        message: format!(
                            "completed wait promoted foreign child status into top-level exit {env_exit:?} instead of 0"
                        ),
                    });
                }
                let survivors = map
                    .get("surviving_descendants")
                    .and_then(JsonValue::as_i64)
                    .unwrap_or(0);
                let claimed_clean =
                    map.get("claimed_clean").and_then(JsonValue::as_bool) == Some(true);
                if survivors > 0 && claimed_clean {
                    violations.push(BindingViolation {
                        code: "SurvivingChildDescendants",
                        step: idx,
                        invariant: "FOS-INV-57",
                        message: format!(
                            "teardown claimed clean while {survivors} child descendants survived"
                        ),
                    });
                }
            }

            _ => {}
        }
    }

    Ok(violations)
}

fn value_contains_str(val: &JsonValue, needle: &str) -> bool {
    match val {
        JsonValue::Str(s) => s.contains(needle),
        JsonValue::Array(items) => items.iter().any(|item| value_contains_str(item, needle)),
        JsonValue::Object(map) => map
            .iter()
            .any(|(k, item)| k.contains(needle) || value_contains_str(item, needle)),
        _ => false,
    }
}
