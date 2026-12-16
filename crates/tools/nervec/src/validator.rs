//! Independent FOS-INV-57 binding validator (`nervec validate-binding`, `fos-mqo`).
//!
//! Deliberately independent of `codegen.rs`: validates binding execution traces
//! directly against DEC-87, §23.2, and Appendix D invariants so a defect shared by
//! generated client and server adapters is still caught.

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
                    let prev_floor = fenced_tokens.entry(lease_id.to_string()).or_insert(0);
                    if adv > *prev_floor {
                        *prev_floor = adv;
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

            _ => {}
        }
    }

    Ok(violations)
}

fn value_contains_str(val: &JsonValue, needle: &str) -> bool {
    match val {
        JsonValue::Str(s) => s.contains(needle),
        JsonValue::Array(items) => items.iter().any(|item| value_contains_str(item, needle)),
        JsonValue::Object(map) => map.values().any(|item| value_contains_str(item, needle)),
        _ => false,
    }
}
