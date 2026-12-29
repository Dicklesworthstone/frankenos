//! DEC-87 interface evolution compatibility checker (`nervec check --against`, `fos-mqo`).
//!
//! Independently compares an old and new `.nerve` AST within the same `name@major`
//! and rejects breaking changes in either direction.

use crate::ast::{InterfaceDef, MethodDef, ServiceDef};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakingChange {
    pub code: &'static str,
    pub subject: String,
    pub message: String,
}

pub fn check_evolution(old: &InterfaceDef, new: &InterfaceDef) -> Vec<BreakingChange> {
    let mut findings = Vec::new();

    if old.name != new.name {
        findings.push(BreakingChange {
            code: "InterfaceRenamed",
            subject: format!("{} -> {}", old.name, new.name),
            message: format!(
                "interface name changed from `{}` to `{}`",
                old.name, new.name
            ),
        });
        return findings;
    }

    if old.major != new.major {
        // Different major version is allowed to break, but must be served alongside predecessor.
        return findings;
    }

    // Check records: existing fields cannot be removed or retyped; new fields must be optional.
    let new_records: BTreeMap<&str, _> = new.records.iter().map(|r| (r.name.as_str(), r)).collect();
    for old_r in &old.records {
        match new_records.get(old_r.name.as_str()) {
            None => findings.push(BreakingChange {
                code: "RemovedRecord",
                subject: old_r.name.clone(),
                message: format!("record `{}` removed within same major version", old_r.name),
            }),
            Some(new_r) => {
                let new_fields: BTreeMap<&str, _> =
                    new_r.fields.iter().map(|f| (f.name.as_str(), f)).collect();
                let old_field_names: BTreeMap<&str, _> =
                    old_r.fields.iter().map(|f| (f.name.as_str(), f)).collect();
                for (idx, of) in old_r.fields.iter().enumerate() {
                    match new_fields.get(of.name.as_str()) {
                        None => findings.push(BreakingChange {
                            code: "RemovedRecordField",
                            subject: format!("{}.{}", old_r.name, of.name),
                            message: format!("field `{}.{}` removed", old_r.name, of.name),
                        }),
                        Some(nf) => {
                            let new_pos = new_r
                                .fields
                                .iter()
                                .position(|f| f.name == of.name)
                                .unwrap_or(idx);
                            if new_pos != idx {
                                findings.push(BreakingChange {
                                    code: "ReorderedRecordFields",
                                    subject: format!("{}.{}", old_r.name, of.name),
                                    message: format!(
                                        "field `{}.{}` moved from index {idx} to {new_pos} (Appendix D freezes field order)",
                                        old_r.name, of.name
                                    ),
                                });
                            }
                            if of.ty.canonical_name() != nf.ty.canonical_name() {
                                findings.push(BreakingChange {
                                    code: "ChangedFieldType",
                                    subject: format!("{}.{}", old_r.name, of.name),
                                    message: format!(
                                        "field `{}.{}` changed type from `{}` to `{}`",
                                        old_r.name,
                                        of.name,
                                        of.ty.canonical_name(),
                                        nf.ty.canonical_name()
                                    ),
                                });
                            }
                        }
                    }
                }
                for nf in &new_r.fields {
                    if !old_field_names.contains_key(nf.name.as_str()) && !nf.ty.is_optional() {
                        findings.push(BreakingChange {
                            code: "AddedRequiredRecordField",
                            subject: format!("{}.{}", new_r.name, nf.name),
                            message: format!(
                                "new field `{}.{}` must be Option<T> within same major version",
                                new_r.name, nf.name
                            ),
                        });
                    }
                }
            }
        }
    }

    // Check enums: variants cannot be removed; closed enums cannot gain variants.
    let new_enums: BTreeMap<&str, _> = new.enums.iter().map(|e| (e.name.as_str(), e)).collect();
    for old_e in &old.enums {
        match new_enums.get(old_e.name.as_str()) {
            None => findings.push(BreakingChange {
                code: "RemovedEnum",
                subject: old_e.name.clone(),
                message: format!("enum `{}` removed within same major version", old_e.name),
            }),
            Some(new_e) => {
                if old_e.is_open && !new_e.is_open {
                    findings.push(BreakingChange {
                        code: "OpenedToClosedEnum",
                        subject: old_e.name.clone(),
                        message: format!(
                            "open enum `{}` cannot become closed within same major version",
                            old_e.name
                        ),
                    });
                } else if !old_e.is_open && new_e.is_open {
                    findings.push(BreakingChange {
                        code: "ClosedToOpenEnum",
                        subject: old_e.name.clone(),
                        message: format!(
                            "closed enum `{}` cannot become open within same major version",
                            old_e.name
                        ),
                    });
                }
                if old_e.is_open
                    && new_e.is_open
                    && old_e.unknown_fallback != new_e.unknown_fallback
                {
                    findings.push(BreakingChange {
                        code: "ChangedUnknownFallback",
                        subject: old_e.name.clone(),
                        message: format!(
                            "open enum `{}` changed unknown_fallback from {:?} to {:?}",
                            old_e.name, old_e.unknown_fallback, new_e.unknown_fallback
                        ),
                    });
                }
                for (idx, v) in old_e.variants.iter().enumerate() {
                    match new_e.variants.iter().position(|nv| nv == v) {
                        None => findings.push(BreakingChange {
                            code: "RemovedEnumVariant",
                            subject: format!("{}::{}", old_e.name, v),
                            message: format!("enum variant `{}::{v}` removed", old_e.name),
                        }),
                        Some(new_pos) if new_pos != idx => findings.push(BreakingChange {
                            code: "ReorderedEnumVariants",
                            subject: format!("{}::{}", old_e.name, v),
                            message: format!(
                                "enum variant `{}::{v}` moved from position {idx} to {new_pos} within same major version",
                                old_e.name
                            ),
                        }),
                        Some(_) => {}
                    }
                }
                for v in &new_e.variants {
                    if !old_e.variants.contains(v) && (!old_e.is_open || !new_e.is_open) {
                        findings.push(BreakingChange {
                            code: "ClosedEnumAddedVariant",
                            subject: format!("{}::{}", new_e.name, v),
                            message: format!(
                                "cannot add variant `{}::{v}` to closed enum without open+unknown_fallback (§23.2)",
                                new_e.name
                            ),
                        });
                    }
                }
            }
        }
    }

    // Check error definitions: cannot remove error, change error class, or break error fields.
    let new_errors: BTreeMap<&str, _> = new.errors.iter().map(|e| (e.name.as_str(), e)).collect();
    for old_err in &old.errors {
        match new_errors.get(old_err.name.as_str()) {
            None => findings.push(BreakingChange {
                code: "RemovedErrorDef",
                subject: old_err.name.clone(),
                message: format!("error `{}` removed within same major version", old_err.name),
            }),
            Some(new_err) => {
                if old_err.class != new_err.class {
                    findings.push(BreakingChange {
                        code: "ChangedErrorClass",
                        subject: old_err.name.clone(),
                        message: format!(
                            "error `{}` changed class from `{}` to `{}`",
                            old_err.name, old_err.class, new_err.class
                        ),
                    });
                }
                let new_fields: BTreeMap<&str, _> = new_err
                    .fields
                    .iter()
                    .map(|f| (f.name.as_str(), f))
                    .collect();
                let old_fields: BTreeMap<&str, _> = old_err
                    .fields
                    .iter()
                    .map(|f| (f.name.as_str(), f))
                    .collect();
                for (idx, of) in old_err.fields.iter().enumerate() {
                    match new_fields.get(of.name.as_str()) {
                        None => findings.push(BreakingChange {
                            code: "RemovedErrorField",
                            subject: format!("{}.{}", old_err.name, of.name),
                            message: format!("error field `{}.{}` removed", old_err.name, of.name),
                        }),
                        Some(nf) => {
                            let new_pos = new_err
                                .fields
                                .iter()
                                .position(|f| f.name == of.name)
                                .unwrap_or(idx);
                            if new_pos != idx {
                                findings.push(BreakingChange {
                                    code: "ReorderedErrorFields",
                                    subject: format!("{}.{}", old_err.name, of.name),
                                    message: format!(
                                        "error field `{}.{}` moved from index {idx} to {new_pos} (Appendix D freezes field order)",
                                        old_err.name, of.name
                                    ),
                                });
                            }
                            if of.ty.canonical_name() != nf.ty.canonical_name() {
                                findings.push(BreakingChange {
                                    code: "ChangedErrorFieldType",
                                    subject: format!("{}.{}", old_err.name, of.name),
                                    message: format!(
                                        "error field `{}.{}` changed type from `{}` to `{}`",
                                        old_err.name,
                                        of.name,
                                        of.ty.canonical_name(),
                                        nf.ty.canonical_name()
                                    ),
                                });
                            }
                        }
                    }
                }
                for nf in &new_err.fields {
                    if !old_fields.contains_key(nf.name.as_str()) && !nf.ty.is_optional() {
                        findings.push(BreakingChange {
                            code: "AddedRequiredErrorField",
                            subject: format!("{}.{}", new_err.name, nf.name),
                            message: format!(
                                "new error field `{}.{}` must be Option<T> within same major version",
                                new_err.name, nf.name
                            ),
                        });
                    }
                }
            }
        }
    }

    // Check services and methods.
    let new_services: BTreeMap<&str, &ServiceDef> =
        new.services.iter().map(|s| (s.name.as_str(), s)).collect();
    for old_s in &old.services {
        match new_services.get(old_s.name.as_str()) {
            None => findings.push(BreakingChange {
                code: "RemovedService",
                subject: old_s.name.clone(),
                message: format!("service `{}` removed within same major version", old_s.name),
            }),
            Some(new_s) => check_service(old_s, new_s, &mut findings),
        }
    }

    findings
}

fn check_service(old_s: &ServiceDef, new_s: &ServiceDef, findings: &mut Vec<BreakingChange>) {
    let new_methods: BTreeMap<&str, &MethodDef> =
        new_s.methods.iter().map(|m| (m.name.as_str(), m)).collect();
    for om in &old_s.methods {
        match new_methods.get(om.name.as_str()) {
            None => findings.push(BreakingChange {
                code: "RemovedMethod",
                subject: format!("{}.{}", old_s.name, om.name),
                message: format!("method `{}.{}` removed", old_s.name, om.name),
            }),
            Some(nm) => check_method(&old_s.name, om, nm, findings),
        }
    }
}

fn check_method(svc: &str, om: &MethodDef, nm: &MethodDef, findings: &mut Vec<BreakingChange>) {
    let mpath = format!("{svc}.{}", om.name);
    let (old_wire, new_wire) = (om.wire_name(svc), nm.wire_name(svc));
    if old_wire != new_wire {
        findings.push(BreakingChange {
            code: "ChangedWireName",
            subject: mpath.clone(),
            message: format!("method `{mpath}` moved from `{old_wire}` to `{new_wire}`"),
        });
    }
    if om.effect != nm.effect {
        findings.push(BreakingChange {
            code: "ChangedEffectClass",
            subject: mpath.clone(),
            message: format!(
                "method `{mpath}` changed effect class from {:?} to {:?}",
                om.effect, nm.effect
            ),
        });
    }
    if om.ret.canonical_name() != nm.ret.canonical_name() {
        findings.push(BreakingChange {
            code: "ChangedReturnType",
            subject: mpath.clone(),
            message: format!(
                "method `{mpath}` changed return type from `{}` to `{}`",
                om.ret.canonical_name(),
                nm.ret.canonical_name()
            ),
        });
    }
    let old_params: BTreeMap<&str, _> = om.params.iter().map(|p| (p.name.as_str(), p)).collect();
    let new_params: BTreeMap<&str, _> = nm.params.iter().map(|p| (p.name.as_str(), p)).collect();
    for (idx, op) in om.params.iter().enumerate() {
        match new_params.get(op.name.as_str()) {
            None => findings.push(BreakingChange {
                code: "RemovedParam",
                subject: format!("{mpath}({})", op.name),
                message: format!("parameter `{}` removed from `{mpath}`", op.name),
            }),
            Some(np) => {
                let new_pos = nm
                    .params
                    .iter()
                    .position(|p| p.name == op.name)
                    .unwrap_or(idx);
                if new_pos != idx {
                    findings.push(BreakingChange {
                        code: "ReorderedMethodParams",
                        subject: format!("{mpath}({})", op.name),
                        message: format!(
                            "parameter `{}` on `{mpath}` moved from index {idx} to {new_pos} (Appendix D freezes field order)",
                            op.name
                        ),
                    });
                }
                if op.ty.canonical_name() != np.ty.canonical_name() {
                    findings.push(BreakingChange {
                        code: "ChangedParamType",
                        subject: format!("{mpath}({})", op.name),
                        message: format!(
                            "parameter `{}` on `{mpath}` changed type from `{}` to `{}`",
                            op.name,
                            op.ty.canonical_name(),
                            np.ty.canonical_name()
                        ),
                    });
                }
                match (&op.default_value, &np.default_value) {
                    (Some(_), None) => findings.push(BreakingChange {
                        code: "RemovedParamDefault",
                        subject: format!("{mpath}({})", op.name),
                        message: format!(
                            "parameter `{}` on `{mpath}` removed its default value within same major version",
                            op.name
                        ),
                    }),
                    (Some(old_def), Some(new_def)) if old_def != new_def => {
                        findings.push(BreakingChange {
                            code: "ChangedParamDefault",
                            subject: format!("{mpath}({})", op.name),
                            message: format!(
                                "parameter `{}` on `{mpath}` changed its default value from `{old_def}` to `{new_def}` within same major version",
                                op.name
                            ),
                        });
                    }
                    (None, Some(new_def)) if op.ty.is_optional() => {
                        findings.push(BreakingChange {
                            code: "ChangedParamDefault",
                            subject: format!("{mpath}({})", op.name),
                            message: format!(
                                "optional parameter `{}` on `{mpath}` added default value `{new_def}` within same major version",
                                op.name
                            ),
                        });
                    }
                    _ => {}
                }
            }
        }
    }
    for np in &nm.params {
        if !old_params.contains_key(np.name.as_str())
            && !np.ty.is_optional()
            && np.default_value.is_none()
        {
            findings.push(BreakingChange {
                code: "AddedRequiredParam",
                subject: format!("{mpath}({})", np.name),
                message: format!(
                    "new required parameter `{}` added to `{mpath}` within same major version",
                    np.name
                ),
            });
        }
    }
    for req in &om.requires {
        let still_required = nm
            .requires
            .iter()
            .any(|r| r.param == req.param && r.kind == req.kind && r.right == req.right);
        if !still_required {
            findings.push(BreakingChange {
                code: "ChangedRequiredCapability",
                subject: mpath.clone(),
                message: format!(
                    "capability requirement `{}: {}({})` altered on `{mpath}`",
                    req.param, req.kind, req.right
                ),
            });
        }
    }
    for req in &nm.requires {
        let was_required = om
            .requires
            .iter()
            .any(|r| r.param == req.param && r.kind == req.kind && r.right == req.right);
        if !was_required {
            findings.push(BreakingChange {
                code: "AddedRequiredCapability",
                subject: mpath.clone(),
                message: format!(
                    "new capability requirement `{}: {}({})` added to `{mpath}` within same major version",
                    req.param, req.kind, req.right
                ),
            });
        }
    }
    if om.idempotency_key && !nm.idempotency_key {
        findings.push(BreakingChange {
            code: "RemovedIdempotencyKey",
            subject: mpath.clone(),
            message: format!("method `{mpath}` dropped idempotency key guarantee"),
        });
    } else if !om.idempotency_key && nm.idempotency_key {
        findings.push(BreakingChange {
            code: "AddedIdempotencyKeyRequirement",
            subject: mpath.clone(),
            message: format!(
                "method `{mpath}` added required idempotency key within same major version"
            ),
        });
    }
    if om.dry_run && !nm.dry_run {
        findings.push(BreakingChange {
            code: "RemovedDryRun",
            subject: mpath.clone(),
            message: "method dropped dry_run support".to_string(),
        });
    }
    for oe in &om.errors {
        if !nm.errors.contains(oe) {
            findings.push(BreakingChange {
                code: "RemovedMethodError",
                subject: format!("{mpath}:{oe}"),
                message: format!("method `{mpath}` removed declared error `{oe}` within same major version"),
            });
        }
    }
    for ne in &nm.errors {
        if !om.errors.contains(ne) {
            findings.push(BreakingChange {
                code: "AddedMethodError",
                subject: format!("{mpath}:{ne}"),
                message: format!("method `{mpath}` added new declared error `{ne}` within same major version"),
            });
        }
    }
}
