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
                for of in &old_r.fields {
                    match new_fields.get(of.name.as_str()) {
                        None => findings.push(BreakingChange {
                            code: "RemovedRecordField",
                            subject: format!("{}.{}", old_r.name, of.name),
                            message: format!("field `{}.{}` removed", old_r.name, of.name),
                        }),
                        Some(nf) => {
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
                for v in &old_e.variants {
                    if !new_e.variants.contains(v) {
                        findings.push(BreakingChange {
                            code: "RemovedEnumVariant",
                            subject: format!("{}::{}", old_e.name, v),
                            message: format!("enum variant `{}::{v}` removed", old_e.name),
                        });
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
    for op in &om.params {
        match new_params.get(op.name.as_str()) {
            None => findings.push(BreakingChange {
                code: "RemovedParam",
                subject: format!("{mpath}({})", op.name),
                message: format!("parameter `{}` removed from `{mpath}`", op.name),
            }),
            Some(np) => {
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
    if om.idempotency_key && !nm.idempotency_key {
        findings.push(BreakingChange {
            code: "RemovedIdempotencyKey",
            subject: mpath.clone(),
            message: format!("method `{mpath}` dropped idempotency key guarantee"),
        });
    }
    if om.dry_run && !nm.dry_run {
        findings.push(BreakingChange {
            code: "RemovedDryRun",
            subject: mpath,
            message: "method dropped dry_run support".to_string(),
        });
    }
}
