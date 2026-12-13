//! Static MIR policy analysis for GOV.09 (`fos-mir-gate`, plan §32.2).
//!
//! Enforces:
//! - Post-expansion unsafe reconciliation (`fos-ffp`) against exact target allowlist & ledger
//! - Monomorphized call-graph hosted API escape detection (`fos-xql`)
//! - Monomorphized IRQ heap allocation detection (`fos-xql`)
//! - Fail-closed opaque edge classification (`FfiCall`, `IndirectCall`, `InlineAsm`) (`fos-xql`)
//! - CFG- and callback-aware lock-order cycle and release-path verification (`fos-2d8`)
//! - Deterministic SHA-256 receipt invalidation over source, normalized MIR, config, compiler, deps, proof inputs
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::ledger::{OpaqueKind, OpaqueSummary, PolicyInputs};
use crate::mir::{
    CallArg, CallTarget, GenericArg, MirFunction, MirStmt, MirTerminator, Span, UnsafeDiagnostic,
    strip_generics,
};
use crate::sha256::Sha256;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Rule {
    HiddenUnsafe,
    HostedApiEscape,
    IrqAllocation,
    UnresolvedOpaqueEdge,
    LockOrderInversion,
    LockNotReleased,
    StaleReceipt,
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::HiddenUnsafe => "HIDDEN_UNSAFE",
            Self::HostedApiEscape => "HOSTED_API_ESCAPE",
            Self::IrqAllocation => "IRQ_ALLOCATION",
            Self::UnresolvedOpaqueEdge => "UNRESOLVED_OPAQUE_EDGE",
            Self::LockOrderInversion => "LOCK_ORDER_INVERSION",
            Self::LockNotReleased => "LOCK_NOT_RELEASED",
            Self::StaleReceipt => "STALE_RECEIPT",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Finding {
    pub rule: Rule,
    pub target: String,
    pub owner: String,
    pub span: String,
    pub detail: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "fos-mir-gate status=failed rule={} target={} owner={} span={} detail={}",
            self.rule, self.target, self.owner, self.span, self.detail
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockEdge {
    pub from: String,
    pub from_span: Span,
    pub to: String,
    pub to_span: Span,
    pub via: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnalysisInput {
    pub package: String,
    pub target_kind: String,
    pub target_name: String,
    pub irq_entries: Vec<String>,
    pub compiler_version: String,
    pub compiler_tag: String,
    pub deps_digest: String,
    pub proof_digest: String,
    pub source_bytes: Vec<(String, Vec<u8>)>,
    pub registry_bytes: Vec<(String, Vec<u8>)>,
    pub expected_receipt: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnalysisReport {
    pub target: String,
    pub functions: usize,
    pub unsafe_sites: usize,
    pub lock_edges: usize,
    pub yield_points: usize,
    pub receipt: String,
    pub findings: Vec<Finding>,
}

impl AnalysisReport {
    pub fn passed(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn summary_line(&self) -> String {
        format!(
            "fos-mir-gate status=passed functions={} unsafe_sites={} lock_edges={} yield_points={} receipt={}",
            self.functions, self.unsafe_sites, self.lock_edges, self.yield_points, self.receipt
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ResolvedCallable {
    FnName(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct HeldLock {
    class: String,
    acquire_span: Span,
}

/// Sanitize a diagnostic token so raw untrusted source strings or whitespace
/// can never pollute structured key=value output or echo secrets.
fn safe_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(160));
    for ch in raw.chars().take(160) {
        if ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                '_' | '-' | ':' | '.' | '/' | '<' | '>' | '@' | '#' | '{' | '}' | '!' | '(' | ')'
            )
        {
            out.push(ch);
        } else if ch.is_ascii_whitespace() {
            out.push('_');
        }
    }
    if out.is_empty() {
        "<redacted>".to_owned()
    } else {
        out
    }
}

pub fn run_analysis(
    input: &AnalysisInput,
    policy: &PolicyInputs,
    unsafe_diags: &[UnsafeDiagnostic],
    functions: &[MirFunction],
) -> AnalysisReport {
    let target = format!(
        "{}/{}/{}",
        safe_ident(&input.package),
        safe_ident(&input.target_kind),
        safe_ident(&input.target_name)
    );
    let mut findings: BTreeSet<Finding> = BTreeSet::new();

    // Index MIR functions by name and closure key.
    let mut fn_map: BTreeMap<String, &MirFunction> = BTreeMap::new();
    let mut closure_map: BTreeMap<String, String> = BTreeMap::new();
    for f in functions {
        fn_map.insert(f.name.clone(), f);
        if let Some(ref key) = f.closure_key {
            closure_map.insert(key.clone(), f.name.clone());
        }
    }

    // Determine which functions are polymorphic helpers invoked via concrete generic
    // instantiations inside this crate (so their `<F as FnOnce>` is checked per
    // instantiation rather than spuriously treated as an unresolved indirect call).
    let instantiated_generics = collect_instantiated_generics(functions, &fn_map, &closure_map);

    // 1. Post-expansion unsafe verification (fos-ffp).
    let mut ledgered_unsafe_count = 0usize;
    let mut seen_unsafe: BTreeSet<(Span, Span)> = BTreeSet::new();
    let target_admitted =
        policy.is_target_admitted(&input.package, &input.target_kind, &input.target_name);

    for diag in unsafe_diags {
        if !seen_unsafe.insert((diag.expanded_span.clone(), diag.call_site_span.clone())) {
            continue;
        }
        let owner = resolve_unsafe_owner(diag, functions, &input.source_bytes);
        if !target_admitted {
            let mut detail = format!("expanded={}", diag.expanded_span);
            if let Some(ref m) = diag.macro_name {
                detail.push_str(&format!(" macro={}", safe_ident(m)));
            }
            detail.push_str(" ledger=disallowed_target");
            findings.insert(Finding {
                rule: Rule::HiddenUnsafe,
                target: target.clone(),
                owner: safe_ident(&owner),
                span: diag.call_site_span.to_string(),
                detail,
            });
            continue;
        }
        let matched_row = policy
            .find_ledger_site(
                &input.package,
                &input.target_kind,
                &input.target_name,
                &diag.expanded_span.file,
                diag.expanded_span.line,
            )
            .or_else(|| {
                policy.find_ledger_site(
                    &input.package,
                    &input.target_kind,
                    &input.target_name,
                    &diag.call_site_span.file,
                    diag.call_site_span.line,
                )
            });
        if matched_row.is_some() {
            ledgered_unsafe_count += 1;
        } else {
            let mut detail = format!("expanded={}", diag.expanded_span);
            if let Some(ref m) = diag.macro_name {
                detail.push_str(&format!(" macro={}", safe_ident(m)));
            }
            detail.push_str(" ledger=missing_row");
            findings.insert(Finding {
                rule: Rule::HiddenUnsafe,
                target: target.clone(),
                owner: safe_ident(&owner),
                span: diag.call_site_span.to_string(),
                detail,
            });
        }
    }

    // 2. Monomorphized call-graph checks: hosted API escapes, IRQ allocations, opaque edges (fos-xql).
    let hosted_seam_exempt = matches!(
        input.package.as_str(),
        "fos-seam-hosted" | "fos-seam-hosted-ffi"
    );
    let irq_set: BTreeSet<&str> = input.irq_entries.iter().map(String::as_str).collect();

    let ctx = WalkCtx {
        target: &target,
        hosted_seam_exempt,
        policy,
        fn_map: &fn_map,
        closure_map: &closure_map,
        instantiated_generics: &instantiated_generics,
    };

    for f in functions {
        // Closures are analyzed both from their enclosing call sites (with caller context)
        // and directly if never reached through a generic helper.
        let in_irq = irq_set.contains(f.name.as_str());
        let mut path = vec![f.name.clone()];
        let mut visited = BTreeSet::new();
        walk_effects(&ctx, f, &[], in_irq, &mut path, &mut visited, &mut findings);
    }

    // 3. CFG- and callback-aware lock-order & release-path checks (fos-2d8).
    let mut lock_edges: Vec<LockEdge> = Vec::new();
    for f in functions {
        let mut call_path = vec![f.name.clone()];
        let mut active_fns = BTreeSet::new();
        active_fns.insert(f.name.clone());
        let _ = analyze_locks_in_fn(
            &ctx,
            f,
            &[],
            &[],
            &mut call_path,
            &mut active_fns,
            &mut lock_edges,
            &mut findings,
        );
    }
    detect_lock_cycles(&target, &lock_edges, &mut findings);

    // 4. MIR yield-point census (call terminators + loop back-edges, §32.2).
    let yield_points = count_yield_points(functions);

    // 5. Deterministic SHA-256 receipt over source, normalized MIR, config, compiler, registries, deps, proof inputs.
    let receipt = compute_receipt(input, functions);
    if let Some(ref expected) = input.expected_receipt
        && expected != &receipt
    {
        findings.insert(Finding {
            rule: Rule::StaleReceipt,
            target: target.clone(),
            owner: "<crate>".to_owned(),
            span: "receipt".to_owned(),
            detail: format!("expected={} observed={}", safe_ident(expected), receipt),
        });
    }

    // Deduplicate lock edges by (from, to) for clean summary reporting.
    let unique_lock_edges: BTreeSet<(&str, &str)> = lock_edges
        .iter()
        .map(|e| (e.from.as_str(), e.to.as_str()))
        .collect();

    AnalysisReport {
        target,
        functions: functions.len(),
        unsafe_sites: ledgered_unsafe_count,
        lock_edges: unique_lock_edges.len(),
        yield_points,
        receipt,
        findings: findings.into_iter().collect(),
    }
}

struct WalkCtx<'a> {
    target: &'a str,
    hosted_seam_exempt: bool,
    policy: &'a PolicyInputs,
    fn_map: &'a BTreeMap<String, &'a MirFunction>,
    closure_map: &'a BTreeMap<String, String>,
    instantiated_generics: &'a BTreeSet<String>,
}

fn collect_instantiated_generics(
    functions: &[MirFunction],
    fn_map: &BTreeMap<String, &MirFunction>,
    closure_map: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for f in functions {
        for bb in f.blocks.values() {
            if let MirTerminator::Call {
                target:
                    CallTarget::Direct {
                        callee,
                        generic_args,
                        ..
                    },
                args,
                ..
            } = &bb.terminator
            {
                let base = strip_generics(callee);
                let resolved = resolve_call_subst(generic_args, args, f, closure_map);
                if !resolved.is_empty() && fn_map.contains_key(&base) {
                    out.insert(base);
                }
            }
        }
    }
    out
}

fn resolve_call_subst(
    generic_args: &[GenericArg],
    args: &[CallArg],
    caller: &MirFunction,
    closure_map: &BTreeMap<String, String>,
) -> Vec<ResolvedCallable> {
    let mut resolved = Vec::new();
    for ga in generic_args {
        match ga {
            GenericArg::FnItem(name) => resolved.push(ResolvedCallable::FnName(name.clone())),
            GenericArg::Closure(key) => {
                if let Some(fn_name) = closure_map.get(key) {
                    resolved.push(ResolvedCallable::FnName(fn_name.clone()));
                }
            }
        }
    }
    if resolved.is_empty() {
        // Fallback: inspect concrete local types or direct fn-item arguments.
        for arg in args {
            match arg {
                CallArg::FnItem(name) => resolved.push(ResolvedCallable::FnName(name.clone())),
                CallArg::MoveLocal(id) | CallArg::CopyLocal(id) => {
                    if let Some(ty) = caller.local_types.get(id)
                        && let Some(key) = crate::mir::extract_closure_key(ty)
                        && let Some(fn_name) = closure_map.get(&key)
                    {
                        resolved.push(ResolvedCallable::FnName(fn_name.clone()));
                    }
                }
                CallArg::Ordering(_) | CallArg::Other => {}
            }
        }
    }
    resolved
}

fn walk_effects(
    ctx: &WalkCtx<'_>,
    func: &MirFunction,
    subst: &[ResolvedCallable],
    in_irq: bool,
    path: &mut Vec<String>,
    visited: &mut BTreeSet<(String, Vec<String>, bool)>,
    findings: &mut BTreeSet<Finding>,
) {
    let subst_key: Vec<String> = subst
        .iter()
        .map(|s| match s {
            ResolvedCallable::FnName(n) => n.clone(),
        })
        .collect();
    if !visited.insert((func.name.clone(), subst_key, in_irq)) {
        return;
    }

    let owner_path = path.join("->");
    let mut local_closures: BTreeMap<usize, String> = BTreeMap::new();
    let mut local_fn_items: BTreeMap<usize, String> = BTreeMap::new();

    for bb in func.blocks.values() {
        for stmt in &bb.stmts {
            match stmt {
                MirStmt::AssignClosure {
                    dst, closure_key, ..
                } => {
                    if let Some(fn_name) = ctx.closure_map.get(closure_key) {
                        local_closures.insert(*dst, fn_name.clone());
                    }
                }
                MirStmt::AssignFnItem { dst, fn_name, .. } => {
                    local_fn_items.insert(*dst, fn_name.clone());
                }
                MirStmt::Move { dst, src, .. } | MirStmt::Copy { dst, src, .. } => {
                    if let Some(c) = local_closures.get(src).cloned() {
                        local_closures.insert(*dst, c);
                    }
                    if let Some(f) = local_fn_items.get(src).cloned() {
                        local_fn_items.insert(*dst, f);
                    }
                }
                _ => {}
            }
        }

        match &bb.terminator {
            MirTerminator::InlineAsm { span, .. } => {
                handle_opaque(
                    ctx,
                    OpaqueKind::InlineAsm,
                    "inline_asm",
                    in_irq,
                    &owner_path,
                    span,
                    findings,
                );
            }
            MirTerminator::Call {
                target, args, span, ..
            } => match target {
                CallTarget::Ffi { symbol, .. } => {
                    handle_opaque(
                        ctx,
                        OpaqueKind::FfiCall,
                        symbol,
                        in_irq,
                        &owner_path,
                        span,
                        findings,
                    );
                }
                CallTarget::Indirect { local, raw } => {
                    // Check if the indirect call target was statically assigned a known
                    // local closure or fn item; otherwise fail closed as IndirectCall.
                    let resolved_local = local.and_then(|id| {
                        local_closures
                            .get(&id)
                            .or_else(|| local_fn_items.get(&id))
                            .cloned()
                    });
                    if let Some(target_fn) = resolved_local
                        && let Some(callee_fn) = ctx.fn_map.get(&target_fn)
                    {
                        path.push(target_fn);
                        walk_effects(ctx, callee_fn, &[], in_irq, path, visited, findings);
                        path.pop();
                    } else {
                        let sym = local
                            .and_then(|id| func.local_types.get(&id).cloned())
                            .unwrap_or_else(|| raw.clone());
                        handle_opaque(
                            ctx,
                            OpaqueKind::IndirectCall,
                            &safe_ident(&sym),
                            in_irq,
                            &owner_path,
                            span,
                            findings,
                        );
                    }
                }
                CallTarget::GenericFnTrait {
                    trait_call,
                    receiver_local,
                } => {
                    let is_dyn = trait_call.contains("dyn ");
                    if is_dyn {
                        handle_opaque(
                            ctx,
                            OpaqueKind::IndirectCall,
                            &safe_ident(trait_call),
                            in_irq,
                            &owner_path,
                            span,
                            findings,
                        );
                    } else if let Some(target_fn) = receiver_local.and_then(|id| {
                        local_closures
                            .get(&id)
                            .or_else(|| local_fn_items.get(&id))
                            .cloned()
                    }) {
                        if let Some(callee_fn) = ctx.fn_map.get(&target_fn) {
                            path.push(target_fn);
                            walk_effects(ctx, callee_fn, &[], in_irq, path, visited, findings);
                            path.pop();
                        }
                    } else if !subst.is_empty() {
                        for item in subst {
                            let ResolvedCallable::FnName(name) = item;
                            if let Some(callee_fn) = ctx.fn_map.get(name) {
                                path.push(name.clone());
                                walk_effects(ctx, callee_fn, &[], in_irq, path, visited, findings);
                                path.pop();
                            } else {
                                check_external_callee(
                                    ctx,
                                    name,
                                    None,
                                    in_irq,
                                    &owner_path,
                                    span,
                                    findings,
                                );
                            }
                        }
                    } else if !ctx.instantiated_generics.contains(&func.name) {
                        // Uninstantiated generic Fn trait call without a concrete target:
                        // fail closed as unresolved indirect edge.
                        handle_opaque(
                            ctx,
                            OpaqueKind::IndirectCall,
                            &safe_ident(trait_call),
                            in_irq,
                            &owner_path,
                            span,
                            findings,
                        );
                    }
                }
                CallTarget::Direct {
                    callee,
                    generic_args,
                    const_ty,
                } => {
                    let base = strip_generics(callee);
                    check_external_callee(
                        ctx,
                        callee,
                        const_ty.as_deref(),
                        in_irq,
                        &owner_path,
                        span,
                        findings,
                    );
                    if let Some(callee_fn) = ctx.fn_map.get(&base) {
                        let next_subst =
                            resolve_call_subst(generic_args, args, func, ctx.closure_map);
                        let hop_label = if next_subst.is_empty() {
                            base.clone()
                        } else {
                            let arg_names: Vec<&str> = next_subst
                                .iter()
                                .map(|s| match s {
                                    ResolvedCallable::FnName(n) => n.as_str(),
                                })
                                .collect();
                            format!("{base}<{}>", arg_names.join(","))
                        };
                        path.push(hop_label);
                        walk_effects(ctx, callee_fn, &next_subst, in_irq, path, visited, findings);
                        path.pop();
                    }
                }
            },
            _ => {}
        }
    }
}

fn check_external_callee(
    ctx: &WalkCtx<'_>,
    callee: &str,
    const_ty: Option<&str>,
    in_irq: bool,
    owner_path: &str,
    span: &Span,
    findings: &mut BTreeSet<Finding>,
) {
    let base = strip_generics(callee);
    if !ctx.hosted_seam_exempt && is_forbidden_host_api(&base, const_ty) {
        findings.insert(Finding {
            rule: Rule::HostedApiEscape,
            target: ctx.target.to_owned(),
            owner: safe_ident(owner_path),
            span: span.to_string(),
            detail: format!("callee={}", safe_ident(callee)),
        });
    }
    if in_irq && is_allocating_callee(&base, const_ty) {
        findings.insert(Finding {
            rule: Rule::IrqAllocation,
            target: ctx.target.to_owned(),
            owner: safe_ident(owner_path),
            span: span.to_string(),
            detail: format!("callee={}", safe_ident(callee)),
        });
    }
}

fn handle_opaque(
    ctx: &WalkCtx<'_>,
    kind: OpaqueKind,
    symbol: &str,
    in_irq: bool,
    owner_path: &str,
    span: &Span,
    findings: &mut BTreeSet<Finding>,
) {
    let summary: Option<&OpaqueSummary> = ctx
        .policy
        .opaque_summaries
        .get(&(kind, symbol.to_owned()))
        .or_else(|| ctx.policy.opaque_summaries.get(&(kind, "*".to_owned())));
    match summary {
        None => {
            findings.insert(Finding {
                rule: Rule::UnresolvedOpaqueEdge,
                target: ctx.target.to_owned(),
                owner: safe_ident(owner_path),
                span: span.to_string(),
                detail: format!("kind={kind} callee={}", safe_ident(symbol)),
            });
        }
        Some(sum) => {
            if sum.may_host_api && !ctx.hosted_seam_exempt {
                findings.insert(Finding {
                    rule: Rule::HostedApiEscape,
                    target: ctx.target.to_owned(),
                    owner: safe_ident(owner_path),
                    span: span.to_string(),
                    detail: format!("callee={} via_summary={kind}", safe_ident(symbol)),
                });
            }
            if sum.may_alloc && in_irq {
                findings.insert(Finding {
                    rule: Rule::IrqAllocation,
                    target: ctx.target.to_owned(),
                    owner: safe_ident(owner_path),
                    span: span.to_string(),
                    detail: format!("callee={} via_summary={kind}", safe_ident(symbol)),
                });
            }
        }
    }
}

fn is_forbidden_host_api(base: &str, const_ty: Option<&str>) -> bool {
    const PREFIXES: &[&str] = &[
        "std::fs::",
        "std::net::",
        "std::process::",
        "std::thread::",
        "std::time::SystemTime",
        "std::os::unix::net::",
        "std::os::unix::process::",
        "std::os::windows::",
    ];
    if PREFIXES
        .iter()
        .any(|p| base.starts_with(p) || base.contains(p))
    {
        return true;
    }
    if let Some(ty) = const_ty
        && PREFIXES.iter().any(|p| ty.contains(p))
    {
        return true;
    }
    // Common imported method forms where rustc elides the `std::` module path in built MIR.
    const SHORT_NAMES: &[&str] = &[
        "File::open",
        "File::create",
        "OpenOptions::open",
        "TcpStream::connect",
        "TcpListener::bind",
        "UdpSocket::bind",
        "UnixStream::connect",
        "UnixDatagram::bind",
        "UnixDatagram::pair",
        "Command::new",
        "SystemTime::now",
    ];
    SHORT_NAMES
        .iter()
        .any(|s| base == *s || base.ends_with(&format!("::{s}")))
}

fn is_allocating_callee(base: &str, const_ty: Option<&str>) -> bool {
    const ALLOC_PREFIXES: &[&str] = &[
        "alloc::alloc::",
        "std::alloc::",
        "alloc::raw_vec::",
        "alloc::vec::from_elem",
        "alloc::fmt::format",
        "std::fmt::format",
        "__rust_alloc",
    ];
    if ALLOC_PREFIXES
        .iter()
        .any(|p| base.starts_with(p) || base.contains(p))
    {
        return true;
    }
    const ALLOC_METHODS: &[&str] = &[
        "Vec::push",
        "Vec::with_capacity",
        "Vec::reserve",
        "Vec::reserve_exact",
        "Vec::extend",
        "Vec::resize",
        "Vec::insert",
        "Vec::splice",
        "Box::new",
        "Box::pin",
        "String::from",
        "String::with_capacity",
        "String::push",
        "String::push_str",
        "String::reserve",
        "ToOwned::to_owned",
        "ToString::to_string",
        "to_vec",
        "BTreeMap::insert",
        "BTreeSet::insert",
        "HashMap::insert",
        "HashSet::insert",
        "VecDeque::push_back",
        "VecDeque::push_front",
        "VecDeque::with_capacity",
        "Rc::new",
        "Arc::new",
    ];
    if ALLOC_METHODS
        .iter()
        .any(|m| base == *m || base.ends_with(&format!("::{m}")))
    {
        return true;
    }
    if let Some(ty) = const_ty
        && ALLOC_PREFIXES.iter().any(|p| ty.contains(p))
    {
        return true;
    }
    false
}

/// Extract a lock class name if the call represents a lock acquisition.
fn extract_lock_class(callee: &str, dst_ty: Option<&str>) -> Option<String> {
    let base = strip_generics(callee);
    let method = base.rsplit("::").next()?;
    if !matches!(
        method,
        "lock" | "lock_irq" | "lock_spin" | "acquire" | "write_lock" | "read_lock"
    ) {
        return None;
    }
    // Require either a named receiver type (`LockA::lock`) or a Guard return type.
    if let Some(prefix) = base.strip_suffix(&format!("::{method}")) {
        let type_name = prefix.rsplit("::").next().unwrap_or(prefix).trim();
        if !type_name.is_empty() && !type_name.starts_with('<') {
            return Some(type_name.to_owned());
        }
    }
    if let Some(ty) = dst_ty
        && ty.contains("Guard")
    {
        return Some(safe_ident(ty));
    }
    None
}

fn is_mem_forget(callee: &str) -> bool {
    let base = strip_generics(callee);
    matches!(
        base.as_str(),
        "std::mem::forget"
            | "core::mem::forget"
            | "mem::forget"
            | "forget"
            | "std::mem::ManuallyDrop::new"
            | "core::mem::ManuallyDrop::new"
            | "ManuallyDrop::new"
    )
}

fn is_mem_drop(callee: &str) -> bool {
    let base = strip_generics(callee);
    matches!(
        base.as_str(),
        "std::mem::drop" | "core::mem::drop" | "mem::drop" | "drop"
    )
}

/// Analyze lock acquisitions, nested callbacks, and guard releases across all
/// reachable CFG paths of `func`. Returns `Some(HeldLock)` if `func` returns
/// an acquired lock guard in `_0` to its caller.
#[allow(clippy::too_many_arguments)]
fn analyze_locks_in_fn(
    ctx: &WalkCtx<'_>,
    func: &MirFunction,
    subst: &[ResolvedCallable],
    inherited: &[HeldLock],
    call_path: &mut Vec<String>,
    active_fns: &mut BTreeSet<String>,
    lock_edges: &mut Vec<LockEdge>,
    findings: &mut BTreeSet<Finding>,
) -> Option<HeldLock> {
    if !func.blocks.contains_key(&0) {
        return None;
    }
    let owner_path = call_path.join("->");
    let mut returned_guard: Option<HeldLock> = None;

    // Bounded worklist over `(bb_id, local_guards, local_closures, local_fn_items)`.
    type StateKey = (usize, Vec<(usize, String)>);
    struct LockWorkItem {
        bb_id: usize,
        guards: BTreeMap<usize, HeldLock>,
        closures: BTreeMap<usize, String>,
        fn_items: BTreeMap<usize, String>,
    }
    let mut visited_states: BTreeSet<StateKey> = BTreeSet::new();
    let mut stack: Vec<LockWorkItem> = vec![LockWorkItem {
        bb_id: 0,
        guards: BTreeMap::new(),
        closures: BTreeMap::new(),
        fn_items: BTreeMap::new(),
    }];

    while let Some(LockWorkItem {
        bb_id,
        mut guards,
        mut closures,
        mut fn_items,
    }) = stack.pop()
    {
        let key: StateKey = (
            bb_id,
            guards.iter().map(|(k, v)| (*k, v.class.clone())).collect(),
        );
        if !visited_states.insert(key) || visited_states.len() > 2048 {
            continue;
        }
        let Some(bb) = func.blocks.get(&bb_id) else {
            continue;
        };

        for stmt in &bb.stmts {
            match stmt {
                MirStmt::Move { dst, src, .. } => {
                    if let Some(g) = guards.remove(src) {
                        guards.insert(*dst, g);
                    }
                    if let Some(c) = closures.remove(src) {
                        closures.insert(*dst, c);
                    }
                    if let Some(f) = fn_items.remove(src) {
                        fn_items.insert(*dst, f);
                    }
                }
                MirStmt::Copy { dst, src, .. } => {
                    if let Some(c) = closures.get(src).cloned() {
                        closures.insert(*dst, c);
                    }
                    if let Some(f) = fn_items.get(src).cloned() {
                        fn_items.insert(*dst, f);
                    }
                }
                MirStmt::AssignClosure {
                    dst, closure_key, ..
                } => {
                    if let Some(fn_name) = ctx.closure_map.get(closure_key) {
                        closures.insert(*dst, fn_name.clone());
                    }
                }
                MirStmt::AssignFnItem { dst, fn_name, .. } => {
                    fn_items.insert(*dst, fn_name.clone());
                }
                _ => {}
            }
        }

        match &bb.terminator {
            MirTerminator::Goto { target } => {
                stack.push(LockWorkItem {
                    bb_id: *target,
                    guards,
                    closures,
                    fn_items,
                });
            }
            MirTerminator::SwitchInt { targets } => {
                for &t in targets {
                    stack.push(LockWorkItem {
                        bb_id: t,
                        guards: guards.clone(),
                        closures: closures.clone(),
                        fn_items: fn_items.clone(),
                    });
                }
            }
            MirTerminator::Assert { target, unwind_bb } => {
                if let Some(u) = unwind_bb {
                    stack.push(LockWorkItem {
                        bb_id: *u,
                        guards: guards.clone(),
                        closures: closures.clone(),
                        fn_items: fn_items.clone(),
                    });
                }
                stack.push(LockWorkItem {
                    bb_id: *target,
                    guards,
                    closures,
                    fn_items,
                });
            }
            MirTerminator::Drop {
                local,
                return_bb,
                unwind_bb,
                ..
            } => {
                guards.remove(local);
                if let Some(u) = unwind_bb {
                    stack.push(LockWorkItem {
                        bb_id: *u,
                        guards: guards.clone(),
                        closures: closures.clone(),
                        fn_items: fn_items.clone(),
                    });
                }
                if let Some(r) = return_bb {
                    stack.push(LockWorkItem {
                        bb_id: *r,
                        guards,
                        closures,
                        fn_items,
                    });
                }
            }
            MirTerminator::InlineAsm {
                return_bb,
                unwind_bb,
                ..
            } => {
                if let Some(u) = unwind_bb {
                    stack.push(LockWorkItem {
                        bb_id: *u,
                        guards: guards.clone(),
                        closures: closures.clone(),
                        fn_items: fn_items.clone(),
                    });
                }
                if let Some(r) = return_bb {
                    stack.push(LockWorkItem {
                        bb_id: *r,
                        guards,
                        closures,
                        fn_items,
                    });
                }
            }
            MirTerminator::Call {
                dst,
                target,
                args,
                return_bb,
                unwind_bb,
                span,
            } => {
                // Track any newly produced guard separately so it only enters
                // `return_bb`. If the call itself unwinds before returning,
                // `*dst` is never initialized and must NOT appear on `unwind_bb`.
                let mut produced_guard: Option<(usize, HeldLock)> = None;

                // Before transferring any moved guard argument into a callee, check
                // `mem::forget`, `mem::drop`, lock acquisition, and nested calls/callbacks.
                if let CallTarget::Direct { callee, .. } = target {
                    if is_mem_forget(callee) {
                        for arg in args {
                            if let CallArg::MoveLocal(id) = arg
                                && let Some(leaked) = guards.remove(id)
                            {
                                findings.insert(Finding {
                                    rule: Rule::LockNotReleased,
                                    target: ctx.target.to_owned(),
                                    owner: safe_ident(&owner_path),
                                    span: span.to_string(),
                                    detail: format!(
                                        "lock={} acquired={}",
                                        safe_ident(&leaked.class),
                                        leaked.acquire_span
                                    ),
                                });
                            }
                        }
                    } else if is_mem_drop(callee) {
                        for arg in args {
                            if let CallArg::MoveLocal(id) = arg {
                                guards.remove(id);
                            }
                        }
                    } else if let Some(lock_cls) = extract_lock_class(
                        callee,
                        dst.and_then(|d| func.local_types.get(&d).map(String::as_str)),
                    ) {
                        for outer in inherited.iter().chain(guards.values()) {
                            lock_edges.push(LockEdge {
                                from: outer.class.clone(),
                                from_span: outer.acquire_span.clone(),
                                to: lock_cls.clone(),
                                to_span: span.clone(),
                                via: owner_path.clone(),
                            });
                        }
                        if let Some(dst_id) = dst {
                            produced_guard = Some((
                                *dst_id,
                                HeldLock {
                                    class: lock_cls,
                                    acquire_span: span.clone(),
                                },
                            ));
                        }
                    } else {
                        // Direct intra-crate helper call: propagate all currently held locks!
                        let base = strip_generics(callee);
                        if let Some(callee_fn) = ctx.fn_map.get(&base)
                            && active_fns.insert(base.clone())
                        {
                            let mut combined: Vec<HeldLock> = inherited.to_vec();
                            combined.extend(guards.values().cloned());
                            let next_subst = match target {
                                CallTarget::Direct { generic_args, .. } => {
                                    resolve_call_subst(generic_args, args, func, ctx.closure_map)
                                }
                                _ => Vec::new(),
                            };
                            call_path.push(base.clone());
                            let ret_lock = analyze_locks_in_fn(
                                ctx,
                                callee_fn,
                                &next_subst,
                                &combined,
                                call_path,
                                active_fns,
                                lock_edges,
                                findings,
                            );
                            call_path.pop();
                            active_fns.remove(&base);
                            if let (Some(dst_id), Some(g)) = (dst, ret_lock) {
                                produced_guard = Some((*dst_id, g));
                            }
                        }
                    }
                } else if let CallTarget::GenericFnTrait { receiver_local, .. } = target {
                    // Propagate currently held locks into the instantiated callback/closure!
                    let mut targets_to_visit: Vec<String> = Vec::new();
                    if let Some(id) = receiver_local
                        && let Some(c) = closures.get(id).or_else(|| fn_items.get(id))
                    {
                        targets_to_visit.push(c.clone());
                    } else {
                        for item in subst {
                            let ResolvedCallable::FnName(n) = item;
                            targets_to_visit.push(n.clone());
                        }
                    }
                    let mut combined: Vec<HeldLock> = inherited.to_vec();
                    combined.extend(guards.values().cloned());
                    for target_name in targets_to_visit {
                        if let Some(callee_fn) = ctx.fn_map.get(&target_name)
                            && active_fns.insert(target_name.clone())
                        {
                            call_path.push(target_name.clone());
                            let ret_lock = analyze_locks_in_fn(
                                ctx,
                                callee_fn,
                                &[],
                                &combined,
                                call_path,
                                active_fns,
                                lock_edges,
                                findings,
                            );
                            call_path.pop();
                            active_fns.remove(&target_name);
                            if let (Some(dst_id), Some(g)) = (dst, ret_lock) {
                                produced_guard = Some((*dst_id, g));
                            }
                        }
                    }
                } else if let CallTarget::Ffi { symbol, .. } = target
                    && let Some(sum) = ctx
                        .policy
                        .opaque_summaries
                        .get(&(OpaqueKind::FfiCall, symbol.clone()))
                {
                    for cls in &sum.acquires_locks {
                        for outer in inherited.iter().chain(guards.values()) {
                            lock_edges.push(LockEdge {
                                from: outer.class.clone(),
                                from_span: outer.acquire_span.clone(),
                                to: cls.clone(),
                                to_span: span.clone(),
                                via: owner_path.clone(),
                            });
                        }
                    }
                }

                // If a non-drop, non-forget callee consumed a guard by move (e.g. wrapper),
                // release it from this frame's ownership tracking before both return & unwind.
                if let CallTarget::Direct { callee, .. } = target
                    && !is_mem_forget(callee)
                    && !is_mem_drop(callee)
                {
                    for arg in args {
                        if let CallArg::MoveLocal(id) = arg {
                            guards.remove(id);
                        }
                    }
                }

                if let Some(u) = unwind_bb {
                    stack.push(LockWorkItem {
                        bb_id: *u,
                        guards: guards.clone(),
                        closures: closures.clone(),
                        fn_items: fn_items.clone(),
                    });
                }
                if let Some((dst_id, g)) = produced_guard {
                    guards.insert(dst_id, g);
                }
                if let Some(r) = return_bb {
                    stack.push(LockWorkItem {
                        bb_id: *r,
                        guards,
                        closures,
                        fn_items,
                    });
                }
            }
            MirTerminator::Return { span } => {
                if let Some(ret_g) = guards.remove(&0) {
                    returned_guard = Some(ret_g);
                }
                for leaked in guards.values() {
                    findings.insert(Finding {
                        rule: Rule::LockNotReleased,
                        target: ctx.target.to_owned(),
                        owner: safe_ident(&owner_path),
                        span: span.to_string(),
                        detail: format!(
                            "lock={} acquired={}",
                            safe_ident(&leaked.class),
                            leaked.acquire_span
                        ),
                    });
                }
            }
            MirTerminator::Resume { span } => {
                for leaked in guards.values() {
                    findings.insert(Finding {
                        rule: Rule::LockNotReleased,
                        target: ctx.target.to_owned(),
                        owner: safe_ident(&owner_path),
                        span: span.to_string(),
                        detail: format!(
                            "lock={} acquired={} path=unwind",
                            safe_ident(&leaked.class),
                            leaked.acquire_span
                        ),
                    });
                }
            }
            MirTerminator::Unreachable => {}
        }
    }

    returned_guard
}

fn detect_lock_cycles(target: &str, edges: &[LockEdge], findings: &mut BTreeSet<Finding>) {
    // Group first witness edge per directed pair `(from, to)`.
    let mut adj: BTreeMap<&str, Vec<&LockEdge>> = BTreeMap::new();
    let mut seen_pair: BTreeSet<(&str, &str)> = BTreeSet::new();
    for edge in edges {
        if seen_pair.insert((edge.from.as_str(), edge.to.as_str())) {
            adj.entry(edge.from.as_str()).or_default().push(edge);
        }
    }
    let nodes: Vec<&str> = adj.keys().copied().collect();
    let mut reported_cycles: BTreeSet<Vec<String>> = BTreeSet::new();

    for &start in &nodes {
        let mut path_nodes: Vec<&str> = vec![start];
        let mut path_edges: Vec<&LockEdge> = Vec::new();
        dfs_lock_cycles(
            start,
            start,
            &adj,
            &mut path_nodes,
            &mut path_edges,
            &mut reported_cycles,
            target,
            findings,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn dfs_lock_cycles<'a>(
    start: &'a str,
    cur: &'a str,
    adj: &BTreeMap<&'a str, Vec<&'a LockEdge>>,
    path_nodes: &mut Vec<&'a str>,
    path_edges: &mut Vec<&'a LockEdge>,
    reported: &mut BTreeSet<Vec<String>>,
    target: &str,
    findings: &mut BTreeSet<Finding>,
) {
    let Some(neighbors) = adj.get(cur) else {
        return;
    };
    for &edge in neighbors {
        let next = edge.to.as_str();
        if next == start {
            // Canonicalize cycle rotation so A->B->A is emitted once with both witnesses.
            let mut cycle_nodes: Vec<String> = path_nodes.iter().map(|s| (*s).to_owned()).collect();
            if let Some((min_idx, _)) = cycle_nodes.iter().enumerate().min_by(|a, b| a.1.cmp(b.1)) {
                cycle_nodes.rotate_left(min_idx);
            }
            if reported.insert(cycle_nodes) {
                let mut all_edges: Vec<&LockEdge> = path_edges.clone();
                all_edges.push(edge);
                let witness_parts: Vec<String> = all_edges
                    .iter()
                    .map(|e| {
                        format!(
                            "{}@{}>{}@{}(via:{})",
                            safe_ident(&e.from),
                            e.from_span,
                            safe_ident(&e.to),
                            e.to_span,
                            safe_ident(&e.via)
                        )
                    })
                    .collect();
                // Report the closing (inversion) witness as primary owner & span.
                let closing = all_edges.last().copied().unwrap_or(edge);
                findings.insert(Finding {
                    rule: Rule::LockOrderInversion,
                    target: target.to_owned(),
                    owner: safe_ident(&closing.via),
                    span: closing.to_span.to_string(),
                    detail: format!("cycle={}", witness_parts.join("_vs_")),
                });
            }
            continue;
        }
        if path_nodes.contains(&next) || path_nodes.len() >= 16 {
            continue;
        }
        path_nodes.push(next);
        path_edges.push(edge);
        dfs_lock_cycles(
            start, next, adj, path_nodes, path_edges, reported, target, findings,
        );
        path_edges.pop();
        path_nodes.pop();
    }
}

fn resolve_unsafe_owner(
    diag: &UnsafeDiagnostic,
    functions: &[MirFunction],
    sources: &[(String, Vec<u8>)],
) -> String {
    // 1. Prefer the narrowest MIR function whose line range encloses the call site.
    let mut best: Option<(&MirFunction, u64)> = None;
    for f in functions {
        if f.file == diag.call_site_span.file
            && f.span_start_line > 0
            && diag.call_site_span.line >= f.span_start_line
            && diag.call_site_span.line <= f.span_end_line
        {
            let width = f.span_end_line - f.span_start_line;
            if best.is_none_or(|(_, w)| width < w) {
                best = Some((f, width));
            }
        }
    }
    if let Some((f, _)) = best {
        return f.name.clone();
    }
    // 2. Check if any MIR function explicitly carries the expanded span.
    for f in functions {
        if f.all_spans
            .iter()
            .any(|s| s.file == diag.expanded_span.file && s.line == diag.expanded_span.line)
        {
            return f.name.clone();
        }
    }
    // 3. Fallback when `#![forbid(unsafe_code)]` stopped compilation before MIR dump:
    // find the nearest enclosing `fn <name>(` declaration before `call_site_span.line`.
    for (rel_path, bytes) in sources {
        if crate::ledger::path_basename(rel_path) == diag.call_site_span.file
            && let Ok(text) = std::str::from_utf8(bytes)
        {
            let mut last_fn: Option<String> = None;
            for (idx, line) in text.lines().enumerate() {
                let line_no = (idx + 1) as u64;
                if line_no > diag.call_site_span.line {
                    break;
                }
                let t = line.trim();
                if let Some(after_fn) = t
                    .strip_prefix("pub fn ")
                    .or_else(|| t.strip_prefix("fn "))
                    .or_else(|| t.strip_prefix("pub unsafe fn "))
                    .or_else(|| t.strip_prefix("unsafe fn "))
                    .or_else(|| t.strip_prefix("pub(crate) fn "))
                {
                    let name: String = after_fn
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !name.is_empty() {
                        last_fn = Some(name);
                    }
                }
            }
            if let Some(name) = last_fn {
                return name;
            }
        }
    }
    "<crate>".to_owned()
}

fn count_yield_points(functions: &[MirFunction]) -> usize {
    let mut count = 0usize;
    for f in functions {
        for (&bb_id, bb) in &f.blocks {
            match &bb.terminator {
                MirTerminator::Call { .. } => count += 1,
                MirTerminator::Goto { target } if *target <= bb_id => count += 1,
                MirTerminator::SwitchInt { targets } => {
                    for &t in targets {
                        if t <= bb_id {
                            count += 1;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    count
}

fn compute_receipt(input: &AnalysisInput, functions: &[MirFunction]) -> String {
    let mut h = Sha256::new();
    h.update_len_prefixed("schema", b"fos-mir-gate-receipt-v1");
    h.update_len_prefixed("package", input.package.as_bytes());
    h.update_len_prefixed("target_kind", input.target_kind.as_bytes());
    h.update_len_prefixed("target_name", input.target_name.as_bytes());
    let mut irqs = input.irq_entries.clone();
    irqs.sort();
    for irq in &irqs {
        h.update_len_prefixed("irq_entry", irq.as_bytes());
    }
    h.update_len_prefixed("compiler_version", input.compiler_version.as_bytes());
    h.update_len_prefixed("compiler_tag", input.compiler_tag.as_bytes());
    h.update_len_prefixed("deps_digest", input.deps_digest.as_bytes());
    h.update_len_prefixed("proof_digest", input.proof_digest.as_bytes());

    let mut sorted_sources = input.source_bytes.clone();
    sorted_sources.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, bytes) in &sorted_sources {
        h.update_len_prefixed("source_name", name.as_bytes());
        h.update_len_prefixed("source_bytes", bytes);
    }

    let mut sorted_regs = input.registry_bytes.clone();
    sorted_regs.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, bytes) in &sorted_regs {
        h.update_len_prefixed("registry_name", name.as_bytes());
        h.update_len_prefixed("registry_bytes", bytes);
    }

    let mut sorted_fns: Vec<&MirFunction> = functions.iter().collect();
    sorted_fns.sort_by(|a, b| a.name.cmp(&b.name));
    for f in sorted_fns {
        h.update_len_prefixed("mir_fn", f.name.as_bytes());
        h.update_len_prefixed("mir_body", f.normalized_mir.as_bytes());
    }

    h.finalize_hex()
}
