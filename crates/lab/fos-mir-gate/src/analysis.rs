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

use crate::ledger::{
    AccessKind, OpaqueKind, OpaqueSummary, PolicyInputs, TraceAnnotation, site_id,
};
use crate::mir::{
    CallArg, CallTarget, GenericArg, MirFunction, MirStmt, MirTerminator, Span, UnsafeDiagnostic,
    extract_closure_key, extract_trait_call_self_ty, strip_generics,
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
    TraceAnnotationMismatch,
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
            Self::TraceAnnotationMismatch => "TRACE_MISMATCH",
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
    pub edition: String,
    pub irq_entries: Vec<String>,
    pub compiler_version: String,
    pub compiler_tag: String,
    pub deps_digest: String,
    pub proof_digest: String,
    pub source_bytes: Vec<(String, Vec<u8>)>,
    pub registry_bytes: Vec<(String, Vec<u8>)>,
    pub expected_receipt: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ConflictRange {
    pub func: String,
    pub bb: usize,
    pub span: String,
    pub kind: String,
    pub ordering: String,
    pub access: AccessKind,
    pub region: String,
    pub conservative: bool,
}

impl ConflictRange {
    pub fn to_json_line(&self) -> String {
        format!(
            "{{\"access\":\"{}\",\"bb\":{},\"conservative\":{},\"func\":\"{}\",\"kind\":\"{}\",\"ordering\":\"{}\",\"region\":\"{}\",\"span\":\"{}\"}}",
            self.access,
            self.bb,
            self.conservative,
            json_escape(&self.func),
            json_escape(&self.kind),
            json_escape(&self.ordering),
            json_escape(&self.region),
            json_escape(&self.span),
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct TraceEvent {
    pub seq: usize,
    pub func: String,
    pub bb: usize,
    pub span: String,
    pub kind: String,
    pub ordering: String,
    pub access: AccessKind,
    pub region: String,
    pub conservative: bool,
}

impl TraceEvent {
    pub fn to_json_line(&self) -> String {
        format!(
            "{{\"access\":\"{}\",\"bb\":{},\"conservative\":{},\"func\":\"{}\",\"kind\":\"{}\",\"ordering\":\"{}\",\"region\":\"{}\",\"seq\":{},\"span\":\"{}\"}}",
            self.access,
            self.bb,
            self.conservative,
            json_escape(&self.func),
            json_escape(&self.kind),
            json_escape(&self.ordering),
            json_escape(&self.region),
            self.seq,
            json_escape(&self.span),
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnalysisReport {
    pub target: String,
    pub functions: usize,
    pub unsafe_sites: usize,
    pub lock_edges: usize,
    pub yield_points: usize,
    pub conflict_ranges: Vec<ConflictRange>,
    pub trace_events: Vec<TraceEvent>,
    pub receipt: String,
    pub findings: Vec<Finding>,
}

impl AnalysisReport {
    pub fn passed(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn summary_line(&self) -> String {
        format!(
            "fos-mir-gate status=passed functions={} unsafe_sites={} lock_edges={} yield_points={} conflict_ranges={} trace_events={} receipt={}",
            self.functions,
            self.unsafe_sites,
            self.lock_edges,
            self.yield_points,
            self.conflict_ranges.len(),
            self.trace_events.len(),
            self.receipt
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
    field_path: Vec<usize>,
}

/// Sanitize a diagnostic token so raw untrusted source strings or whitespace
/// can never pollute structured key=value output or echo secrets.
fn safe_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(160));
    for ch in raw.chars().take(160) {
        if ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                '_' | '-'
                    | ':'
                    | '.'
                    | '/'
                    | '<'
                    | '>'
                    | '@'
                    | '#'
                    | '{'
                    | '}'
                    | '!'
                    | '('
                    | ')'
                    | '*'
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

    // Index MIR functions by raw name, canonical inherent/trait `impl` aliases,
    // and closure key. Multi-valued so macro-generated impls sharing a span
    // header never overwrite one another.
    let mut fn_map: BTreeMap<String, Vec<&MirFunction>> = BTreeMap::new();
    let mut closure_map: BTreeMap<String, String> = BTreeMap::new();
    for f in functions {
        register_fn_aliases(f, &input.source_bytes, &mut fn_map);
        if let Some(ref key) = f.closure_key {
            closure_map.insert(key.clone(), f.name.clone());
        }
    }

    // Determine which parameter locals of polymorphic helpers are universally
    // instantiated at every intra-crate call site so uninstantiated sibling
    // callback parameters still fail closed.
    let instantiated_generics = collect_instantiated_generics(functions, &fn_map, &closure_map);

    // 1. Post-expansion unsafe verification (fos-ffp).
    let mut ledgered_unsafe_count = 0usize;
    let mut seen_unsafe: BTreeSet<(Span, Span)> = BTreeSet::new();
    let mut site_of_id: BTreeMap<&str, (&str, u64)> = BTreeMap::new();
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
        let ledgered = [&diag.expanded_span, &diag.call_site_span]
            .into_iter()
            .any(|span| {
                let Some(id) = source_site_id(&input.source_bytes, span) else {
                    return false;
                };
                let row = policy.find_ledger_site(
                    &input.package,
                    &input.target_kind,
                    &input.target_name,
                    &span.file,
                    id,
                );
                // A row admits one line, however often a macro expands it.
                // GOV.02 counts the sites on the line and compares their item.
                let place = (span.file.as_str(), span.line);
                row.is_some() && *site_of_id.entry(id).or_insert(place) == place
            });
        if ledgered {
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
    let mut irq_set: BTreeSet<&str> = input.irq_entries.iter().map(String::as_str).collect();
    for entry in &input.irq_entries {
        if let Some(matched) = fn_map.get(&canonical_callee_key(entry)) {
            for f in matched {
                irq_set.insert(f.name.as_str());
            }
        }
    }
    let fn_acquired_locks = precompute_fn_acquired_locks(functions, &fn_map, &closure_map, policy);

    let ctx = WalkCtx {
        target: &target,
        hosted_seam_exempt,
        policy,
        fn_map: &fn_map,
        closure_map: &closure_map,
        instantiated_generics: &instantiated_generics,
        fn_acquired_locks: &fn_acquired_locks,
    };

    let empty_param_subst: BTreeMap<usize, ResolvedCallable> = BTreeMap::new();
    for f in functions {
        // Closures are analyzed both from their enclosing call sites (with caller context)
        // and directly if never reached through a generic helper.
        let in_irq = irq_set.contains(f.name.as_str());
        let mut path = vec![f.name.clone()];
        let mut visited = BTreeSet::new();
        walk_effects(
            &ctx,
            f,
            &empty_param_subst,
            &[],
            in_irq,
            &mut path,
            &mut visited,
            &mut findings,
        );
    }

    // 3. CFG- and callback-aware lock-order & release-path checks (fos-2d8).
    let mut lock_edges: Vec<LockEdge> = Vec::new();
    let no_param_guards: BTreeMap<usize, Vec<HeldLock>> = BTreeMap::new();
    for f in functions {
        let mut call_path = vec![f.name.clone()];
        let mut active_fns: BTreeSet<ActiveLockCallKey> = BTreeSet::new();
        active_fns.insert((std::ptr::from_ref(f).addr(), Vec::new()));
        let _ = analyze_locks_in_fn(
            &ctx,
            f,
            &empty_param_subst,
            &[],
            &[],
            &no_param_guards,
            &mut call_path,
            &mut active_fns,
            &mut lock_edges,
            &mut findings,
        );
    }
    detect_lock_cycles(&target, &lock_edges, &mut findings);

    // 4. MIR yield-point census (call terminators + loop back-edges, §32.2).
    let yield_points = count_yield_points(functions);

    // 5. GOV.09 G1 conservative conflict ranges & typed trace events (fos-zw9, fos-1w3).
    let (conflict_ranges, trace_events) = extract_memory_and_sync_events(
        functions,
        policy,
        &fn_map,
        &closure_map,
        &instantiated_generics,
    );
    if let Some(ref expected_annotations) = policy.expected_annotations {
        compare_trace_with_annotations(&target, &trace_events, expected_annotations, &mut findings);
    }

    // 6. Deterministic SHA-256 receipt over source, normalized MIR, config, compiler, registries, deps, proof inputs, conflict ranges, and trace events.
    let receipt = compute_receipt(input, functions, &conflict_ranges, &trace_events);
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
        conflict_ranges,
        trace_events,
        receipt,
        findings: findings.into_iter().collect(),
    }
}

struct WalkCtx<'a> {
    target: &'a str,
    hosted_seam_exempt: bool,
    policy: &'a PolicyInputs,
    fn_map: &'a BTreeMap<String, Vec<&'a MirFunction>>,
    closure_map: &'a BTreeMap<String, String>,
    instantiated_generics: &'a BTreeMap<String, BTreeSet<usize>>,
    fn_acquired_locks: &'a BTreeMap<String, BTreeMap<String, Span>>,
}

/// Strip angle-bracketed generic parameter lists (`<...>`) from a type or path
/// fragment (respecting nested `<...>` and `->`/`=>` arrows).
fn strip_all_angle_generics(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'>' && (i == 0 || !matches!(bytes[i - 1], b'-' | b'=')) {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        if depth == 0 {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    out.trim().to_owned()
}

/// Normalize a MIR callee path so inherent and trait `impl` calls match
/// registered canonical aliases (e.g. `W::<u32>::f` -> `W::f`,
/// `<W<u32> as T<u8>>::m` -> `<W as T>::m`).
fn canonical_callee_key(callee: &str) -> String {
    let base = strip_generics(callee);
    if let Some(inner) = base.strip_prefix('<')
        && let Some((head, method)) = inner.rsplit_once(">::")
        && let Some((self_ty, trait_ty)) = split_top_level_as(head)
    {
        let self_clean = strip_all_angle_generics(self_ty.trim());
        let trait_clean = strip_all_angle_generics(trait_ty.trim());
        return format!("<{self_clean} as {trait_clean}>::{method}");
    }
    base
}

fn split_top_level_as(head: &str) -> Option<(&str, &str)> {
    let bytes = head.as_bytes();
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => angle += 1,
            b'>' if i == 0 || !matches!(bytes[i - 1], b'-' | b'=') => {
                angle = angle.saturating_sub(1);
            }
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            _ => {}
        }
        if angle == 0 && paren == 0 && bracket == 0 && bytes[i..].starts_with(b" as ") {
            return Some((&head[..i], &head[i + 4..]));
        }
        i += 1;
    }
    None
}

fn split_top_level_for(header: &str) -> Option<(&str, &str)> {
    let bytes = header.as_bytes();
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => angle += 1,
            b'>' if i == 0 || !matches!(bytes[i - 1], b'-' | b'=') => {
                angle = angle.saturating_sub(1);
            }
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            _ => {}
        }
        if angle == 0 && paren == 0 && bracket == 0 && bytes[i..].starts_with(b" for ") {
            return Some((&header[..i], &header[i + 5..]));
        }
        i += 1;
    }
    None
}

fn slice_source_span<'a>(
    source_bytes: &'a [(String, Vec<u8>)],
    file: &str,
    sl: usize,
    sc: usize,
    el: usize,
    ec: usize,
) -> Option<&'a str> {
    if sl == 0 || el == 0 || sc == 0 || ec == 0 {
        return None;
    }
    let (_, bytes) = source_bytes
        .iter()
        .find(|(path, _)| path == file || path.ends_with(&format!("/{file}")))?;
    let text = std::str::from_utf8(bytes).ok()?;
    let mut start_off = None;
    let mut end_off = None;
    let mut off = 0usize;
    for (idx, line) in text.split_inclusive('\n').enumerate() {
        let line_no = idx + 1;
        if line_no == sl {
            let col_byte = line
                .char_indices()
                .nth(sc.saturating_sub(1))
                .map(|(b, _)| b)
                .unwrap_or(line.len());
            start_off = Some(off + col_byte);
        }
        if line_no == el {
            let col_byte = line
                .char_indices()
                .nth(ec.saturating_sub(1))
                .map(|(b, _)| b)
                .unwrap_or(line.len());
            end_off = Some(off + col_byte);
            break;
        }
        off += line.len();
    }
    let (s, e) = (start_off?, end_off?);
    (s <= e && e <= text.len()).then(|| &text[s..e])
}

fn strip_leading_generic_params(s: &str) -> &str {
    let trimmed = s.trim_start();
    if !trimmed.starts_with('<') {
        return trimmed;
    }
    let bytes = trimmed.as_bytes();
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'<' {
            depth += 1;
        } else if b == b'>' && (i == 0 || !matches!(bytes[i - 1], b'-' | b'=')) {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return trimmed[i + 1..].trim_start();
            }
        }
    }
    trimmed
}

fn extract_receiver_base_type(ty: &str) -> Option<String> {
    let mut s = ty.trim();
    loop {
        if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
            if s.starts_with('\'') {
                let end = s.find(char::is_whitespace).unwrap_or(s.len());
                s = s[end..].trim_start();
            }
            if let Some(rest) = s.strip_prefix("mut ") {
                s = rest.trim_start();
            }
            continue;
        }
        if let Some(rest) = s.strip_prefix("mut ") {
            s = rest.trim_start();
            continue;
        }
        break;
    }
    let clean = strip_all_angle_generics(s);
    if clean.is_empty()
        || clean.contains(' ')
        || clean.starts_with('(')
        || clean.starts_with('[')
        || clean.starts_with('*')
        || matches!(
            clean.as_str(),
            "bool"
                | "char"
                | "str"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
                | "f32"
                | "f64"
        )
    {
        return None;
    }
    Some(clean)
}

fn push_fn_alias<'a>(
    fn_map: &mut BTreeMap<String, Vec<&'a MirFunction>>,
    key: String,
    f: &'a MirFunction,
) {
    let entry = fn_map.entry(key).or_default();
    if !entry.iter().any(|existing| std::ptr::eq(*existing, f)) {
        entry.push(f);
    }
}

fn register_fn_aliases<'a>(
    f: &'a MirFunction,
    source_bytes: &[(String, Vec<u8>)],
    fn_map: &mut BTreeMap<String, Vec<&'a MirFunction>>,
) {
    push_fn_alias(fn_map, f.name.clone(), f);
    let Some(impl_pos) = f.name.find("<impl at ") else {
        return;
    };
    let prefix = &f.name[..impl_pos];
    let after = &f.name[impl_pos + "<impl at ".len()..];
    let Some((span_str, method)) = after.split_once(">::") else {
        return;
    };
    let mut parsed_from_source = false;
    if let Some((start_coord, end_coord)) = span_str.split_once(": ") {
        let mut srev = start_coord.trim().rsplitn(3, ':');
        let sc = srev.next().and_then(|v| v.parse::<usize>().ok());
        let sl = srev.next().and_then(|v| v.parse::<usize>().ok());
        let file = srev.next();
        let mut erev = end_coord.trim().rsplitn(2, ':');
        let ec = erev.next().and_then(|v| v.parse::<usize>().ok());
        let el = erev.next().and_then(|v| v.parse::<usize>().ok());
        if let (Some(file), Some(sl), Some(sc), Some(el), Some(ec)) = (file, sl, sc, el, ec)
            && let Some(slice) = slice_source_span(source_bytes, file, sl, sc, el, ec)
        {
            let mut hdr = slice.trim();
            if let Some(rest) = hdr.strip_prefix("unsafe")
                && rest.starts_with(char::is_whitespace)
            {
                hdr = rest.trim_start();
            }
            if let Some(rest) = hdr.strip_prefix("impl")
                && (rest.starts_with(char::is_whitespace) || rest.starts_with('<'))
            {
                let body = strip_leading_generic_params(rest);
                let body = body.split('{').next().unwrap_or(body).trim();
                let body = body.split(" where ").next().unwrap_or(body).trim();
                if let Some((trait_raw, self_raw)) = split_top_level_for(body) {
                    let trait_clean = strip_all_angle_generics(trait_raw.trim());
                    let self_clean = strip_all_angle_generics(self_raw.trim());
                    if !trait_clean.is_empty()
                        && !self_clean.is_empty()
                        && !trait_clean.contains('$')
                        && !self_clean.contains('$')
                    {
                        parsed_from_source = true;
                        let self_full = if prefix.is_empty() || self_clean.contains("::") {
                            self_clean.clone()
                        } else {
                            format!("{prefix}{self_clean}")
                        };
                        push_fn_alias(
                            fn_map,
                            format!("<{self_full} as {trait_clean}>::{method}"),
                            f,
                        );
                        if !prefix.is_empty() && !trait_clean.contains("::") {
                            push_fn_alias(
                                fn_map,
                                format!("<{self_full} as {prefix}{trait_clean}>::{method}"),
                                f,
                            );
                        }
                    }
                } else {
                    let self_clean = strip_all_angle_generics(body);
                    if !self_clean.is_empty()
                        && !self_clean.contains(' ')
                        && !self_clean.contains('$')
                    {
                        parsed_from_source = true;
                        let self_full = if prefix.is_empty() || self_clean.contains("::") {
                            self_clean
                        } else {
                            format!("{prefix}{self_clean}")
                        };
                        push_fn_alias(fn_map, format!("{self_full}::{method}"), f);
                    }
                }
            }
        }
    }
    if !parsed_from_source
        && let Some(recv_ty) = f.local_types.get(&1)
        && let Some(self_clean) = extract_receiver_base_type(recv_ty)
    {
        push_fn_alias(fn_map, format!("{self_clean}::{method}"), f);
        if !prefix.is_empty() && !self_clean.contains("::") {
            push_fn_alias(fn_map, format!("{prefix}{self_clean}::{method}"), f);
        }
    }
}

/// Precompute the set of lock classes acquired directly or transitively by each intra-crate
/// function (and alias key) so recursive calls hitting `active_fns` still emit exact
/// lock-ordering edges, including acquisitions inside closures, resolved indirect calls,
/// and opaque summaries.
fn precompute_fn_acquired_locks(
    functions: &[MirFunction],
    fn_map: &BTreeMap<String, Vec<&MirFunction>>,
    closure_map: &BTreeMap<String, String>,
    policy: &PolicyInputs,
) -> BTreeMap<String, BTreeMap<String, Span>> {
    let mut acquired: BTreeMap<String, BTreeMap<String, Span>> = BTreeMap::new();
    let mut direct_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let empty_params = BTreeMap::new();

    let add_opaque_locks = |entry: &mut BTreeMap<String, Span>,
                            kind: OpaqueKind,
                            sym: &str,
                            span: &Span| {
        let summary = policy
            .opaque_summaries
            .get(&(kind, sym.to_owned()))
            .or_else(|| policy.opaque_summaries.get(&(kind, "*".to_owned())));
        if let Some(sum) = summary {
            for cls in &sum.acquires_locks {
                entry.entry(cls.clone()).or_insert_with(|| span.clone());
            }
        }
    };

    for f in functions {
        let entry = acquired.entry(f.name.clone()).or_default();
        let callees = direct_edges.entry(f.name.clone()).or_default();
        let callables = compute_conservative_callables_with_params(f, closure_map, &empty_params);
        for bb in f.blocks.values() {
            match &bb.terminator {
                MirTerminator::InlineAsm { span, .. } => {
                    add_opaque_locks(entry, OpaqueKind::InlineAsm, "inline_asm", span);
                }
                MirTerminator::Call {
                    dst,
                    target,
                    span,
                    ..
                } => match target {
                    CallTarget::Direct { callee, .. } => {
                        if let Some(cls) = extract_lock_class(
                            callee,
                            dst.and_then(|d| f.local_types.get(&d).map(String::as_str)),
                        ) {
                            entry.entry(cls).or_insert_with(|| span.clone());
                        } else {
                            let key = canonical_callee_key(callee);
                            if let Some(targets) = fn_map.get(&key) {
                                for tf in targets {
                                    callees.insert(tf.name.clone());
                                }
                            }
                        }
                    }
                    CallTarget::GenericFnTrait {
                        trait_call,
                        receiver_local,
                    } => {
                        if let Some(CallableState::KnownForeign(sym)) =
                            receiver_local.and_then(|id| callables.get(&id))
                        {
                            add_opaque_locks(entry, OpaqueKind::FfiCall, &safe_ident(sym), span);
                        } else if let Some(target_name) = receiver_local
                            .and_then(|id| match callables.get(&id) {
                                Some(CallableState::Known(name)) => Some(name.as_str()),
                                _ => None,
                            })
                            .or_else(|| resolve_trait_closure_target(trait_call, closure_map))
                        {
                            if let Some(cls) = extract_lock_class(
                                target_name,
                                dst.and_then(|d| f.local_types.get(&d).map(String::as_str)),
                            ) {
                                entry.entry(cls).or_insert_with(|| span.clone());
                            } else {
                                let key = canonical_callee_key(target_name);
                                if let Some(targets) = fn_map.get(&key) {
                                    for tf in targets {
                                        callees.insert(tf.name.clone());
                                    }
                                } else {
                                    add_opaque_locks(
                                        entry,
                                        OpaqueKind::IndirectCall,
                                        &safe_ident(target_name),
                                        span,
                                    );
                                }
                            }
                        } else {
                            add_opaque_locks(
                                entry,
                                OpaqueKind::IndirectCall,
                                &safe_ident(trait_call),
                                span,
                            );
                        }
                    }
                    CallTarget::Indirect { local, raw } => {
                        match local.and_then(|id| callables.get(&id)) {
                            Some(CallableState::KnownForeign(sym)) => {
                                add_opaque_locks(
                                    entry,
                                    OpaqueKind::FfiCall,
                                    &safe_ident(sym),
                                    span,
                                );
                            }
                            Some(CallableState::Known(target_name)) => {
                                if let Some(cls) = extract_lock_class(
                                    target_name,
                                    dst.and_then(|d| f.local_types.get(&d).map(String::as_str)),
                                ) {
                                    entry.entry(cls).or_insert_with(|| span.clone());
                                } else {
                                    let key = canonical_callee_key(target_name);
                                    if let Some(targets) = fn_map.get(&key) {
                                        for tf in targets {
                                            callees.insert(tf.name.clone());
                                        }
                                    } else {
                                        add_opaque_locks(
                                            entry,
                                            OpaqueKind::IndirectCall,
                                            &safe_ident(target_name),
                                            span,
                                        );
                                    }
                                }
                            }
                            _ => {
                                let sym = local
                                    .and_then(|id| f.local_types.get(&id).cloned())
                                    .unwrap_or_else(|| raw.clone());
                                add_opaque_locks(
                                    entry,
                                    OpaqueKind::IndirectCall,
                                    &safe_ident(&sym),
                                    span,
                                );
                            }
                        }
                    }
                    CallTarget::Ffi { symbol, .. } => {
                        add_opaque_locks(entry, OpaqueKind::FfiCall, symbol, span);
                    }
                },
                _ => {}
            }
        }
    }
    for _ in 0..functions.len().max(1) {
        let mut changed = false;
        for (caller, callees) in &direct_edges {
            let mut to_add: Vec<(String, Span)> = Vec::new();
            for callee in callees {
                if let Some(c_locks) = acquired.get(callee) {
                    for (cls, sp) in c_locks {
                        if !acquired
                            .get(caller)
                            .is_some_and(|existing| existing.contains_key(cls))
                        {
                            to_add.push((cls.clone(), sp.clone()));
                        }
                    }
                }
            }
            if !to_add.is_empty() {
                let entry = acquired.entry(caller.clone()).or_default();
                for (cls, sp) in to_add {
                    entry.entry(cls).or_insert(sp);
                }
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut by_key = acquired.clone();
    for (key, targets) in fn_map {
        let entry = by_key.entry(key.clone()).or_default();
        for tf in targets {
            if let Some(locks) = acquired.get(&tf.name) {
                for (cls, sp) in locks {
                    entry.entry(cls.clone()).or_insert_with(|| sp.clone());
                }
            }
        }
    }
    by_key
}

fn collect_instantiated_generics(
    functions: &[MirFunction],
    fn_map: &BTreeMap<String, Vec<&MirFunction>>,
    closure_map: &BTreeMap<String, String>,
) -> BTreeMap<String, BTreeSet<usize>> {
    let mut out: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let empty = BTreeMap::new();
    for f in functions {
        let callables = compute_conservative_callables_with_params(f, closure_map, &empty);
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
                let key = canonical_callee_key(callee);
                let Some(targets) = fn_map.get(&key) else {
                    continue;
                };
                let (param_subst, fallback) =
                    resolve_call_subst(generic_args, args, f, &callables, closure_map);
                for &callee_fn in targets {
                    let mut site_params: BTreeSet<usize> = param_subst.keys().copied().collect();
                    if site_params.is_empty()
                        && !fallback.is_empty()
                        && callee_fn.param_locals.len() == 1
                    {
                        site_params.extend(callee_fn.param_locals.iter().copied());
                    }
                    match out.get_mut(&callee_fn.name) {
                        None => {
                            out.insert(callee_fn.name.clone(), site_params);
                        }
                        Some(existing) => {
                            existing.retain(|p| site_params.contains(p));
                        }
                    }
                }
            }
        }
    }
    out.retain(|_, ps| !ps.is_empty());
    out
}

fn is_instantiated_generic_param(
    instantiated_generics: &BTreeMap<String, BTreeSet<usize>>,
    func: &MirFunction,
    origins: &BTreeMap<usize, LocalOrigin>,
    receiver_local: Option<usize>,
) -> bool {
    let Some(ps) = instantiated_generics.get(&func.name) else {
        return false;
    };
    match receiver_local {
        Some(id) => {
            ps.contains(&id)
                || matches!(origins.get(&id), Some(LocalOrigin::Param(p)) if ps.contains(p))
        }
        None => !ps.is_empty(),
    }
}

fn resolve_call_subst(
    generic_args: &[GenericArg],
    args: &[CallArg],
    caller: &MirFunction,
    caller_callables: &BTreeMap<usize, CallableState>,
    closure_map: &BTreeMap<String, String>,
) -> (BTreeMap<usize, ResolvedCallable>, Vec<ResolvedCallable>) {
    let mut param_subst: BTreeMap<usize, ResolvedCallable> = BTreeMap::new();
    for (arg_idx, arg) in args.iter().enumerate() {
        let param_local = arg_idx + 1;
        match arg {
            CallArg::FnItem(name) => {
                param_subst.insert(param_local, ResolvedCallable::FnName(name.clone()));
            }
            CallArg::MoveLocal(id) | CallArg::CopyLocal(id) => {
                if let Some(CallableState::Known(name)) = caller_callables.get(id) {
                    param_subst.insert(param_local, ResolvedCallable::FnName(name.clone()));
                } else if let Some(ty) = caller.local_types.get(id)
                    && let Some(key) = crate::mir::extract_closure_key(ty)
                    && let Some(fn_name) = closure_map.get(&key)
                {
                    param_subst.insert(param_local, ResolvedCallable::FnName(fn_name.clone()));
                }
            }
            CallArg::Ordering(_) | CallArg::Other => {}
        }
    }
    let mut fallback = Vec::new();
    for ga in generic_args {
        match ga {
            GenericArg::FnItem(name) => fallback.push(ResolvedCallable::FnName(name.clone())),
            GenericArg::Closure(key) => {
                if let Some(fn_name) = closure_map.get(key) {
                    fallback.push(ResolvedCallable::FnName(fn_name.clone()));
                }
            }
        }
    }
    (param_subst, fallback)
}

type EffectVisitKey = (usize, Vec<(usize, String)>, Vec<String>, bool);

#[allow(clippy::too_many_arguments)]
fn walk_effects(
    ctx: &WalkCtx<'_>,
    func: &MirFunction,
    param_subst: &BTreeMap<usize, ResolvedCallable>,
    fallback_subst: &[ResolvedCallable],
    in_irq: bool,
    path: &mut Vec<String>,
    visited: &mut BTreeSet<EffectVisitKey>,
    findings: &mut BTreeSet<Finding>,
) {
    let param_key: Vec<(usize, String)> = param_subst
        .iter()
        .map(|(&p, s)| match s {
            ResolvedCallable::FnName(n) => (p, n.clone()),
        })
        .collect();
    let fallback_key: Vec<String> = fallback_subst
        .iter()
        .map(|s| match s {
            ResolvedCallable::FnName(n) => n.clone(),
        })
        .collect();
    if !visited.insert((
        std::ptr::from_ref(func).addr(),
        param_key,
        fallback_key,
        in_irq,
    )) {
        return;
    }

    let owner_path = path.join("->");
    let callables = compute_conservative_callables_with_params(func, ctx.closure_map, param_subst);
    let (local_origins, _) = compute_conservative_origins_and_orderings(func);
    let empty_params = BTreeMap::new();

    for bb in func.blocks.values() {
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
                    // Resolve only when every path into `local` agrees on one known
                    // local closure or fn item; foreign-ABI fn pointers fail closed as FfiCall.
                    match local.and_then(|id| callables.get(&id)) {
                        Some(CallableState::KnownForeign(sym)) => {
                            handle_opaque(
                                ctx,
                                OpaqueKind::FfiCall,
                                &safe_ident(sym),
                                in_irq,
                                &owner_path,
                                span,
                                findings,
                            );
                        }
                        Some(CallableState::Known(target_fn)) => {
                            let key = canonical_callee_key(target_fn);
                            if let Some(callees) = ctx.fn_map.get(&key) {
                                for &callee_fn in callees {
                                    path.push(target_fn.clone());
                                    walk_effects(
                                        ctx,
                                        callee_fn,
                                        &empty_params,
                                        &[],
                                        in_irq,
                                        path,
                                        visited,
                                        findings,
                                    );
                                    path.pop();
                                }
                            } else {
                                check_external_callee(
                                    ctx,
                                    target_fn,
                                    None,
                                    in_irq,
                                    &owner_path,
                                    span,
                                    findings,
                                );
                            }
                        }
                        _ => {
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
                }
                CallTarget::GenericFnTrait {
                    trait_call,
                    receiver_local,
                } => {
                    let is_dyn = trait_call.contains("dyn ");
                    if let Some(CallableState::KnownForeign(sym)) =
                        receiver_local.and_then(|id| callables.get(&id))
                    {
                        handle_opaque(
                            ctx,
                            OpaqueKind::FfiCall,
                            &safe_ident(sym),
                            in_irq,
                            &owner_path,
                            span,
                            findings,
                        );
                        continue;
                    }
                    let receiver_known = receiver_local
                        .and_then(|id| match callables.get(&id) {
                            Some(CallableState::Known(name)) => Some(name.as_str()),
                            _ => None,
                        })
                        .or_else(|| resolve_trait_closure_target(trait_call, ctx.closure_map));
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
                    } else if let Some(target_fn) = receiver_known {
                        let key = canonical_callee_key(target_fn);
                        if let Some(callees) = ctx.fn_map.get(&key) {
                            for &callee_fn in callees {
                                path.push(target_fn.to_owned());
                                walk_effects(
                                    ctx,
                                    callee_fn,
                                    &empty_params,
                                    &[],
                                    in_irq,
                                    path,
                                    visited,
                                    findings,
                                );
                                path.pop();
                            }
                        } else {
                            check_external_callee(
                                ctx,
                                target_fn,
                                None,
                                in_irq,
                                &owner_path,
                                span,
                                findings,
                            );
                        }
                    } else if receiver_local.is_none() && !fallback_subst.is_empty() {
                        for item in fallback_subst {
                            let ResolvedCallable::FnName(name) = item;
                            let key = canonical_callee_key(name);
                            if let Some(callees) = ctx.fn_map.get(&key) {
                                for &callee_fn in callees {
                                    path.push(name.clone());
                                    walk_effects(
                                        ctx,
                                        callee_fn,
                                        &empty_params,
                                        &[],
                                        in_irq,
                                        path,
                                        visited,
                                        findings,
                                    );
                                    path.pop();
                                }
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
                    } else if !(path.len() == 1
                        && is_instantiated_generic_param(
                            ctx.instantiated_generics,
                            func,
                            &local_origins,
                            *receiver_local,
                        ))
                    {
                        // Unresolved generic Fn trait call (either uninstantiated root or concrete
                        // call passing an opaque callable): fail closed as unresolved indirect edge.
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
                    ..
                } => {
                    let key = canonical_callee_key(callee);
                    check_external_callee(
                        ctx,
                        callee,
                        const_ty.as_deref(),
                        in_irq,
                        &owner_path,
                        span,
                        findings,
                    );
                    if let Some(callees) = ctx.fn_map.get(&key) {
                        let (next_param_subst, next_fallback) = resolve_call_subst(
                            generic_args,
                            args,
                            func,
                            &callables,
                            ctx.closure_map,
                        );
                        let hop_label = if next_param_subst.is_empty() && next_fallback.is_empty() {
                            key.clone()
                        } else {
                            let arg_names: Vec<&str> = if !next_param_subst.is_empty() {
                                next_param_subst
                                    .values()
                                    .map(|s| match s {
                                        ResolvedCallable::FnName(n) => n.as_str(),
                                    })
                                    .collect()
                            } else {
                                next_fallback
                                    .iter()
                                    .map(|s| match s {
                                        ResolvedCallable::FnName(n) => n.as_str(),
                                    })
                                    .collect()
                            };
                            format!("{key}<{}>", arg_names.join(","))
                        };
                        for &callee_fn in callees {
                            path.push(hop_label.clone());
                            walk_effects(
                                ctx,
                                callee_fn,
                                &next_param_subst,
                                &next_fallback,
                                in_irq,
                                path,
                                visited,
                                findings,
                            );
                            path.pop();
                        }
                    }
                }
            },
            _ => {}
        }
    }
}

fn resolve_trait_closure_target<'a>(
    trait_call: &str,
    closure_map: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    let self_ty = extract_trait_call_self_ty(trait_call)?;
    if self_ty.contains("dyn ") {
        return None;
    }
    let key = extract_closure_key(self_ty)?;
    closure_map.get(&key).map(String::as_str)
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
        "std::env::",
        "std::time::SystemTime",
        "std::time::Instant",
        "std::os::unix::",
        "std::os::fd::",
        "std::os::linux::",
        "std::os::macos::",
        "std::os::windows::",
        "std::io::stdin",
        "std::io::stdout",
        "std::io::stderr",
        "std::io::_print",
        "std::io::_eprint",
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
        "Instant::now",
        "Path::exists",
        "Path::try_exists",
        "Path::is_file",
        "Path::is_dir",
        "Path::is_symlink",
        "Path::canonicalize",
        "Path::read_link",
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
            | "std::mem::MaybeUninit::new"
            | "core::mem::MaybeUninit::new"
            | "MaybeUninit::new"
            | "std::mem::MaybeUninit::write"
            | "core::mem::MaybeUninit::write"
            | "MaybeUninit::write"
            | "std::boxed::Box::leak"
            | "alloc::boxed::Box::leak"
            | "boxed::Box::leak"
            | "Box::leak"
            | "std::boxed::Box::into_raw"
            | "alloc::boxed::Box::into_raw"
            | "boxed::Box::into_raw"
            | "Box::into_raw"
            | "std::rc::Rc::into_raw"
            | "alloc::rc::Rc::into_raw"
            | "Rc::into_raw"
            | "std::sync::Arc::into_raw"
            | "alloc::sync::Arc::into_raw"
            | "Arc::into_raw"
    )
}

fn is_guard_wrapper_ctor(callee: &str) -> bool {
    let base = strip_generics(callee);
    matches!(
        base.as_str(),
        "std::boxed::Box::new"
            | "alloc::boxed::Box::new"
            | "boxed::Box::new"
            | "Box::new"
            | "std::boxed::Box::pin"
            | "alloc::boxed::Box::pin"
            | "boxed::Box::pin"
            | "Box::pin"
            | "std::boxed::Box::into_pin"
            | "alloc::boxed::Box::into_pin"
            | "boxed::Box::into_pin"
            | "Box::into_pin"
            | "std::pin::Pin::new"
            | "core::pin::Pin::new"
            | "pin::Pin::new"
            | "Pin::new"
            | "std::pin::Pin::new_unchecked"
            | "core::pin::Pin::new_unchecked"
            | "Pin::new_unchecked"
            | "std::pin::Pin::into_inner"
            | "core::pin::Pin::into_inner"
            | "Pin::into_inner"
            | "std::pin::Pin::into_inner_unchecked"
            | "core::pin::Pin::into_inner_unchecked"
            | "Pin::into_inner_unchecked"
            | "std::rc::Rc::new"
            | "alloc::rc::Rc::new"
            | "Rc::new"
            | "std::sync::Arc::new"
            | "alloc::sync::Arc::new"
            | "Arc::new"
            | "std::cell::Cell::new"
            | "core::cell::Cell::new"
            | "Cell::new"
            | "std::cell::RefCell::new"
            | "core::cell::RefCell::new"
            | "RefCell::new"
            | "std::cell::UnsafeCell::new"
            | "core::cell::UnsafeCell::new"
            | "UnsafeCell::new"
            | "std::convert::identity"
            | "core::convert::identity"
            | "std::hint::black_box"
            | "core::hint::black_box"
    )
}

fn is_guard_ref_extract(callee: &str) -> bool {
    let base = strip_generics(callee);
    matches!(
        base.as_str(),
        "std::option::Option::take"
            | "core::option::Option::take"
            | "Option::take"
            | "std::option::Option::replace"
            | "core::option::Option::replace"
            | "Option::replace"
            | "std::mem::take"
            | "core::mem::take"
            | "mem::take"
            | "std::mem::replace"
            | "core::mem::replace"
            | "mem::replace"
            | "std::cell::Cell::take"
            | "core::cell::Cell::take"
            | "Cell::take"
            | "std::cell::Cell::replace"
            | "core::cell::Cell::replace"
            | "Cell::replace"
            | "std::cell::RefCell::take"
            | "core::cell::RefCell::take"
            | "RefCell::take"
            | "std::cell::RefCell::replace"
            | "core::cell::RefCell::replace"
            | "RefCell::replace"
            | "std::mem::ManuallyDrop::take"
            | "core::mem::ManuallyDrop::take"
            | "ManuallyDrop::take"
            | "std::ptr::read"
            | "core::ptr::read"
            | "std::ptr::read_unaligned"
            | "core::ptr::read_unaligned"
            | "std::ptr::replace"
            | "core::ptr::replace"
    )
}

fn is_guard_ref_clone(callee: &str) -> bool {
    let base = strip_generics(callee);
    matches!(
        base.as_str(),
        "std::rc::Rc::clone"
            | "alloc::rc::Rc::clone"
            | "Rc::clone"
            | "std::sync::Arc::clone"
            | "alloc::sync::Arc::clone"
            | "Arc::clone"
    ) || base.ends_with(" as std::clone::Clone>::clone")
        || base.ends_with(" as core::clone::Clone>::clone")
        || base.ends_with(" as Clone>::clone")
}

fn is_guard_ref_swap(callee: &str) -> bool {
    let base = strip_generics(callee);
    matches!(
        base.as_str(),
        "std::mem::swap"
            | "core::mem::swap"
            | "mem::swap"
            | "std::cell::Cell::swap"
            | "core::cell::Cell::swap"
            | "Cell::swap"
            | "std::cell::RefCell::swap"
            | "core::cell::RefCell::swap"
            | "RefCell::swap"
            | "std::ptr::swap"
            | "core::ptr::swap"
    )
}

fn is_manually_drop_drop(callee: &str) -> bool {
    let base = strip_generics(callee);
    matches!(
        base.as_str(),
        "std::mem::ManuallyDrop::drop"
            | "core::mem::ManuallyDrop::drop"
            | "ManuallyDrop::drop"
    )
}

fn is_mem_drop(callee: &str) -> bool {
    let base = strip_generics(callee);
    matches!(
        base.as_str(),
        "std::mem::drop" | "core::mem::drop" | "mem::drop" | "drop"
    )
}

fn unpack_tupled_guards(
    tuple_guards: &[HeldLock],
    param_offset: usize,
    dst_params: &mut BTreeMap<usize, Vec<HeldLock>>,
) {
    for g in tuple_guards {
        if let Some((&first, rest)) = g.field_path.split_first() {
            dst_params
                .entry(param_offset + first)
                .or_default()
                .push(HeldLock {
                    class: g.class.clone(),
                    acquire_span: g.acquire_span.clone(),
                    field_path: rest.to_vec(),
                });
        } else {
            dst_params.entry(param_offset).or_default().push(g.clone());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn fail_closed_moved_guards(
    target: &str,
    owner_path: &str,
    span: &Span,
    via_label: &str,
    args: &[CallArg],
    guards: &mut BTreeMap<usize, Vec<HeldLock>>,
    findings: &mut BTreeSet<Finding>,
) {
    for arg in args {
        if let CallArg::MoveLocal(id) = arg
            && let Some(leaked_list) = guards.remove(id)
        {
            for leaked in leaked_list {
                findings.insert(Finding {
                    rule: Rule::LockNotReleased,
                    target: target.to_owned(),
                    owner: safe_ident(owner_path),
                    span: span.to_string(),
                    detail: format!(
                        "lock={} acquired={} via_external={}",
                        safe_ident(&leaked.class),
                        leaked.acquire_span,
                        safe_ident(via_label)
                    ),
                });
            }
        }
    }
}

type ParamGuardsKey = Vec<(usize, Vec<(String, Vec<usize>)>)>;
type ActiveLockCallKey = (usize, ParamGuardsKey);

fn param_guards_key(param_guards: &BTreeMap<usize, Vec<HeldLock>>) -> ParamGuardsKey {
    param_guards
        .iter()
        .map(|(k, v)| {
            (
                *k,
                v.iter()
                    .map(|h| (h.class.clone(), h.field_path.clone()))
                    .collect(),
            )
        })
        .collect()
}

/// Analyze lock acquisitions, nested callbacks, and guard releases across all
/// reachable CFG paths of `func`. Returns any acquired lock guards returned in
/// `_0` to its caller.
#[allow(clippy::too_many_arguments)]
fn analyze_locks_in_fn(
    ctx: &WalkCtx<'_>,
    func: &MirFunction,
    param_subst: &BTreeMap<usize, ResolvedCallable>,
    fallback_subst: &[ResolvedCallable],
    inherited: &[HeldLock],
    param_guards: &BTreeMap<usize, Vec<HeldLock>>,
    call_path: &mut Vec<String>,
    active_fns: &mut BTreeSet<ActiveLockCallKey>,
    lock_edges: &mut Vec<LockEdge>,
    findings: &mut BTreeSet<Finding>,
) -> Vec<HeldLock> {
    if !func.blocks.contains_key(&0) {
        return Vec::new();
    }
    let owner_path = call_path.join("->");
    let callables = compute_conservative_callables_with_params(func, ctx.closure_map, param_subst);
    let (local_origins, _) = compute_conservative_origins_and_orderings(func);
    let empty_params = BTreeMap::new();
    let mut returned_guards: Vec<HeldLock> = Vec::new();

    // Bounded worklist over `(bb_id, local_guards, moved_out_guard_locals, ref_targets)`.
    type StateKey = (
        usize,
        Vec<(usize, Vec<(String, Vec<usize>)>)>,
        Vec<usize>,
        Vec<(usize, usize)>,
    );
    struct LockWorkItem {
        bb_id: usize,
        guards: BTreeMap<usize, Vec<HeldLock>>,
        moved_out: BTreeSet<usize>,
        ref_targets: BTreeMap<usize, usize>,
    }
    let mut visited_states: BTreeSet<StateKey> = BTreeSet::new();
    let mut stack: Vec<LockWorkItem> = vec![LockWorkItem {
        bb_id: 0,
        guards: param_guards.clone(),
        moved_out: BTreeSet::new(),
        ref_targets: BTreeMap::new(),
    }];

    while let Some(LockWorkItem {
        bb_id,
        mut guards,
        mut moved_out,
        mut ref_targets,
    }) = stack.pop()
    {
        let key: StateKey = (
            bb_id,
            param_guards_key(&guards),
            moved_out.iter().copied().collect(),
            ref_targets.iter().map(|(&k, &v)| (k, v)).collect(),
        );
        if !visited_states.insert(key) {
            continue;
        }
        if visited_states.len() > 2048 {
            if guards.is_empty() {
                findings.insert(Finding {
                    rule: Rule::LockNotReleased,
                    target: ctx.target.to_owned(),
                    owner: safe_ident(&owner_path),
                    span: format!("{}:{}", func.file, func.span_start_line),
                    detail: "lock=<state_budget_exceeded> state_budget_exceeded".to_owned(),
                });
            } else {
                for leaked in guards.values().flatten() {
                    findings.insert(Finding {
                        rule: Rule::LockNotReleased,
                        target: ctx.target.to_owned(),
                        owner: safe_ident(&owner_path),
                        span: format!("{}:{}", func.file, func.span_start_line),
                        detail: format!(
                            "lock={} acquired={} state_budget_exceeded",
                            safe_ident(&leaked.class),
                            leaked.acquire_span
                        ),
                    });
                }
            }
            continue;
        }
        let Some(bb) = func.blocks.get(&bb_id) else {
            continue;
        };

        for stmt in &bb.stmts {
            match stmt {
                MirStmt::Move { dst, src, .. } => {
                    moved_out.remove(dst);
                    if let Some(gs) = guards.remove(src) {
                        moved_out.insert(*src);
                        guards.insert(*dst, gs);
                    }
                    if let Some(root) = ref_targets.get(src).copied() {
                        ref_targets.insert(*dst, root);
                    } else {
                        ref_targets.remove(dst);
                    }
                }
                MirStmt::MoveField {
                    dst, src, fields, ..
                } => {
                    moved_out.remove(dst);
                    ref_targets.remove(dst);
                    if let Some(src_gs) = guards.get_mut(src) {
                        let mut extracted = Vec::new();
                        let mut remaining = Vec::new();
                        for g in src_gs.drain(..) {
                            if g.field_path.starts_with(fields) {
                                extracted.push(HeldLock {
                                    class: g.class,
                                    acquire_span: g.acquire_span,
                                    field_path: g.field_path[fields.len()..].to_vec(),
                                });
                            } else {
                                remaining.push(g);
                            }
                        }
                        if remaining.is_empty() {
                            guards.remove(src);
                        } else {
                            *src_gs = remaining;
                        }
                        if !extracted.is_empty() {
                            guards.insert(*dst, extracted);
                        }
                    }
                }
                MirStmt::StoreField {
                    dst,
                    fields,
                    src,
                    src_fields,
                    ..
                } => {
                    let mut moved = Vec::new();
                    if src_fields.is_empty() {
                        if let Some(gs) = guards.remove(src) {
                            moved_out.insert(*src);
                            moved = gs;
                        }
                    } else if let Some(src_gs) = guards.get_mut(src) {
                        let mut remaining = Vec::new();
                        for g in src_gs.drain(..) {
                            if g.field_path.starts_with(src_fields) {
                                moved.push(HeldLock {
                                    class: g.class,
                                    acquire_span: g.acquire_span,
                                    field_path: g.field_path[src_fields.len()..].to_vec(),
                                });
                            } else {
                                remaining.push(g);
                            }
                        }
                        if remaining.is_empty() {
                            guards.remove(src);
                        } else {
                            *src_gs = remaining;
                        }
                    }
                    if !moved.is_empty() {
                        moved_out.remove(dst);
                        let entry = guards.entry(*dst).or_default();
                        for mut g in moved {
                            let mut next_path = fields.clone();
                            next_path.extend(g.field_path);
                            g.field_path = next_path;
                            entry.push(g);
                        }
                    }
                }
                MirStmt::AssignAggregate {
                    dst,
                    moved_srcs,
                    moved_fields,
                    ..
                } => {
                    let mut aggregated = Vec::new();
                    for &(field_idx, src) in moved_fields {
                        if let Some(gs) = guards.remove(&src) {
                            moved_out.insert(src);
                            for mut g in gs {
                                g.field_path.insert(0, field_idx);
                                aggregated.push(g);
                            }
                        }
                    }
                    for src in moved_srcs {
                        if let Some(mut gs) = guards.remove(src) {
                            moved_out.insert(*src);
                            aggregated.append(&mut gs);
                        }
                    }
                    moved_out.remove(dst);
                    ref_targets.remove(dst);
                    if !aggregated.is_empty() {
                        guards.insert(*dst, aggregated);
                    }
                }
                MirStmt::AssignClosure {
                    dst, moved_fields, ..
                } => {
                    let mut aggregated = Vec::new();
                    for &(field_idx, src) in moved_fields {
                        if let Some(gs) = guards.remove(&src) {
                            moved_out.insert(src);
                            for mut g in gs {
                                g.field_path.insert(0, field_idx);
                                aggregated.push(g);
                            }
                        }
                    }
                    moved_out.remove(dst);
                    ref_targets.remove(dst);
                    if !aggregated.is_empty() {
                        guards.insert(*dst, aggregated);
                    }
                }
                MirStmt::AssignRef { dst, src, .. } => {
                    moved_out.remove(dst);
                    let root = ref_targets.get(src).copied().unwrap_or(*src);
                    ref_targets.insert(*dst, root);
                }
                MirStmt::Copy { dst, src, .. } => {
                    moved_out.remove(dst);
                    if let Some(root) = ref_targets.get(src).copied() {
                        ref_targets.insert(*dst, root);
                    } else {
                        ref_targets.remove(dst);
                    }
                }
                MirStmt::AssignFnItem { dst, .. }
                | MirStmt::AssignOrdering { dst, .. }
                | MirStmt::AssignOther { dst, .. } => {
                    moved_out.remove(dst);
                    ref_targets.remove(dst);
                }
                MirStmt::StorageDead { local } => {
                    moved_out.remove(local);
                    ref_targets.remove(local);
                }
                MirStmt::Other { .. } => {}
            }
        }

        match &bb.terminator {
            MirTerminator::Goto { target } => {
                stack.push(LockWorkItem {
                    bb_id: *target,
                    guards,
                    moved_out,
                    ref_targets,
                });
            }
            MirTerminator::SwitchInt { targets } => {
                for &t in targets {
                    stack.push(LockWorkItem {
                        bb_id: t,
                        guards: guards.clone(),
                        moved_out: moved_out.clone(),
                        ref_targets: ref_targets.clone(),
                    });
                }
            }
            MirTerminator::Assert { target, unwind_bb } => {
                if let Some(u) = unwind_bb {
                    stack.push(LockWorkItem {
                        bb_id: *u,
                        guards: guards.clone(),
                        moved_out: moved_out.clone(),
                        ref_targets: ref_targets.clone(),
                    });
                }
                stack.push(LockWorkItem {
                    bb_id: *target,
                    guards,
                    moved_out,
                    ref_targets,
                });
            }
            MirTerminator::Drop {
                local,
                fields,
                return_bb,
                unwind_bb,
                ..
            } => {
                // In un-elaborated built MIR, rustc still emits `drop(_x) -> [return, unwind]`
                // for locals that were already moved out; those drops are runtime no-ops whose
                // drop flag is false and cannot unwind or release a moved-out guard.
                let dead_drop = fields.is_empty() && moved_out.contains(local);
                if !dead_drop {
                    if fields.is_empty() {
                        guards.remove(local);
                    } else if let Some(gs) = guards.get_mut(local) {
                        gs.retain(|g| !g.field_path.starts_with(fields));
                        if gs.is_empty() {
                            guards.remove(local);
                        }
                    }
                }
                if !dead_drop && let Some(u) = unwind_bb {
                    stack.push(LockWorkItem {
                        bb_id: *u,
                        guards: guards.clone(),
                        moved_out: moved_out.clone(),
                        ref_targets: ref_targets.clone(),
                    });
                }
                if let Some(r) = return_bb {
                    stack.push(LockWorkItem {
                        bb_id: *r,
                        guards,
                        moved_out,
                        ref_targets,
                    });
                }
            }
            MirTerminator::InlineAsm {
                return_bb,
                unwind_bb,
                label_bbs,
                span,
                ..
            } => {
                record_opaque_summary_locks(
                    ctx.policy,
                    OpaqueKind::InlineAsm,
                    "inline_asm",
                    inherited,
                    &guards,
                    span,
                    &owner_path,
                    lock_edges,
                );
                if let Some(u) = unwind_bb {
                    stack.push(LockWorkItem {
                        bb_id: *u,
                        guards: guards.clone(),
                        moved_out: moved_out.clone(),
                        ref_targets: ref_targets.clone(),
                    });
                }
                for &lbl in label_bbs {
                    stack.push(LockWorkItem {
                        bb_id: lbl,
                        guards: guards.clone(),
                        moved_out: moved_out.clone(),
                        ref_targets: ref_targets.clone(),
                    });
                }
                if let Some(r) = return_bb {
                    stack.push(LockWorkItem {
                        bb_id: *r,
                        guards,
                        moved_out,
                        ref_targets,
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
                // Record which `MoveLocal` call args actually hold a tracked guard
                // before the call modifies `guards`, so non-guard moves never pollute
                // `moved_out` or blow up the CFG state budget.
                let moved_guard_args: BTreeSet<usize> = args
                    .iter()
                    .filter_map(|arg| match arg {
                        CallArg::MoveLocal(id) if guards.contains_key(id) => Some(*id),
                        _ => None,
                    })
                    .collect();
                // Track any newly produced guards separately so they only enter
                // `return_bb`. If the call itself unwinds before returning,
                // `*dst` is never initialized and must NOT appear on `unwind_bb`.
                let mut produced_guards: Option<(usize, Vec<HeldLock>)> = None;

                // Before transferring any moved guard argument into a callee, check
                // `mem::forget`, `mem::drop`, lock acquisition, and nested calls/callbacks.
                if let CallTarget::Direct {
                    callee,
                    tupled_args,
                    ..
                } = target
                {
                    let is_local_fn = ctx.fn_map.contains_key(&canonical_callee_key(callee));
                    if !is_local_fn && is_mem_forget(callee) {
                        for arg in args {
                            if let CallArg::MoveLocal(id) | CallArg::CopyLocal(id) = arg
                                && let Some(leaked_list) = guards.remove(id)
                            {
                                for leaked in leaked_list {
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
                        }
                    } else if !is_local_fn && is_mem_drop(callee) {
                        for arg in args {
                            if let CallArg::MoveLocal(id) | CallArg::CopyLocal(id) = arg {
                                guards.remove(id);
                            }
                        }
                    } else if !is_local_fn && is_guard_wrapper_ctor(callee) {
                        let mut wrapped = Vec::new();
                        for arg in args {
                            if let CallArg::MoveLocal(id) = arg
                                && let Some(mut gs) = guards.remove(id)
                            {
                                if *tupled_args {
                                    for g in gs.drain(..) {
                                        if let Some((_, rest)) = g.field_path.split_first() {
                                            wrapped.push(HeldLock {
                                                class: g.class,
                                                acquire_span: g.acquire_span,
                                                field_path: rest.to_vec(),
                                            });
                                        } else {
                                            wrapped.push(g);
                                        }
                                    }
                                } else {
                                    wrapped.append(&mut gs);
                                }
                            }
                        }
                        if !wrapped.is_empty() {
                            if let Some(dst_id) = dst {
                                produced_guards = Some((*dst_id, wrapped));
                            } else {
                                for leaked in wrapped {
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
                        }
                    } else if !is_local_fn && is_manually_drop_drop(callee) {
                        if let Some(CallArg::MoveLocal(id) | CallArg::CopyLocal(id)) = args.first()
                            && let Some(&root) = ref_targets.get(id)
                        {
                            guards.remove(&root);
                        }
                    } else if !is_local_fn && is_guard_ref_extract(callee) {
                        if let Some(CallArg::MoveLocal(id) | CallArg::CopyLocal(id)) = args.first()
                            && let Some(&root) = ref_targets.get(id)
                            && let Some(extracted) = guards.remove(&root)
                        {
                            if let Some(CallArg::MoveLocal(rep_id)) = args.get(1)
                                && let Some(rep_gs) = guards.remove(rep_id)
                            {
                                guards.insert(root, rep_gs);
                            }
                            if let Some(dst_id) = dst {
                                produced_guards = Some((*dst_id, extracted));
                            } else {
                                for leaked in extracted {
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
                        } else if let Some(CallArg::MoveLocal(rep_id)) = args.get(1)
                            && let Some(CallArg::MoveLocal(id) | CallArg::CopyLocal(id)) =
                                args.first()
                            && let Some(&root) = ref_targets.get(id)
                            && let Some(rep_gs) = guards.remove(rep_id)
                        {
                            guards.insert(root, rep_gs);
                        }
                    } else if !is_local_fn && is_guard_ref_clone(callee) {
                        if let Some(CallArg::MoveLocal(id) | CallArg::CopyLocal(id)) = args.first()
                            && let Some(&root) = ref_targets.get(id)
                            && let Some(cloned) = guards.get(&root).cloned()
                        {
                            if let Some(dst_id) = dst {
                                produced_guards = Some((*dst_id, cloned));
                            } else {
                                for leaked in cloned {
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
                        }
                    } else if !is_local_fn && is_guard_ref_swap(callee) {
                        if let (
                            Some(CallArg::MoveLocal(a_id) | CallArg::CopyLocal(a_id)),
                            Some(CallArg::MoveLocal(b_id) | CallArg::CopyLocal(b_id)),
                        ) = (args.first(), args.get(1))
                        {
                            let root_a = ref_targets.get(a_id).copied();
                            let root_b = ref_targets.get(b_id).copied();
                            if let (Some(ra), Some(rb)) = (root_a, root_b)
                                && ra != rb
                            {
                                let ga = guards.remove(&ra);
                                let gb = guards.remove(&rb);
                                if let Some(g) = gb {
                                    guards.insert(ra, g);
                                }
                                if let Some(g) = ga {
                                    guards.insert(rb, g);
                                }
                            } else if let Some(ra) = root_a
                                && let Some(leaked_list) = guards.remove(&ra)
                            {
                                for leaked in leaked_list {
                                    findings.insert(Finding {
                                        rule: Rule::LockNotReleased,
                                        target: ctx.target.to_owned(),
                                        owner: safe_ident(&owner_path),
                                        span: span.to_string(),
                                        detail: format!(
                                            "lock={} acquired={} via_external={}",
                                            safe_ident(&leaked.class),
                                            leaked.acquire_span,
                                            safe_ident(callee)
                                        ),
                                    });
                                }
                            } else if let Some(rb) = root_b
                                && let Some(leaked_list) = guards.remove(&rb)
                            {
                                for leaked in leaked_list {
                                    findings.insert(Finding {
                                        rule: Rule::LockNotReleased,
                                        target: ctx.target.to_owned(),
                                        owner: safe_ident(&owner_path),
                                        span: span.to_string(),
                                        detail: format!(
                                            "lock={} acquired={} via_external={}",
                                            safe_ident(&leaked.class),
                                            leaked.acquire_span,
                                            safe_ident(callee)
                                        ),
                                    });
                                }
                            }
                        }
                    } else if let Some(lock_cls) = extract_lock_class(
                        callee,
                        dst.and_then(|d| func.local_types.get(&d).map(String::as_str)),
                    ) {
                        for outer in inherited.iter().chain(guards.values().flatten()) {
                            lock_edges.push(LockEdge {
                                from: outer.class.clone(),
                                from_span: outer.acquire_span.clone(),
                                to: lock_cls.clone(),
                                to_span: span.clone(),
                                via: owner_path.clone(),
                            });
                        }
                        if let Some(dst_id) = dst {
                            produced_guards = Some((
                                *dst_id,
                                vec![HeldLock {
                                    class: lock_cls,
                                    acquire_span: span.clone(),
                                    field_path: Vec::new(),
                                }],
                            ));
                        }
                    } else {
                        let key = canonical_callee_key(callee);
                        if let Some(callees) = ctx.fn_map.get(&key) {
                            let mut moved_locals: BTreeSet<usize> = BTreeSet::new();
                            let mut callee_param_guards: BTreeMap<usize, Vec<HeldLock>> =
                                BTreeMap::new();
                            if *tupled_args {
                                if let Some(CallArg::MoveLocal(id)) = args.first()
                                    && let Some(gs) = guards.get(id)
                                {
                                    moved_locals.insert(*id);
                                    unpack_tupled_guards(gs, 1, &mut callee_param_guards);
                                }
                            } else {
                                for (arg_idx, arg) in args.iter().enumerate() {
                                    if let CallArg::MoveLocal(id) = arg
                                        && let Some(gs) = guards.get(id)
                                    {
                                        moved_locals.insert(*id);
                                        callee_param_guards.insert(arg_idx + 1, gs.clone());
                                    }
                                }
                            }
                            let mut combined: Vec<HeldLock> = inherited.to_vec();
                            for (id, gs) in &guards {
                                if !moved_locals.contains(id) {
                                    combined.extend(gs.iter().cloned());
                                }
                            }
                            let mut merged_ret: Vec<HeldLock> = Vec::new();
                            for &callee_fn in callees {
                                let active_key = (
                                    std::ptr::from_ref(callee_fn).addr(),
                                    param_guards_key(&callee_param_guards),
                                );
                                if call_path.len() < 16 && active_fns.insert(active_key.clone()) {
                                    let (next_param_subst, next_fallback) = match target {
                                        CallTarget::Direct { generic_args, .. } => {
                                            resolve_call_subst(
                                                generic_args,
                                                args,
                                                func,
                                                &callables,
                                                ctx.closure_map,
                                            )
                                        }
                                        _ => (BTreeMap::new(), Vec::new()),
                                    };
                                    call_path.push(key.clone());
                                    let ret_locks = analyze_locks_in_fn(
                                        ctx,
                                        callee_fn,
                                        &next_param_subst,
                                        &next_fallback,
                                        &combined,
                                        &callee_param_guards,
                                        call_path,
                                        active_fns,
                                        lock_edges,
                                        findings,
                                    );
                                    call_path.pop();
                                    active_fns.remove(&active_key);
                                    for g in ret_locks {
                                        if !merged_ret.iter().any(|e| {
                                            e.class == g.class
                                                && e.acquire_span == g.acquire_span
                                                && e.field_path == g.field_path
                                        }) {
                                            merged_ret.push(g);
                                        }
                                    }
                                } else {
                                    if let Some(rec_locks) = ctx.fn_acquired_locks.get(&key) {
                                        for outer in &combined {
                                            for (cls, acq_span) in rec_locks {
                                                lock_edges.push(LockEdge {
                                                    from: outer.class.clone(),
                                                    from_span: outer.acquire_span.clone(),
                                                    to: cls.clone(),
                                                    to_span: acq_span.clone(),
                                                    via: owner_path.clone(),
                                                });
                                            }
                                        }
                                    }
                                    for leaked in callee_param_guards.values().flatten() {
                                        findings.insert(Finding {
                                            rule: Rule::LockNotReleased,
                                            target: ctx.target.to_owned(),
                                            owner: safe_ident(&owner_path),
                                            span: span.to_string(),
                                            detail: format!(
                                                "lock={} acquired={} via_recursion={}",
                                                safe_ident(&leaked.class),
                                                leaked.acquire_span,
                                                safe_ident(&key)
                                            ),
                                        });
                                    }
                                }
                            }
                            if let Some(dst_id) = dst
                                && !merged_ret.is_empty()
                            {
                                produced_guards = Some((*dst_id, merged_ret));
                            }
                            for id in moved_locals {
                                guards.remove(&id);
                            }
                        } else {
                            fail_closed_moved_guards(
                                ctx.target,
                                &owner_path,
                                span,
                                &key,
                                args,
                                &mut guards,
                                findings,
                            );
                        }
                    }
                } else if let CallTarget::GenericFnTrait {
                    trait_call,
                    receiver_local,
                } = target
                {
                    let is_dyn = trait_call.contains("dyn ");
                    if is_dyn {
                        record_opaque_summary_locks(
                            ctx.policy,
                            OpaqueKind::IndirectCall,
                            &safe_ident(trait_call),
                            inherited,
                            &guards,
                            span,
                            &owner_path,
                            lock_edges,
                        );
                        fail_closed_moved_guards(
                            ctx.target,
                            &owner_path,
                            span,
                            trait_call,
                            args,
                            &mut guards,
                            findings,
                        );
                    } else {
                        // Propagate currently held locks into the instantiated callback/closure!
                        let mut targets_to_visit: Vec<String> = Vec::new();
                        if let Some(id) = receiver_local {
                            if let Some(CallableState::Known(c)) = callables.get(id) {
                                targets_to_visit.push(c.clone());
                            } else if let Some(c) =
                                resolve_trait_closure_target(trait_call, ctx.closure_map)
                            {
                                targets_to_visit.push(c.to_owned());
                            }
                        } else if let Some(c) =
                            resolve_trait_closure_target(trait_call, ctx.closure_map)
                        {
                            targets_to_visit.push(c.to_owned());
                        } else {
                            for item in fallback_subst {
                                let ResolvedCallable::FnName(n) = item;
                                targets_to_visit.push(n.clone());
                            }
                        }
                        if targets_to_visit.is_empty() {
                            if !(call_path.len() == 1
                                && is_instantiated_generic_param(
                                    ctx.instantiated_generics,
                                    func,
                                    &local_origins,
                                    *receiver_local,
                                ))
                            {
                                record_opaque_summary_locks(
                                    ctx.policy,
                                    OpaqueKind::IndirectCall,
                                    &safe_ident(trait_call),
                                    inherited,
                                    &guards,
                                    span,
                                    &owner_path,
                                    lock_edges,
                                );
                                fail_closed_moved_guards(
                                    ctx.target,
                                    &owner_path,
                                    span,
                                    trait_call,
                                    args,
                                    &mut guards,
                                    findings,
                                );
                            } else {
                                // Uninstantiated root of a polymorphic helper whose concrete call
                                // sites are analyzed individually: relinquish moved guards here so
                                // the template pass does not emit spurious leaks.
                                for arg in args {
                                    if let CallArg::MoveLocal(id) = arg {
                                        guards.remove(id);
                                    }
                                }
                            }
                        } else {
                            let mut moved_locals: BTreeSet<usize> = BTreeSet::new();
                            for arg in args {
                                if let CallArg::MoveLocal(id) = arg
                                    && guards.contains_key(id)
                                {
                                    moved_locals.insert(*id);
                                }
                            }
                            let mut combined: Vec<HeldLock> = inherited.to_vec();
                            for (id, gs) in &guards {
                                if !moved_locals.contains(id) {
                                    combined.extend(gs.iter().cloned());
                                }
                            }
                            for target_name in targets_to_visit {
                                if is_mem_forget(&target_name) {
                                    for arg in args {
                                        if let CallArg::MoveLocal(id) | CallArg::CopyLocal(id) = arg
                                            && let Some(leaked_list) = guards.get(id)
                                        {
                                            for leaked in leaked_list {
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
                                    }
                                } else if is_mem_drop(&target_name) {
                                    // Released cleanly; `moved_locals` removes it after loop.
                                } else if is_guard_wrapper_ctor(&target_name) {
                                    let mut wrapped = Vec::new();
                                    for arg in args {
                                        if let CallArg::MoveLocal(id) = arg
                                            && let Some(gs) = guards.get(id)
                                        {
                                            for g in gs {
                                                if let Some((_, rest)) = g.field_path.split_first()
                                                {
                                                    wrapped.push(HeldLock {
                                                        class: g.class.clone(),
                                                        acquire_span: g.acquire_span.clone(),
                                                        field_path: rest.to_vec(),
                                                    });
                                                } else {
                                                    wrapped.push(g.clone());
                                                }
                                            }
                                        }
                                    }
                                    if !wrapped.is_empty() {
                                        if let Some(dst_id) = dst {
                                            produced_guards = Some((*dst_id, wrapped));
                                        } else {
                                            for leaked in wrapped {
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
                                    }
                                } else if let Some(lock_cls) = extract_lock_class(
                                    &target_name,
                                    dst.and_then(|d| func.local_types.get(&d).map(String::as_str)),
                                ) {
                                    for outer in &combined {
                                        lock_edges.push(LockEdge {
                                            from: outer.class.clone(),
                                            from_span: outer.acquire_span.clone(),
                                            to: lock_cls.clone(),
                                            to_span: span.clone(),
                                            via: owner_path.clone(),
                                        });
                                    }
                                    if let Some(dst_id) = dst {
                                        produced_guards = Some((
                                            *dst_id,
                                            vec![HeldLock {
                                                class: lock_cls,
                                                acquire_span: span.clone(),
                                                field_path: Vec::new(),
                                            }],
                                        ));
                                    }
                                } else if let Some(callees) =
                                    ctx.fn_map.get(&canonical_callee_key(&target_name))
                                {
                                    let target_key = canonical_callee_key(&target_name);
                                    let mut merged_ret: Vec<HeldLock> = Vec::new();
                                    for &callee_fn in callees {
                                        let mut callee_param_guards: BTreeMap<
                                            usize,
                                            Vec<HeldLock>,
                                        > = BTreeMap::new();
                                        if callee_fn.closure_key.is_some() {
                                            if let Some(CallArg::MoveLocal(recv)) = args.first()
                                                && let Some(gs) = guards.get(recv)
                                            {
                                                callee_param_guards.insert(1, gs.clone());
                                            }
                                            if let Some(CallArg::MoveLocal(tup)) = args.get(1)
                                                && let Some(gs) = guards.get(tup)
                                            {
                                                unpack_tupled_guards(
                                                    gs,
                                                    2,
                                                    &mut callee_param_guards,
                                                );
                                            }
                                        } else if let Some(CallArg::MoveLocal(tup)) = args.get(1)
                                            && let Some(gs) = guards.get(tup)
                                        {
                                            unpack_tupled_guards(gs, 1, &mut callee_param_guards);
                                        }
                                        let active_key = (
                                            std::ptr::from_ref(callee_fn).addr(),
                                            param_guards_key(&callee_param_guards),
                                        );
                                        if call_path.len() < 16
                                            && active_fns.insert(active_key.clone())
                                        {
                                            call_path.push(target_name.clone());
                                            let ret_locks = analyze_locks_in_fn(
                                                ctx,
                                                callee_fn,
                                                &empty_params,
                                                &[],
                                                &combined,
                                                &callee_param_guards,
                                                call_path,
                                                active_fns,
                                                lock_edges,
                                                findings,
                                            );
                                            call_path.pop();
                                            active_fns.remove(&active_key);
                                            for g in ret_locks {
                                                if !merged_ret.iter().any(|e| {
                                                    e.class == g.class
                                                        && e.acquire_span == g.acquire_span
                                                        && e.field_path == g.field_path
                                                }) {
                                                    merged_ret.push(g);
                                                }
                                            }
                                        } else {
                                            if let Some(rec_locks) =
                                                ctx.fn_acquired_locks.get(&target_key)
                                            {
                                                for outer in &combined {
                                                    for (cls, acq_span) in rec_locks {
                                                        lock_edges.push(LockEdge {
                                                            from: outer.class.clone(),
                                                            from_span: outer.acquire_span.clone(),
                                                            to: cls.clone(),
                                                            to_span: acq_span.clone(),
                                                            via: owner_path.clone(),
                                                        });
                                                    }
                                                }
                                            }
                                            for leaked in callee_param_guards.values().flatten() {
                                                findings.insert(Finding {
                                                    rule: Rule::LockNotReleased,
                                                    target: ctx.target.to_owned(),
                                                    owner: safe_ident(&owner_path),
                                                    span: span.to_string(),
                                                    detail: format!(
                                                        "lock={} acquired={} via_recursion={}",
                                                        safe_ident(&leaked.class),
                                                        leaked.acquire_span,
                                                        safe_ident(&target_name)
                                                    ),
                                                });
                                            }
                                        }
                                    }
                                    if let Some(dst_id) = dst
                                        && !merged_ret.is_empty()
                                    {
                                        produced_guards = Some((*dst_id, merged_ret));
                                    }
                                } else {
                                    record_opaque_summary_locks(
                                        ctx.policy,
                                        OpaqueKind::IndirectCall,
                                        &safe_ident(&target_name),
                                        inherited,
                                        &guards,
                                        span,
                                        &owner_path,
                                        lock_edges,
                                    );
                                    for id in &moved_locals {
                                        if let Some(leaked_list) = guards.get(id) {
                                            for leaked in leaked_list {
                                                findings.insert(Finding {
                                                    rule: Rule::LockNotReleased,
                                                    target: ctx.target.to_owned(),
                                                    owner: safe_ident(&owner_path),
                                                    span: span.to_string(),
                                                    detail: format!(
                                                        "lock={} acquired={} via_external={}",
                                                        safe_ident(&leaked.class),
                                                        leaked.acquire_span,
                                                        safe_ident(&target_name)
                                                    ),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                            for id in moved_locals {
                                guards.remove(&id);
                            }
                        }
                    }
                } else if let CallTarget::Indirect { local, raw } = target {
                    let resolved_local = local.and_then(|id| match callables.get(&id) {
                        Some(CallableState::Known(name)) => Some(name.clone()),
                        _ => None,
                    });
                    if let Some(ref target_name) = resolved_local
                        && is_mem_forget(target_name)
                    {
                        for arg in args {
                            if let CallArg::MoveLocal(id) | CallArg::CopyLocal(id) = arg
                                && let Some(leaked_list) = guards.remove(id)
                            {
                                for leaked in leaked_list {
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
                        }
                    } else if let Some(ref target_name) = resolved_local
                        && is_mem_drop(target_name)
                    {
                        for arg in args {
                            if let CallArg::MoveLocal(id) | CallArg::CopyLocal(id) = arg {
                                guards.remove(id);
                            }
                        }
                    } else if let Some(ref target_name) = resolved_local
                        && is_guard_wrapper_ctor(target_name)
                    {
                        let mut wrapped = Vec::new();
                        for arg in args {
                            if let CallArg::MoveLocal(id) = arg
                                && let Some(mut gs) = guards.remove(id)
                            {
                                wrapped.append(&mut gs);
                            }
                        }
                        if !wrapped.is_empty() {
                            if let Some(dst_id) = dst {
                                produced_guards = Some((*dst_id, wrapped));
                            } else {
                                for leaked in wrapped {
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
                        }
                    } else if let Some(ref target_name) = resolved_local
                        && let Some(lock_cls) = extract_lock_class(
                            target_name,
                            dst.and_then(|d| func.local_types.get(&d).map(String::as_str)),
                        )
                    {
                        for outer in inherited.iter().chain(guards.values().flatten()) {
                            lock_edges.push(LockEdge {
                                from: outer.class.clone(),
                                from_span: outer.acquire_span.clone(),
                                to: lock_cls.clone(),
                                to_span: span.clone(),
                                via: owner_path.clone(),
                            });
                        }
                        if let Some(dst_id) = dst {
                            produced_guards = Some((
                                *dst_id,
                                vec![HeldLock {
                                    class: lock_cls,
                                    acquire_span: span.clone(),
                                    field_path: Vec::new(),
                                }],
                            ));
                        }
                    } else if let Some(ref target_name) = resolved_local
                        && let Some(callees) =
                            ctx.fn_map.get(&canonical_callee_key(target_name))
                    {
                        let target_key = canonical_callee_key(target_name);
                        let mut moved_locals: BTreeSet<usize> = BTreeSet::new();
                        let mut callee_param_guards: BTreeMap<usize, Vec<HeldLock>> =
                            BTreeMap::new();
                        for (arg_idx, arg) in args.iter().enumerate() {
                            if let CallArg::MoveLocal(id) = arg
                                && let Some(gs) = guards.get(id)
                            {
                                moved_locals.insert(*id);
                                callee_param_guards.insert(arg_idx + 1, gs.clone());
                            }
                        }
                        let mut combined: Vec<HeldLock> = inherited.to_vec();
                        for (id, gs) in &guards {
                            if !moved_locals.contains(id) {
                                combined.extend(gs.iter().cloned());
                            }
                        }
                        let mut merged_ret: Vec<HeldLock> = Vec::new();
                        for &callee_fn in callees {
                            let active_key = (
                                std::ptr::from_ref(callee_fn).addr(),
                                param_guards_key(&callee_param_guards),
                            );
                            if call_path.len() < 16 && active_fns.insert(active_key.clone()) {
                                call_path.push(target_name.clone());
                                let ret_locks = analyze_locks_in_fn(
                                    ctx,
                                    callee_fn,
                                    &empty_params,
                                    &[],
                                    &combined,
                                    &callee_param_guards,
                                    call_path,
                                    active_fns,
                                    lock_edges,
                                    findings,
                                );
                                call_path.pop();
                                active_fns.remove(&active_key);
                                for g in ret_locks {
                                    if !merged_ret.iter().any(|e| {
                                        e.class == g.class
                                            && e.acquire_span == g.acquire_span
                                            && e.field_path == g.field_path
                                    }) {
                                        merged_ret.push(g);
                                    }
                                }
                            } else {
                                if let Some(rec_locks) = ctx.fn_acquired_locks.get(&target_key) {
                                    for outer in &combined {
                                        for (cls, acq_span) in rec_locks {
                                            lock_edges.push(LockEdge {
                                                from: outer.class.clone(),
                                                from_span: outer.acquire_span.clone(),
                                                to: cls.clone(),
                                                to_span: acq_span.clone(),
                                                via: owner_path.clone(),
                                            });
                                        }
                                    }
                                }
                                for leaked in callee_param_guards.values().flatten() {
                                    findings.insert(Finding {
                                        rule: Rule::LockNotReleased,
                                        target: ctx.target.to_owned(),
                                        owner: safe_ident(&owner_path),
                                        span: span.to_string(),
                                        detail: format!(
                                            "lock={} acquired={} via_recursion={}",
                                            safe_ident(&leaked.class),
                                            leaked.acquire_span,
                                            safe_ident(target_name)
                                        ),
                                    });
                                }
                            }
                        }
                        if let Some(dst_id) = dst
                            && !merged_ret.is_empty()
                        {
                            produced_guards = Some((*dst_id, merged_ret));
                        }
                        for id in moved_locals {
                            guards.remove(&id);
                        }
                    } else {
                        let (kind, sym) = match local.and_then(|id| callables.get(&id)) {
                            Some(CallableState::KnownForeign(sym)) => {
                                (OpaqueKind::FfiCall, sym.clone())
                            }
                            _ => (
                                OpaqueKind::IndirectCall,
                                resolved_local.unwrap_or_else(|| {
                                    local
                                        .and_then(|id| func.local_types.get(&id).cloned())
                                        .unwrap_or_else(|| raw.clone())
                                }),
                            ),
                        };
                        record_opaque_summary_locks(
                            ctx.policy,
                            kind,
                            &safe_ident(&sym),
                            inherited,
                            &guards,
                            span,
                            &owner_path,
                            lock_edges,
                        );
                        fail_closed_moved_guards(
                            ctx.target,
                            &owner_path,
                            span,
                            &sym,
                            args,
                            &mut guards,
                            findings,
                        );
                    }
                } else if let CallTarget::Ffi { symbol, .. } = target {
                    record_opaque_summary_locks(
                        ctx.policy,
                        OpaqueKind::FfiCall,
                        symbol,
                        inherited,
                        &guards,
                        span,
                        &owner_path,
                        lock_edges,
                    );
                    fail_closed_moved_guards(
                        ctx.target,
                        &owner_path,
                        span,
                        symbol,
                        args,
                        &mut guards,
                        findings,
                    );
                }

                for id in moved_guard_args {
                    moved_out.insert(id);
                }
                if let Some(u) = unwind_bb {
                    stack.push(LockWorkItem {
                        bb_id: *u,
                        guards: guards.clone(),
                        moved_out: moved_out.clone(),
                        ref_targets: ref_targets.clone(),
                    });
                }
                if let Some(dst_id) = dst {
                    moved_out.remove(dst_id);
                    ref_targets.remove(dst_id);
                }
                if let Some((dst_id, gs)) = produced_guards {
                    guards.insert(dst_id, gs);
                }
                if let Some(r) = return_bb {
                    stack.push(LockWorkItem {
                        bb_id: *r,
                        guards,
                        moved_out,
                        ref_targets,
                    });
                }
            }
            MirTerminator::Return { span } => {
                if let Some(ret_gs) = guards.remove(&0) {
                    for g in ret_gs {
                        if !returned_guards.iter().any(|e| {
                            e.class == g.class
                                && e.acquire_span == g.acquire_span
                                && e.field_path == g.field_path
                        }) {
                            returned_guards.push(g);
                        }
                    }
                }
                for leaked in guards.values().flatten() {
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
                for leaked in guards.values().flatten() {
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

    returned_guards
}

#[allow(clippy::too_many_arguments)]
fn record_opaque_summary_locks(
    policy: &PolicyInputs,
    kind: OpaqueKind,
    symbol: &str,
    inherited: &[HeldLock],
    guards: &BTreeMap<usize, Vec<HeldLock>>,
    span: &Span,
    owner_path: &str,
    lock_edges: &mut Vec<LockEdge>,
) {
    let summary = policy
        .opaque_summaries
        .get(&(kind, symbol.to_owned()))
        .or_else(|| policy.opaque_summaries.get(&(kind, "*".to_owned())));
    if let Some(sum) = summary {
        for cls in &sum.acquires_locks {
            for outer in inherited.iter().chain(guards.values().flatten()) {
                lock_edges.push(LockEdge {
                    from: outer.class.clone(),
                    from_span: outer.acquire_span.clone(),
                    to: cls.clone(),
                    to_span: span.clone(),
                    via: owner_path.to_owned(),
                });
            }
        }
    }
}

fn detect_lock_cycles(target: &str, edges: &[LockEdge], findings: &mut BTreeSet<Finding>) {
    // Group first witness edge per directed pair `(from, to)`.
    let mut adj: BTreeMap<&str, Vec<&LockEdge>> = BTreeMap::new();
    let mut all_nodes: BTreeSet<&str> = BTreeSet::new();
    let mut seen_pair: BTreeSet<(&str, &str)> = BTreeSet::new();
    for edge in edges {
        all_nodes.insert(edge.from.as_str());
        all_nodes.insert(edge.to.as_str());
        if seen_pair.insert((edge.from.as_str(), edge.to.as_str())) {
            adj.entry(edge.from.as_str()).or_default().push(edge);
        }
    }

    // O(V + E) Tarjan strongly connected components: never starves cycles on dense DAGs
    // and never truncates cycles longer than 16 locks.
    struct Tarjan<'a> {
        index_counter: usize,
        indices: BTreeMap<&'a str, usize>,
        lowlink: BTreeMap<&'a str, usize>,
        stack: Vec<&'a str>,
        on_stack: BTreeSet<&'a str>,
        sccs: Vec<Vec<&'a str>>,
    }

    fn strongconnect<'a>(
        v: &'a str,
        adj: &BTreeMap<&'a str, Vec<&'a LockEdge>>,
        st: &mut Tarjan<'a>,
    ) {
        let idx = st.index_counter;
        st.index_counter += 1;
        st.indices.insert(v, idx);
        st.lowlink.insert(v, idx);
        st.stack.push(v);
        st.on_stack.insert(v);

        if let Some(neighbors) = adj.get(v) {
            for edge in neighbors {
                let w = edge.to.as_str();
                if !st.indices.contains_key(w) {
                    strongconnect(w, adj, st);
                    let lw = st.lowlink[w];
                    let lv = st.lowlink[v];
                    if lw < lv {
                        st.lowlink.insert(v, lw);
                    }
                } else if st.on_stack.contains(w) {
                    let iw = st.indices[w];
                    let lv = st.lowlink[v];
                    if iw < lv {
                        st.lowlink.insert(v, iw);
                    }
                }
            }
        }

        if st.lowlink[v] == st.indices[v] {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack.remove(w);
                comp.push(w);
                if w == v {
                    break;
                }
            }
            comp.sort_unstable();
            st.sccs.push(comp);
        }
    }

    let nodes: Vec<&str> = all_nodes.into_iter().collect();
    let mut tarjan = Tarjan {
        index_counter: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        sccs: Vec::new(),
    };
    for &node in &nodes {
        if !tarjan.indices.contains_key(node) {
            strongconnect(node, &adj, &mut tarjan);
        }
    }
    let sccs = tarjan.sccs;

    let mut reported_cycles: BTreeSet<Vec<String>> = BTreeSet::new();
    for scc in sccs {
        let scc_set: BTreeSet<&str> = scc.iter().copied().collect();
        // Emit any direct self-loop inside this SCC first.
        for &node in &scc {
            if let Some(self_edge) = adj
                .get(node)
                .and_then(|es| es.iter().copied().find(|e| e.to.as_str() == node))
            {
                let cycle_nodes = vec![node.to_owned()];
                if reported_cycles.insert(cycle_nodes) {
                    let witness = format!(
                        "{}@{}>{}@{}(via:{})",
                        safe_ident(&self_edge.from),
                        self_edge.from_span,
                        safe_ident(&self_edge.to),
                        self_edge.to_span,
                        safe_ident(&self_edge.via)
                    );
                    findings.insert(Finding {
                        rule: Rule::LockOrderInversion,
                        target: target.to_owned(),
                        owner: safe_ident(&self_edge.via),
                        span: self_edge.to_span.to_string(),
                        detail: format!("cycle={witness}"),
                    });
                }
            }
        }
        if scc.len() == 1 {
            continue;
        }

        // For every cyclic SCC (size >= 2), extract a shortest multi-lock witness cycle
        // from the lexicographically smallest node using BFS strictly inside the SCC
        // (ignoring direct self-loops on hop 1, which were already emitted above).
        let start = scc[0];
        let mut parent: BTreeMap<&str, (&str, &LockEdge)> = BTreeMap::new();
        let mut queue: std::collections::VecDeque<&str> = std::collections::VecDeque::new();
        let mut closing_edge: Option<&LockEdge> = None;
        if let Some(neighbors) = adj.get(start) {
            for &edge in neighbors {
                let next = edge.to.as_str();
                if next == start || !scc_set.contains(next) {
                    continue;
                }
                if !parent.contains_key(next) {
                    parent.insert(next, (start, edge));
                    queue.push_back(next);
                }
            }
        }
        let mut closing_from = start;
        'bfs: while closing_edge.is_none()
            && let Some(cur) = queue.pop_front()
        {
            if let Some(neighbors) = adj.get(cur) {
                for &edge in neighbors {
                    let next = edge.to.as_str();
                    if !scc_set.contains(next) {
                        continue;
                    }
                    if next == start {
                        closing_edge = Some(edge);
                        closing_from = cur;
                        break 'bfs;
                    }
                    if !parent.contains_key(next) {
                        parent.insert(next, (cur, edge));
                        queue.push_back(next);
                    }
                }
            }
        }
        if let Some(last_edge) = closing_edge {
            let mut rev_edges: Vec<&LockEdge> = vec![last_edge];
            let mut cur = closing_from;
            while cur != start {
                let Some(&(prev, edge)) = parent.get(cur) else {
                    break;
                };
                rev_edges.push(edge);
                cur = prev;
            }
            rev_edges.reverse();
            let mut cycle_nodes: Vec<String> =
                rev_edges.iter().map(|e| e.from.clone()).collect();
            if let Some((min_idx, _)) = cycle_nodes.iter().enumerate().min_by(|a, b| a.1.cmp(b.1)) {
                cycle_nodes.rotate_left(min_idx);
            }
            if reported_cycles.insert(cycle_nodes) {
                let witness_parts: Vec<String> = rev_edges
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
                let closing = rev_edges.last().copied().unwrap_or(last_edge);
                findings.insert(Finding {
                    rule: Rule::LockOrderInversion,
                    target: target.to_owned(),
                    owner: safe_ident(&closing.via),
                    span: closing.to_span.to_string(),
                    detail: format!("cycle={}", witness_parts.join("_vs_")),
                });
            }
        }
    }
}

/// The id of the unsafe site at `span`, read from the file that has it.
fn source_site_id<'a>(sources: &'a [(String, Vec<u8>)], span: &Span) -> Option<&'a str> {
    let (_, bytes) = sources.iter().find(|(path, _)| *path == span.file)?;
    site_id(std::str::from_utf8(bytes).ok()?, span.line)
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
        if (crate::ledger::normalize_rel_path(rel_path) == diag.call_site_span.file
            || crate::ledger::path_basename(rel_path) == diag.call_site_span.file)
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

pub(crate) fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    out
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum CallableState {
    Known(String),
    KnownForeign(String),
    Ambiguous,
}

fn join_callable(
    map: &mut BTreeMap<usize, CallableState>,
    dst: usize,
    incoming: CallableState,
) -> bool {
    match map.get(&dst) {
        None => {
            map.insert(dst, incoming);
            true
        }
        Some(existing) if *existing == incoming => false,
        Some(CallableState::Ambiguous) => false,
        Some(_) => {
            map.insert(dst, CallableState::Ambiguous);
            true
        }
    }
}

fn compute_conservative_callables_with_params(
    f: &MirFunction,
    closure_map: &BTreeMap<String, String>,
    param_subst: &BTreeMap<usize, ResolvedCallable>,
) -> BTreeMap<usize, CallableState> {
    let mut callables: BTreeMap<usize, CallableState> = BTreeMap::new();
    for &param in &f.param_locals {
        let state = if let Some(ResolvedCallable::FnName(name)) = param_subst.get(&param) {
            CallableState::Known(name.clone())
        } else {
            f.local_types
                .get(&param)
                .and_then(|ty| crate::mir::extract_closure_key(ty))
                .and_then(|key| closure_map.get(&key))
                .map_or(CallableState::Ambiguous, |fn_name| {
                    CallableState::Known(fn_name.clone())
                })
        };
        callables.insert(param, state);
    }

    for _ in 0..8 {
        let mut changed = false;
        for bb in f.blocks.values() {
            for stmt in &bb.stmts {
                match stmt {
                    MirStmt::AssignClosure {
                        dst, closure_key, ..
                    } => {
                        let incoming = closure_map
                            .get(closure_key)
                            .map_or(CallableState::Ambiguous, |fn_name| {
                                CallableState::Known(fn_name.clone())
                            });
                        changed |= join_callable(&mut callables, *dst, incoming);
                    }
                    MirStmt::AssignFnItem {
                        dst,
                        fn_name,
                        is_foreign_abi,
                        ..
                    } => {
                        let incoming = if *is_foreign_abi {
                            CallableState::KnownForeign(fn_name.clone())
                        } else {
                            CallableState::Known(fn_name.clone())
                        };
                        changed |= join_callable(&mut callables, *dst, incoming);
                    }
                    MirStmt::Move { dst, src, .. }
                    | MirStmt::Copy { dst, src, .. }
                    | MirStmt::AssignRef {
                        dst,
                        src,
                        has_projection: false,
                        ..
                    } => {
                        let incoming = callables
                            .get(src)
                            .cloned()
                            .unwrap_or(CallableState::Ambiguous);
                        changed |= join_callable(&mut callables, *dst, incoming);
                    }
                    MirStmt::AssignOrdering { dst, .. }
                    | MirStmt::AssignAggregate { dst, .. }
                    | MirStmt::AssignRef {
                        dst,
                        has_projection: true,
                        ..
                    }
                    | MirStmt::MoveField { dst, .. }
                    | MirStmt::AssignOther { dst, .. } => {
                        changed |= join_callable(&mut callables, *dst, CallableState::Ambiguous);
                    }
                    MirStmt::StoreField { .. }
                    | MirStmt::StorageDead { .. }
                    | MirStmt::Other { .. } => {}
                }
            }
            if let MirTerminator::Call {
                dst: Some(dst_id), ..
            } = &bb.terminator
            {
                changed |= join_callable(&mut callables, *dst_id, CallableState::Ambiguous);
            }
        }
        if !changed {
            return callables;
        }
    }

    // Budget exhausted: fail closed by exporting no unproven static callable targets.
    BTreeMap::new()
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum LocalOrigin {
    Param(usize),
    Ambiguous,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum OrderingState {
    Known(String),
    Ambiguous,
}

fn join_origin(map: &mut BTreeMap<usize, LocalOrigin>, dst: usize, incoming: LocalOrigin) -> bool {
    match map.get(&dst) {
        None => {
            map.insert(dst, incoming);
            true
        }
        Some(existing) if *existing == incoming => false,
        Some(LocalOrigin::Ambiguous) => false,
        Some(_) => {
            map.insert(dst, LocalOrigin::Ambiguous);
            true
        }
    }
}

fn join_ordering(
    map: &mut BTreeMap<usize, OrderingState>,
    dst: usize,
    incoming: OrderingState,
) -> bool {
    match map.get(&dst) {
        None => {
            map.insert(dst, incoming);
            true
        }
        Some(existing) if *existing == incoming => false,
        Some(OrderingState::Ambiguous) => false,
        Some(_) => {
            map.insert(dst, OrderingState::Ambiguous);
            true
        }
    }
}

fn compute_conservative_origins_and_orderings(
    f: &MirFunction,
) -> (BTreeMap<usize, LocalOrigin>, BTreeMap<usize, OrderingState>) {
    let mut local_origins: BTreeMap<usize, LocalOrigin> = BTreeMap::new();
    let mut local_orderings: BTreeMap<usize, OrderingState> = BTreeMap::new();
    for &param in &f.param_locals {
        local_origins.insert(param, LocalOrigin::Param(param));
        if f.local_types
            .get(&param)
            .is_some_and(|ty| ty.contains("Ordering"))
        {
            local_orderings.insert(param, OrderingState::Ambiguous);
        }
    }

    for _ in 0..8 {
        let mut changed = false;
        for bb in f.blocks.values() {
            if bb.is_cleanup {
                continue;
            }
            for stmt in &bb.stmts {
                match stmt {
                    MirStmt::AssignOrdering { dst, ordering, .. } => {
                        changed |= join_origin(&mut local_origins, *dst, LocalOrigin::Ambiguous);
                        changed |= join_ordering(
                            &mut local_orderings,
                            *dst,
                            OrderingState::Known(ordering.clone()),
                        );
                    }
                    MirStmt::AssignRef { dst, src, .. } | MirStmt::MoveField { dst, src, .. } => {
                        let incoming = local_origins
                            .get(src)
                            .cloned()
                            .unwrap_or(LocalOrigin::Ambiguous);
                        changed |= join_origin(&mut local_origins, *dst, incoming);
                        if f.local_types
                            .get(dst)
                            .is_some_and(|ty| ty.contains("Ordering"))
                        {
                            changed |=
                                join_ordering(&mut local_orderings, *dst, OrderingState::Ambiguous);
                        }
                    }
                    MirStmt::AssignOther { dst, .. }
                    | MirStmt::AssignAggregate { dst, .. }
                    | MirStmt::AssignClosure { dst, .. }
                    | MirStmt::AssignFnItem { dst, .. } => {
                        changed |= join_origin(&mut local_origins, *dst, LocalOrigin::Ambiguous);
                        if f.local_types
                            .get(dst)
                            .is_some_and(|ty| ty.contains("Ordering"))
                        {
                            changed |=
                                join_ordering(&mut local_orderings, *dst, OrderingState::Ambiguous);
                        }
                    }
                    MirStmt::Move { dst, src, .. } | MirStmt::Copy { dst, src, .. } => {
                        let incoming = local_origins
                            .get(src)
                            .cloned()
                            .unwrap_or(LocalOrigin::Ambiguous);
                        changed |= join_origin(&mut local_origins, *dst, incoming);
                        if f.local_types
                            .get(dst)
                            .is_some_and(|ty| ty.contains("Ordering"))
                        {
                            let ord = local_orderings
                                .get(src)
                                .cloned()
                                .unwrap_or(OrderingState::Ambiguous);
                            changed |= join_ordering(&mut local_orderings, *dst, ord);
                        }
                    }
                    _ => {}
                }
            }
            if let MirTerminator::Call {
                dst: Some(dst_id), ..
            } = &bb.terminator
            {
                changed |= join_origin(&mut local_origins, *dst_id, LocalOrigin::Ambiguous);
                if f.local_types
                    .get(dst_id)
                    .is_some_and(|ty| ty.contains("Ordering"))
                {
                    changed |=
                        join_ordering(&mut local_orderings, *dst_id, OrderingState::Ambiguous);
                }
            }
        }
        if !changed {
            return (local_origins, local_orderings);
        }
    }

    // A late join can still invalidate a known parameter or ordering. If
    // propagation exhausted its budget, export no unproven precision.
    (BTreeMap::new(), BTreeMap::new())
}

fn join_local_lock(
    locks: &mut BTreeMap<usize, Option<String>>,
    dst: usize,
    incoming: Option<String>,
) -> bool {
    match locks.get(&dst) {
        None => {
            locks.insert(dst, incoming);
            true
        }
        Some(existing) if *existing == incoming => false,
        Some(None) => false,
        Some(_) => {
            locks.insert(dst, None);
            true
        }
    }
}

fn compute_conservative_local_locks(f: &MirFunction) -> BTreeMap<usize, String> {
    let mut locks: BTreeMap<usize, Option<String>> = BTreeMap::new();
    for _ in 0..8 {
        let mut changed = false;
        for bb in f.blocks.values() {
            if bb.is_cleanup {
                continue;
            }
            for stmt in &bb.stmts {
                match stmt {
                    MirStmt::Move { dst, src, .. } => {
                        if let Some(incoming) = locks.get(src).cloned() {
                            changed |= join_local_lock(&mut locks, *dst, incoming);
                        }
                    }
                    MirStmt::AssignAggregate {
                        dst, moved_srcs, ..
                    } => {
                        if moved_srcs.len() == 1 {
                            if let Some(incoming) = locks.get(&moved_srcs[0]).cloned() {
                                changed |= join_local_lock(&mut locks, *dst, incoming);
                            }
                        } else {
                            changed |= join_local_lock(&mut locks, *dst, None);
                        }
                    }
                    MirStmt::AssignOrdering { dst, .. }
                    | MirStmt::AssignRef { dst, .. }
                    | MirStmt::MoveField { dst, .. }
                    | MirStmt::AssignClosure { dst, .. }
                    | MirStmt::AssignFnItem { dst, .. }
                    | MirStmt::AssignOther { dst, .. } => {
                        changed |= join_local_lock(&mut locks, *dst, None);
                    }
                    MirStmt::StoreField { .. }
                    | MirStmt::Copy { .. }
                    | MirStmt::StorageDead { .. }
                    | MirStmt::Other { .. } => {}
                }
            }
            if let MirTerminator::Call {
                dst: Some(dst_id),
                target,
                args,
                ..
            } = &bb.terminator
            {
                match target {
                    CallTarget::Direct { callee, .. } if is_guard_wrapper_ctor(callee) => {
                        // Mirror MirStmt::Move: wait until the moved source local has a
                        // lattice entry so lower-numbered BBs never poison `dst_id` to None.
                        for arg in args {
                            if let CallArg::MoveLocal(id) = arg
                                && let Some(incoming) = locks.get(id).cloned()
                            {
                                changed |= join_local_lock(&mut locks, *dst_id, incoming);
                            }
                        }
                    }
                    CallTarget::Direct { callee, .. } => {
                        let incoming = extract_lock_class(
                            callee,
                            f.local_types.get(dst_id).map(String::as_str),
                        );
                        changed |= join_local_lock(&mut locks, *dst_id, incoming);
                    }
                    _ => {
                        changed |= join_local_lock(&mut locks, *dst_id, None);
                    }
                }
            }
        }
        if !changed {
            return locks
                .into_iter()
                .filter_map(|(k, v)| v.map(|cls| (k, cls)))
                .collect();
        }
    }
    // Budget exhausted: fail closed by exporting no unproven local lock classes.
    BTreeMap::new()
}

fn extract_memory_and_sync_events(
    functions: &[MirFunction],
    policy: &PolicyInputs,
    fn_map: &BTreeMap<String, Vec<&MirFunction>>,
    closure_map: &BTreeMap<String, String>,
    instantiated_generics: &BTreeMap<String, BTreeSet<usize>>,
) -> (Vec<ConflictRange>, Vec<TraceEvent>) {
    let mut sorted_fns: Vec<&MirFunction> = functions.iter().collect();
    sorted_fns.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.normalized_mir.cmp(&b.normalized_mir))
    });

    let mut conflicts = Vec::new();
    let mut trace = Vec::new();
    let empty_params = BTreeMap::new();

    for f in sorted_fns {
        let (local_origins, local_orderings) = compute_conservative_origins_and_orderings(f);
        let callables = compute_conservative_callables_with_params(f, closure_map, &empty_params);
        let local_locks = compute_conservative_local_locks(f);
        let mut seq = 0usize;

        for (&bb_id, bb) in &f.blocks {
            if bb.is_cleanup {
                continue;
            }

            let mut push_event = |span: &Span,
                                  kind: &str,
                                  ordering: &str,
                                  access: AccessKind,
                                  region: String,
                                  conservative: bool| {
                seq += 1;
                let clean_region = safe_ident(&region);
                conflicts.push(ConflictRange {
                    func: safe_ident(&f.name),
                    bb: bb_id,
                    span: span.to_string(),
                    kind: kind.to_owned(),
                    ordering: ordering.to_owned(),
                    access,
                    region: clean_region.clone(),
                    conservative,
                });
                trace.push(TraceEvent {
                    seq,
                    func: safe_ident(&f.name),
                    bb: bb_id,
                    span: span.to_string(),
                    kind: kind.to_owned(),
                    ordering: ordering.to_owned(),
                    access,
                    region: clean_region,
                    conservative,
                });
            };

            match &bb.terminator {
                MirTerminator::InlineAsm { span, .. } => {
                    let ranges =
                        lookup_opaque_mem_ranges(policy, OpaqueKind::InlineAsm, "inline_asm");
                    for (region, access) in ranges {
                        push_event(span, "OpaqueAsm", "Opaque", access, region, true);
                    }
                }
                MirTerminator::Drop { local, span, .. } => {
                    if let Some(cls) = local_locks.get(local) {
                        push_event(
                            span,
                            "LockRelease",
                            "Release",
                            AccessKind::ReadWrite,
                            cls.clone(),
                            false,
                        );
                    }
                }
                MirTerminator::Call {
                    dst,
                    target,
                    args,
                    span,
                    ..
                } => {
                    type AccessEmit<'a> =
                        dyn FnMut(&Span, &str, &str, AccessKind, String, bool) + 'a;
                    let try_known_callee =
                        |callee: &str,
                         const_ty: Option<&str>,
                         emit: &mut AccessEmit<'_>|
                         -> bool {
                            let base = strip_generics(callee);
                            if is_mem_drop(callee) {
                                for arg in args {
                                    if let CallArg::MoveLocal(id) = arg
                                        && let Some(cls) = local_locks.get(id)
                                    {
                                        emit(
                                            span,
                                            "LockRelease",
                                            "Release",
                                            AccessKind::ReadWrite,
                                            cls.clone(),
                                            false,
                                        );
                                    }
                                }
                                true
                            } else if let Some(lock_cls) = extract_lock_class(
                                callee,
                                dst.and_then(|d| f.local_types.get(&d).map(String::as_str)),
                            ) {
                                emit(
                                    span,
                                    "LockAcquire",
                                    "Acquire",
                                    AccessKind::ReadWrite,
                                    lock_cls,
                                    false,
                                );
                                true
                            } else if let Some((kind, access)) =
                                classify_atomic_op(&base, const_ty)
                            {
                                let method = base.rsplit("::").next().unwrap_or(&base);
                                let (ordering, ord_conservative) =
                                    resolve_ordering_arg(method, args, f, &local_orderings);
                                let (region, alias_conservative) = if kind == "AtomicFence" {
                                    ("*".to_owned(), true)
                                } else {
                                    resolve_receiver_region(args, f, &local_origins)
                                };
                                emit(
                                    span,
                                    kind,
                                    &ordering,
                                    access,
                                    region,
                                    alias_conservative || ord_conservative,
                                );
                                true
                            } else if is_unsafe_cell_access(&base) {
                                let (region, _) = resolve_receiver_region(args, f, &local_origins);
                                emit(
                                    span,
                                    "UnsafeCellAccess",
                                    "None",
                                    AccessKind::ReadWrite,
                                    region,
                                    true,
                                );
                                true
                            } else if let Some((kind, access)) =
                                classify_raw_ptr_op(&base, const_ty)
                            {
                                // Raw pointer reads/writes/volatiles always emit a conservative
                                // wildcard range `*` because pointer aliasing is unmodeled.
                                emit(span, kind, "None", access, "*".to_owned(), true);
                                true
                            } else {
                                false
                            }
                        };

                    match target {
                        CallTarget::Ffi { symbol, .. } => {
                            let ranges =
                                lookup_opaque_mem_ranges(policy, OpaqueKind::FfiCall, symbol);
                            for (region, access) in ranges {
                                push_event(span, "OpaqueFfi", "Opaque", access, region, true);
                            }
                        }
                        CallTarget::Indirect { local, raw } => {
                            match local.and_then(|id| callables.get(&id)) {
                                Some(CallableState::KnownForeign(sym)) => {
                                    let ranges = lookup_opaque_mem_ranges(
                                        policy,
                                        OpaqueKind::FfiCall,
                                        &safe_ident(sym),
                                    );
                                    for (region, access) in ranges {
                                        push_event(
                                            span,
                                            "OpaqueFfi",
                                            "Opaque",
                                            access,
                                            region,
                                            true,
                                        );
                                    }
                                }
                                Some(CallableState::Known(target_name)) => {
                                    let fn_ty = local.and_then(|id| {
                                        f.local_types.get(&id).map(String::as_str)
                                    });
                                    let handled =
                                        try_known_callee(target_name, fn_ty, &mut push_event);
                                    if !handled
                                        && !fn_map.contains_key(&canonical_callee_key(target_name))
                                    {
                                        let ranges = lookup_opaque_mem_ranges(
                                            policy,
                                            OpaqueKind::IndirectCall,
                                            &safe_ident(target_name),
                                        );
                                        for (region, access) in ranges {
                                            push_event(
                                                span,
                                                "OpaqueIndirect",
                                                "Opaque",
                                                access,
                                                region,
                                                true,
                                            );
                                        }
                                    }
                                }
                                _ => {
                                    let sym = local
                                        .and_then(|id| f.local_types.get(&id).cloned())
                                        .unwrap_or_else(|| raw.clone());
                                    let ranges = lookup_opaque_mem_ranges(
                                        policy,
                                        OpaqueKind::IndirectCall,
                                        &safe_ident(&sym),
                                    );
                                    for (region, access) in ranges {
                                        push_event(
                                            span,
                                            "OpaqueIndirect",
                                            "Opaque",
                                            access,
                                            region,
                                            true,
                                        );
                                    }
                                }
                            }
                        }
                        CallTarget::Direct {
                            callee, const_ty, ..
                        } => {
                            try_known_callee(callee, const_ty.as_deref(), &mut push_event);
                        }
                        CallTarget::GenericFnTrait {
                            trait_call,
                            receiver_local,
                        } => {
                            if let Some(CallableState::KnownForeign(sym)) =
                                receiver_local.and_then(|id| callables.get(&id))
                            {
                                let ranges = lookup_opaque_mem_ranges(
                                    policy,
                                    OpaqueKind::FfiCall,
                                    &safe_ident(sym),
                                );
                                for (region, access) in ranges {
                                    push_event(span, "OpaqueFfi", "Opaque", access, region, true);
                                }
                            } else {
                                let is_dyn = trait_call.contains("dyn ");
                                let known_target = receiver_local
                                    .and_then(|id| match callables.get(&id) {
                                        Some(CallableState::Known(name)) => Some(name.as_str()),
                                        _ => None,
                                    })
                                    .or_else(|| {
                                        resolve_trait_closure_target(trait_call, closure_map)
                                    });
                                let is_known_intra = known_target.is_some_and(|name| {
                                    fn_map.contains_key(&canonical_callee_key(name))
                                });
                                if is_dyn
                                    || (!is_known_intra
                                        && !is_instantiated_generic_param(
                                            instantiated_generics,
                                            f,
                                            &local_origins,
                                            *receiver_local,
                                        ))
                                {
                                    let sym = known_target.unwrap_or(trait_call.as_str());
                                    let ranges = lookup_opaque_mem_ranges(
                                        policy,
                                        OpaqueKind::IndirectCall,
                                        &safe_ident(sym),
                                    );
                                    for (region, access) in ranges {
                                        push_event(
                                            span,
                                            "OpaqueIndirect",
                                            "Opaque",
                                            access,
                                            region,
                                            true,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    (conflicts, trace)
}

fn resolve_receiver_region(
    args: &[CallArg],
    func: &MirFunction,
    origins: &BTreeMap<usize, LocalOrigin>,
) -> (String, bool) {
    if let Some(CallArg::MoveLocal(id) | CallArg::CopyLocal(id)) = args.first()
        && let Some(LocalOrigin::Param(param_id)) = origins.get(id)
        && let Some(name) = func.debug_names.get(param_id)
    {
        return (name.clone(), false);
    }
    ("*".to_owned(), true)
}

fn resolve_ordering_arg(
    method: &str,
    args: &[CallArg],
    func: &MirFunction,
    local_orderings: &BTreeMap<usize, OrderingState>,
) -> (String, bool) {
    // compare_exchange, fetch_update, update, and try_update take separate
    // success/set and failure/fetch orders. Require all expected ordering
    // arguments to resolve and agree, otherwise emit `Opaque`.
    let expected_order_count = if matches!(
        method,
        "compare_exchange" | "compare_exchange_weak" | "fetch_update" | "update" | "try_update"
    ) {
        2usize
    } else {
        1usize
    };
    let mut known: Option<&str> = None;
    let mut found_count = 0usize;
    for arg in args {
        let order = match arg {
            CallArg::Ordering(ord) => ord.as_str(),
            CallArg::MoveLocal(id) | CallArg::CopyLocal(id) => {
                if !func
                    .local_types
                    .get(id)
                    .is_some_and(|ty| ty.contains("Ordering"))
                {
                    continue;
                }
                match local_orderings.get(id) {
                    Some(OrderingState::Known(ord)) => ord.as_str(),
                    _ => return ("Opaque".to_owned(), true),
                }
            }
            _ => continue,
        };
        found_count += 1;
        if known.is_some_and(|prev| prev != order) {
            return ("Opaque".to_owned(), true);
        }
        known = Some(order);
    }
    if found_count < expected_order_count {
        return ("Opaque".to_owned(), true);
    }
    match known {
        Some(order) => (order.to_owned(), false),
        None => ("Opaque".to_owned(), true),
    }
}

fn lookup_opaque_mem_ranges(
    policy: &PolicyInputs,
    kind: OpaqueKind,
    symbol: &str,
) -> Vec<(String, AccessKind)> {
    let summary = policy
        .opaque_summaries
        .get(&(kind, symbol.to_owned()))
        .or_else(|| policy.opaque_summaries.get(&(kind, "*".to_owned())));
    if let Some(sum) = summary
        && !sum.mem_ranges.is_empty()
    {
        return sum
            .mem_ranges
            .iter()
            .map(|r| (r.region.clone(), r.access))
            .collect();
    }
    // Fail closed / conservative maximal conflict range `*` ReadWrite when no explicit
    // conservative memory range summary narrows the opaque edge.
    vec![("*".to_owned(), AccessKind::ReadWrite)]
}

fn classify_atomic_op(base: &str, const_ty: Option<&str>) -> Option<(&'static str, AccessKind)> {
    if (base == "fence"
        || base.ends_with("::fence")
        || base == "compiler_fence"
        || base.ends_with("::compiler_fence"))
        && const_ty.is_some_and(|t| t.contains("Ordering"))
    {
        return Some(("AtomicFence", AccessKind::ReadWrite));
    }
    let (prefix, method) = base.rsplit_once("::")?;
    let ty_name = prefix.rsplit("::").next().unwrap_or(prefix);
    let is_atomic_ty = ty_name == "Atomic"
        || matches!(
            ty_name,
            "AtomicBool"
                | "AtomicI8"
                | "AtomicI16"
                | "AtomicI32"
                | "AtomicI64"
                | "AtomicIsize"
                | "AtomicU8"
                | "AtomicU16"
                | "AtomicU32"
                | "AtomicU64"
                | "AtomicUsize"
                | "AtomicPtr"
        );
    if !is_atomic_ty {
        return None;
    }
    match method {
        "load" => Some(("AtomicLoad", AccessKind::Read)),
        "store" => Some(("AtomicStore", AccessKind::Write)),
        "swap"
        | "compare_exchange"
        | "compare_exchange_weak"
        | "fetch_add"
        | "fetch_sub"
        | "fetch_and"
        | "fetch_nand"
        | "fetch_or"
        | "fetch_xor"
        | "fetch_max"
        | "fetch_min"
        | "fetch_not"
        | "fetch_ptr_add"
        | "fetch_ptr_sub"
        | "fetch_byte_add"
        | "fetch_byte_sub"
        | "fetch_update"
        | "update"
        | "try_update" => Some(("AtomicRmw", AccessKind::ReadWrite)),
        _ => None,
    }
}

fn is_unsafe_cell_access(base: &str) -> bool {
    base == "UnsafeCell::get"
        || base.ends_with("::UnsafeCell::get")
        || base == "UnsafeCell::raw_get"
        || base.ends_with("::UnsafeCell::raw_get")
}

fn classify_raw_ptr_op(base: &str, const_ty: Option<&str>) -> Option<(&'static str, AccessKind)> {
    let has_ptr_ty = const_ty
        .is_some_and(|t| t.contains("*const") || t.contains("*mut") || t.contains("NonNull<"));
    if !has_ptr_ty {
        return None;
    }
    let method = base.rsplit("::").next().unwrap_or(base);
    let is_ptr_or_nonnull = base.contains("ptr::") || base.contains("NonNull::");
    match method {
        "read_volatile" => Some(("VolatileRead", AccessKind::Read)),
        "write_volatile" => Some(("VolatileWrite", AccessKind::Write)),
        "read" | "read_unaligned"
            if is_ptr_or_nonnull
                || const_ty.is_some_and(|t| t.contains("unsafe fn(*const")) =>
        {
            Some(("RawPtrRead", AccessKind::Read))
        }
        "write" | "write_unaligned" | "write_bytes"
            if is_ptr_or_nonnull || const_ty.is_some_and(|t| t.contains("unsafe fn(*mut")) =>
        {
            Some(("RawPtrWrite", AccessKind::Write))
        }
        "copy"
        | "copy_nonoverlapping"
        | "copy_from"
        | "copy_from_nonoverlapping"
        | "copy_to"
        | "copy_to_nonoverlapping"
        | "replace"
        | "swap"
        | "swap_nonoverlapping"
            if is_ptr_or_nonnull || const_ty.is_some_and(|t| t.contains("unsafe fn(*")) =>
        {
            Some(("RawPtrWrite", AccessKind::ReadWrite))
        }
        _ => None,
    }
}

fn compare_trace_with_annotations(
    target: &str,
    trace: &[TraceEvent],
    annotations: &[TraceAnnotation],
    findings: &mut BTreeSet<Finding>,
) {
    let mut observed_by_fn: BTreeMap<&str, Vec<&TraceEvent>> = BTreeMap::new();
    for ev in trace {
        observed_by_fn.entry(ev.func.as_str()).or_default().push(ev);
    }
    let mut expected_by_fn: BTreeMap<&str, Vec<&TraceAnnotation>> = BTreeMap::new();
    for ann in annotations {
        expected_by_fn
            .entry(ann.func.as_str())
            .or_default()
            .push(ann);
    }

    let mut all_fns: BTreeSet<&str> = BTreeSet::new();
    all_fns.extend(observed_by_fn.keys().copied());
    all_fns.extend(expected_by_fn.keys().copied());

    for func in all_fns {
        let obs = observed_by_fn.get(func).map(Vec::as_slice).unwrap_or(&[]);
        let exp = expected_by_fn.get(func).map(Vec::as_slice).unwrap_or(&[]);
        let max_len = obs.len().max(exp.len());
        for idx in 0..max_len {
            let step = idx + 1;
            match (exp.get(idx), obs.get(idx)) {
                (Some(e), Some(o)) => {
                    if e.kind != o.kind
                        || e.ordering != o.ordering
                        || e.access != o.access
                        || e.region != o.region
                    {
                        findings.insert(Finding {
                            rule: Rule::TraceAnnotationMismatch,
                            target: target.to_owned(),
                            owner: safe_ident(func),
                            span: o.span.clone(),
                            detail: format!(
                                "step={step}_expected={}/{}/{}/{}_observed={}/{}/{}/{}",
                                safe_ident(&e.kind),
                                safe_ident(&e.ordering),
                                e.access,
                                safe_ident(&e.region),
                                safe_ident(&o.kind),
                                safe_ident(&o.ordering),
                                o.access,
                                safe_ident(&o.region),
                            ),
                        });
                        break;
                    }
                }
                (Some(e), None) => {
                    findings.insert(Finding {
                        rule: Rule::TraceAnnotationMismatch,
                        target: target.to_owned(),
                        owner: safe_ident(func),
                        span: format!("step:{step}"),
                        detail: format!(
                            "step={step}_missing_expected={}/{}/{}/{}",
                            safe_ident(&e.kind),
                            safe_ident(&e.ordering),
                            e.access,
                            safe_ident(&e.region),
                        ),
                    });
                    break;
                }
                (None, Some(o)) => {
                    findings.insert(Finding {
                        rule: Rule::TraceAnnotationMismatch,
                        target: target.to_owned(),
                        owner: safe_ident(func),
                        span: o.span.clone(),
                        detail: format!(
                            "step={step}_unexpected_observed={}/{}/{}/{}",
                            safe_ident(&o.kind),
                            safe_ident(&o.ordering),
                            o.access,
                            safe_ident(&o.region),
                        ),
                    });
                    break;
                }
                (None, None) => {}
            }
        }
    }
}

fn compute_receipt(
    input: &AnalysisInput,
    functions: &[MirFunction],
    conflicts: &[ConflictRange],
    trace: &[TraceEvent],
) -> String {
    let mut h = Sha256::new();
    h.update_len_prefixed("schema", b"fos-mir-gate-receipt-v1");
    h.update_len_prefixed("package", input.package.as_bytes());
    h.update_len_prefixed("target_kind", input.target_kind.as_bytes());
    h.update_len_prefixed("target_name", input.target_name.as_bytes());
    h.update_len_prefixed("edition", input.edition.as_bytes());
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
    sorted_fns.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.normalized_mir.cmp(&b.normalized_mir))
    });
    for f in sorted_fns {
        h.update_len_prefixed("mir_fn", f.name.as_bytes());
        h.update_len_prefixed("mir_body", f.normalized_mir.as_bytes());
    }

    for c in conflicts {
        h.update_len_prefixed("conflict_range", c.to_json_line().as_bytes());
    }
    for ev in trace {
        h.update_len_prefixed("trace_event", ev.to_json_line().as_bytes());
    }

    h.finalize_hex()
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn tarjan_lock_cycle_detection_finds_long_cycles_and_survives_dense_dags() {
        let span = Span {
            file: "src/lib.rs".to_owned(),
            line: 1,
            col: 1,
        };
        let mut edges = Vec::new();
        // Dense 18-node DAG A00 -> A01 .. A17 (all i < j) that used to starve DFS at 100k steps.
        for i in 0..18 {
            for j in (i + 1)..18 {
                edges.push(LockEdge {
                    from: format!("A{i:02}"),
                    to: format!("A{j:02}"),
                    from_span: span.clone(),
                    to_span: span.clone(),
                    via: "dag".to_owned(),
                });
            }
        }
        // Plus a 2-node cycle lexicographically after the DAG.
        edges.push(LockEdge {
            from: "Z1".to_owned(),
            to: "Z2".to_owned(),
            from_span: span.clone(),
            to_span: span.clone(),
            via: "f1".to_owned(),
        });
        edges.push(LockEdge {
            from: "Z2".to_owned(),
            to: "Z1".to_owned(),
            from_span: span.clone(),
            to_span: span.clone(),
            via: "f2".to_owned(),
        });
        // Plus a 17-node cycle L00 -> ... -> L16 -> L00 (longer than old 16-node cap).
        for i in 0..17 {
            edges.push(LockEdge {
                from: format!("L{i:02}"),
                to: format!("L{:02}", (i + 1) % 17),
                from_span: span.clone(),
                to_span: span.clone(),
                via: "ring".to_owned(),
            });
        }
        let mut findings = BTreeSet::new();
        detect_lock_cycles("test_target", &edges, &mut findings);
        assert!(
            findings.iter().any(|f| f.detail.contains("Z1") && f.detail.contains("Z2")),
            "Tarjan SCC must detect Z1<->Z2 cycle despite dense DAG: {findings:?}"
        );
        assert!(
            findings.iter().any(|f| f.detail.contains("L00") && f.detail.contains("L16")),
            "Tarjan SCC must detect 17-lock cycle: {findings:?}"
        );
    }

    #[test]
    fn forbidden_host_apis_and_nonnull_raw_ptr_ops_are_classified() {
        assert!(is_forbidden_host_api("std::env::var", None));
        assert!(is_forbidden_host_api("std::time::Instant::now", None));
        assert!(is_forbidden_host_api("std::os::unix::fs::symlink", None));
        assert!(is_forbidden_host_api("std::io::_print", None));
        assert!(is_forbidden_host_api("Path::canonicalize", None));
        assert_eq!(
            classify_raw_ptr_op("core::ptr::NonNull::write_volatile", Some("NonNull<u32>")),
            Some(("VolatileWrite", AccessKind::Write))
        );
        assert_eq!(
            classify_raw_ptr_op("core::ptr::write_bytes", Some("unsafe fn(*mut u8, u8, usize)")),
            Some(("RawPtrWrite", AccessKind::Write))
        );
    }
}
