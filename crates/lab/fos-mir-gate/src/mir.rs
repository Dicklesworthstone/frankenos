//! Parser for pinned `rustc` MIR dumps (`-Z dump-mir=built -Z mir-include-spans=on`)
//! and post-expansion `--force-warn unsafe-code --error-format=json` diagnostics.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::json::{self, Value};
use crate::ledger::path_basename;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Span {
    pub file: String,
    pub line: u64,
    pub col: u64,
}

impl Span {
    pub fn unknown() -> Self {
        Self {
            file: "<unknown>".to_owned(),
            line: 0,
            col: 0,
        }
    }
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            f.write_str(&self.file)
        } else {
            write!(f, "{}:{}:{}", self.file, self.line, self.col)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnsafeDiagnostic {
    pub expanded_span: Span,
    pub call_site_span: Span,
    pub macro_name: Option<String>,
    pub message: String,
    pub is_error: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GenericArg {
    FnItem(String),
    Closure(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallTarget {
    Direct {
        callee: String,
        generic_args: Vec<GenericArg>,
        const_ty: Option<String>,
        tupled_args: bool,
    },
    GenericFnTrait {
        trait_call: String,
        receiver_local: Option<usize>,
    },
    Ffi {
        symbol: String,
        const_ty: String,
    },
    Indirect {
        local: Option<usize>,
        raw: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MirStmt {
    Move {
        dst: usize,
        src: usize,
        span: Span,
    },
    MoveField {
        dst: usize,
        src: usize,
        fields: Vec<usize>,
        span: Span,
    },
    Copy {
        dst: usize,
        src: usize,
        span: Span,
    },
    AssignClosure {
        dst: usize,
        closure_key: String,
        moved_fields: Vec<(usize, usize)>,
        span: Span,
    },
    AssignFnItem {
        dst: usize,
        fn_name: String,
        is_foreign_abi: bool,
        span: Span,
    },
    AssignOrdering {
        dst: usize,
        ordering: String,
        span: Span,
    },
    AssignRef {
        dst: usize,
        src: usize,
        has_projection: bool,
        span: Span,
    },
    StoreField {
        dst: usize,
        fields: Vec<usize>,
        src: usize,
        src_fields: Vec<usize>,
        span: Span,
    },
    AssignAggregate {
        dst: usize,
        moved_srcs: Vec<usize>,
        moved_fields: Vec<(usize, usize)>,
        span: Span,
    },
    AssignOther {
        dst: usize,
        span: Option<Span>,
    },
    StorageDead {
        local: usize,
    },
    Other {
        span: Option<Span>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MirTerminator {
    Call {
        dst: Option<usize>,
        target: CallTarget,
        args: Vec<CallArg>,
        return_bb: Option<usize>,
        unwind_bb: Option<usize>,
        span: Span,
    },
    Drop {
        local: usize,
        fields: Vec<usize>,
        return_bb: Option<usize>,
        unwind_bb: Option<usize>,
        span: Span,
    },
    InlineAsm {
        template: String,
        return_bb: Option<usize>,
        unwind_bb: Option<usize>,
        label_bbs: Vec<usize>,
        span: Span,
    },
    Goto {
        target: usize,
    },
    SwitchInt {
        targets: Vec<usize>,
    },
    Assert {
        target: usize,
        unwind_bb: Option<usize>,
    },
    Return {
        span: Span,
    },
    Resume {
        span: Span,
    },
    Unreachable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallArg {
    MoveLocal(usize),
    CopyLocal(usize),
    FnItem(String),
    Ordering(String),
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BasicBlock {
    pub id: usize,
    pub is_cleanup: bool,
    pub stmts: Vec<MirStmt>,
    pub terminator: MirTerminator,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MirFunction {
    pub name: String,
    pub file: String,
    pub span_start_line: u64,
    pub span_end_line: u64,
    pub closure_key: Option<String>,
    pub return_ty: String,
    pub local_types: BTreeMap<usize, String>,
    pub param_locals: BTreeSet<usize>,
    pub debug_names: BTreeMap<usize, String>,
    pub blocks: BTreeMap<usize, BasicBlock>,
    pub normalized_mir: String,
    pub all_spans: Vec<Span>,
}

/// Parse all `unsafe_code` diagnostics from `rustc --error-format=json` stderr.
pub fn parse_unsafe_diagnostics(stderr: &str) -> Vec<UnsafeDiagnostic> {
    parse_unsafe_diagnostics_with_prefix(stderr, "")
}

/// Parse all `unsafe_code` diagnostics while preserving sub-module relative
/// paths beneath `strip_prefix` so sibling modules with the same basename
/// (e.g. `a/mod.rs` vs `b/mod.rs`) never alias one another in the ledger.
pub fn parse_unsafe_diagnostics_with_prefix(
    stderr: &str,
    strip_prefix: &str,
) -> Vec<UnsafeDiagnostic> {
    parse_unsafe_diagnostics_with_prefix_strict(stderr, strip_prefix).unwrap_or_default()
}

/// Strict variant of [`parse_unsafe_diagnostics_with_prefix`] that fails closed
/// if any JSON diagnostic line emitted by `rustc --error-format=json` cannot be
/// parsed (preventing deeply nested macro expansions or malformed JSON lines
/// from silently dropping `unsafe_code` diagnostics).
pub fn parse_unsafe_diagnostics_with_prefix_strict(
    stderr: &str,
    strip_prefix: &str,
) -> Result<Vec<UnsafeDiagnostic>, String> {
    let mut out = Vec::new();
    for line in stderr.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let val = json::parse(trimmed)?;
        let code = val
            .get("code")
            .and_then(|c| c.get("code"))
            .and_then(Value::as_str);
        if code != Some("unsafe_code") {
            continue;
        }
        let message = val
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unsafe code")
            .to_owned();
        let is_error = val.get("level").and_then(Value::as_str) == Some("error");
        let primary = match val.get("spans") {
            None => None,
            Some(v) => {
                let Some(spans) = v.as_arr() else {
                    return Err("unsafe_code diagnostic has non-array spans".to_owned());
                };
                spans
                    .iter()
                    .find(|s| s.get("is_primary").and_then(Value::as_bool) == Some(true))
                    .or_else(|| spans.first())
            }
        };
        let Some(primary) = primary else {
            // Fail closed: never silently drop a spanless `unsafe_code` diagnostic.
            out.push(UnsafeDiagnostic {
                expanded_span: Span::unknown(),
                call_site_span: Span::unknown(),
                macro_name: None,
                message,
                is_error,
            });
            continue;
        };
        let expanded_span = json_span(primary, strip_prefix);
        let mut call_site_span = expanded_span.clone();
        let mut macro_name = None;
        let mut cur_exp = primary.get("expansion");
        while let Some(exp) = cur_exp {
            if exp == &Value::Null {
                break;
            }
            if macro_name.is_none()
                && let Some(m) = exp.get("macro_decl_name").and_then(Value::as_str)
            {
                macro_name = Some(m.to_owned());
            }
            if let Some(exp_span) = exp.get("span")
                && exp_span != &Value::Null
            {
                call_site_span = json_span(exp_span, strip_prefix);
                cur_exp = exp_span.get("expansion");
            } else {
                break;
            }
        }
        out.push(UnsafeDiagnostic {
            expanded_span,
            call_site_span,
            macro_name,
            message,
            is_error,
        });
    }
    Ok(out)
}

fn normalize_span_file(raw: &str, strip_prefix: &str) -> String {
    let raw_norm = raw.replace('\\', "/");
    if !strip_prefix.is_empty() {
        let prefix_norm = strip_prefix.replace('\\', "/");
        let prefix_slash = if prefix_norm.ends_with('/') {
            prefix_norm
        } else {
            format!("{prefix_norm}/")
        };
        if let Some(rel) = raw_norm.strip_prefix(&prefix_slash)
            && !rel.is_empty()
        {
            return rel.to_owned();
        }
        if !raw_norm.starts_with("/rustc/") {
            return raw_norm;
        }
    }
    path_basename(raw).to_owned()
}

fn json_span(obj: &Value, strip_prefix: &str) -> Span {
    let file = obj
        .get("file_name")
        .and_then(Value::as_str)
        .map(|s| normalize_span_file(s, strip_prefix))
        .unwrap_or_else(|| "<unknown>".to_owned());
    let line = obj.get("line_start").and_then(Value::as_u64).unwrap_or(0);
    let col = obj.get("column_start").and_then(Value::as_u64).unwrap_or(0);
    Span { file, line, col }
}

/// Parse one `*.built.after.mir` file dumped by pinned `rustc`.
/// `strip_prefix` is the absolute directory containing the subject sources so
/// normalized MIR hashes are independent of scratch paths.
pub fn parse_mir_file(raw: &str, strip_prefix: &str) -> Result<Option<MirFunction>, String> {
    let lines: Vec<&str> = raw.lines().collect();
    let Some(header_idx) = lines.iter().position(|l| l.starts_with("fn ")) else {
        // Skip const / promoted / static-only MIR dumps without an `fn` body.
        return Ok(None);
    };
    let header_line = lines[header_idx];
    let (name, params_str, return_ty) = parse_fn_header(header_line, strip_prefix)?;
    let mut local_types = BTreeMap::new();
    let mut debug_names = BTreeMap::new();
    let mut closure_key = None;
    parse_params_into_locals(
        &params_str,
        strip_prefix,
        &mut local_types,
        &mut closure_key,
    );
    let param_locals: BTreeSet<usize> = local_types.keys().copied().collect();

    let mut blocks = BTreeMap::new();
    let mut all_spans = Vec::new();
    let mut body_spans: Vec<Span> = Vec::new();
    let mut file = "<unknown>".to_owned();
    let mut current_bb: Option<(usize, bool, Vec<MirStmt>)> = None;

    let mut i = header_idx + 1;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed == "}" && !line.starts_with(' ') {
            break;
        }
        if trimmed.is_empty() || trimmed.starts_with("scope ") || trimmed == "}" {
            i += 1;
            continue;
        }
        // Parse local variable declarations before basic blocks.
        if current_bb.is_none() {
            if let Some(span) = extract_line_span(line, strip_prefix) {
                if file == "<unknown>" && span.file != "<unknown>" {
                    file = span.file.clone();
                }
                if span.line > 0 {
                    body_spans.push(span.clone());
                    all_spans.push(span);
                }
            }
            if trimmed.starts_with("debug ")
                && let Some((local_id, var_name)) = parse_debug_decl(trimmed)
            {
                debug_names.insert(local_id, var_name);
                i += 1;
                continue;
            }
            if trimmed.starts_with("let ")
                && let Some((local_id, ty)) = parse_local_decl(trimmed, strip_prefix)
            {
                local_types.insert(local_id, ty);
                i += 1;
                continue;
            }
        }

        // Start of a basic block: `bb0: {` or `bb2 (cleanup): {`
        if trimmed.starts_with("bb") && trimmed.ends_with('{') {
            if let Some((bb_id, is_cleanup, stmts)) = current_bb.take() {
                blocks.insert(
                    bb_id,
                    BasicBlock {
                        id: bb_id,
                        is_cleanup,
                        stmts,
                        terminator: MirTerminator::Unreachable,
                    },
                );
            }
            let (bb_id, is_cleanup) = parse_bb_header(trimmed)?;
            current_bb = Some((bb_id, is_cleanup, Vec::new()));
            i += 1;
            continue;
        }

        if let Some((bb_id, is_cleanup, ref mut stmts)) = current_bb {
            if trimmed == "}" {
                let (id, cleanup, done_stmts) = current_bb.take().unwrap();
                blocks.insert(
                    id,
                    BasicBlock {
                        id,
                        is_cleanup: cleanup,
                        stmts: done_stmts,
                        terminator: MirTerminator::Unreachable,
                    },
                );
                i += 1;
                continue;
            }
            // Skip continuation comments (handled with the preceding call line).
            if trimmed.starts_with("//") {
                i += 1;
                continue;
            }
            let (code, span_opt) = split_code_and_span(trimmed, strip_prefix);
            let span = span_opt.unwrap_or_else(Span::unknown);
            if span.line > 0 {
                if file == "<unknown>" && span.file != "<unknown>" {
                    file = span.file.clone();
                }
                all_spans.push(span.clone());
            }

            // Look ahead for `// mir::ConstOperand` metadata following this line.
            let mut const_ty: Option<String> = None;
            let mut look = i + 1;
            while look < lines.len() {
                let next_trim = lines[look].trim();
                if next_trim.starts_with("// mir::ConstOperand")
                    || next_trim.starts_with("// + span:")
                    || next_trim.starts_with("// + const_:")
                {
                    if const_ty.is_none()
                        && let Some(rest) = next_trim.strip_prefix("// + const_: Const { ty: ")
                        && let Some((ty_part, _)) = rest.split_once(", val:")
                    {
                        const_ty = Some(normalize_mir_paths(ty_part.trim(), strip_prefix));
                    }
                    look += 1;
                } else {
                    break;
                }
            }

            if let Some(term) = parse_terminator(code, &span, const_ty.clone(), strip_prefix) {
                // `return;` and `resume;` spans reliably bracket the whole function body.
                if matches!(
                    term,
                    MirTerminator::Return { .. } | MirTerminator::Resume { .. }
                ) && span.line > 0
                {
                    body_spans.push(span.clone());
                }
                let done_stmts = std::mem::take(stmts);
                blocks.insert(
                    bb_id,
                    BasicBlock {
                        id: bb_id,
                        is_cleanup,
                        stmts: done_stmts,
                        terminator: term,
                    },
                );
                current_bb = None;
                // Advance past the closing `}` of this basic block if present.
                i = look;
                while i < lines.len()
                    && lines[i].trim() != "}"
                    && !lines[i].trim().starts_with("bb")
                {
                    i += 1;
                }
                if i < lines.len() && lines[i].trim() == "}" {
                    i += 1;
                }
                continue;
            } else {
                if code.trim().starts_with("asm!(") {
                    return Err(format!("unparsed asm terminator: {code}"));
                }
                if is_yield_terminator_syntax(code) {
                    return Err(format!("unparsed yield terminator: {code}"));
                }
                let stmt = parse_stmt(code, &span, const_ty.as_deref(), strip_prefix);
                stmts.push(stmt);
                i = look;
                continue;
            }
        }

        i += 1;
    }

    if let Some((bb_id, is_cleanup, stmts)) = current_bb {
        blocks.insert(
            bb_id,
            BasicBlock {
                id: bb_id,
                is_cleanup,
                stmts,
                terminator: MirTerminator::Unreachable,
            },
        );
    }

    let (span_start_line, span_end_line) = compute_fn_line_range(&file, &body_spans, &all_spans);
    let normalized_mir = normalize_mir_body(raw, strip_prefix);

    Ok(Some(MirFunction {
        name,
        file,
        span_start_line,
        span_end_line,
        closure_key,
        return_ty,
        local_types,
        param_locals,
        debug_names,
        blocks,
        normalized_mir,
        all_spans,
    }))
}

fn compute_fn_line_range(file: &str, body_spans: &[Span], all_spans: &[Span]) -> (u64, u64) {
    let mut min_line = u64::MAX;
    let mut max_line = 0u64;
    for s in body_spans {
        if s.file == file && s.line > 0 {
            min_line = min_line.min(s.line);
            max_line = max_line.max(s.line);
        }
    }
    if min_line == u64::MAX {
        for s in all_spans {
            if s.file == file && s.line > 0 {
                min_line = min_line.min(s.line);
                max_line = max_line.max(s.line);
            }
        }
    }
    if min_line == u64::MAX {
        (0, 0)
    } else {
        (min_line, max_line)
    }
}

pub fn normalize_mir_paths(text: &str, strip_prefix: &str) -> String {
    let mut out = text.to_owned();
    if !strip_prefix.is_empty() {
        let with_slash = if strip_prefix.ends_with('/') {
            strip_prefix.to_owned()
        } else {
            format!("{strip_prefix}/")
        };
        out = out.replace(&with_slash, "");
        out = out.replace(strip_prefix, "");
    }
    out
}

fn normalize_mir_body(raw: &str, strip_prefix: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        // Normalize absolute paths in comments, closure types, and impl headers.
        let norm = normalize_mir_paths(line, strip_prefix);
        // Strip remaining temp path prefixes before `.rs:` in spans so identical
        // fixtures in different temp directories hash identically.
        let cleaned = strip_leading_path_dirs_in_spans(&norm);
        out.push_str(&cleaned);
        out.push('\n');
    }
    out
}

fn strip_leading_path_dirs_in_spans(line: &str) -> String {
    let mut result = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let starts_abs_path = bytes[i] == b'/'
            && (i == 0
                || (!bytes[i - 1].is_ascii_alphanumeric()
                    && !matches!(bytes[i - 1], b'_' | b'-' | b'.')));
        if starts_abs_path {
            // Check if this starts a filesystem path ending in `.rs:`
            let rest = &line[i..];
            let token_end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '}' | ')' | '>' | ',' | ']'))
                .unwrap_or(rest.len());
            let token = &rest[..token_end];
            if let Some(rs_idx) = token.find(".rs:") {
                let path_part = &token[..rs_idx + 3];
                let suffix = &token[rs_idx + 3..];
                let base = path_basename(path_part);
                result.push_str(base);
                result.push_str(suffix);
                i += token_end;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap();
        result.push(ch);
        i += ch.len_utf8();
    }
    result
}

fn parse_fn_header(header: &str, strip_prefix: &str) -> Result<(String, String, String), String> {
    let after_fn = header
        .strip_prefix("fn ")
        .ok_or_else(|| "missing fn header".to_owned())?;
    // Find the parameter list `(` respecting `<...>` and `{...}` while
    // ignoring `>` inside `->` / `=>` arrows and string/char literals.
    let bytes = after_fn.as_bytes();
    let mut angle = 0usize;
    let mut brace = 0usize;
    let mut paren_start = None;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(next) = skip_string_literal(after_fn, idx) {
            idx = next;
            continue;
        }
        if let Some(next) = skip_char_literal(after_fn, idx) {
            idx = next;
            continue;
        }
        match bytes[idx] {
            b'<' => angle += 1,
            b'>' if !is_arrow_gt(bytes, idx) => angle = angle.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'(' if angle == 0 && brace == 0 => {
                paren_start = Some(idx);
                break;
            }
            _ => {}
        }
        let ch = after_fn[idx..].chars().next().unwrap();
        idx += ch.len_utf8();
    }
    let Some(p_start) = paren_start else {
        return Err(format!("malformed fn header: {header}"));
    };
    let raw_name = after_fn[..p_start].trim();
    let name = strip_leading_path_dirs_in_spans(&normalize_mir_paths(raw_name, strip_prefix));

    let rest = &after_fn[p_start + 1..];
    let rest_bytes = rest.as_bytes();
    let mut depth = 1usize;
    let mut p_end = None;
    let mut r_idx = 0usize;
    while r_idx < rest_bytes.len() {
        if let Some(next) = skip_string_literal(rest, r_idx) {
            r_idx = next;
            continue;
        }
        if let Some(next) = skip_char_literal(rest, r_idx) {
            r_idx = next;
            continue;
        }
        match rest_bytes[r_idx] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    p_end = Some(r_idx);
                    break;
                }
            }
            _ => {}
        }
        let ch = rest[r_idx..].chars().next().unwrap();
        r_idx += ch.len_utf8();
    }
    let Some(p_end) = p_end else {
        return Err(format!("unclosed params in fn header: {header}"));
    };
    let params_str = rest[..p_end].to_owned();
    let after_params = rest[p_end + 1..].trim();
    let return_ty = after_params
        .strip_prefix("->")
        .map(|s| s.trim().trim_end_matches('{').trim())
        .unwrap_or("()")
        .to_owned();
    Ok((name, params_str, return_ty))
}

fn parse_params_into_locals(
    params: &str,
    strip_prefix: &str,
    local_types: &mut BTreeMap<usize, String>,
    closure_key: &mut Option<String>,
) {
    for param in split_top_level(params, ',') {
        let trimmed = param.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once(':')
            && let Some(id) = parse_local_id(lhs.trim())
        {
            let ty =
                strip_leading_path_dirs_in_spans(&normalize_mir_paths(rhs.trim(), strip_prefix));
            if id == 1
                && closure_key.is_none()
                && let Some(key) = extract_closure_key(&ty)
            {
                *closure_key = Some(key);
            }
            local_types.insert(id, ty);
        }
    }
}

fn parse_debug_decl(trimmed: &str) -> Option<(usize, String)> {
    let code = trimmed.split("//").next()?.trim();
    let rest = code.strip_prefix("debug ")?;
    let (var_name, rhs) = rest.split_once(" => ")?;
    let local = parse_local_id(rhs.trim().trim_end_matches(';').trim())?;
    let name = var_name.trim();
    if name.is_empty() {
        return None;
    }
    Some((local, name.to_owned()))
}

fn parse_local_decl(trimmed: &str, strip_prefix: &str) -> Option<(usize, String)> {
    let code = trimmed.split("//").next()?.trim();
    let rest = code
        .strip_prefix("let mut ")
        .or_else(|| code.strip_prefix("let "))?;
    let (lhs, rhs) = rest.split_once(':')?;
    let id = parse_local_id(lhs.trim())?;
    let ty_raw = rhs.trim().trim_end_matches(';').trim();
    let ty_clean = ty_raw
        .split(" as UserTypeProjection")
        .next()
        .unwrap_or(ty_raw)
        .trim();
    let ty = strip_leading_path_dirs_in_spans(&normalize_mir_paths(ty_clean, strip_prefix));
    Some((id, ty))
}

fn parse_bb_header(trimmed: &str) -> Result<(usize, bool), String> {
    let is_cleanup = trimmed.contains("(cleanup)");
    let after_bb = trimmed
        .strip_prefix("bb")
        .ok_or_else(|| format!("malformed bb header: {trimmed}"))?;
    let digits: String = after_bb
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let id = digits
        .parse::<usize>()
        .map_err(|_| format!("invalid bb number: {trimmed}"))?;
    Ok((id, is_cleanup))
}

fn split_code_and_span<'a>(trimmed: &'a str, strip_prefix: &str) -> (&'a str, Option<Span>) {
    // Find `//` outside string and char literals so `"//"` and `'"'` constants
    // never corrupt comment/span extraction.
    let bytes = trimmed.as_bytes();
    let mut comment_pos = None;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(next) = skip_string_literal(trimmed, i) {
            i = next;
            continue;
        }
        if let Some(next) = skip_char_literal(trimmed, i) {
            i = next;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            comment_pos = Some(i);
            break;
        }
        i += 1;
    }
    match comment_pos {
        Some(pos) => (
            trimmed[..pos].trim(),
            extract_line_span(&trimmed[pos..], strip_prefix),
        ),
        None => (trimmed, None),
    }
}

fn extract_line_span(line: &str, strip_prefix: &str) -> Option<Span> {
    let idx = line.rfind(" at ")?;
    let span_part = line[idx + 4..].trim();
    // Format: `/path/to/file.rs:12:34: 12:56`
    let first_coord = span_part.split_whitespace().next()?;
    let trimmed = first_coord.trim_end_matches(':');
    let mut rev = trimmed.rsplitn(3, ':');
    let col_str = rev.next()?;
    let line_str = rev.next()?;
    let file_part = rev.next()?;
    let line_num = line_str.parse::<u64>().ok()?;
    let col_num = col_str.parse::<u64>().ok()?;
    Some(Span {
        file: normalize_span_file(file_part, strip_prefix),
        line: line_num,
        col: col_num,
    })
}

fn parse_stmt(code: &str, span: &Span, const_ty: Option<&str>, strip_prefix: &str) -> MirStmt {
    let clean = code.trim_end_matches(';').trim();
    if let Some(inner) = clean
        .strip_prefix("StorageDead(")
        .and_then(|s| s.strip_suffix(')'))
        && let Some(local) = parse_local_id(inner.trim())
    {
        return MirStmt::StorageDead { local };
    }
    if let Some((lhs, rhs)) = clean.split_once(" = ") {
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        if let Some(dst) = parse_local_id(lhs) {
            if let Some(rest) = rhs.strip_prefix("move ") {
                let move_place = strip_unsize_coercion(rest.trim());
                if let Some((src, fields)) = parse_place_chain(move_place) {
                    if fields.is_empty() {
                        return MirStmt::Move {
                            dst,
                            src,
                            span: span.clone(),
                        };
                    }
                    return MirStmt::MoveField {
                        dst,
                        src,
                        fields,
                        span: span.clone(),
                    };
                }
            }
            if let Some(src) = rhs.strip_prefix("copy ").and_then(parse_local_id) {
                return MirStmt::Copy {
                    dst,
                    src,
                    span: span.clone(),
                };
            }
            if let Some(src) = parse_local_id(rhs) {
                return MirStmt::Copy {
                    dst,
                    src,
                    span: span.clone(),
                };
            }
            if let Some(ord) = extract_atomic_ordering(rhs) {
                return MirStmt::AssignOrdering {
                    dst,
                    ordering: ord,
                    span: span.clone(),
                };
            }
            if let Some((src, has_projection)) = extract_ref_root_local(rhs) {
                return MirStmt::AssignRef {
                    dst,
                    src,
                    has_projection,
                    span: span.clone(),
                };
            }
            let rhs_norm =
                strip_leading_path_dirs_in_spans(&normalize_mir_paths(rhs, strip_prefix));
            // Check function-item coercions BEFORE closure-key extraction so a generic
            // fn-item instantiated with a closure type (e.g. `std::thread::spawn::<{closure@...}, ()>
            // as fn(...) (PointerCoercion(ReifyFnPointer))`) is never mistaken for the closure itself.
            if let Some((fn_name, is_foreign_abi)) = extract_fn_item_and_abi(&rhs_norm, const_ty) {
                return MirStmt::AssignFnItem {
                    dst,
                    fn_name,
                    is_foreign_abi,
                    span: span.clone(),
                };
            }
            if let Some(key) = extract_closure_rvalue_key(&rhs_norm) {
                let moved_fields = extract_moved_fields(rhs);
                return MirStmt::AssignClosure {
                    dst,
                    closure_key: key,
                    moved_fields,
                    span: span.clone(),
                };
            }
            let moved_srcs = extract_moved_locals(rhs);
            let moved_fields = extract_moved_fields(rhs);
            if !moved_srcs.is_empty() || !moved_fields.is_empty() {
                return MirStmt::AssignAggregate {
                    dst,
                    moved_srcs,
                    moved_fields,
                    span: span.clone(),
                };
            }
            return MirStmt::AssignOther {
                dst,
                span: (span.line > 0).then(|| span.clone()),
            };
        }
        if let Some((dst, fields)) = parse_place_chain(lhs)
            && let Some(rest) = rhs.strip_prefix("move ")
            && let Some((src, src_fields)) = parse_place_chain(strip_unsize_coercion(rest.trim()))
        {
            return MirStmt::StoreField {
                dst,
                fields,
                src,
                src_fields,
                span: span.clone(),
            };
        }
    }
    MirStmt::Other {
        span: (span.line > 0).then(|| span.clone()),
    }
}

fn parse_terminator(
    code: &str,
    span: &Span,
    const_ty: Option<String>,
    strip_prefix: &str,
) -> Option<MirTerminator> {
    let clean = code.trim_end_matches(';').trim();
    if clean == "return" || clean == "coroutine_drop" || clean == "generator_drop" {
        return Some(MirTerminator::Return { span: span.clone() });
    }
    if clean == "resume" {
        return Some(MirTerminator::Resume { span: span.clone() });
    }
    if clean == "unreachable" {
        return Some(MirTerminator::Unreachable);
    }
    if let Some((yield_lhs, arrow_part)) = clean.rsplit_once(" -> ")
        && is_yield_lhs(yield_lhs)
        && let Some(targets) = parse_yield_targets(arrow_part)
    {
        return Some(MirTerminator::SwitchInt { targets });
    }
    if let Some(rest) = clean.strip_prefix("goto -> ")
        && let Some(bb) = parse_bb_ref(rest.trim())
    {
        return Some(MirTerminator::Goto { target: bb });
    }
    if let Some(rest) = clean
        .strip_prefix("falseUnwind -> ")
        .or_else(|| clean.strip_prefix("falseEdge -> "))
        && let Some((Some(real_bb), _)) = parse_arrow_targets(rest)
    {
        return Some(MirTerminator::Goto { target: real_bb });
    }
    if clean.starts_with("switchInt(") {
        let targets = extract_all_bb_refs(clean);
        return Some(MirTerminator::SwitchInt { targets });
    }
    if clean.starts_with("assert(")
        && let Some((_, arrow_part)) = clean.rsplit_once(" -> ")
        && let Some((Some(target), unwind_bb)) = parse_arrow_targets(arrow_part)
    {
        return Some(MirTerminator::Assert { target, unwind_bb });
    }
    if let Some(rest) = clean.strip_prefix("drop(")
        && let Some((local_part, arrow_part)) = rest.rsplit_once(") -> ")
        && let Some((local, fields)) = parse_place_chain(local_part.trim())
        && let Some((return_bb, unwind_bb)) = parse_arrow_targets(arrow_part)
    {
        return Some(MirTerminator::Drop {
            local,
            fields,
            return_bb,
            unwind_bb,
            span: span.clone(),
        });
    }
    if clean.starts_with("asm!(")
        && let Some((asm_part, arrow_part)) = clean.rsplit_once(" -> ")
        && let Some((return_bb, unwind_bb, label_bbs)) = parse_arrow_targets_with_labels(arrow_part)
    {
        let template = extract_asm_template(asm_part);
        return Some(MirTerminator::InlineAsm {
            template,
            return_bb,
            unwind_bb,
            label_bbs,
            span: span.clone(),
        });
    }
    // Function call terminator: `[dst = ] callee(args) -> ...`
    if let Some((call_lhs, arrow_part)) = clean.rsplit_once(" -> ")
        && let Some((return_bb, unwind_bb)) = parse_arrow_targets(arrow_part)
    {
        let (dst, call_expr) = if let Some((lhs, rhs)) = call_lhs.split_once(" = ")
            && let Some(id) = parse_local_id(lhs.trim())
        {
            (Some(id), rhs.trim())
        } else {
            (None, call_lhs.trim())
        };
        if let Some((callee_raw, args_str)) = split_call_callee_args(call_expr) {
            let callee_norm =
                strip_leading_path_dirs_in_spans(&normalize_mir_paths(callee_raw, strip_prefix));
            let callee_generics = extract_generic_args(&callee_norm);
            let mut args = parse_call_args(args_str, &callee_generics);
            let (target, strip_receiver) = classify_call_target(&callee_norm, &args, const_ty);
            if strip_receiver && !args.is_empty() {
                args.remove(0);
            }
            return Some(MirTerminator::Call {
                dst,
                target,
                args,
                return_bb,
                unwind_bb,
                span: span.clone(),
            });
        }
    }
    None
}

fn classify_call_target(
    callee_norm: &str,
    args: &[CallArg],
    const_ty: Option<String>,
) -> (CallTarget, bool) {
    // 1. Indirect call through a local variable (`move _3()`, `copy _3()`, `_3()`).
    if let Some(rest) = callee_norm
        .strip_prefix("move ")
        .or_else(|| callee_norm.strip_prefix("copy "))
    {
        if let Some(local) = parse_local_id(rest.trim()) {
            return (
                CallTarget::Indirect {
                    local: Some(local),
                    raw: callee_norm.to_owned(),
                },
                false,
            );
        }
    } else if let Some(local) = parse_local_id(callee_norm) {
        return (
            CallTarget::Indirect {
                local: Some(local),
                raw: callee_norm.to_owned(),
            },
            false,
        );
    }

    // 2. Generic / impl FnOnce / FnMut / Fn trait dispatch (`<F as FnOnce<...>>::call_once`).
    // Checked BEFORE FFI because Rust's Fn traits use the internal `extern "rust-call"` ABI.
    if callee_norm.starts_with('<')
        && (callee_norm.contains(" as FnOnce")
            || callee_norm.contains(" as FnMut")
            || callee_norm.contains(" as Fn<")
            || callee_norm.contains(" as std::ops::Fn")
            || callee_norm.contains(" as core::ops::Fn"))
        && (callee_norm.ends_with("::call_once")
            || callee_norm.ends_with("::call_mut")
            || callee_norm.ends_with("::call"))
    {
        // When rustc lowers `FnOnce::call_once(std::fs::read_to_string, ...)` directly,
        // the Self type in `<Self as FnOnce<...>>::call_once` is already a concrete fn-item
        // (`fn(...) -> ... {path::to::fn}`), while arg 0 is a ZST `const` rather than a local.
        // Unwrap concrete fn-items directly into `Direct` / `Ffi` and drop the ZST receiver arg.
        if let Some(self_ty) = extract_trait_call_self_ty(callee_norm)
            && !self_ty.contains("dyn ")
            && let Some(fn_name) = extract_fn_item_from_ty(self_ty)
        {
            if is_foreign_extern_abi(self_ty) {
                return (
                    CallTarget::Ffi {
                        symbol: strip_generics(&fn_name),
                        const_ty: self_ty.to_owned(),
                    },
                    true,
                );
            }
            let generic_args = extract_generic_args(&fn_name);
            return (
                CallTarget::Direct {
                    callee: fn_name,
                    generic_args,
                    const_ty: Some(self_ty.to_owned()),
                    tupled_args: true,
                },
                true,
            );
        }
        let receiver_local = match args.first() {
            Some(CallArg::MoveLocal(id) | CallArg::CopyLocal(id)) => Some(*id),
            _ => None,
        };
        return (
            CallTarget::GenericFnTrait {
                trait_call: callee_norm.to_owned(),
                receiver_local,
            },
            false,
        );
    }

    // 3. Direct call to a `const` item (`const YIELD()` / `const F()`):
    //    `const` items holding `fn(...)` pointers are opaque indirect/FFI targets
    //    unless `const_ty` identifies a concrete zero-sized fn-item `{path::to::fn}`.
    if callee_norm.starts_with("const ") {
        if let Some(ref ty) = const_ty {
            if let Some(fn_name) = extract_fn_item_from_ty(ty) {
                if is_foreign_extern_abi(ty) {
                    return (
                        CallTarget::Ffi {
                            symbol: strip_generics(&fn_name),
                            const_ty: ty.clone(),
                        },
                        false,
                    );
                }
                let generic_args = extract_generic_args(&fn_name);
                return (
                    CallTarget::Direct {
                        callee: fn_name,
                        generic_args,
                        const_ty: Some(ty.clone()),
                        tupled_args: false,
                    },
                    false,
                );
            }
            if is_foreign_extern_abi(ty) {
                return (
                    CallTarget::Ffi {
                        symbol: strip_generics(callee_norm),
                        const_ty: ty.clone(),
                    },
                    false,
                );
            }
        }
        return (
            CallTarget::Indirect {
                local: None,
                raw: callee_norm.to_owned(),
            },
            false,
        );
    }

    // 4. External FFI symbol (`extern "C" fn(...)` / `unsafe extern "C" fn(...)`).
    // Exclude Rust-internal ABIs (`"Rust"`, `"rust-call"`, `"rust-intrinsic"`, `"rust-cold"`).
    if let Some(ref ty) = const_ty
        && is_foreign_extern_abi(ty)
    {
        return (
            CallTarget::Ffi {
                symbol: strip_generics(callee_norm),
                const_ty: ty.clone(),
            },
            false,
        );
    }

    // 5. Direct or monomorphized generic call.
    let generic_args = extract_generic_args(callee_norm);
    (
        CallTarget::Direct {
            callee: callee_norm.to_owned(),
            generic_args,
            const_ty,
            tupled_args: false,
        },
        false,
    )
}

pub fn extract_trait_call_self_ty(callee: &str) -> Option<&str> {
    let bytes = callee.as_bytes();
    if bytes.first().copied() != Some(b'<') {
        return None;
    }
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut brace = 0usize;
    let mut i = 1usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_literal(callee, i) {
            i = next;
            continue;
        }
        if let Some(next) = skip_char_literal(callee, i) {
            i = next;
            continue;
        }
        if angle == 0 && paren == 0 && brace == 0 && bytes[i..].starts_with(b" as ") {
            let self_ty = callee[1..i].trim();
            return (!self_ty.is_empty()).then_some(self_ty);
        }
        match bytes[i] {
            b'<' => angle += 1,
            b'>' if !is_arrow_gt(bytes, i) => {
                if angle == 0 {
                    return None;
                }
                angle -= 1;
            }
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            _ => {}
        }
        let ch = callee[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    None
}

fn is_foreign_extern_abi(ty: &str) -> bool {
    // Only inspect the function's own ABI prefix before its parameter list `(` so a
    // normal Rust function taking an `extern "C" fn()` argument is never misclassified.
    let mut head_end = ty.len();
    let bytes = ty.as_bytes();
    let mut angle = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => angle += 1,
            b'>' if !is_arrow_gt(bytes, i) => angle = angle.saturating_sub(1),
            b'(' if angle == 0 => {
                head_end = i;
                break;
            }
            _ => {}
        }
        let ch = ty[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    let mut rest = &ty[..head_end];
    while let Some(idx) = rest.find("extern \"") {
        let after = &rest[idx + 8..];
        if let Some(end_q) = after.find('"') {
            let abi = &after[..end_q];
            if !matches!(abi, "Rust" | "rust-call" | "rust-intrinsic" | "rust-cold") {
                return true;
            }
            rest = &after[end_q + 1..];
        } else {
            break;
        }
    }
    false
}

pub fn strip_generics(callee: &str) -> String {
    let mut out = String::with_capacity(callee.len());
    let bytes = callee.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_literal(callee, i) {
            if depth == 0 {
                out.push_str(&callee[i..next]);
            }
            i = next;
            continue;
        }
        if let Some(next) = skip_char_literal(callee, i) {
            if depth == 0 {
                out.push_str(&callee[i..next]);
            }
            i = next;
            continue;
        }
        if depth == 0 && bytes[i..].starts_with(b"::<") {
            depth = 1;
            i += 3;
            continue;
        }
        if depth > 0 {
            if bytes[i] == b'<' {
                depth += 1;
            } else if bytes[i] == b'>' && !is_arrow_gt(bytes, i) {
                depth -= 1;
            }
            let ch = callee[i..].chars().next().unwrap();
            i += ch.len_utf8();
            continue;
        }
        let ch = callee[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn extract_generic_args(callee: &str) -> Vec<GenericArg> {
    let mut out = Vec::new();
    let bytes = callee.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_literal(callee, i) {
            i = next;
            continue;
        }
        if let Some(next) = skip_char_literal(callee, i) {
            i = next;
            continue;
        }
        if !bytes[i..].starts_with(b"::<") {
            let ch = callee[i..].chars().next().unwrap();
            i += ch.len_utf8();
            continue;
        }
        let inner_start = i + 3;
        let mut j = inner_start;
        let mut depth = 1usize;
        let mut inner_end = None;
        while j < bytes.len() {
            if let Some(next) = skip_string_literal(callee, j) {
                j = next;
                continue;
            }
            if let Some(next) = skip_char_literal(callee, j) {
                j = next;
                continue;
            }
            if bytes[j] == b'<' {
                depth += 1;
            } else if bytes[j] == b'>' && !is_arrow_gt(bytes, j) {
                depth -= 1;
                if depth == 0 {
                    inner_end = Some(j);
                    break;
                }
            }
            let ch = callee[j..].chars().next().unwrap();
            j += ch.len_utf8();
        }
        let Some(end) = inner_end else {
            break;
        };
        let inner = &callee[inner_start..end];
        for arg in split_top_level(inner, ',') {
            let t = arg.trim();
            if let Some(fn_name) = extract_fn_item_from_ty(t) {
                out.push(GenericArg::FnItem(fn_name));
            } else if let Some(key) = extract_exact_closure_key(t) {
                out.push(GenericArg::Closure(key));
            }
        }
        i = end + 1;
    }
    out
}

/// Extract `{closure@...}` ONLY when `text` is a closure type itself (optionally behind
/// leading `&`, `'lifetime`, or `mut` qualifiers), never when `{closure@...}` appears inside
/// a generic fn-item, function pointer, or composite type.
pub fn extract_exact_closure_key(text: &str) -> Option<String> {
    let mut s = text.trim();
    loop {
        if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix('\'') {
            let after_lt = rest.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
            s = after_lt.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("mut")
            && rest.chars().next().is_some_and(char::is_whitespace)
        {
            s = rest.trim_start();
            continue;
        }
        break;
    }
    if !s.starts_with("{closure@") || !s.ends_with('}') {
        return None;
    }
    // Require the closing `}` to match the opening `{` at index 0.
    let mut depth = 0usize;
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return (idx + 1 == s.len()).then(|| s.to_owned());
                }
            }
            _ => {}
        }
    }
    None
}

/// Extract `{closure@...}` from a MIR closure construction rvalue (e.g.
/// `{closure@src/lib.rs:5:13: 5:15} { x: move _2 }` or `const {closure@...}`).
fn extract_closure_rvalue_key(rhs: &str) -> Option<String> {
    let s = rhs.trim();
    let s = s.strip_prefix("const ").map(str::trim_start).unwrap_or(s);
    if !s.starts_with("{closure@") {
        return None;
    }
    let end = s.find('}')?;
    Some(s[..=end].to_owned())
}

pub fn extract_closure_key(text: &str) -> Option<String> {
    extract_exact_closure_key(text)
}

fn extract_fn_item_from_ty(ty: &str) -> Option<String> {
    // Matches `fn(...) -> ... {path::to::func}` or `unsafe fn(...) {func}`,
    // balancing nested `{...}` (e.g. `fn() {helper::<{closure@...}>}`), while rejecting
    // return types like `fn() -> {async fn body ...}` or `{coroutine@...}`.
    let trimmed = ty.trim();
    if !trimmed.contains("fn(") || !trimmed.ends_with('}') {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let close = bytes.len() - 1;
    let mut depth = 0usize;
    let mut open = None;
    for i in (0..=close).rev() {
        match bytes[i] {
            b'}' => depth += 1,
            b'{' => {
                depth -= 1;
                if depth == 0 {
                    open = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let open = open?;
    if close <= open + 1 || trimmed[..open].trim_end().ends_with("->") {
        return None;
    }
    let inner = trimmed[open + 1..close].trim();
    if inner.is_empty()
        || inner.starts_with("closure@")
        || inner.starts_with("coroutine@")
        || inner.starts_with("async ")
        || inner.contains(';')
    {
        return None;
    }
    Some(inner.to_owned())
}

fn extract_fn_item_and_abi(rhs: &str, const_ty: Option<&str>) -> Option<(String, bool)> {
    let rhs = rhs.trim();
    if rhs.contains("PointerCoercion(ReifyFnPointer")
        && let Some((lhs, cast_ty)) = rhs.split_once(" as ")
    {
        let raw = lhs.trim();
        let candidate = raw.strip_prefix("const ").unwrap_or(raw);
        let base = strip_generics(candidate);
        if is_valid_fn_ident_path(&base) {
            return Some((base, is_foreign_extern_abi(cast_ty.trim())));
        }
        return None;
    }
    if let Some(rest) = rhs.strip_prefix("const ")
        && !rest.starts_with('"')
        && !rest.starts_with('\'')
        && !rest.ends_with(')')
        && let Some(ty) = const_ty
    {
        if let Some(fn_name) = extract_fn_item_from_ty(ty) {
            let base = strip_generics(&fn_name);
            if is_valid_fn_ident_path(&base) {
                return Some((base, is_foreign_extern_abi(ty)));
            }
        } else if is_foreign_extern_abi(ty) {
            let base = strip_generics(rest.trim());
            if is_valid_fn_ident_path(&base) {
                return Some((base, true));
            }
        }
    }
    None
}

fn is_valid_fn_ident_path(base: &str) -> bool {
    !base.is_empty()
        && !base.contains(' ')
        && !matches!(base, "true" | "false")
        && parse_local_id(base).is_none()
        && base
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':'))
}

fn extract_const_fn_item_matching_generics(
    arg: &str,
    callee_generics: &[GenericArg],
) -> Option<String> {
    let rest = arg.trim().strip_prefix("const ")?.trim();
    if rest.starts_with('"') || rest.starts_with('\'') || rest.ends_with(')') {
        return None;
    }
    let base = strip_generics(rest);
    if !is_valid_fn_ident_path(&base) {
        return None;
    }
    // Only treat `const <ident>` as a zero-sized fn-item argument when the
    // callee's generic arguments explicitly name that fn-item; `const` items
    // holding `fn(...)` pointers or `Ordering` constants remain `CallArg::Other`.
    callee_generics.iter().find_map(|g| {
        if let GenericArg::FnItem(name) = g {
            let gbase = strip_generics(name);
            if gbase == base || gbase.ends_with(&format!("::{base}")) {
                return Some(gbase);
            }
        }
        None
    })
}

fn split_call_callee_args(expr: &str) -> Option<(&str, &str)> {
    if !expr.ends_with(')') {
        return None;
    }
    // Scan forward while skipping string and char literals so unbalanced `(` or `)`
    // inside `const ")"`, `const "("`, or `const ')'` never hides or splits a call.
    let bytes = expr.as_bytes();
    let mut depth = 0usize;
    let mut matching_open = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_literal(expr, i) {
            i = next;
            continue;
        }
        if let Some(next) = skip_char_literal(expr, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => {
                if depth == 0 {
                    matching_open = Some(i);
                }
                depth += 1;
            }
            b')' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                if depth == 0 && i + 1 < bytes.len() {
                    matching_open = None;
                }
            }
            _ => {}
        }
        let ch = expr[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    if depth != 0 {
        return None;
    }
    let open = matching_open?;
    let callee = expr[..open].trim();
    let args = &expr[open + 1..expr.len() - 1];
    if callee.is_empty() {
        return None;
    }
    Some((callee, args))
}

fn parse_call_args(args_str: &str, callee_generics: &[GenericArg]) -> Vec<CallArg> {
    let mut out = Vec::new();
    for raw in split_top_level(args_str, ',') {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(id) = t.strip_prefix("move ").and_then(parse_local_id) {
            out.push(CallArg::MoveLocal(id));
        } else if let Some(id) = t.strip_prefix("copy ").and_then(parse_local_id) {
            out.push(CallArg::CopyLocal(id));
        } else if let Some(id) = parse_local_id(t) {
            out.push(CallArg::CopyLocal(id));
        } else if let Some(ord) = extract_atomic_ordering(t) {
            out.push(CallArg::Ordering(ord));
        } else if let Some(fn_name) = extract_fn_item_from_ty(t)
            .or_else(|| extract_const_fn_item_matching_generics(t, callee_generics))
        {
            out.push(CallArg::FnItem(fn_name));
        } else if !t.starts_with("const ")
            && !t.contains(' ')
            && t.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':'))
        {
            out.push(CallArg::FnItem(t.to_owned()));
        } else {
            out.push(CallArg::Other);
        }
    }
    out
}

pub fn extract_atomic_ordering(expr: &str) -> Option<String> {
    let trimmed = expr.trim().strip_prefix("const ").unwrap_or(expr.trim());
    for variant in ["Relaxed", "Acquire", "Release", "AcqRel", "SeqCst"] {
        if trimmed == format!("Ordering::{variant}")
            || trimmed.ends_with(&format!("::Ordering::{variant}"))
        {
            return Some(variant.to_owned());
        }
    }
    None
}

fn extract_ref_root_local(rhs: &str) -> Option<(usize, bool)> {
    let trimmed = rhs.trim();
    if !trimmed.starts_with('&') && !trimmed.starts_with("copy ") {
        return None;
    }
    // Distinguish whole-local borrows/derefs (`&_1`, `&mut _1`, `&(*_1)`, `&raw const (*_1)`)
    // from field/variant/index projections (`&((*_1).0)`, `copy ((*_1).0: fn())`) so projected
    // closure captures can never alias the enclosing closure's `_1` callable identity!
    let inner = if let Some(rest) = trimmed.strip_prefix("copy ") {
        rest.trim()
    } else {
        let mut s = trimmed.strip_prefix('&').unwrap_or(trimmed).trim();
        if let Some(rest) = s.strip_prefix("raw ") {
            s = rest.trim();
        }
        if let Some(rest) = s.strip_prefix("mut ") {
            s = rest.trim();
        } else if let Some(rest) = s.strip_prefix("const ") {
            s = rest.trim();
        }
        s
    };
    if let Some((id, fields)) = parse_place_chain(inner)
        && fields.is_empty()
        && !inner.contains(" as ")
    {
        return Some((id, false));
    }
    // Extract the root local `_N` from projected expressions such as `&((*_1).0)` or
    // `copy ((*_1).0: fn())` and mark `has_projection = true`.
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'_'
            && i + 1 < bytes.len()
            && bytes[i + 1].is_ascii_digit()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if let Ok(id) = trimmed[start..end].parse::<usize>() {
                return Some((id, true));
            }
        }
        i += 1;
    }
    None
}

fn strip_unsize_coercion(expr: &str) -> &str {
    let trimmed = expr.trim();
    if trimmed.contains("PointerCoercion(Unsize")
        && let Some(as_idx) = find_last_top_level_as(trimmed)
    {
        return trimmed[..as_idx].trim();
    }
    trimmed
}

fn find_last_top_level_as(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut paren = 0usize;
    let mut angle = 0usize;
    let mut brace = 0usize;
    let mut bracket = 0usize;
    let mut last_as = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_literal(s, i) {
            i = next;
            continue;
        }
        if let Some(next) = skip_char_literal(s, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'<' => angle += 1,
            b'>' if !is_arrow_gt(bytes, i) => angle = angle.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b' ' if paren == 0
                && angle == 0
                && brace == 0
                && bracket == 0
                && s[i..].starts_with(" as ") =>
            {
                last_as = Some(i);
            }
            _ => {}
        }
        let ch = s[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    last_as
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        if !(trimmed.starts_with('(') && trimmed.ends_with(')')) {
            return trimmed;
        }
        let bytes = trimmed.as_bytes();
        let mut depth = 0usize;
        let mut matches_outer = true;
        let mut i = 0usize;
        while i < bytes.len() {
            if let Some(next) = skip_string_literal(trimmed, i) {
                i = next;
                continue;
            }
            if let Some(next) = skip_char_literal(trimmed, i) {
                i = next;
                continue;
            }
            match bytes[i] {
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && i + 1 < bytes.len() {
                        matches_outer = false;
                        break;
                    }
                }
                _ => {}
            }
            let ch = trimmed[i..].chars().next().unwrap();
            i += ch.len_utf8();
        }
        if matches_outer && depth == 0 {
            s = &trimmed[1..trimmed.len() - 1];
        } else {
            return trimmed;
        }
    }
}

fn strip_top_level_type_ascription(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut paren = 0usize;
    let mut angle = 0usize;
    let mut brace = 0usize;
    let mut bracket = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_literal(s, i) {
            i = next;
            continue;
        }
        if let Some(next) = skip_char_literal(s, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'<' => angle += 1,
            b'>' if !is_arrow_gt(bytes, i) => angle = angle.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b':' if paren == 0 && angle == 0 && brace == 0 && bracket == 0 => {
                let prev_colon = i > 0 && bytes[i - 1] == b':';
                let next_colon = i + 1 < bytes.len() && bytes[i + 1] == b':';
                if !prev_colon && !next_colon {
                    return s[..i].trim();
                }
            }
            _ => {}
        }
        let ch = s[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    s.trim()
}

fn find_last_top_level_dot(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut paren = 0usize;
    let mut angle = 0usize;
    let mut brace = 0usize;
    let mut bracket = 0usize;
    let mut last_dot = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_literal(s, i) {
            i = next;
            continue;
        }
        if let Some(next) = skip_char_literal(s, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'<' => angle += 1,
            b'>' if !is_arrow_gt(bytes, i) => angle = angle.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'.' if paren == 0 && angle == 0 && brace == 0 && bracket == 0 => {
                last_dot = Some(i);
            }
            _ => {}
        }
        let ch = s[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    last_dot
}

fn parse_place_chain(expr: &str) -> Option<(usize, Vec<usize>)> {
    let mut cur = expr.trim();
    let mut rev_fields = Vec::new();
    for _ in 0..16 {
        cur = strip_top_level_type_ascription(strip_outer_parens(cur));
        if let Some(deref_inner) = cur.strip_prefix('*') {
            cur = deref_inner.trim();
            continue;
        }
        if let Some(id) = parse_local_id(cur) {
            rev_fields.reverse();
            return Some((id, rev_fields));
        }
        if let Some(as_idx) = find_last_top_level_as(cur) {
            cur = cur[..as_idx].trim();
            continue;
        }
        let dot = find_last_top_level_dot(cur)?;
        let field_str = cur[dot + 1..].trim();
        if field_str.is_empty() || !field_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let field_idx = field_str.parse::<usize>().ok()?;
        rev_fields.push(field_idx);
        cur = cur[..dot].trim();
    }
    None
}

fn find_matching_open(s: &str, open_ch: u8, close_ch: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.last().copied() != Some(close_ch) {
        return None;
    }
    let mut stack = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_literal(s, i) {
            i = next;
            continue;
        }
        if let Some(next) = skip_char_literal(s, i) {
            i = next;
            continue;
        }
        if bytes[i] == open_ch {
            stack.push(i);
        } else if bytes[i] == close_ch {
            let start = stack.pop()?;
            if i + 1 == bytes.len() {
                return Some(start);
            }
        }
        let ch = s[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    None
}

fn extract_moved_fields(rhs: &str) -> Vec<(usize, usize)> {
    let trimmed = rhs.trim();
    let inner = if let Some(open) = find_matching_open(trimmed, b'{', b'}') {
        if trimmed[open..].starts_with("{closure@") {
            return Vec::new();
        }
        &trimmed[open + 1..trimmed.len() - 1]
    } else if let Some(open) = find_matching_open(trimmed, b'(', b')') {
        &trimmed[open + 1..trimmed.len() - 1]
    } else if let Some(open) = find_matching_open(trimmed, b'[', b']') {
        &trimmed[open + 1..trimmed.len() - 1]
    } else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (idx, part) in split_top_level(inner, ',').into_iter().enumerate() {
        if part.trim().is_empty() {
            continue;
        }
        for src in extract_moved_locals(part) {
            out.push((idx, src));
        }
    }
    out
}

fn extract_moved_locals(rhs: &str) -> Vec<usize> {
    // Extract direct local moves (`move _N`) inside aggregate/tuple/enum/struct rvalues
    // while ignoring string/char literals and field/deref projections (`move (*_N)`, `move _N.0`).
    let bytes = rhs.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_literal(rhs, i) {
            i = next;
            continue;
        }
        if let Some(next) = skip_char_literal(rhs, i) {
            i = next;
            continue;
        }
        if bytes[i..].starts_with(b"move _")
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_')
        {
            let start = i + 6;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start {
                let next_byte = bytes.get(end).copied();
                let is_whole_local = !matches!(next_byte, Some(b'.' | b'[' | b'_'))
                    && !next_byte.is_some_and(|b| b.is_ascii_alphanumeric());
                if is_whole_local
                    && let Ok(id) = rhs[start..end].parse::<usize>()
                    && !out.contains(&id)
                {
                    out.push(id);
                }
                i = end;
                continue;
            }
        }
        let ch = rhs[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    out
}

fn is_valid_unwind_action(s: &str) -> bool {
    parse_bb_ref(s).is_some()
        || matches!(s, "continue" | "unreachable" | "cleanup")
        || s.starts_with("terminate(")
}

fn is_yield_lhs(yield_lhs: &str) -> bool {
    let expr = if let Some((lhs, rhs)) = yield_lhs.split_once(" = ")
        && parse_local_id(lhs.trim()).is_some()
    {
        rhs.trim()
    } else {
        yield_lhs.trim()
    };
    expr.starts_with("yield(") && expr.ends_with(')')
}

fn is_yield_terminator_syntax(code: &str) -> bool {
    let clean = code.trim_end_matches(';').trim();
    clean
        .rsplit_once(" -> ")
        .is_some_and(|(lhs, _)| is_yield_lhs(lhs))
}

fn parse_yield_targets(arrow: &str) -> Option<Vec<usize>> {
    let inner = arrow.trim().strip_prefix('[')?.strip_suffix(']')?;
    let mut resume_bb = None;
    let mut drop_bb = None;
    for part in split_top_level(inner, ',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some(r) = p.strip_prefix("resume: ") {
            resume_bb = Some(parse_bb_ref(r.trim())?);
        } else if let Some(d) = p.strip_prefix("drop: ") {
            drop_bb = Some(parse_bb_ref(d.trim())?);
        } else if p.starts_with("resume_arg: ") {
            // Coroutine resume argument place; not a CFG edge.
        } else {
            return None;
        }
    }
    let resume = resume_bb?;
    let mut targets = vec![resume];
    if let Some(drop) = drop_bb
        && drop != resume
    {
        targets.push(drop);
    }
    Some(targets)
}

fn parse_arrow_targets(arrow: &str) -> Option<(Option<usize>, Option<usize>)> {
    let (ret, unw, labels) = parse_arrow_targets_with_labels(arrow)?;
    labels.is_empty().then_some((ret, unw))
}

fn parse_arrow_targets_with_labels(
    arrow: &str,
) -> Option<(Option<usize>, Option<usize>, Vec<usize>)> {
    let trimmed = arrow.trim();
    if let Some(bb) = parse_bb_ref(trimmed) {
        return Some((Some(bb), None, Vec::new()));
    }
    if let Some(u) = trimmed.strip_prefix("unwind: ") {
        let u = u.trim();
        if is_valid_unwind_action(u) {
            return Some((None, parse_bb_ref(u), Vec::new()));
        }
        return None;
    }
    if let Some(u) = trimmed.strip_prefix("unwind ") {
        let u = u.trim();
        if is_valid_unwind_action(u) {
            return Some((None, parse_bb_ref(u), Vec::new()));
        }
        return None;
    }
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?;
    let mut ret = None;
    let mut unw = None;
    let mut labels = Vec::new();
    let mut saw_any = false;
    for part in split_top_level(inner, ',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        saw_any = true;
        if let Some(r) = p
            .strip_prefix("return: ")
            .or_else(|| p.strip_prefix("success: "))
            .or_else(|| p.strip_prefix("real: "))
        {
            ret = Some(parse_bb_ref(r.trim())?);
        } else if let Some(u) = p
            .strip_prefix("unwind: ")
            .or_else(|| p.strip_prefix("unwind "))
        {
            let u = u.trim();
            if !is_valid_unwind_action(u) {
                return None;
            }
            unw = parse_bb_ref(u);
        } else if let Some(lbl) = p.strip_prefix("label: ") {
            labels.push(parse_bb_ref(lbl.trim())?);
        } else {
            let im = p.strip_prefix("imaginary: ")?;
            let _ = parse_bb_ref(im.trim())?;
        }
    }
    saw_any.then_some((ret, unw, labels))
}

fn parse_bb_ref(s: &str) -> Option<usize> {
    let rest = s.strip_prefix("bb")?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

fn extract_all_bb_refs(s: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'b'
            && bytes[i + 1] == b'b'
            && bytes[i + 2].is_ascii_digit()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let start = i + 2;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if let Ok(id) = s[start..end].parse::<usize>()
                && !out.contains(&id)
            {
                out.push(id);
            }
            i = end;
            continue;
        }
        i += 1;
    }
    out
}

fn extract_asm_template(asm_part: &str) -> String {
    if let Some(first_q) = asm_part.find('"')
        && let Some(end_after) = skip_string_literal(asm_part, first_q)
        && end_after >= first_q + 2
        && asm_part.as_bytes()[end_after - 1] == b'"'
    {
        return asm_part[first_q + 1..end_after - 1].to_owned();
    }
    "asm".to_owned()
}

fn is_arrow_gt(bytes: &[u8], idx: usize) -> bool {
    idx > 0 && matches!(bytes[idx - 1], b'-' | b'=')
}

/// If `s[start..]` starts with `"`, return the byte index immediately after the
/// matching unescaped closing `"` (or `s.len()` if unterminated).
fn skip_string_literal(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'"' {
            return Some(i + 1);
        }
        i += 1;
    }
    Some(bytes.len())
}

/// If `s[start..]` begins a Rust char literal (`'x'`, `'"'`, `'\''`, `'\u{...}'`),
/// return the byte index immediately after its closing `'`. Returns `None` for
/// lifetimes such as `'a` or `'static`.
fn skip_char_literal(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'\'') || start + 2 >= bytes.len() {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        let mut i = start + 2;
        if i < bytes.len() {
            let ch = s[i..].chars().next()?;
            i += ch.len_utf8();
        }
        let limit = (start + 16).min(bytes.len());
        while i < limit {
            if bytes[i] == b'\'' {
                return Some(i + 1);
            }
            if bytes[i] == b'\n' || bytes[i] == b'\r' {
                return None;
            }
            i += 1;
        }
        return None;
    }
    let ch = s[start + 1..].chars().next()?;
    if ch == '\'' || ch == '\n' || ch == '\r' {
        return None;
    }
    let close = start + 1 + ch.len_utf8();
    (bytes.get(close) == Some(&b'\'')).then_some(close + 1)
}

pub fn parse_local_id(s: &str) -> Option<usize> {
    let rest = s.trim().strip_prefix('_')?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

fn split_top_level(s: &str, delim: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut brace = 0usize;
    let mut bracket = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_string_literal(s, i) {
            i = next;
            continue;
        }
        if let Some(next) = skip_char_literal(s, i) {
            i = next;
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        match ch {
            '<' => angle += 1,
            '>' if !is_arrow_gt(bytes, i) => angle = angle.saturating_sub(1),
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '{' => brace += 1,
            '}' => brace = brace.saturating_sub(1),
            '[' => bracket += 1,
            ']' => bracket = bracket.saturating_sub(1),
            c if c == delim && angle == 0 && paren == 0 && brace == 0 && bracket == 0 => {
                parts.push(&s[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
        i += ch.len_utf8();
    }
    parts.push(&s[start..]);
    parts
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn exact_closure_key_and_fn_item_ty_reject_coercion_and_async_return_spoofing() {
        assert_eq!(
            extract_exact_closure_key("{closure@src/lib.rs:5:13: 5:15}"),
            Some("{closure@src/lib.rs:5:13: 5:15}".to_owned())
        );
        assert_eq!(
            extract_exact_closure_key("&'a mut {closure@src/lib.rs:5:13: 5:15}"),
            Some("{closure@src/lib.rs:5:13: 5:15}".to_owned())
        );
        assert_eq!(
            extract_exact_closure_key(
                "std::thread::spawn::<{closure@src/lib.rs:5:13: 5:15}, ()> as fn(_) -> std::thread::JoinHandle<()> (PointerCoercion(ReifyFnPointer))"
            ),
            None
        );
        assert_eq!(
            extract_fn_item_from_ty("fn() -> {async fn body of dummy()}"),
            None
        );
        assert_eq!(
            extract_fn_item_from_ty("fn() -> {coroutine@src/lib.rs:3:1: 3:10}"),
            None
        );
        assert_eq!(
            extract_fn_item_from_ty("fn() {helper::<{closure@src/lib.rs:5:1: 5:5}>}"),
            Some("helper::<{closure@src/lib.rs:5:1: 5:5}>".to_owned())
        );
    }
}
