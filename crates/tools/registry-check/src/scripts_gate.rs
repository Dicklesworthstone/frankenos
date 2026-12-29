//! GOV.05 G1 script reachability walk and disposition validator (`fos-gmu0o.6`).
//!
//! Zero dependencies outside `std`, `#![forbid(unsafe_code)]`.
//! Computes script reachability strictly from committed source text (following
//! `scripts/check.sh`, `scripts/landing_gate.py`, non-comment Rust code string
//! literals, Python `import`/`from ... import` statements, non-comment/non-docstring
//! Python string literals, and non-comment shell references). Comments and Python
//! docstrings never count as reachability.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::registries::{RegistryFinding, RegistryGroup, RegistryReason};
use crate::toml;

/// How a script was reached during the committed-tree reachability walk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReachOrigin {
    Root,
    RustCode(String),
    Exec(String),
    Import(String),
    Shell(String),
}

/// One overdue scheduled script (`as_of_date > last_pass_date + cadence_days`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OverdueScript {
    pub path: String,
    pub owner: String,
    pub last_pass_commit: String,
    pub last_pass_date: String,
    pub cadence_days: u64,
    pub age_days: i64,
}

/// Result of validating `registries/script_dispositions.toml` against the workspace tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScriptDispositionReport {
    pub total: usize,
    pub gated: usize,
    pub scheduled: usize,
    pub superseded: usize,
    pub overdue_scheduled: Vec<OverdueScript>,
}

fn finding(row: usize, key: impl Into<String>, reason: RegistryReason) -> RegistryFinding {
    RegistryFinding {
        group: RegistryGroup::ScriptDispositions,
        row,
        key: key.into(),
        reason,
    }
}

fn is_valid_task_owner(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 6
        && b[0].is_ascii_uppercase()
        && b[1].is_ascii_uppercase()
        && b[2].is_ascii_uppercase()
        && b[3] == b'.'
        && b[4].is_ascii_digit()
        && b[5].is_ascii_digit()
}

fn is_hex40(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn is_script_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_target_test_or_check_script(rel: &str) -> bool {
    let Some(base) = rel.strip_prefix("scripts/") else {
        return false;
    };
    !base.contains('/')
        && (base.starts_with("test_") || base.starts_with("check_"))
        && (base.ends_with(".py") || base.ends_with(".sh"))
}

/// Parse `"YYYY-MM-DD"` into days since 1970-01-01 (Howard Hinnant algorithm).
pub fn parse_iso_date_days(date: &str) -> Option<i64> {
    let bytes = date.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let y: i64 = date[0..4].parse().ok()?;
    let m: u32 = date[5..7].parse().ok()?;
    let d: u32 = date[8..10].parse().ok()?;
    if !(1..=12).contains(&m) || d == 0 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if d > max_d {
        return None;
    }
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 {
        y_adj / 400
    } else {
        (y_adj - 399) / 400
    };
    let yoe = (y_adj - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + (doe as i64) - 719_468)
}

/// Convert Unix epoch days (1970-01-01 = 0) into `"YYYY-MM-DD"`.
pub fn format_iso_date_from_days(days_since_epoch: i64) -> String {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 {
        z / 146_097
    } else {
        (z - 146_096) / 146_097
    };
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y_final = if m <= 2 { y + 1 } else { y };
    format!("{y_final:04}-{m:02}-{d:02}")
}

/// Extract `scripts/<name>.(py|sh)` mentions inside a raw string value (never matching partial tokens).
fn extract_script_paths_from_str(
    text: &str,
    known_scripts: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    let bytes = text.as_bytes();
    let needle = b"scripts/";
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle && (i == 0 || !is_script_ident_byte(bytes[i - 1]))
        {
            let start = i + needle.len();
            let mut j = start;
            while j < bytes.len() && (is_script_ident_byte(bytes[j]) || bytes[j] == b'.') {
                j += 1;
            }
            if let Ok(name) = std::str::from_utf8(&bytes[start..j])
                && (name.ends_with(".py") || name.ends_with(".sh"))
            {
                let cand = format!("scripts/{name}");
                if known_scripts.contains(&cand) {
                    out.insert(cand);
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
}

/// Extract non-comment script references from a shell script (`.sh`).
/// Maintains single- and double-quote state across newlines so multi-line quoted
/// strings never invert comment parsing on subsequent lines.
pub fn scan_shell_script_refs(source: &str, known_scripts: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut i = 0usize;
    let mut code = String::with_capacity(len);

    while i < len {
        let b = bytes[i];
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            code.push(b as char);
            i += 1;
            continue;
        }
        if in_dq {
            if b == b'\\' && i + 1 < len {
                code.push(b as char);
                code.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_dq = false;
            }
            code.push(b as char);
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < len {
            code.push(b as char);
            code.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_sq = true;
            code.push(b as char);
            i += 1;
            continue;
        }
        if b == b'"' {
            in_dq = true;
            code.push(b as char);
            i += 1;
            continue;
        }
        if b == b'#'
            && (i == 0
                || matches!(
                    bytes[i - 1],
                    b'\n' | b' ' | b'\t' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>'
                ))
        {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        code.push(b as char);
        i += 1;
    }

    extract_script_paths_from_str(&code, known_scripts, &mut out);
    out
}

/// Extract script references ONLY from non-comment Rust string literals (`"..."` and `r#"..."#`).
pub fn scan_rust_script_refs(source: &str, known_scripts: &BTreeSet<String>) -> BTreeSet<String> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut out = BTreeSet::new();

    while i < len {
        let b = bytes[i];
        if block_depth > 0 {
            if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        let at_ident_boundary = i == 0 || !is_script_ident_byte(bytes[i - 1]);
        // Raw string literal r#"..."#, br#"..."#, cr#"..."#
        if at_ident_boundary
            && (b == b'r' || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'r'))
        {
            let mut j = i;
            if matches!(bytes[j], b'b' | b'c') {
                j += 1;
            }
            if bytes.get(j) == Some(&b'r') {
                j += 1;
                let mut hashes = 0usize;
                while bytes.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if bytes.get(j) == Some(&b'"') {
                    let content_start = j + 1;
                    j = content_start;
                    while j < len {
                        if bytes[j] == b'"' {
                            let mut k = j + 1;
                            let mut matched = 0usize;
                            while matched < hashes && bytes.get(k) == Some(&b'#') {
                                matched += 1;
                                k += 1;
                            }
                            if matched == hashes {
                                if let Ok(s) = std::str::from_utf8(&bytes[content_start..j]) {
                                    extract_script_paths_from_str(s, known_scripts, &mut out);
                                }
                                i = k;
                                break;
                            }
                        }
                        j += 1;
                    }
                    if j >= len {
                        break;
                    }
                    continue;
                }
            }
        }
        // Regular string literal
        if b == b'"'
            || (at_ident_boundary
                && (b == b'b' || b == b'c')
                && i + 1 < len
                && bytes[i + 1] == b'"')
        {
            let start = i + if b == b'"' { 1 } else { 2 };
            let mut j = start;
            while j < len {
                if bytes[j] == b'\\' && j + 1 < len {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'"' {
                    if let Ok(s) = std::str::from_utf8(&bytes[start..j]) {
                        extract_script_paths_from_str(s, known_scripts, &mut out);
                    }
                    j += 1;
                    break;
                }
                j += 1;
            }
            i = j;
            continue;
        }
        // Char literal (escaped or UTF-8 scalar).
        if b == b'\'' {
            if i + 2 < len && bytes[i + 1] == b'\\' {
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'\'' {
                        i += 1;
                        break;
                    }
                    if bytes[i] == b'\n' {
                        break;
                    }
                    i += 1;
                }
                continue;
            } else if let Some(rest) = source.get(i + 1..) {
                let mut chars = rest.chars();
                if let Some(ch) = chars.next()
                    && ch != '\n'
                    && chars.next() == Some('\'')
                {
                    i += 1 + ch.len_utf8() + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn python_string_prefix_len(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    if i >= len {
        return None;
    }
    if matches!(bytes[i], b'"' | b'\'') {
        return Some(0);
    }
    if i > 0 && is_script_ident_byte(bytes[i - 1]) {
        return None;
    }
    let b0 = bytes[i].to_ascii_lowercase();
    if i + 2 < len && matches!(bytes[i + 2], b'"' | b'\'') {
        let b1 = bytes[i + 1].to_ascii_lowercase();
        if matches!(
            (b0, b1),
            (b'r', b'f') | (b'f', b'r') | (b'r', b'b') | (b'b', b'r')
        ) {
            return Some(2);
        }
    }
    if i + 1 < len
        && matches!(bytes[i + 1], b'"' | b'\'')
        && matches!(b0, b'r' | b'f' | b'b' | b'u')
    {
        return Some(1);
    }
    None
}

fn strip_leading_keyword<'a>(stmt: &'a str, kw: &str) -> Option<&'a str> {
    let rest = stmt.strip_prefix(kw)?;
    let first = rest.as_bytes().first().copied()?;
    if first == b' ' || first == b'\t' {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn split_from_import(rest: &str) -> Option<(&str, &str)> {
    let bytes = rest.as_bytes();
    let needle = b"import";
    for i in 0..bytes.len() {
        if bytes[i..].starts_with(needle) {
            let before_ok = i > 0 && matches!(bytes[i - 1], b' ' | b'\t');
            let after_idx = i + needle.len();
            let after_ok =
                after_idx < bytes.len() && matches!(bytes[after_idx], b' ' | b'\t' | b'(');
            if before_ok && after_ok {
                return Some((rest[..i].trim(), rest[after_idx..].trim()));
            }
        }
    }
    None
}

fn record_script_module(
    module_name: &str,
    known_scripts: &BTreeSet<String>,
    import_refs: &mut BTreeSet<String>,
) {
    let stripped = module_name.strip_prefix("scripts.").unwrap_or(module_name);
    let root_mod = stripped.split('.').next().unwrap_or("");
    if !root_mod.is_empty() {
        let cand = format!("scripts/{root_mod}.py");
        if known_scripts.contains(&cand) {
            import_refs.insert(cand);
        }
    }
}

fn scan_python_single_string(bytes: &[u8], i: usize) -> Option<(usize, usize, usize)> {
    let len = bytes.len();
    let prefix_len = python_string_prefix_len(bytes, i)?;
    let p = i + prefix_len;
    let quote = bytes[p];
    let triple = p + 2 < len && bytes[p + 1] == quote && bytes[p + 2] == quote;
    let content_start = p + if triple { 3 } else { 1 };
    let mut j = content_start;
    let content_end;
    if triple {
        loop {
            if j >= len {
                content_end = len;
                break;
            }
            if bytes[j] == b'\\' && j + 1 < len {
                j += 2;
                continue;
            }
            if j + 2 < len && bytes[j] == quote && bytes[j + 1] == quote && bytes[j + 2] == quote {
                content_end = j;
                j += 3;
                break;
            }
            j += 1;
        }
    } else {
        loop {
            if j >= len || bytes[j] == b'\n' {
                content_end = j;
                break;
            }
            if bytes[j] == b'\\' && j + 1 < len {
                j += 2;
                continue;
            }
            if bytes[j] == quote {
                content_end = j;
                j += 1;
                break;
            }
            j += 1;
        }
    }
    Some((content_start, content_end, j))
}

/// If `bytes[open_idx] == b'('` opens a standalone parenthesized string-literal statement
/// (e.g. `("note: " "scripts/test_orphan.py")`), return the index just after the matching `)`
/// so docstring filtering skips it cleanly.
fn match_standalone_paren_docstring(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let len = bytes.len();
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut k = open_idx + 1;
    let mut depth = 1usize;
    let mut saw_string = false;
    while k < len && depth > 0 {
        let b = bytes[k];
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            k += 1;
            continue;
        }
        if b == b'#' {
            while k < len && bytes[k] != b'\n' {
                k += 1;
            }
            continue;
        }
        if b == b'(' {
            depth += 1;
            k += 1;
            continue;
        }
        if b == b')' {
            depth -= 1;
            k += 1;
            continue;
        }
        if let Some((_, _, next_k)) = scan_python_single_string(bytes, k) {
            saw_string = true;
            k = next_k;
            continue;
        }
        return None;
    }
    if depth != 0 || !saw_string {
        return None;
    }
    let mut tail = k;
    while tail < len && matches!(bytes[tail], b' ' | b'\t' | b'\r') {
        tail += 1;
    }
    if tail >= len || matches!(bytes[tail], b'\n' | b'#' | b';') {
        Some(k)
    } else {
        None
    }
}

/// Extract `(exec_refs, import_refs)` from Python source, skipping `#` comments and standalone
/// string-literal statements (module/class/function docstrings).
pub fn scan_python_script_refs(
    source: &str,
    known_scripts: &BTreeSet<String>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut exec_refs = BTreeSet::new();
    let mut import_refs = BTreeSet::new();

    // Pass 1: Lex strings & comments, tracking whether a string literal (including implicitly
    // concatenated strings, parenthesized standalone strings, and single-line suite docstrings
    // after `:`) is a standalone statement.
    let mut i = 0usize;
    let mut line_start = true;
    let mut code_buf = String::with_capacity(len);
    let mut paren_depth: usize = 0;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            if paren_depth > 0 {
                code_buf.push(' ');
            } else {
                code_buf.push('\n');
                line_start = true;
            }
            i += 1;
            continue;
        }
        if b == b' ' || b == b'\t' || b == b'\r' {
            code_buf.push(b as char);
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if (b == b';' || b == b':') && paren_depth == 0 {
            code_buf.push(b as char);
            line_start = true;
            i += 1;
            continue;
        }
        // Parenthesized standalone string-literal statement at statement start.
        if b == b'('
            && line_start
            && paren_depth == 0
            && let Some(after_paren) = match_standalone_paren_docstring(bytes, i)
        {
            code_buf.push(' ');
            line_start = false;
            i = after_paren;
            continue;
        }
        // Check optional string prefix (r, f, b, u, rf, fr, br, rb) followed by ' or "
        if let Some((content_start, content_end, mut j)) = scan_python_single_string(bytes, i) {
            let mut spans = vec![(content_start, content_end)];
            if line_start && paren_depth == 0 {
                // Coalesce implicitly concatenated adjacent string literals on the same statement.
                loop {
                    let mut look = j;
                    while look < len {
                        if matches!(bytes[look], b' ' | b'\t' | b'\r') {
                            look += 1;
                        } else if bytes[look] == b'\\' && bytes.get(look + 1) == Some(&b'\n') {
                            look += 2;
                        } else if bytes[look] == b'\\'
                            && bytes.get(look + 1) == Some(&b'\r')
                            && bytes.get(look + 2) == Some(&b'\n')
                        {
                            look += 3;
                        } else {
                            break;
                        }
                    }
                    if let Some((cs, ce, next_j)) = scan_python_single_string(bytes, look) {
                        spans.push((cs, ce));
                        j = next_j;
                    } else {
                        break;
                    }
                }
            }
            // Standalone docstring check: at start of statement outside parens/brackets,
            // followed only by spaces/tabs/comment/semicolon before newline or EOF.
            let mut k = j;
            while k < len && matches!(bytes[k], b' ' | b'\t' | b'\r') {
                k += 1;
            }
            let at_stmt_end = k >= len || matches!(bytes[k], b'\n' | b'#' | b';');
            let is_docstring = line_start && paren_depth == 0 && at_stmt_end;
            if !is_docstring {
                for (cs, ce) in spans {
                    if let Ok(s) = std::str::from_utf8(&bytes[cs..ce]) {
                        extract_script_paths_from_str(s, known_scripts, &mut exec_refs);
                    }
                }
            }
            code_buf.push(' ');
            line_start = false;
            i = j;
            continue;
        }

        if matches!(b, b'(' | b'[' | b'{') {
            paren_depth += 1;
        } else if matches!(b, b')' | b']' | b'}') {
            paren_depth = paren_depth.saturating_sub(1);
        }
        code_buf.push(b as char);
        line_start = false;
        i += 1;
    }

    // Pass 2: Parse non-comment, non-string Python `import X` / `from X import ...` lines.
    for raw_line in code_buf.lines() {
        for raw_stmt in raw_line.split(';') {
            let trimmed = raw_stmt.trim();
            if let Some(rest) = strip_leading_keyword(trimmed, "from")
                && let Some((mod_part, names_part)) = split_from_import(rest)
            {
                let mod_clean = mod_part.trim_start_matches('.');
                if mod_clean.is_empty() || mod_clean == "scripts" {
                    let cleaned = names_part
                        .trim()
                        .trim_start_matches('(')
                        .trim_end_matches(')');
                    for item in cleaned.split(',') {
                        let name = item.split_whitespace().next().unwrap_or("");
                        record_script_module(name, known_scripts, &mut import_refs);
                    }
                } else {
                    record_script_module(mod_clean, known_scripts, &mut import_refs);
                }
            } else if let Some(rest) = strip_leading_keyword(trimmed, "import") {
                for item in rest.split(',') {
                    let mod_part = item.split_whitespace().next().unwrap_or("");
                    record_script_module(mod_part, known_scripts, &mut import_refs);
                }
            }
        }
    }

    (exec_refs, import_refs)
}

/// Compute transitive reachability of every script under `scripts/` starting from:
/// - `scripts/check.sh`
/// - `scripts/landing_gate.py`
/// - Every `crates/**/*.rs` file referencing a `scripts/<name>.(py|sh)` in non-comment string code
///
/// Follows non-comment/non-docstring exec strings, shell refs, and Python imports.
pub fn compute_script_reachability(
    script_files: &BTreeMap<String, String>,
    rust_files: &BTreeMap<String, String>,
) -> BTreeMap<String, ReachOrigin> {
    compute_script_reachability_with_blocked(script_files, rust_files, &BTreeSet::new())
}

fn compute_script_reachability_with_blocked(
    script_files: &BTreeMap<String, String>,
    rust_files: &BTreeMap<String, String>,
    non_expanding: &BTreeSet<String>,
) -> BTreeMap<String, ReachOrigin> {
    let known: BTreeSet<String> = script_files.keys().cloned().collect();
    let mut reached: BTreeMap<String, ReachOrigin> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();

    for root in ["scripts/check.sh", "scripts/landing_gate.py"] {
        if known.contains(root) {
            reached.insert(root.to_owned(), ReachOrigin::Root);
            if !non_expanding.contains(root) {
                queue.push_back(root.to_owned());
            }
        }
    }

    for (rs_path, rs_src) in rust_files {
        for target in scan_rust_script_refs(rs_src, &known) {
            if !reached.contains_key(&target) {
                reached.insert(target.clone(), ReachOrigin::RustCode(rs_path.clone()));
                if !non_expanding.contains(&target) {
                    queue.push_back(target);
                }
            }
        }
    }

    while let Some(cur) = queue.pop_front() {
        if non_expanding.contains(&cur) {
            continue;
        }
        let Some(src) = script_files.get(&cur) else {
            continue;
        };
        if cur.ends_with(".py") {
            let (execs, imports) = scan_python_script_refs(src, &known);
            for target in execs {
                if target != cur && !reached.contains_key(&target) {
                    reached.insert(target.clone(), ReachOrigin::Exec(cur.clone()));
                    if !non_expanding.contains(&target) {
                        queue.push_back(target);
                    }
                }
            }
            for target in imports {
                if target != cur && !reached.contains_key(&target) {
                    reached.insert(target.clone(), ReachOrigin::Import(cur.clone()));
                    if !non_expanding.contains(&target) {
                        queue.push_back(target);
                    }
                }
            }
        } else if cur.ends_with(".sh") {
            for target in scan_shell_script_refs(src, &known) {
                if target != cur && !reached.contains_key(&target) {
                    reached.insert(target.clone(), ReachOrigin::Shell(cur.clone()));
                    if !non_expanding.contains(&target) {
                        queue.push_back(target);
                    }
                }
            }
        }
    }

    reached
}

fn has_only_keys(table: &toml::Table, allowed: &[&str]) -> bool {
    table.fields.keys().all(|k| allowed.contains(&k.as_str()))
}

/// Validate `registries/script_dispositions.toml` against the computed reachability and file sets.
pub fn check_script_dispositions(
    dispositions_toml: &str,
    script_files: &BTreeMap<String, String>,
    rust_files: &BTreeMap<String, String>,
    as_of_date: &str,
) -> Result<ScriptDispositionReport, RegistryFinding> {
    let Some(as_of_days) = parse_iso_date_days(as_of_date) else {
        return Err(finding(
            0,
            as_of_date,
            RegistryReason::InvalidScriptDisposition,
        ));
    };

    let doc = toml::parse(dispositions_toml).map_err(|err| {
        finding(
            err.line,
            "script_dispositions.toml",
            RegistryReason::ParseError,
        )
    })?;
    if doc.root.get_int("schema") != Some(1)
        || doc.root.fields.len() != 1
        || !doc.tables.is_empty()
        || doc.arrays.keys().any(|k| k != "scripts")
    {
        return Err(finding(1, "schema", RegistryReason::UnsupportedSchema));
    }

    let rows = doc.arrays.get("scripts").map_or(&[][..], Vec::as_slice);
    if rows.is_empty() {
        return Err(finding(
            1,
            "scripts",
            RegistryReason::MissingScriptDisposition,
        ));
    }

    // Collect non-gated (`scheduled` / `superseded`) scripts first so BFS reachability never
    // traverses outgoing edges from retired or scheduled-only scripts to keep dead scripts alive.
    let non_expanding: BTreeSet<String> = rows
        .iter()
        .filter_map(|table| {
            let path = table.get_str("path")?;
            let disp = table.get_str("disposition")?;
            if matches!(disp, "scheduled" | "superseded") {
                Some(path.to_owned())
            } else {
                None
            }
        })
        .collect();
    let reached =
        compute_script_reachability_with_blocked(script_files, rust_files, &non_expanding);
    let target_scripts: BTreeSet<&str> = script_files
        .keys()
        .map(String::as_str)
        .filter(|s| is_target_test_or_check_script(s))
        .collect();

    let mut seen = BTreeSet::new();
    let mut dispositions: BTreeMap<String, &str> = BTreeMap::new();
    let mut superseded_refs: Vec<(usize, String, String)> = Vec::new();
    let mut gated = 0usize;
    let mut scheduled = 0usize;
    let mut superseded = 0usize;
    let mut overdue_scheduled = Vec::new();

    for (idx, table) in rows.iter().enumerate() {
        let row = idx + 1;
        let Some(path) = table.get_str("path").filter(|s| !s.trim().is_empty()) else {
            return Err(finding(
                row,
                "path",
                RegistryReason::InvalidScriptDisposition,
            ));
        };
        if !is_target_test_or_check_script(path) {
            return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
        }
        if !seen.insert(path.to_owned()) {
            return Err(finding(row, path, RegistryReason::DuplicateId));
        }
        if !target_scripts.contains(path) {
            return Err(finding(row, path, RegistryReason::StaleScriptDisposition));
        }
        let Some(owner) = table.get_str("owner").filter(|s| is_valid_task_owner(s)) else {
            return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
        };
        let Some(disp) = table.get_str("disposition") else {
            return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
        };
        match disp {
            "gated" => {
                if !has_only_keys(table, &["path", "disposition", "owner", "entry"]) {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                }
                if table
                    .get_str("entry")
                    .filter(|s| !s.trim().is_empty())
                    .is_none()
                {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                }
                if !reached.contains_key(path) {
                    return Err(finding(row, path, RegistryReason::UnreachableGatedScript));
                }
                dispositions.insert(path.to_owned(), "gated");
                gated += 1;
            }
            "scheduled" => {
                if !has_only_keys(
                    table,
                    &[
                        "path",
                        "disposition",
                        "owner",
                        "cadence_days",
                        "last_pass_commit",
                        "last_pass_date",
                        "reason",
                        "runs",
                    ],
                ) {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                }
                if table.fields.contains_key("runs")
                    && table
                        .get_array("runs")
                        .is_none_or(|arr| arr.is_empty() || arr.iter().any(|s| s.trim().is_empty()))
                {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                }
                let Some(cadence_days) = table.get_int("cadence_days").filter(|&d| d >= 1) else {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                };
                let Ok(cadence_i64) = i64::try_from(cadence_days) else {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                };
                let Some(commit) = table.get_str("last_pass_commit").filter(|s| is_hex40(s)) else {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                };
                let Some(date_str) = table.get_str("last_pass_date") else {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                };
                let Some(pass_days) = parse_iso_date_days(date_str) else {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                };
                if table
                    .get_str("reason")
                    .filter(|s| !s.trim().is_empty())
                    .is_none()
                {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                }
                let Some(age) = as_of_days.checked_sub(pass_days) else {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                };
                if age > cadence_i64 {
                    overdue_scheduled.push(OverdueScript {
                        path: path.to_owned(),
                        owner: owner.to_owned(),
                        last_pass_commit: commit.to_owned(),
                        last_pass_date: date_str.to_owned(),
                        cadence_days,
                        age_days: age,
                    });
                }
                dispositions.insert(path.to_owned(), "scheduled");
                scheduled += 1;
            }
            "superseded" => {
                if !has_only_keys(
                    table,
                    &["path", "disposition", "owner", "replaced_by", "reason"],
                ) {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                }
                let Some(replaced_by) = table
                    .get_str("replaced_by")
                    .filter(|s| !s.trim().is_empty())
                else {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                };
                if table
                    .get_str("reason")
                    .filter(|s| !s.trim().is_empty())
                    .is_none()
                    || replaced_by == path
                {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                }
                let replacement_ok = if replaced_by.starts_with("scripts/") {
                    script_files.contains_key(replaced_by) && reached.contains_key(replaced_by)
                } else {
                    rust_files.contains_key(replaced_by)
                };
                if !replacement_ok {
                    return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
                }
                dispositions.insert(path.to_owned(), "superseded");
                superseded_refs.push((row, path.to_owned(), replaced_by.to_owned()));
                superseded += 1;
            }
            _ => {
                return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
            }
        }
    }

    for (row, path, replaced_by) in superseded_refs {
        if matches!(
            dispositions.get(&replaced_by).copied(),
            Some("superseded" | "scheduled")
        ) {
            return Err(finding(row, path, RegistryReason::InvalidScriptDisposition));
        }
    }

    // Fail closed if any test_* or check_* script in the tree lacks a recorded disposition.
    for (idx, &script_path) in target_scripts.iter().enumerate() {
        if !seen.contains(script_path) {
            return Err(finding(
                idx + 1,
                script_path,
                RegistryReason::MissingScriptDisposition,
            ));
        }
    }

    Ok(ScriptDispositionReport {
        total: seen.len(),
        gated,
        scheduled,
        superseded,
        overdue_scheduled,
    })
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn multiline_shell_quotes_python_docstrings_utf8_rust_char_and_retired_bfs_do_not_forge_reachability()
     {
        let known = BTreeSet::from(["scripts/test_orphan.py".to_owned()]);

        // Multi-line shell double-quoted string must not flip comment `#` into quoted text.
        let sh_refs = scan_shell_script_refs("MSG=\"line 1\n\" # scripts/test_orphan.py\n", &known);
        assert!(sh_refs.is_empty(), "shell comment leaked: {sh_refs:?}");

        // Python single-line suite docstring, implicit concat docstring, and paren docstring.
        let (py_exec, _) = scan_python_script_refs(
            "def doc(): \"\"\"scripts/test_orphan.py\"\"\"\n\
             \"note: \" \"scripts/test_orphan.py\"\n\
             (\"scripts/test_orphan.py\")\n",
            &known,
        );
        assert!(py_exec.is_empty(), "python docstring leaked: {py_exec:?}");

        // Rust multi-byte UTF-8 char literal must not desync into string mode over a comment.
        let rs_refs = scan_rust_script_refs(
            "fn f(c: char) -> bool { matches!(c, '§' | '\"') } // scripts/test_orphan.py\n",
            &known,
        );
        assert!(rs_refs.is_empty(), "rust comment leaked: {rs_refs:?}");

        // BFS must not expand outgoing refs from a `superseded` script to keep a dead `gated`
        // script alive, and `superseded.replaced_by` must reject a `scheduled` target.
        let mut scripts = BTreeMap::new();
        scripts.insert(
            "scripts/check.sh".to_owned(),
            "echo scripts/test_old.py\n".to_owned(),
        );
        scripts.insert(
            "scripts/test_old.py".to_owned(),
            "run('scripts/test_dead_gated.py')\n".to_owned(),
        );
        scripts.insert("scripts/test_dead_gated.py".to_owned(), "pass\n".to_owned());
        scripts.insert("scripts/test_sched.py".to_owned(), "pass\n".to_owned());
        let toml_bfs = r#"
schema = 1
[[scripts]]
path = "scripts/test_old.py"
disposition = "superseded"
owner = "GOV.03"
replaced_by = "scripts/check.sh"
reason = "retired"

[[scripts]]
path = "scripts/test_dead_gated.py"
disposition = "gated"
owner = "GOV.03"
entry = "check.sh"

[[scripts]]
path = "scripts/test_sched.py"
disposition = "scheduled"
owner = "GOV.03"
cadence_days = 7
last_pass_commit = "0123456789abcdef0123456789abcdef01234567"
last_pass_date = "2026-12-28"
reason = "scheduled"
"#;
        let err = check_script_dispositions(toml_bfs, &scripts, &BTreeMap::new(), "2026-12-29")
            .expect_err("retired script must not keep dead gated script reachable");
        assert_eq!(err.reason, RegistryReason::UnreachableGatedScript);

        let mut scripts2 = BTreeMap::new();
        scripts2.insert(
            "scripts/check.sh".to_owned(),
            "echo scripts/test_sched.py\n".to_owned(),
        );
        scripts2.insert("scripts/test_old.py".to_owned(), "pass\n".to_owned());
        scripts2.insert("scripts/test_sched.py".to_owned(), "pass\n".to_owned());
        let toml_sched_rep = r#"
schema = 1
[[scripts]]
path = "scripts/test_old.py"
disposition = "superseded"
owner = "GOV.03"
replaced_by = "scripts/test_sched.py"
reason = "retired"

[[scripts]]
path = "scripts/test_sched.py"
disposition = "scheduled"
owner = "GOV.03"
cadence_days = 7
last_pass_commit = "0123456789abcdef0123456789abcdef01234567"
last_pass_date = "2026-12-28"
reason = "scheduled"
"#;
        let err2 =
            check_script_dispositions(toml_sched_rep, &scripts2, &BTreeMap::new(), "2026-12-29")
                .expect_err("superseded replaced_by must reject scheduled scripts");
        assert_eq!(err2.reason, RegistryReason::InvalidScriptDisposition);
    }
}
