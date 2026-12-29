//! GOV.02 G1 page-size literal lint above Frame (`fos-gmu0o.13`, Plan §6.9, DEC-28).
//!
//! Enforces Plan §6.9: code above Frame (`crates/nucleus/*`, `crates/graft/*`,
//! `crates/drivers/*`, `crates/services/*`) may not write a bare `4096`, `0x1000`,
//! `1 << 12`, or `4 * 1024` literal for a page size, nor define a page-size constant
//! using those literals. Non-page block sizes, buffer limits, bitflags, and protocol
//! constants pass explicitly through domain-named `const` declarations.
//!
//! Strictly `#![forbid(unsafe_code)]`, zero external dependencies (`std` only).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::placement::classify_layer;

/// Layer classification for files audited by the §6.9 page-size literal lint.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AuditedLayer {
    Nucleus,
    Graft,
    Driver,
    Service,
}

impl AuditedLayer {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nucleus => "Nucleus",
            Self::Graft => "Graft",
            Self::Driver => "Driver",
            Self::Service => "Service",
        }
    }
}

impl fmt::Display for AuditedLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Exact literal spelling detected by the lint.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LiteralSpelling {
    Decimal4096,
    Hex0x1000,
    Shift1Lt12,
    Mul4x1024,
    OtherBase4096,
}

impl LiteralSpelling {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Decimal4096 => "4096",
            Self::Hex0x1000 => "0x1000",
            Self::Shift1Lt12 => "1<<12",
            Self::Mul4x1024 => "4*1024",
            Self::OtherBase4096 => "base4096",
        }
    }
}

impl fmt::Display for LiteralSpelling {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reason a literal occurrence was refused.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PageSizeLintReason {
    /// Bare 4 KiB literal in executable code, static item, or anonymous const above Frame.
    BarePageSizeLiteral,
    /// Named `const` whose identifier designates a page size / granule / frame size / user start.
    PageSizeConstLiteral,
}

impl PageSizeLintReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BarePageSizeLiteral => "BarePageSizeLiteral",
            Self::PageSizeConstLiteral => "PageSizeConstLiteral",
        }
    }
}

impl fmt::Display for PageSizeLintReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One refused page-size literal finding.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PageSizeLintFinding {
    pub layer: AuditedLayer,
    pub package: String,
    pub path: String,
    pub line: usize,
    pub spelling: LiteralSpelling,
    pub snippet: String,
    pub const_name: Option<String>,
    pub reason: PageSizeLintReason,
}

impl fmt::Display for PageSizeLintFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "group=PageSizeLint layer={} package={} key={}:{} spelling={} reason={}",
            self.layer, self.package, self.path, self.line, self.spelling, self.reason
        )?;
        if let Some(ref cname) = self.const_name {
            write!(f, " const={cname}")?;
        }
        Ok(())
    }
}

/// Summary report emitted by [`check_page_size_literals`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PageSizeLintReport {
    pub files_scanned: usize,
    pub crates_scanned: usize,
    pub named_non_page_consts_accepted: usize,
    pub findings: Vec<PageSizeLintFinding>,
}

impl PageSizeLintReport {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn first_finding(&self) -> Option<&PageSizeLintFinding> {
        self.findings.first()
    }

    pub fn to_json(&self) -> String {
        fn esc(s: &str) -> String {
            let mut out = String::with_capacity(s.len() + 8);
            for ch in s.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c if (c as u32) < 0x20 => {
                        out.push_str(&format!("\\u{:04x}", c as u32));
                    }
                    c => out.push(c),
                }
            }
            out
        }
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"schema\": \"fos.gov02.page_size_lint.v1\",\n");
        out.push_str(&format!(
            "  \"status\": \"{}\",\n",
            if self.is_clean() { "passed" } else { "failed" }
        ));
        out.push_str(&format!("  \"files_scanned\": {},\n", self.files_scanned));
        out.push_str(&format!("  \"crates_scanned\": {},\n", self.crates_scanned));
        out.push_str(&format!(
            "  \"named_non_page_consts_accepted\": {},\n",
            self.named_non_page_consts_accepted
        ));
        out.push_str(&format!("  \"violations\": {},\n", self.findings.len()));
        out.push_str("  \"findings\": [");
        for (idx, f) in self.findings.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("\n    {");
            out.push_str(&format!("\"layer\":\"{}\",", f.layer));
            out.push_str(&format!("\"package\":\"{}\",", esc(&f.package)));
            out.push_str(&format!("\"path\":\"{}\",", esc(&f.path)));
            out.push_str(&format!("\"line\":{},", f.line));
            out.push_str(&format!("\"spelling\":\"{}\",", f.spelling));
            out.push_str(&format!("\"snippet\":\"{}\",", esc(&f.snippet)));
            match &f.const_name {
                Some(name) => out.push_str(&format!("\"const_name\":\"{}\",", esc(name))),
                None => out.push_str("\"const_name\":null,"),
            }
            out.push_str(&format!("\"reason\":\"{}\"", f.reason));
            out.push('}');
        }
        if !self.findings.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("]\n}\n");
        out
    }
}

/// Determine whether a workspace-relative Rust file belongs to a non-test source tree above Frame
/// (`crates/nucleus/*`, `crates/graft/*`, `crates/drivers/*`, `crates/services/*`).
pub fn classify_audited_source_path(rel_path: &str) -> Option<(AuditedLayer, String)> {
    let norm = rel_path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').collect();
    // Expect: crates/<group>/<pkg>/src/.../*.rs
    if parts.len() < 5 || parts[0] != "crates" || !norm.ends_with(".rs") {
        return None;
    }
    // Exclude tests/, benches/, examples/, target/ directories before `src/`.
    if parts[..4]
        .iter()
        .any(|p| matches!(*p, "tests" | "benches" | "examples" | "target"))
    {
        return None;
    }
    if parts[3] != "src" {
        return None;
    }
    let group = parts[1];
    let pkg = parts[2];
    let layer = match group {
        "nucleus" => AuditedLayer::Nucleus,
        "graft" => AuditedLayer::Graft,
        "drivers" => AuditedLayer::Driver,
        "services" => AuditedLayer::Service,
        _ => {
            // Also classify any crate under a custom path if its package name is Nucleus/Graft/Driver.
            match classify_layer(pkg) {
                crate::placement::PlacementLayer::NucleusCore
                | crate::placement::PlacementLayer::NucleusCapApi => AuditedLayer::Nucleus,
                crate::placement::PlacementLayer::Graft => AuditedLayer::Graft,
                crate::placement::PlacementLayer::Driver => AuditedLayer::Driver,
                _ => return None,
            }
        }
    };
    Some((layer, pkg.to_owned()))
}

/// Returns `true` if a `const` identifier designates a page size, memory granule,
/// frame size, or page-aligned user-start boundary (and therefore MUST come from Frame,
/// never from a hardcoded 4 KiB literal above Frame).
pub fn is_page_size_const_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "PAGE"
            | "PAGE_SIZE"
            | "PAGE_BYTES"
            | "PAGE_MASK"
            | "PAGE_SHIFT"
            | "PAGE_ALIGN"
            | "GRANULE"
            | "USER_START"
    ) {
        return true;
    }
    for token in [
        "PAGE",
        "GRANULE",
        "FRAME_SIZE",
        "FRAME_BYTES",
        "PFN_SIZE",
        "PFN_SHIFT",
        "PTE_SIZE",
        "MMU_SIZE",
        "USER_START",
    ] {
        if upper.contains(token) {
            return true;
        }
    }
    false
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum TokKind {
    Ident(String),
    Int { raw: String, value: Option<u128> },
    ShiftLeft,
    PathSep,
    Punct(char),
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokKind,
    line: usize,
}

fn parse_rust_int(raw: &str) -> Option<u128> {
    // Strip optional Rust integer type suffix (`u8`, `u16`, `u32`, `u64`, `u128`, `usize`, `i*`).
    let mut base_part = raw;
    for suffix in [
        "usize", "isize", "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8",
    ] {
        if let Some(stripped) = base_part.strip_suffix(suffix)
            && !stripped.is_empty()
        {
            base_part = stripped;
            break;
        }
    }
    let clean: String = base_part.chars().filter(|&c| c != '_').collect();
    if clean.is_empty() {
        return None;
    }
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        u128::from_str_radix(hex, 16).ok()
    } else if let Some(bin) = clean
        .strip_prefix("0b")
        .or_else(|| clean.strip_prefix("0B"))
    {
        u128::from_str_radix(bin, 2).ok()
    } else if let Some(oct) = clean
        .strip_prefix("0o")
        .or_else(|| clean.strip_prefix("0O"))
    {
        u128::from_str_radix(oct, 8).ok()
    } else {
        clean.parse::<u128>().ok()
    }
}

fn tokenize_rust(source: &str) -> Vec<Token> {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();

    while i < n {
        let b = bytes[i];
        // Whitespace
        if b.is_ascii_whitespace() {
            if b == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
        let raw_prefix = if b == b'r' {
            Some(1usize)
        } else if (b == b'b' || b == b'c') && i + 1 < n && bytes[i + 1] == b'r' {
            Some(2usize)
        } else {
            None
        };
        if let Some(plen) = raw_prefix {
            let mut j = i + plen;
            let mut hashes = 0usize;
            while j < n && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                j += 1;
                while j < n {
                    if bytes[j] == b'\n' {
                        line += 1;
                        j += 1;
                        continue;
                    }
                    if bytes[j] == b'"' {
                        let mut k = j + 1;
                        let mut matched = 0usize;
                        while matched < hashes && k < n && bytes[k] == b'#' {
                            matched += 1;
                            k += 1;
                        }
                        if matched == hashes {
                            j = k;
                            break;
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        // Byte / C string literal: b"..." or c"..."
        if (b == b'b' || b == b'c') && i + 1 < n && bytes[i + 1] == b'"' {
            i += 2;
            while i < n {
                if bytes[i] == b'\\' {
                    if i + 1 < n && bytes[i + 1] == b'\n' {
                        line += 1;
                    }
                    i = (i + 2).min(n);
                    continue;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Normal string literal
        if b == b'"' {
            i += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    if i + 1 < n && bytes[i + 1] == b'\n' {
                        line += 1;
                    }
                    i = (i + 2).min(n);
                    continue;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Byte char literal b'...'
        if b == b'b' && i + 1 < n && bytes[i + 1] == b'\'' {
            i += 2;
            while i < n {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(n);
                    continue;
                }
                if bytes[i] == b'\'' {
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Char literal vs lifetime ('a)
        if b == b'\'' {
            // Escaped char literal (`'\\'`, `'\''`, `'\x7f'`, `'\u{...}'`): step past the opening
            // `'` and consume escape pairs identically to `b'...'` so `'\\'` and `'\''` never
            // jump over their closing quote.
            if i + 1 < n && bytes[i + 1] == b'\\' {
                i += 1;
                while i < n {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(n);
                        continue;
                    }
                    if bytes[i] == b'\'' {
                        i += 1;
                        break;
                    }
                    if bytes[i] == b'\n' {
                        line += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            // Check for UTF-8 char followed immediately by closing `'`
            if let Some(rest) = source.get(i + 1..) {
                let mut ch_iter = rest.chars();
                if let Some(ch) = ch_iter.next()
                    && ch != '\n'
                    && ch_iter.next() == Some('\'')
                {
                    i += 1 + ch.len_utf8() + 1;
                    continue;
                }
            }
            // Otherwise it is a lifetime (`'a`, `'static`); skip `'` + ident.
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            continue;
        }
        // Numeric literal
        if b.is_ascii_digit() {
            let start = i;
            let tok_line = line;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            // Skip fractional / float literals (e.g., `4096.0`) by consuming `.digits` if present
            let is_float = i + 1 < n && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit();
            if is_float {
                i += 1;
                while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                continue;
            }
            let raw = source[start..i].to_owned();
            let value = parse_rust_int(&raw);
            out.push(Token {
                kind: TokKind::Int { raw, value },
                line: tok_line,
            });
            continue;
        }
        // Identifier or keyword (including raw ident `r#ident`)
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            let tok_line = line;
            if b == b'r' && i + 1 < n && bytes[i + 1] == b'#' {
                i += 2;
            }
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(Token {
                kind: TokKind::Ident(source[start..i].to_owned()),
                line: tok_line,
            });
            continue;
        }
        // Two-char punctuation we care about
        if b == b'<' && i + 1 < n && bytes[i + 1] == b'<' {
            out.push(Token {
                kind: TokKind::ShiftLeft,
                line,
            });
            i += 2;
            continue;
        }
        if b == b':' && i + 1 < n && bytes[i + 1] == b':' {
            out.push(Token {
                kind: TokKind::PathSep,
                line,
            });
            i += 2;
            continue;
        }
        out.push(Token {
            kind: TokKind::Punct(b as char),
            line,
        });
        i += 1;
    }

    out
}

/// Inspect an attribute `#[...]` starting at `#` (index `start`), returning `(end_exclusive, is_test_only_attr)`.
/// Deliberately refuses to treat `#[cfg(any(..., test))]` or `#[cfg(not(test))]` as test-only!
fn parse_attribute(tokens: &[Token], start: usize) -> Option<(usize, bool)> {
    if !matches!(
        tokens.get(start).map(|t| &t.kind),
        Some(TokKind::Punct('#'))
    ) {
        return None;
    }
    let mut j = start + 1;
    // Inner attribute `#![...]` applies to enclosing module/file, not the next item.
    let is_inner = matches!(tokens.get(j).map(|t| &t.kind), Some(TokKind::Punct('!')));
    if is_inner {
        j += 1;
    }
    if !matches!(tokens.get(j).map(|t| &t.kind), Some(TokKind::Punct('['))) {
        return None;
    }
    let open = j;
    let mut depth = 0usize;
    while j < tokens.len() {
        match tokens[j].kind {
            TokKind::Punct('[') => depth += 1,
            TokKind::Punct(']') => {
                depth -= 1;
                if depth == 0 {
                    let inner = &tokens[open + 1..j];
                    let test_only = !is_inner && is_test_only_attr_tokens(inner);
                    return Some((j + 1, test_only));
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

fn is_test_only_attr_tokens(inner: &[Token]) -> bool {
    // `#[test]` or `#[core::prelude::v1::test]`
    if inner.len() == 1 && matches!(&inner[0].kind, TokKind::Ident(s) if s == "test") {
        return true;
    }
    // `#[cfg(test)]` or `#[cfg(all(..., test, ...))]` (never `any(...)` or `not(test)`)
    if inner.len() >= 4
        && matches!(&inner[0].kind, TokKind::Ident(s) if s == "cfg")
        && matches!(inner[1].kind, TokKind::Punct('('))
        && matches!(inner.last().map(|t| &t.kind), Some(TokKind::Punct(')')))
    {
        let body = &inner[2..inner.len() - 1];
        return is_cfg_test_conjunction(body);
    }
    false
}

fn is_cfg_test_conjunction(body: &[Token]) -> bool {
    if body.len() == 1 && matches!(&body[0].kind, TokKind::Ident(s) if s == "test") {
        return true;
    }
    // `all(a, test, b)` -> true if any top-level comma-separated clause is `test` or nested `all(..., test)`.
    if body.len() >= 4
        && matches!(&body[0].kind, TokKind::Ident(s) if s == "all")
        && matches!(body[1].kind, TokKind::Punct('('))
        && matches!(body.last().map(|t| &t.kind), Some(TokKind::Punct(')')))
    {
        let args = &body[2..body.len() - 1];
        let mut depth = 0usize;
        let mut seg_start = 0usize;
        for idx in 0..=args.len() {
            let at_end = idx == args.len();
            if !at_end {
                match args[idx].kind {
                    TokKind::Punct('(') => depth += 1,
                    TokKind::Punct(')') => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            if at_end || (depth == 0 && matches!(args[idx].kind, TokKind::Punct(','))) {
                let slice = &args[seg_start..idx];
                if is_cfg_test_conjunction(slice) {
                    return true;
                }
                seg_start = idx + 1;
            }
        }
    }
    false
}

/// The words with which an item or a statement begins that can have a body in braces.
const BEFORE_A_BODY: [&str; 20] = [
    "async",
    "const",
    "enum",
    "extern",
    "fn",
    "for",
    "if",
    "impl",
    "let",
    "loop",
    "macro_rules",
    "match",
    "mod",
    "static",
    "struct",
    "trait",
    "type",
    "unsafe",
    "use",
    "while",
];

/// Skip what a test-only attribute marks, from `start` (past the attributes) on. Returns the index after it.
///
/// An item or a statement ends with its `;` or its closing brace. Anything else, such as a parameter, an argument, a
/// field or a match arm, ends at its comma or where the list around it ends. It also ends before a `{`: in
/// `|#[cfg(test)] rounds| { ... }` the braces belong to code that ships. To end too early only refuses too much.
fn skip_marked(tokens: &[Token], start: usize, in_list: bool, in_angles: bool) -> usize {
    let is = |at: usize, wanted: char| matches!(tokens.get(at), Some(Token { kind: TokKind::Punct(c), .. }) if *c == wanted);
    let mut first = start;
    // `pub` and `pub(crate)` stand before items and before fields.
    if matches!(tokens.get(first), Some(Token { kind: TokKind::Ident(word), .. }) if word == "pub")
    {
        first += 1;
        if is(first, '(') {
            while first < tokens.len() && !is(first, ')') {
                first += 1;
            }
            first += 1;
        }
    }
    let has_body = is(first, '{')
        || (!in_list
            && !in_angles
            && matches!(tokens.get(first), Some(Token { kind: TokKind::Ident(word), .. }) if BEFORE_A_BODY.contains(&word.as_str())));

    let mut depth = 0usize;
    let mut angle_depth = 0usize;
    let mut i = first;
    while i < tokens.len() {
        match tokens[i].kind {
            TokKind::Punct('(' | '[') => depth += 1,
            TokKind::Punct(')' | ']') if depth > 0 => depth -= 1,
            TokKind::Punct('<') if in_angles && depth == 0 => angle_depth += 1,
            TokKind::Punct('>') if in_angles && depth == 0 => {
                if angle_depth == 0 {
                    return i;
                }
                angle_depth -= 1;
            }
            // The list or the block around it ends here.
            TokKind::Punct(')' | ']' | '}') if depth == 0 => return i,
            TokKind::Punct(',') if depth == 0 && angle_depth == 0 && !has_body => return i + 1,
            TokKind::Punct('{') if depth == 0 && !has_body => return i,
            TokKind::Punct('{') if depth == 0 => {
                let mut brace_depth = 1usize;
                i += 1;
                while i < tokens.len() && brace_depth > 0 {
                    match tokens[i].kind {
                        TokKind::Punct('{') => brace_depth += 1,
                        TokKind::Punct('}') => brace_depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
                return i;
            }
            TokKind::Punct(';') if depth == 0 => return i + 1,
            _ => {}
        }
        i += 1;
    }
    i
}

fn is_rust_int_type_ident(ident: &str) -> bool {
    matches!(
        ident,
        "u8" | "u16"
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
    )
}

fn consume_optional_int_cast(tokens: &[Token], next: usize, raw: String) -> (usize, String) {
    if matches!(tokens.get(next).map(|t| &t.kind), Some(TokKind::Ident(kw)) if kw == "as")
        && let Some(TokKind::Ident(ty)) = tokens.get(next + 1).map(|t| &t.kind)
        && is_rust_int_type_ident(ty)
    {
        return (next + 2, format!("{raw} as {ty}"));
    }
    (next, raw)
}

fn parse_operand_int(tokens: &[Token], i: usize) -> Option<(usize, String, u128)> {
    match tokens.get(i).map(|t| &t.kind) {
        Some(TokKind::Int {
            raw,
            value: Some(v),
        }) => {
            let (after, rendered) = consume_optional_int_cast(tokens, i + 1, raw.clone());
            Some((after, rendered, *v))
        }
        Some(TokKind::Punct('(')) => {
            let (after_inner, inner_raw, v) = parse_operand_int(tokens, i + 1)?;
            if matches!(
                tokens.get(after_inner).map(|t| &t.kind),
                Some(TokKind::Punct(')'))
            ) {
                let (after, rendered) =
                    consume_optional_int_cast(tokens, after_inner + 1, format!("({inner_raw})"));
                return Some((after, rendered, v));
            }
            None
        }
        _ => None,
    }
}

/// Check if a token slice starting at `i` is a 4 KiB literal expression (`4096`, `0x1000`, `1 << 12`,
/// `4 * 1024`, `1024 * 4`, including parenthesized operands). Returns `(end_exclusive, spelling, snippet)`.
fn match_4k_literal_at(tokens: &[Token], i: usize) -> Option<(usize, LiteralSpelling, String)> {
    if let Some((after_lhs, lhs_raw, lhs_val)) = parse_operand_int(tokens, i) {
        if lhs_val == 1
            && matches!(
                tokens.get(after_lhs).map(|t| &t.kind),
                Some(TokKind::ShiftLeft)
            )
            && let Some((after_rhs, rhs_raw, 12)) = parse_operand_int(tokens, after_lhs + 1)
        {
            return Some((
                after_rhs,
                LiteralSpelling::Shift1Lt12,
                format!("{lhs_raw} << {rhs_raw}"),
            ));
        }
        if lhs_val == 4
            && matches!(
                tokens.get(after_lhs).map(|t| &t.kind),
                Some(TokKind::Punct('*'))
            )
            && let Some((after_rhs, rhs_raw, 1024)) = parse_operand_int(tokens, after_lhs + 1)
        {
            // Do NOT flag MiB/GiB expressions like `4 * 1024 * 1024`.
            let chained_big = matches!(
                tokens.get(after_rhs).map(|t| &t.kind),
                Some(TokKind::Punct('*'))
            ) && parse_operand_int(tokens, after_rhs + 1)
                .is_some_and(|(_, _, v)| v == 1024);
            if !chained_big {
                return Some((
                    after_rhs,
                    LiteralSpelling::Mul4x1024,
                    format!("{lhs_raw} * {rhs_raw}"),
                ));
            }
        }
        if lhs_val == 1024
            && matches!(
                tokens.get(after_lhs).map(|t| &t.kind),
                Some(TokKind::Punct('*'))
            )
            && let Some((after_rhs, rhs_raw, 4)) = parse_operand_int(tokens, after_lhs + 1)
        {
            let prev_big = i >= 2
                && matches!(tokens[i - 1].kind, TokKind::Punct('*'))
                && matches!(
                    tokens[i - 2].kind,
                    TokKind::Int {
                        value: Some(1024),
                        ..
                    }
                );
            let next_big = matches!(
                tokens.get(after_rhs).map(|t| &t.kind),
                Some(TokKind::Punct('*'))
            ) && parse_operand_int(tokens, after_rhs + 1)
                .is_some_and(|(_, _, v)| v == 1024);
            if !prev_big && !next_big {
                return Some((
                    after_rhs,
                    LiteralSpelling::Mul4x1024,
                    format!("{lhs_raw} * {rhs_raw}"),
                ));
            }
        }
    }
    if let TokKind::Int {
        raw,
        value: Some(4096),
    } = &tokens[i].kind
    {
        let spelling = if raw.starts_with("0x") || raw.starts_with("0X") {
            LiteralSpelling::Hex0x1000
        } else if raw.starts_with("0b")
            || raw.starts_with("0B")
            || raw.starts_with("0o")
            || raw.starts_with("0O")
        {
            LiteralSpelling::OtherBase4096
        } else {
            LiteralSpelling::Decimal4096
        };
        return Some((i + 1, spelling, raw.clone()));
    }
    None
}

/// Scan a single non-test Rust file above Frame.
fn scan_audited_file(
    layer: AuditedLayer,
    package: &str,
    path: &str,
    source: &str,
    findings: &mut Vec<PageSizeLintFinding>,
) -> usize {
    let tokens = tokenize_rust(source);
    let mut accepted_non_page_consts = 0usize;
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut last_non_attr: Option<TokKind> = None;

    while i < tokens.len() {
        // Handle consecutive attributes (`#[cfg(test)]`, `#[allow(...)]`, etc.).
        if matches!(tokens[i].kind, TokKind::Punct('#')) {
            let mut cursor = i;
            let mut skip_next_item = false;
            while cursor < tokens.len() && matches!(tokens[cursor].kind, TokKind::Punct('#')) {
                if let Some((end, test_only)) = parse_attribute(&tokens, cursor) {
                    if test_only {
                        skip_next_item = true;
                    }
                    cursor = end;
                } else {
                    cursor += 1;
                    break;
                }
            }
            if skip_next_item {
                let in_list = paren_depth > 0 || bracket_depth > 0;
                let in_angles =
                    !in_list && matches!(last_non_attr, Some(TokKind::Punct('<' | ',')));
                i = skip_marked(&tokens, cursor, in_list, in_angles);
                continue;
            }
            i = cursor;
            continue;
        }

        // Detect a named `const NAME: Type = <rhs>;` declaration (NOT `const fn`, NOT `const _:`). A generic parameter
        // `<const N: usize>` reads alike, even with leading attributes like `<#[allow(unused)] const N: usize>`,
        // so base `may_declare` on the token before any attribute group.
        let may_declare = match last_non_attr.as_ref() {
            None => true,
            Some(TokKind::Punct(c)) => matches!(c, ';' | '{' | '}' | ')'),
            Some(TokKind::Ident(word)) => word == "pub",
            _ => false,
        };
        if may_declare
            && matches!(&tokens[i].kind, TokKind::Ident(k) if k == "const")
            && let Some(TokKind::Ident(name)) = tokens.get(i + 1).map(|t| &t.kind)
            && name != "fn"
            && name != "unsafe"
            && name != "_"
            && matches!(
                tokens.get(i + 2).map(|t| &t.kind),
                Some(TokKind::Punct(':'))
            )
        {
            // Find the matching `=` and terminating `;` at brace/paren/bracket depth 0.
            let mut j = i + 3;
            let mut paren = 0usize;
            let mut bracket = 0usize;
            let mut brace = 0usize;
            let mut angle = 0usize;
            let mut eq_idx = None;
            let mut semi_idx = None;
            while j < tokens.len() {
                match tokens[j].kind {
                    TokKind::Punct('(') => paren += 1,
                    TokKind::Punct(')') => paren = paren.saturating_sub(1),
                    TokKind::Punct('[') => bracket += 1,
                    TokKind::Punct(']') => bracket = bracket.saturating_sub(1),
                    TokKind::Punct('{') => {
                        if paren == 0 && bracket == 0 && brace == 0 && eq_idx.is_none() {
                            break;
                        }
                        brace += 1;
                    }
                    TokKind::Punct('}') => brace = brace.saturating_sub(1),
                    TokKind::Punct('<')
                        if paren == 0 && bracket == 0 && brace == 0 && eq_idx.is_none() =>
                    {
                        angle += 1;
                    }
                    TokKind::Punct('>')
                        if paren == 0
                            && bracket == 0
                            && brace == 0
                            && eq_idx.is_none()
                            && !matches!(
                                tokens.get(j.wrapping_sub(1)).map(|t| &t.kind),
                                Some(TokKind::Punct('-'))
                            ) =>
                    {
                        if angle == 0 {
                            break;
                        }
                        angle -= 1;
                    }
                    TokKind::Punct('=')
                        if paren == 0 && bracket == 0 && brace == 0 && eq_idx.is_none() =>
                    {
                        eq_idx = Some(j);
                    }
                    TokKind::Punct(';') if paren == 0 && bracket == 0 && brace == 0 => {
                        semi_idx = Some(j);
                        break;
                    }
                    _ => {}
                }
                j += 1;
            }
            if let (Some(_eq), Some(semi)) = (eq_idx, semi_idx) {
                let page_const = is_page_size_const_name(name);
                // Do not exempt block-expression bodies in either type or initializer
                // (`const BUF: [u8; { fn f() { 4096 } 1 }] = [0; 1];` or `const X: usize = { 4096 };`).
                let has_block = tokens[i + 3..semi]
                    .iter()
                    .any(|t| matches!(t.kind, TokKind::Punct('{')));
                let mut had_4k = false;
                // From the type on: `const PAGE_BUF: [u8; 4096] = ZEROS;` has its number there.
                let mut k = i + 3;
                while k < semi {
                    if let Some((next_k, spelling, snippet)) = match_4k_literal_at(&tokens, k) {
                        had_4k = true;
                        if page_const || has_block {
                            findings.push(PageSizeLintFinding {
                                layer,
                                package: package.to_owned(),
                                path: path.to_owned(),
                                line: tokens[k].line,
                                spelling,
                                snippet,
                                const_name: Some(name.clone()),
                                reason: if page_const {
                                    PageSizeLintReason::PageSizeConstLiteral
                                } else {
                                    PageSizeLintReason::BarePageSizeLiteral
                                },
                            });
                        }
                        k = next_k;
                    } else {
                        k += 1;
                    }
                }
                if had_4k && !page_const && !has_block {
                    accepted_non_page_consts += 1;
                }
                last_non_attr = Some(TokKind::Punct(';'));
                i = semi + 1;
                continue;
            }
        }

        // Outside a named non-page `const` declaration: refuse ANY bare 4 KiB literal!
        if let Some((next_i, spelling, snippet)) = match_4k_literal_at(&tokens, i) {
            findings.push(PageSizeLintFinding {
                layer,
                package: package.to_owned(),
                path: path.to_owned(),
                line: tokens[i].line,
                spelling,
                snippet,
                const_name: None,
                reason: PageSizeLintReason::BarePageSizeLiteral,
            });
            for tok in &tokens[i..next_i] {
                match tok.kind {
                    TokKind::Punct('(') => paren_depth += 1,
                    TokKind::Punct(')') => paren_depth = paren_depth.saturating_sub(1),
                    TokKind::Punct('[') => bracket_depth += 1,
                    TokKind::Punct(']') => bracket_depth = bracket_depth.saturating_sub(1),
                    _ => {}
                }
            }
            if next_i > i {
                last_non_attr = Some(tokens[next_i - 1].kind.clone());
            }
            i = next_i;
            continue;
        }

        match tokens[i].kind {
            TokKind::Punct('(') => paren_depth += 1,
            TokKind::Punct(')') => paren_depth = paren_depth.saturating_sub(1),
            TokKind::Punct('[') => bracket_depth += 1,
            TokKind::Punct(']') => bracket_depth = bracket_depth.saturating_sub(1),
            _ => {}
        }
        last_non_attr = Some(tokens[i].kind.clone());
        i += 1;
    }

    accepted_non_page_consts
}

/// Audit a map of workspace-relative `.rs` files (`rel_path -> source`) for Plan §6.9
/// page-size literal violations above Frame (`Nucleus`, `Graft`, `Driver`, `Service`).
pub fn check_page_size_literals(files: &BTreeMap<String, String>) -> PageSizeLintReport {
    let mut files_scanned = 0usize;
    let mut crates = BTreeSet::new();
    let mut named_non_page_consts_accepted = 0usize;
    let mut findings = Vec::new();

    for (rel_path, source) in files {
        let Some((layer, package)) = classify_audited_source_path(rel_path) else {
            continue;
        };
        files_scanned += 1;
        crates.insert((layer, package.clone()));
        named_non_page_consts_accepted +=
            scan_audited_file(layer, &package, rel_path, source, &mut findings);
    }

    findings.sort();
    PageSizeLintReport {
        files_scanned,
        crates_scanned: crates.len(),
        named_non_page_consts_accepted,
        findings,
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    fn lint_one(rel_path: &str, src: &str) -> PageSizeLintReport {
        let mut files = BTreeMap::new();
        files.insert(rel_path.to_owned(), src.to_owned());
        check_page_size_literals(&files)
    }

    #[test]
    fn escaped_char_literals_do_not_swallow_following_4k_literals() {
        let rep = lint_one(
            "crates/nucleus/fos-nucleus-region/src/example.rs",
            r#"
pub fn f(c: char, n: u64) -> u64 {
    if matches!(c, '\\' | '"') || matches!(c, '\'' | '"') {
        return n * 4096;
    }
    n * 0x1000
}
"#,
        );
        assert_eq!(rep.findings.len(), 2, "{:?}", rep.findings);
    }

    #[test]
    fn cfg_test_on_const_generic_and_tuple_fn_ptr_cannot_hide_production_4k() {
        let rep1 = lint_one(
            "crates/nucleus/fos-nucleus-region/src/generic.rs",
            r#"
pub fn f<#[cfg(all(test, feature = "never"))] const N: usize>() -> usize {
    4096
}
"#,
        );
        assert_eq!(rep1.findings.len(), 1, "{:?}", rep1.findings);

        let rep2 = lint_one(
            "crates/nucleus/fos-nucleus-region/src/layout.rs",
            r#"
pub struct Layout(#[cfg(test)] fn(), pub [u8; 4096]);
"#,
        );
        assert_eq!(rep2.findings.len(), 1, "{:?}", rep2.findings);
    }

    #[test]
    fn attr_on_const_generic_and_type_block_do_not_exempt_4k_and_casts_are_caught() {
        let rep = lint_one(
            "crates/nucleus/fos-nucleus-region/src/target/mod.rs",
            r#"
pub fn copies<#[allow(unused)] const N: usize>(x: &[u8; N]) -> u64 {
    x.len() as u64 * 4096
}
const DUMMY: usize = 1;
const BUF: [u8; { fn h(n: u64) -> u64 { n * 4096 } 1 }] = [0; 1];
pub fn shift() -> u64 {
    (1 as u64) << 12
}
"#,
        );
        assert_eq!(rep.files_scanned, 1, "src/target/mod.rs must be scanned");
        assert_eq!(rep.findings.len(), 3, "{:?}", rep.findings);
    }
}
