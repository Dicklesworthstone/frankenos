//! Parsers for `unsafe-crates.toml`, `unsafe_ledger.toml`, and explicit
//! conservative opaque-edge summaries (GOV.09, plan §32.2).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum OpaqueKind {
    FfiCall,
    IndirectCall,
    InlineAsm,
}

impl fmt::Display for OpaqueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FfiCall => "FfiCall",
            Self::IndirectCall => "IndirectCall",
            Self::InlineAsm => "InlineAsm",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllowlistEntry {
    pub package: String,
    pub target_kind: String,
    pub target_name: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerSite {
    pub id: String,
    pub package: String,
    pub target_kind: String,
    pub target_name: String,
    pub path: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum AccessKind {
    Read,
    Write,
    ReadWrite,
}

impl fmt::Display for AccessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Read => "Read",
            Self::Write => "Write",
            Self::ReadWrite => "ReadWrite",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct MemRangeSummary {
    pub region: String,
    pub access: AccessKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpaqueSummary {
    pub kind: OpaqueKind,
    pub symbol: String,
    pub may_alloc: bool,
    pub may_host_api: bool,
    pub acquires_locks: Vec<String>,
    pub mem_ranges: Vec<MemRangeSummary>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct TraceAnnotation {
    pub func: String,
    pub kind: String,
    pub ordering: String,
    pub access: AccessKind,
    pub region: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PolicyInputs {
    pub allowlist: BTreeSet<(String, String, String)>,
    pub ledger_sites: Vec<LedgerSite>,
    pub opaque_summaries: BTreeMap<(OpaqueKind, String), OpaqueSummary>,
    pub expected_annotations: Option<Vec<TraceAnnotation>>,
}

impl PolicyInputs {
    pub fn is_target_admitted(&self, package: &str, target_kind: &str, target_name: &str) -> bool {
        self.allowlist.contains(&(
            package.to_owned(),
            target_kind.to_owned(),
            target_name.to_owned(),
        ))
    }

    /// Look up the ledger row `id` for `(package, target_kind, target_name)` at
    /// either the exact path or a path-boundary suffix match.
    pub fn find_ledger_site(
        &self,
        package: &str,
        target_kind: &str,
        target_name: &str,
        rel_path: &str,
        id: &str,
    ) -> Option<&LedgerSite> {
        let norm = normalize_rel_path(rel_path);
        self.ledger_sites.iter().find(|site| {
            if site.package != package
                || site.target_kind != target_kind
                || site.target_name != target_name
                || site.id != id
            {
                return false;
            }
            let site_norm = normalize_rel_path(&site.path);
            site_norm == norm
                || site_norm.ends_with(&format!("/{norm}"))
                || norm.ends_with(&format!("/{site_norm}"))
        })
    }
}

/// The id that the source gives the unsafe site on `line`: `SITE-A-1` in
/// `// SAFETY: SITE-A-1: why it is sound`.
///
/// The comment is the last `SAFETY:` comment before the site, and the code
/// between the two ends nothing.
pub fn site_id(source: &str, line: u64) -> Option<&str> {
    let line = usize::try_from(line).ok()?;
    let lines: Vec<&str> = source.lines().take(line).collect();
    if lines.len() != line {
        return None;
    }
    let mut between = Vec::new();
    for (above, text) in lines.into_iter().rev().enumerate() {
        let text = text.trim();
        if let Some(comment) = text.strip_prefix("//") {
            // `// // SAFETY:` and `//// SAFETY:` are code that is commented out.
            let comment = comment.strip_prefix(['/', '!']).unwrap_or(comment);
            if let Some(text) = comment.trim_start().strip_prefix("SAFETY:") {
                let text = text.trim_start();
                let id = text.split([':', ' ']).next()?;
                let is_id = id.starts_with("SITE-")
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-');
                let rest = &text[id.len()..];
                let is_whole = rest.is_empty() || rest.starts_with(':');
                return (is_id && is_whole && !ends_something(between)).then_some(id);
            }
        } else if above > 0 {
            let code = text.split_once("//").map_or(text, |(code, _)| code);
            between.push(code.trim_end());
        }
    }
    None
}

/// Whether lines of code, the last one first, end a statement, match arm or
/// argument, or open or close a block. The `;` and `,` in brackets that open in
/// these lines end nothing: a pattern or attribute may take several lines.
fn ends_something(code: Vec<&str>) -> bool {
    let mut open = 0_i64;
    code.into_iter().rev().any(|line| {
        for byte in line.bytes() {
            match byte {
                b'(' | b'[' => open += 1,
                b')' | b']' => open -= 1,
                _ => {}
            }
        }
        line.ends_with(['{', '}']) || (open <= 0 && line.ends_with([';', ',']))
    })
}

pub fn normalize_rel_path(path: &str) -> String {
    path.replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_owned()
}

pub fn path_basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Parse `unsafe-crates.toml` (`schema = 1`, `[[crates]]`).
pub fn parse_unsafe_crates_toml(text: &str) -> Result<BTreeSet<(String, String, String)>, String> {
    let tables = parse_toml_array_tables(text, "crates")?;
    let mut out = BTreeSet::new();
    for (idx, row) in tables.into_iter().enumerate() {
        let pkg = req_str(&row, "package", idx + 1)?;
        let kind = req_str(&row, "target_kind", idx + 1)?;
        let name = req_str(&row, "target_name", idx + 1)?;
        if !out.insert((pkg, kind, name)) {
            return Err(format!("duplicate allowlist entry at row {}", idx + 1));
        }
    }
    Ok(out)
}

/// Parse `unsafe_ledger.toml` (`schema = 1`, `[[sites]]`).
pub fn parse_unsafe_ledger_toml(text: &str) -> Result<Vec<LedgerSite>, String> {
    let tables = parse_toml_array_tables(text, "sites")?;
    let mut out = Vec::with_capacity(tables.len());
    let mut ids = BTreeSet::new();
    for (idx, row) in tables.into_iter().enumerate() {
        let id = req_str(&row, "id", idx + 1)?;
        if !ids.insert(id.clone()) {
            return Err(format!("duplicate ledger id at row {}", idx + 1));
        }
        let package = req_str(&row, "package", idx + 1)?;
        let target_kind = req_str(&row, "target_kind", idx + 1)?;
        let target_name = req_str(&row, "target_name", idx + 1)?;
        let path = req_str(&row, "path", idx + 1)?;
        out.push(LedgerSite {
            id,
            package,
            target_kind,
            target_name,
            path,
        });
    }
    Ok(out)
}

/// Parse explicit conservative summaries TSV:
/// `FfiCall|IndirectCall|InlineAsm \t <symbol> \t <comma-separated-effects>`
/// Allowed effects: `none`, `alloc`, `host_api`, `lock:<ClassName>`,
/// `mem:<region>:<read|write|rw>`.
pub fn parse_opaque_summaries_tsv(
    text: &str,
) -> Result<BTreeMap<(OpaqueKind, String), OpaqueSummary>, String> {
    let mut out = BTreeMap::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split('\t');
        let (Some(kind_raw), Some(symbol), Some(effects_raw), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(format!("malformed summaries TSV row {}", idx + 1));
        };
        let kind = match kind_raw.trim() {
            "FfiCall" => OpaqueKind::FfiCall,
            "IndirectCall" => OpaqueKind::IndirectCall,
            "InlineAsm" => OpaqueKind::InlineAsm,
            _ => return Err(format!("unknown opaque kind at row {}", idx + 1)),
        };
        let symbol = symbol.trim().to_owned();
        if symbol.is_empty() {
            return Err(format!("empty opaque symbol at row {}", idx + 1));
        }
        let mut may_alloc = false;
        let mut may_host_api = false;
        let mut acquires_locks = Vec::new();
        let mut mem_ranges = Vec::new();
        let mut saw_effect = false;
        for tok in effects_raw.split(',') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            saw_effect = true;
            if t == "none" {
                continue;
            } else if t == "alloc" {
                may_alloc = true;
            } else if t == "host_api" {
                may_host_api = true;
            } else if let Some(lock_cls) = t.strip_prefix("lock:") {
                if lock_cls.is_empty() {
                    return Err(format!("empty lock class in summary row {}", idx + 1));
                }
                acquires_locks.push(lock_cls.to_owned());
            } else if let Some(mem_spec) = t.strip_prefix("mem:") {
                let Some((region, acc_raw)) = mem_spec.rsplit_once(':') else {
                    return Err(format!("malformed mem range in summary row {}", idx + 1));
                };
                let region = region.trim();
                if region.is_empty() {
                    return Err(format!("empty mem region in summary row {}", idx + 1));
                }
                let access = parse_access_kind(acc_raw.trim())
                    .ok_or_else(|| format!("invalid mem access in summary row {}", idx + 1))?;
                mem_ranges.push(MemRangeSummary {
                    region: region.to_owned(),
                    access,
                });
            } else {
                return Err(format!("unknown summary effect at row {}", idx + 1));
            }
        }
        if !saw_effect {
            return Err(format!("missing effects in summary row {}", idx + 1));
        }
        let key = (kind, symbol.clone());
        if out.contains_key(&key) {
            return Err(format!("duplicate opaque summary at row {}", idx + 1));
        }
        out.insert(
            key,
            OpaqueSummary {
                kind,
                symbol,
                may_alloc,
                may_host_api,
                acquires_locks,
                mem_ranges,
            },
        );
    }
    Ok(out)
}

pub fn parse_access_kind(raw: &str) -> Option<AccessKind> {
    match raw {
        "read" | "Read" => Some(AccessKind::Read),
        "write" | "Write" => Some(AccessKind::Write),
        "rw" | "ReadWrite" => Some(AccessKind::ReadWrite),
        _ => None,
    }
}

/// Parse independent trace annotations TSV (`fos-1w3`):
/// `func \t kind \t ordering \t access \t region`
/// Rejects empty (zero-row) files to prevent vacuous trace comparisons.
pub fn parse_trace_annotations_tsv(text: &str) -> Result<Vec<TraceAnnotation>, String> {
    const VALID_KINDS: &[&str] = &[
        "AtomicLoad",
        "AtomicStore",
        "AtomicRmw",
        "AtomicFence",
        "UnsafeCellAccess",
        "VolatileRead",
        "VolatileWrite",
        "RawPtrRead",
        "RawPtrWrite",
        "LockAcquire",
        "LockRelease",
        "OpaqueFfi",
        "OpaqueIndirect",
        "OpaqueAsm",
    ];
    const VALID_ORDERINGS: &[&str] = &[
        "Relaxed", "Acquire", "Release", "AcqRel", "SeqCst", "Opaque", "None",
    ];

    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split('\t');
        let (Some(func), Some(kind), Some(ordering), Some(acc_raw), Some(region), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(format!("malformed annotation TSV row {}", idx + 1));
        };
        let func = func.trim();
        let kind = kind.trim();
        let ordering = ordering.trim();
        let region = region.trim();
        if func.is_empty() || region.is_empty() {
            return Err(format!(
                "empty func or region in annotation row {}",
                idx + 1
            ));
        }
        if !VALID_KINDS.contains(&kind) {
            return Err(format!("unknown trace kind '{kind}' at row {}", idx + 1));
        }
        if !VALID_ORDERINGS.contains(&ordering) {
            return Err(format!("unknown ordering '{ordering}' at row {}", idx + 1));
        }
        let access = parse_access_kind(acc_raw.trim())
            .ok_or_else(|| format!("unknown access kind at row {}", idx + 1))?;
        out.push(TraceAnnotation {
            func: func.to_owned(),
            kind: kind.to_owned(),
            ordering: ordering.to_owned(),
            access,
            region: region.to_owned(),
        });
    }
    if out.is_empty() {
        return Err("empty annotations TSV (zero obligations not permitted)".to_owned());
    }
    Ok(out)
}

fn req_str(row: &BTreeMap<String, String>, key: &str, idx: usize) -> Result<String, String> {
    match row.get(key) {
        Some(v) if !v.trim().is_empty() => Ok(v.clone()),
        _ => Err(format!("missing required field '{key}' at row {idx}")),
    }
}

/// Minimal strict TOML subset parser for `schema = 1` + `[[<section>]]` tables.
fn parse_toml_array_tables(
    text: &str,
    expected_section: &str,
) -> Result<Vec<BTreeMap<String, String>>, String> {
    let mut saw_schema = false;
    let mut rows: Vec<BTreeMap<String, String>> = Vec::new();
    let mut current: Option<BTreeMap<String, String>> = None;

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("[[") && line.ends_with("]]") {
            let section = line[2..line.len() - 2].trim();
            if section != expected_section {
                return Err(format!(
                    "unexpected TOML section '[[{section}]]' at line {line_no}"
                ));
            }
            if let Some(prev) = current.take() {
                rows.push(prev);
            }
            current = Some(BTreeMap::new());
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("malformed TOML line {line_no}"));
        };
        let key = k.trim();
        let val = parse_toml_scalar(v.trim(), line_no)?;
        if let Some(table) = current.as_mut() {
            if table.insert(key.to_owned(), val).is_some() {
                return Err(format!("duplicate TOML key '{key}' at line {line_no}"));
            }
        } else if key == "schema" {
            if val != "1" {
                return Err(format!("unsupported schema version at line {line_no}"));
            }
            if saw_schema {
                return Err(format!("duplicate schema key at line {line_no}"));
            }
            saw_schema = true;
        } else {
            return Err(format!("unexpected root key '{key}' at line {line_no}"));
        }
    }
    if let Some(prev) = current {
        rows.push(prev);
    }
    if !saw_schema {
        return Err("missing schema = 1".to_owned());
    }
    Ok(rows)
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && in_str {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = !in_str;
        } else if bytes[i] == b'#' && !in_str {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn parse_toml_scalar(raw: &str, line_no: usize) -> Result<String, String> {
    if raw.starts_with('"') {
        if !raw.ends_with('"') || raw.len() < 2 {
            return Err(format!("unterminated TOML string at line {line_no}"));
        }
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    _ => return Err(format!("unsupported TOML escape at line {line_no}")),
                }
            } else if ch == '"' {
                return Err(format!("unescaped quote in TOML string at line {line_no}"));
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    if raw.chars().all(|c| c.is_ascii_digit()) && !raw.is_empty() {
        return Ok(raw.to_owned());
    }
    if raw == "true" || raw == "false" {
        return Ok(raw.to_owned());
    }
    Err(format!("unsupported TOML value at line {line_no}"))
}
