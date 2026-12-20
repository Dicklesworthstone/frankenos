//! `.nerve`-driven CLI completion, injection-safe shell argument quoting, and
//! history secret redaction (`RUN.01 G3`, `fos-jqm8`, `plan §26.4`).
#![forbid(unsafe_code)]

use crate::job_region::ReversibilityClass;
use crate::parser::parse_script;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NerveMethodSpec {
    pub interface: String,
    pub service: String,
    pub method: String,
    pub params: Vec<String>,
    pub reversibility: ReversibilityClass,
    pub supports_dry_run: bool,
    pub doc: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionCandidate {
    pub display: String,
    pub insert_text: String,
    pub description: String,
    pub reversibility: Option<ReversibilityClass>,
}

/// Parse a `.nerve` schema file into structured method specifications for generated
/// shell help and completion (`plan §26.4`).
pub fn parse_nerve_schema(src: &str) -> Vec<NerveMethodSpec> {
    let mut interface = String::new();
    let mut current_service = String::new();
    let mut pending_doc = String::new();
    let mut methods = Vec::new();

    let lines: Vec<&str> = src.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx].trim();
        if let Some(rest) = line.strip_prefix("interface ") {
            interface = rest.trim_end_matches(';').trim().to_string();
        } else if let Some(rest) = line.strip_prefix("///") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() && !trimmed.starts_with("example:") {
                if !pending_doc.is_empty() {
                    pending_doc.push(' ');
                }
                pending_doc.push_str(trimmed);
            }
        } else if let Some(rest) = line.strip_prefix("service ") {
            current_service = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_end_matches('{')
                .to_string();
            pending_doc.clear();
        } else if let Some(rest) = line.strip_prefix("method ") {
            let method_name = rest.split('(').next().unwrap_or("").trim().to_string();
            let params_str = rest
                .split('(')
                .nth(1)
                .and_then(|s| s.split(')').next())
                .unwrap_or("");
            let params: Vec<String> = params_str
                .split(',')
                .filter_map(|p| {
                    let name = p.split(':').next()?.trim();
                    if name.is_empty() {
                        None
                    } else {
                        Some(name.to_string())
                    }
                })
                .collect();
            let mut reversibility = ReversibilityClass::R0Read;
            let mut supports_dry_run = false;
            while idx < lines.len() && !lines[idx].contains('}') {
                let body_line = lines[idx].trim();
                if body_line.starts_with("effect ") {
                    if body_line.contains("R3") {
                        reversibility = ReversibilityClass::R3Irreversible;
                    } else if body_line.contains("R2") {
                        reversibility = ReversibilityClass::R2Compensable;
                    } else if body_line.contains("R1") {
                        reversibility = ReversibilityClass::R1Reversible;
                    } else {
                        reversibility = ReversibilityClass::R0Read;
                    }
                } else if body_line == "dry_run;" {
                    supports_dry_run = true;
                }
                idx += 1;
            }
            if !method_name.is_empty() {
                methods.push(NerveMethodSpec {
                    interface: interface.clone(),
                    service: current_service.clone(),
                    method: method_name,
                    params,
                    reversibility,
                    supports_dry_run,
                    doc: std::mem::take(&mut pending_doc),
                });
            }
        } else if !line.is_empty() && !line.starts_with("//") {
            pending_doc.clear();
        }
        idx += 1;
    }
    methods
}

/// Load all `.nerve` definitions from a directory.
pub fn load_nerve_dir(dir: &Path) -> Result<Vec<NerveMethodSpec>, String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("read_dir {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("nerve"))
        .collect();
    entries.sort();
    let mut specs = Vec::new();
    for path in entries {
        let content =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        specs.extend(parse_nerve_schema(&content));
    }
    Ok(specs)
}

/// Safely quote a shell argument so whitespace and shell metacharacters (`$`, `` ` ``,
/// `|`, `;`, `'`, `"`, `(`, `)`, etc.) remain ONE literal argument and NEVER execute
/// command substitutions (`fos-jqm8`).
pub fn shell_quote_arg(raw: &str) -> String {
    if raw.is_empty() {
        return "''".to_string();
    }
    let needs_quoting = raw.bytes().any(|b| {
        !(b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':' | b'=' | b'@'))
    });
    if !needs_quoting {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Generate completion candidates for a command line from `.nerve` schemas and path candidates.
pub fn complete_line(
    line: &str,
    nerve_specs: &[NerveMethodSpec],
    path_candidates: &[&str],
) -> Vec<CompletionCandidate> {
    let trailing_space = line.ends_with(' ');
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut out = Vec::new();

    if tokens.first().copied() == Some("fos") {
        let prefix = if trailing_space {
            ""
        } else {
            tokens.last().copied().unwrap_or("")
        };
        if tokens.len() <= 2 && !(tokens.len() == 2 && trailing_space) {
            // Complete service.method or service names
            let mut seen = Vec::new();
            for spec in nerve_specs {
                let svc = spec.service.to_ascii_lowercase();
                if svc.starts_with(prefix) && !seen.contains(&svc) {
                    seen.push(svc.clone());
                    out.push(CompletionCandidate {
                        display: svc.clone(),
                        insert_text: shell_quote_arg(&svc),
                        description: format!("service {} ({})", spec.service, spec.interface),
                        reversibility: None,
                    });
                }
            }
            return out;
        }
        let svc_token = tokens.get(1).copied().unwrap_or("");
        if (tokens.len() == 2 && trailing_space) || (tokens.len() == 3 && !trailing_space) {
            for spec in nerve_specs {
                if spec.service.eq_ignore_ascii_case(svc_token) && spec.method.starts_with(prefix) {
                    out.push(CompletionCandidate {
                        display: spec.method.clone(),
                        insert_text: shell_quote_arg(&spec.method),
                        description: format!("[{}] {}", spec.reversibility.as_str(), spec.doc),
                        reversibility: Some(spec.reversibility),
                    });
                }
            }
            return out;
        }
        // Complete flags (--param, --dry-run, --json)
        let method_token = tokens.get(2).copied().unwrap_or("");
        for spec in nerve_specs {
            if spec.service.eq_ignore_ascii_case(svc_token) && spec.method == method_token {
                for p in &spec.params {
                    let flag = format!("--{}", p.replace('_', "-"));
                    if flag.starts_with(prefix) {
                        out.push(CompletionCandidate {
                            display: flag.clone(),
                            insert_text: flag,
                            description: format!("parameter `{p}`"),
                            reversibility: Some(spec.reversibility),
                        });
                    }
                }
                if spec.supports_dry_run && "--dry-run".starts_with(prefix) {
                    out.push(CompletionCandidate {
                        display: "--dry-run".into(),
                        insert_text: "--dry-run".into(),
                        description: "validate without applying side effects".into(),
                        reversibility: Some(ReversibilityClass::R0Read),
                    });
                }
            }
        }
    }

    // Argument/path completion — always shell-quoted safely!
    let prefix = if trailing_space {
        ""
    } else {
        tokens.last().copied().unwrap_or("")
    };
    for &cand in path_candidates {
        if cand.starts_with(prefix) {
            out.push(CompletionCandidate {
                display: cand.to_string(),
                insert_text: shell_quote_arg(cand),
                description: "path".into(),
                reversibility: None,
            });
        }
    }
    out
}

/// Interactive line editor buffer supporting completion acceptance and history redaction.
#[derive(Debug, Clone)]
pub struct LineEditor {
    pub buffer: String,
    pub history: Vec<String>,
}

impl LineEditor {
    pub fn new(initial: &str) -> Self {
        Self {
            buffer: initial.to_string(),
            history: Vec::new(),
        }
    }

    /// Accept a completion candidate by replacing the trailing partial token with
    /// the safely quoted `insert_text`.
    pub fn accept_completion(&mut self, cand: &CompletionCandidate) -> String {
        if self.buffer.ends_with(' ') || self.buffer.is_empty() {
            self.buffer.push_str(&cand.insert_text);
        } else if let Some(last_sp) = self.buffer.rfind(' ') {
            self.buffer.truncate(last_sp + 1);
            self.buffer.push_str(&cand.insert_text);
        } else {
            self.buffer = cand.insert_text.clone();
        }
        self.buffer.clone()
    }

    /// Record a line into Atlas-backed history with secret redaction (`plan §26.4`).
    pub fn commit_history(&mut self, secret_patterns: &[&str]) -> String {
        let redacted = redact_history_entry(&self.buffer, secret_patterns);
        self.history.push(redacted.clone());
        redacted
    }
}

fn strip_outer_quotes(tok: &str) -> &str {
    if tok.len() >= 2
        && ((tok.starts_with('\'') && tok.ends_with('\''))
            || (tok.starts_with('"') && tok.ends_with('"')))
    {
        &tok[1..tok.len() - 1]
    } else {
        tok
    }
}

fn redact_embedded_auth_scheme(tok: &str) -> Option<String> {
    let lower = tok.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let orig = tok.as_bytes();
    let mut out = String::with_capacity(tok.len());
    let mut pos = 0usize;
    let mut changed = false;
    while pos < bytes.len() {
        let rest = &lower[pos..];
        let matched_len = if rest.starts_with("bearer")
            && (pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_')
        {
            Some(6usize)
        } else if rest.starts_with("basic")
            && lower[..pos].contains("authorization:")
            && (pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_')
        {
            Some(5usize)
        } else {
            None
        };
        if let Some(kw_len) = matched_len {
            let after_kw = pos + kw_len;
            if after_kw < bytes.len() && bytes[after_kw].is_ascii_whitespace() {
                let mut val_start = after_kw;
                while val_start < bytes.len() && bytes[val_start].is_ascii_whitespace() {
                    val_start += 1;
                }
                if val_start < bytes.len() {
                    if matches!(orig[val_start], b'\'' | b'"') {
                        let q = orig[val_start];
                        let mut val_end = val_start + 1;
                        while val_end < bytes.len() {
                            if orig[val_end] == b'\\' && q == b'"' && val_end + 1 < bytes.len() {
                                let ch = tok[val_end + 1..].chars().next().unwrap_or('\0');
                                val_end += 1 + ch.len_utf8();
                                continue;
                            }
                            if orig[val_end] == q {
                                break;
                            }
                            val_end += 1;
                        }
                        if val_end > val_start + 1 {
                            out.push_str(&tok[pos..=val_start]);
                            out.push_str("[REDACTED]");
                            pos = val_end;
                            changed = true;
                            continue;
                        }
                    } else {
                        let mut val_end = val_start;
                        while val_end < bytes.len()
                            && !bytes[val_end].is_ascii_whitespace()
                            && !matches!(orig[val_end], b'\'' | b'"')
                        {
                            val_end += 1;
                        }
                        out.push_str(&tok[pos..val_start]);
                        out.push_str("[REDACTED]");
                        pos = val_end;
                        changed = true;
                        continue;
                    }
                }
            }
        }
        let ch = tok[pos..].chars().next().unwrap_or('\0');
        out.push(ch);
        pos += ch.len_utf8();
    }
    changed.then_some(out)
}

/// Redact secret assignments (`TOKEN=...`, `SECRET=...`, `PASSWORD=...`, `PASSPHRASE=...`,
/// `API_KEY=...`, including quoted values containing spaces and assignments glued to `;`, `|`,
/// `&`, `(`, `)`), secret CLI flags, positional `fos secret`/`fos crash` credentials, embedded
/// `Bearer`/`Authorization: Basic` headers, and any caller-provided protected values
/// (longest-first) before persisting history to Atlas.
pub fn redact_history_entry(line: &str, extra_secrets: &[&str]) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut redact_next = false;
    let mut cmd_head: Vec<String> = Vec::with_capacity(3);
    let mut positional_after_subcmd = 0usize;
    let mut skip_flag_value = false;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() || matches!(bytes[i], b';' | b'|' | b'&' | b'(' | b')') {
            if matches!(bytes[i], b';' | b'|' | b'&' | b'(' | b')') {
                redact_next = false;
                cmd_head.clear();
                positional_after_subcmd = 0;
                skip_flag_value = false;
            }
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        let tok_start = i;
        let mut quote: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                    let ch = line[i + 1..].chars().next().unwrap_or('\0');
                    i += 1 + ch.len_utf8();
                    continue;
                }
                if b == q {
                    quote = None;
                }
                i += 1;
            } else if b.is_ascii_whitespace() || matches!(b, b';' | b'|' | b'&' | b'(' | b')') {
                break;
            } else if b == b'\\' && i + 1 < bytes.len() {
                let ch = line[i + 1..].chars().next().unwrap_or('\0');
                i += 1 + ch.len_utf8();
            } else if b == b'\'' || b == b'"' {
                quote = Some(b);
                i += 1;
            } else {
                let ch = line[i..].chars().next().unwrap_or('\0');
                i += ch.len_utf8();
            }
        }
        let tok = &line[tok_start..i];
        let unquoted = strip_outer_quotes(tok);

        // Track command head (`fos secret unlock|add|rotate`, `fos crash unlock-vault|seal-core`)
        // while ignoring leading `VAR=VAL` assignments before the command word.
        let is_leading_assignment = cmd_head.is_empty() && tok.contains('=');
        let mut redact_positional_secret = false;
        if !is_leading_assignment {
            if skip_flag_value {
                skip_flag_value = false;
            } else if unquoted == "--json"
                || unquoted.starts_with("--actor=")
                || unquoted.starts_with("--role=")
            {
                // Flag without separate value token; does not advance command head or positional index.
            } else if matches!(unquoted, "--actor" | "--role") {
                skip_flag_value = true;
            } else if cmd_head.len() < 3 {
                cmd_head.push(unquoted.to_string());
            } else {
                let secret_pos = match (
                    cmd_head[0].as_str(),
                    cmd_head[1].as_str(),
                    cmd_head[2].as_str(),
                ) {
                    ("fos", "secret", "unlock") | ("fos", "crash", "unlock-vault") => Some(0usize),
                    ("fos", "secret", "add" | "rotate") | ("fos", "crash", "seal-core") => {
                        Some(1usize)
                    }
                    _ => None,
                };
                if let Some(target_idx) = secret_pos {
                    if positional_after_subcmd == target_idx {
                        redact_positional_secret = true;
                    }
                    positional_after_subcmd += 1;
                }
            }
        }

        if redact_positional_secret {
            redact_next = false;
            out.push_str("[REDACTED]");
            continue;
        }
        if redact_next {
            redact_next = false;
            if !tok.starts_with("--") {
                out.push_str("[REDACTED]");
                continue;
            }
        }
        if let Some((k, _)) = tok.split_once('=') {
            let ku = k.to_ascii_uppercase();
            if !ku.contains("TTL")
                && (ku.contains("SECRET")
                    || ku.contains("TOKEN")
                    || ku.contains("PASSWORD")
                    || ku.contains("PASSPHRASE")
                    || ku.contains("KEY")
                    || ku.contains("SESSION-MAC")
                    || ku.contains("SESSION_MAC"))
            {
                out.push_str(k);
                out.push_str("=[REDACTED]");
                continue;
            }
        } else {
            let ku = tok.to_ascii_uppercase();
            let is_secret_flag = tok.starts_with("--")
                && !ku.contains("TTL")
                && (ku.contains("SECRET")
                    || ku.contains("TOKEN")
                    || ku.contains("PASSWORD")
                    || ku.contains("PASSPHRASE")
                    || ku.contains("KEY")
                    || ku.contains("SESSION-MAC")
                    || ku.contains("SESSION_MAC"));
            if is_secret_flag || tok.eq_ignore_ascii_case("bearer") {
                redact_next = true;
            }
        }
        if let Some(scrubbed) = redact_embedded_auth_scheme(tok) {
            out.push_str(&scrubbed);
        } else {
            out.push_str(tok);
        }
    }
    let mut sorted_secrets: Vec<&str> = extra_secrets
        .iter()
        .copied()
        .filter(|s| !s.is_empty())
        .collect();
    sorted_secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    sorted_secrets.dedup();
    if sorted_secrets.is_empty() {
        return out;
    }
    let out_bytes = out.as_bytes();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for (idx, _) in out.char_indices() {
        for sec in &sorted_secrets {
            let end = idx + sec.len();
            if end <= out_bytes.len()
                && out.is_char_boundary(end)
                && &out_bytes[idx..end] == sec.as_bytes()
            {
                spans.push((idx, end));
                break;
            }
        }
    }
    if spans.is_empty() {
        return out;
    }
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        if let Some(last) = merged.last_mut()
            && start < last.1
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    let mut redacted = String::with_capacity(out.len());
    let mut cursor = 0usize;
    for (start, end) in merged {
        redacted.push_str(&out[cursor..start]);
        redacted.push_str("[REDACTED]");
        cursor = end;
    }
    redacted.push_str(&out[cursor..]);
    redacted
}

fn word_contains_cmd_subst(word: &crate::parser::Word) -> bool {
    fn part_has_subst(part: &crate::parser::WordPart) -> bool {
        match part {
            crate::parser::WordPart::CmdSubst(_) => true,
            crate::parser::WordPart::DoubleQuoted(inner) => inner.iter().any(part_has_subst),
            _ => false,
        }
    }
    word.parts.iter().any(part_has_subst)
}

/// Verify that accepting a completion yields a syntactically valid single command
/// whose arguments, assignments, and redirections parse cleanly with zero nested
/// or top-level `CmdSubst` nodes (`fos-jqm8`).
pub fn verify_completion_no_substitution(accepted_line: &str) -> Result<usize, String> {
    let cmd = parse_script(accepted_line).map_err(|e| e.to_string())?;
    match cmd {
        crate::parser::Command::Simple {
            assignments,
            argv,
            redirects,
        } => {
            if assignments
                .iter()
                .any(|a| word_contains_cmd_subst(&a.value))
                || argv.iter().any(word_contains_cmd_subst)
                || redirects.iter().any(|r| word_contains_cmd_subst(&r.target))
            {
                return Err("command substitution leaked into completed argument".into());
            }
            Ok(argv.len())
        }
        other => Err(format!("expected simple command, got {other:?}")),
    }
}
