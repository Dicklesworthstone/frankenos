//! Strict, fail-closed subset TOML parser using only `std`.
//! Rejects duplicate keys, duplicate tables, malformed escapes and trailing tokens.

use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Value {
    Str(String),
    Int(u64),
    SignedInt(i64),
    Bool(bool),
    Array(Vec<String>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Table {
    pub line: usize,
    pub fields: BTreeMap<String, (usize, Value)>,
}

impl Table {
    fn new(line: usize) -> Self {
        Self {
            line,
            fields: BTreeMap::new(),
        }
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        match self.fields.get(key) {
            Some((_, Value::Str(s))) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn get_int(&self, key: &str) -> Option<u64> {
        match self.fields.get(key) {
            Some((_, Value::Int(n))) => Some(*n),
            _ => None,
        }
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        match self.fields.get(key) {
            Some((_, Value::Int(n))) => i64::try_from(*n).ok(),
            Some((_, Value::SignedInt(n))) => Some(*n),
            _ => None,
        }
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        match self.fields.get(key) {
            Some((_, Value::Bool(b))) => Some(*b),
            _ => None,
        }
    }

    pub fn get_array(&self, key: &str) -> Option<&[String]> {
        match self.fields.get(key) {
            Some((_, Value::Array(items))) => Some(items.as_slice()),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Document {
    pub root: Table,
    pub tables: BTreeMap<String, Table>,
    pub arrays: BTreeMap<String, Vec<Table>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParseError {
    pub line: usize,
    pub kind: ParseErrorKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseErrorKind {
    InvalidHeader,
    DuplicateTable,
    TableArrayConflict,
    InvalidKeyValue,
    DuplicateKey,
    InvalidValue,
}

enum Section {
    Root,
    Table(String),
    ArrayItem(String, usize),
}

fn strip_comment(line: &str) -> &str {
    let mut in_string = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn valid_ident(part: &str) -> bool {
    !part.is_empty()
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_table_name(name: &str) -> bool {
    !name.is_empty() && name.split('.').all(valid_ident)
}

fn parse_quoted(input: &str, line: usize) -> Result<(String, &str), ParseError> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err(ParseError {
            line,
            kind: ParseErrorKind::InvalidValue,
        });
    }
    let mut out = String::new();
    let mut chars = input[1..].char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, &input[idx + 2..])),
            '\\' => match chars.next() {
                Some((_, '"')) => out.push('"'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 't')) => out.push('\t'),
                _ => {
                    return Err(ParseError {
                        line,
                        kind: ParseErrorKind::InvalidValue,
                    });
                }
            },
            c if c.is_control() => {
                return Err(ParseError {
                    line,
                    kind: ParseErrorKind::InvalidValue,
                });
            }
            c => out.push(c),
        }
    }
    Err(ParseError {
        line,
        kind: ParseErrorKind::InvalidValue,
    })
}

fn parse_value(raw: &str, line: usize) -> Result<Value, ParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ParseError {
            line,
            kind: ParseErrorKind::InvalidValue,
        });
    }
    if trimmed.starts_with('"') {
        let (s, rest) = parse_quoted(trimmed, line)?;
        if !rest.trim().is_empty() {
            return Err(ParseError {
                line,
                kind: ParseErrorKind::InvalidValue,
            });
        }
        return Ok(Value::Str(s));
    }
    if trimmed.starts_with('[') {
        if !trimmed.ends_with(']') {
            return Err(ParseError {
                line,
                kind: ParseErrorKind::InvalidValue,
            });
        }
        let mut inner = trimmed[1..trimmed.len() - 1].trim();
        let mut items = Vec::new();
        while !inner.is_empty() {
            let (s, rest) = parse_quoted(inner, line)?;
            items.push(s);
            let rest = rest.trim();
            if rest.is_empty() {
                break;
            }
            if let Some(after_comma) = rest.strip_prefix(',') {
                inner = after_comma.trim();
            } else {
                return Err(ParseError {
                    line,
                    kind: ParseErrorKind::InvalidValue,
                });
            }
        }
        return Ok(Value::Array(items));
    }
    if trimmed == "true" {
        return Ok(Value::Bool(true));
    }
    if trimmed == "false" {
        return Ok(Value::Bool(false));
    }
    if let Some(rest) = trimmed.strip_prefix('-')
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
        && !rest.starts_with('0')
    {
        let n = trimmed.parse::<i64>().map_err(|_| ParseError {
            line,
            kind: ParseErrorKind::InvalidValue,
        })?;
        return Ok(Value::SignedInt(n));
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) && (trimmed == "0" || !trimmed.starts_with('0'))
    {
        let n = trimmed.parse::<u64>().map_err(|_| ParseError {
            line,
            kind: ParseErrorKind::InvalidValue,
        })?;
        return Ok(Value::Int(n));
    }
    Err(ParseError {
        line,
        kind: ParseErrorKind::InvalidValue,
    })
}

fn is_same_or_descendant(candidate: &str, ancestor: &str) -> bool {
    candidate == ancestor
        || candidate
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn header_conflicts_with_scalar(doc: &Document, name: &str) -> bool {
    let first = name.split('.').next().unwrap_or("");
    if doc.root.fields.contains_key(first) {
        return true;
    }
    for (idx, byte) in name.bytes().enumerate() {
        if byte == b'.' {
            let parent = &name[..idx];
            let child = name[idx + 1..].split('.').next().unwrap_or("");
            if doc
                .tables
                .get(parent)
                .is_some_and(|table| table.fields.contains_key(child))
            {
                return true;
            }
        }
    }
    false
}

pub fn parse(input: &str) -> Result<Document, ParseError> {
    let mut doc = Document {
        root: Table::new(1),
        tables: BTreeMap::new(),
        arrays: BTreeMap::new(),
    };
    let mut current = Section::Root;

    for (index, raw_line) in input.lines().enumerate() {
        let line = index + 1;
        let trimmed = strip_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(inner) = trimmed
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
        {
            let name = inner.trim();
            if !valid_table_name(name) {
                return Err(ParseError {
                    line,
                    kind: ParseErrorKind::InvalidHeader,
                });
            }
            if header_conflicts_with_scalar(&doc, name) {
                return Err(ParseError {
                    line,
                    kind: ParseErrorKind::DuplicateKey,
                });
            }
            if doc.tables.keys().any(|t| is_same_or_descendant(t, name))
                || doc.arrays.keys().any(|a| {
                    a != name && (is_same_or_descendant(a, name) || is_same_or_descendant(name, a))
                })
            {
                return Err(ParseError {
                    line,
                    kind: ParseErrorKind::TableArrayConflict,
                });
            }
            let list = doc.arrays.entry(name.to_owned()).or_default();
            let pos = list.len();
            list.push(Table::new(line));
            current = Section::ArrayItem(name.to_owned(), pos);
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let name = inner.trim();
            if !valid_table_name(name) {
                return Err(ParseError {
                    line,
                    kind: ParseErrorKind::InvalidHeader,
                });
            }
            if header_conflicts_with_scalar(&doc, name) {
                return Err(ParseError {
                    line,
                    kind: ParseErrorKind::DuplicateKey,
                });
            }
            if doc.arrays.keys().any(|a| is_same_or_descendant(name, a)) {
                return Err(ParseError {
                    line,
                    kind: ParseErrorKind::TableArrayConflict,
                });
            }
            if doc.tables.contains_key(name) {
                return Err(ParseError {
                    line,
                    kind: ParseErrorKind::DuplicateTable,
                });
            }
            doc.tables.insert(name.to_owned(), Table::new(line));
            current = Section::Table(name.to_owned());
            continue;
        }
        let Some((key_raw, val_raw)) = trimmed.split_once('=') else {
            return Err(ParseError {
                line,
                kind: ParseErrorKind::InvalidKeyValue,
            });
        };
        let key = key_raw.trim();
        if !valid_ident(key) {
            return Err(ParseError {
                line,
                kind: ParseErrorKind::InvalidKeyValue,
            });
        }
        let value = parse_value(val_raw, line)?;
        if let Section::Table(table_name) = &current {
            let full = format!("{table_name}.{key}");
            if doc.tables.keys().any(|t| is_same_or_descendant(t, &full))
                || doc.arrays.keys().any(|a| is_same_or_descendant(a, &full))
            {
                return Err(ParseError {
                    line,
                    kind: ParseErrorKind::DuplicateKey,
                });
            }
        }
        let target = match &current {
            Section::Root => &mut doc.root,
            Section::Table(name) => doc.tables.get_mut(name).ok_or(ParseError {
                line,
                kind: ParseErrorKind::InvalidHeader,
            })?,
            Section::ArrayItem(name, pos) => doc
                .arrays
                .get_mut(name)
                .and_then(|v| v.get_mut(*pos))
                .ok_or(ParseError {
                    line,
                    kind: ParseErrorKind::InvalidHeader,
                })?,
        };
        if target
            .fields
            .insert(key.to_owned(), (line, value))
            .is_some()
        {
            return Err(ParseError {
                line,
                kind: ParseErrorKind::DuplicateKey,
            });
        }
    }

    Ok(doc)
}
