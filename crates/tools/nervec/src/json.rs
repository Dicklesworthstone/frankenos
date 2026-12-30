//! Strict, zero-dependency RFC 8259 JSON parser and canonical serializer.
//!
//! Enforces Appendix D lossless transport rules:
//! - Rejects duplicate object keys before decoding into maps.
//! - Rejects trailing tokens and invalid UTF-8/escape sequences.
//! - Provides strict canonical decimal string parsing for `u64` (no sign,
//!   no exponent, no redundant leading zeros, rejects `2^64`).

use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    /// Unsigned integer above `i64::MAX`, so every integer in `i64::MIN..=u64::MAX`
    /// has a single representation. Construct with `JsonValue::from(u64)`.
    Wide(u64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl From<u64> for JsonValue {
    fn from(n: u64) -> Self {
        i64::try_from(n).map_or(Self::Wide(n), Self::Int)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
    pub code: &'static str,
    pub message: String,
    pub offset: usize,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}: {}", self.code, self.offset, self.message)
    }
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(n) => u64::try_from(*n).ok(),
            Self::Wide(n) => Some(*n),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    /// Encode deterministically with sorted map keys (BTreeMap order).
    pub fn to_canonical_string(&self) -> String {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out
    }

    fn write_canonical(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(n) => out.push_str(&n.to_string()),
            Self::Wide(n) => out.push_str(&n.to_string()),
            Self::Str(s) => write_escaped_str(s, out),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_str(k, out);
                    out.push(':');
                    v.write_canonical(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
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
    out.push('"');
}

/// Parse a canonical Appendix D quoted decimal string for `u64`.
/// Rejects signs, whitespace, exponents, redundant leading zeros (`"01"`), and overflow (`2^64`).
pub fn parse_canonical_u64_str(s: &str) -> Result<u64, String> {
    if s.is_empty() {
        return Err("empty u64 decimal string".to_string());
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("non-canonical u64 string {s:?}: digits only"));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(format!(
            "non-canonical u64 string {s:?}: redundant leading zero"
        ));
    }
    s.parse::<u64>()
        .map_err(|_| format!("u64 string {s:?} overflows u64::MAX"))
}

/// Strict Appendix D `u64` decoder: requires a JSON string carrying canonical decimal digits.
pub fn decode_strict_u64(val: &JsonValue, field: &str) -> Result<u64, String> {
    match val {
        JsonValue::Str(s) => {
            parse_canonical_u64_str(s).map_err(|e| format!("field `{field}` wide-int error: {e}"))
        }
        JsonValue::Int(_) | JsonValue::Wide(_) => Err(format!(
            "field `{field}` must encode u64 as a quoted canonical decimal string (Appendix D), not a bare JSON number"
        )),
        _ => Err(format!(
            "field `{field}` expected quoted u64 decimal string"
        )),
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError {
            code: "TrailingTokens",
            message: "unexpected trailing input after JSON value".to_string(),
            offset: parser.pos,
        });
    }
    Ok(val)
}

const MAX_DEPTH: usize = 64;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_DEPTH {
            return Err(JsonError {
                code: "NestingLimit",
                message: "JSON nesting depth exceeded".to_string(),
                offset: self.pos,
            });
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(b) => Err(JsonError {
                code: "UnexpectedByte",
                message: format!("unexpected byte 0x{b:02x}"),
                offset: self.pos,
            }),
            None => Err(JsonError {
                code: "UnexpectedEof",
                message: "unexpected end of JSON input".to_string(),
                offset: self.pos,
            }),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(JsonError {
                code: "InvalidLiteral",
                message: format!("expected {:?}", String::from_utf8_lossy(lit)),
                offset: self.pos,
            })
        }
    }

    fn parse_int(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JsonError {
                        code: "LeadingZero",
                        message: "leading zero not permitted in JSON number".to_string(),
                        offset: start,
                    });
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(JsonError {
                    code: "InvalidNumber",
                    message: "expected digit in JSON number".to_string(),
                    offset: self.pos,
                });
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(JsonError {
                code: "NonIntegerNumber",
                message: "floating-point/exponent numbers are forbidden in lossless Nerve JSON"
                    .to_string(),
                offset: self.pos,
            });
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| JsonError {
            code: "InvalidUtf8",
            message: "invalid UTF-8 in number".to_string(),
            offset: start,
        })?;
        if slice == "-0" {
            return Err(JsonError {
                code: "NegativeZero",
                message: "negative zero is forbidden in lossless Nerve JSON".to_string(),
                offset: start,
            });
        }
        if let Ok(n) = slice.parse::<i64>() {
            Ok(JsonValue::Int(n))
        } else if let Ok(n) = slice.parse::<u64>() {
            Ok(JsonValue::from(n))
        } else {
            Err(JsonError {
                code: "IntegerOverflow",
                message: format!("integer {slice} overflows i64/u64"),
                offset: start,
            })
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(JsonError {
                code: "ExpectedString",
                message: "expected opening quote".to_string(),
                offset: self.pos,
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.peek().ok_or(JsonError {
                    code: "UnexpectedEof",
                    message: "unterminated escape sequence".to_string(),
                    offset: self.pos,
                })?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // RFC 8259 UTF-16 surrogate pair: must be followed by \uDC00..\uDFFF.
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err(JsonError {
                                    code: "InvalidUnicodeEscape",
                                    message: format!("unpaired high surrogate 0x{code:04x}"),
                                    offset: self.pos,
                                });
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(JsonError {
                                    code: "InvalidUnicodeEscape",
                                    message: format!(
                                        "invalid low surrogate 0x{low:04x} after 0x{code:04x}"
                                    ),
                                    offset: self.pos,
                                });
                            }
                            let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                            let ch = char::from_u32(combined).ok_or(JsonError {
                                code: "InvalidUnicodeEscape",
                                message: format!("invalid surrogate scalar 0x{combined:06x}"),
                                offset: self.pos,
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(JsonError {
                                code: "InvalidUnicodeEscape",
                                message: format!("unpaired low surrogate 0x{code:04x}"),
                                offset: self.pos,
                            });
                        } else {
                            let ch = char::from_u32(code).ok_or(JsonError {
                                code: "InvalidUnicodeEscape",
                                message: format!("invalid unicode scalar 0x{code:04x}"),
                                offset: self.pos,
                            })?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(JsonError {
                            code: "InvalidEscape",
                            message: format!("unknown escape \\{}", other as char),
                            offset: self.pos - 1,
                        });
                    }
                }
            } else if b < 0x20 {
                return Err(JsonError {
                    code: "ControlChar",
                    message: "unescaped control character in string".to_string(),
                    offset: self.pos,
                });
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let end = (self.pos + 4).min(self.bytes.len());
                let chunk = &self.bytes[self.pos..end];
                let valid = match std::str::from_utf8(chunk) {
                    Ok(s) => s,
                    Err(e) if e.valid_up_to() > 0 => std::str::from_utf8(&chunk[..e.valid_up_to()])
                        .map_err(|_| JsonError {
                            code: "InvalidUtf8",
                            message: "invalid UTF-8 sequence in string".to_string(),
                            offset: self.pos,
                        })?,
                    Err(_) => {
                        return Err(JsonError {
                            code: "InvalidUtf8",
                            message: "invalid UTF-8 sequence in string".to_string(),
                            offset: self.pos,
                        });
                    }
                };
                let ch = valid.chars().next().ok_or(JsonError {
                    code: "UnexpectedEof",
                    message: "unterminated string".to_string(),
                    offset: start,
                })?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(JsonError {
            code: "UnterminatedString",
            message: "unterminated JSON string".to_string(),
            offset: start,
        })
    }

    fn parse_hex4(&mut self) -> Result<u32, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(JsonError {
                code: "InvalidUnicodeEscape",
                message: "short \\u escape".to_string(),
                offset: self.pos,
            });
        }
        let hex =
            std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| JsonError {
                code: "InvalidUnicodeEscape",
                message: "non-UTF-8 \\u escape".to_string(),
                offset: self.pos,
            })?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(JsonError {
                code: "InvalidUnicodeEscape",
                message: format!("invalid hex in \\u{hex}"),
                offset: self.pos,
            });
        }
        let code = u32::from_str_radix(hex, 16).map_err(|_| JsonError {
            code: "InvalidUnicodeEscape",
            message: format!("invalid hex in \\u{hex}"),
            offset: self.pos,
        })?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_DEPTH {
            return Err(JsonError {
                code: "NestingLimit",
                message: "JSON nesting depth exceeded".to_string(),
                offset: self.pos,
            });
        }
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(JsonError {
                        code: "ExpectedCommaOrBracket",
                        message: "expected ',' or ']' in JSON array".to_string(),
                        offset: self.pos,
                    });
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_DEPTH {
            return Err(JsonError {
                code: "NestingLimit",
                message: "JSON nesting depth exceeded".to_string(),
                offset: self.pos,
            });
        }
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key_offset = self.pos;
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err(JsonError {
                    code: "DuplicateKey",
                    message: format!("duplicate JSON object key {key:?} rejected (Appendix D)"),
                    offset: key_offset,
                });
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonError {
                    code: "ExpectedColon",
                    message: "expected ':' after object key".to_string(),
                    offset: self.pos,
                });
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(JsonError {
                        code: "ExpectedCommaOrBrace",
                        message: "expected ',' or '}' in JSON object".to_string(),
                        offset: self.pos,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{JsonValue, decode_strict_u64, parse_json};

    #[test]
    fn wide_unsigned_integers_roundtrip_and_overflow_is_refused() {
        let just_over_i64 = i64::MAX as u64 + 1;
        for (raw, expected) in [
            ("-9223372036854775808", JsonValue::Int(i64::MIN)),
            ("0", JsonValue::Int(0)),
            ("9223372036854775807", JsonValue::Int(i64::MAX)),
            ("9223372036854775808", JsonValue::Wide(just_over_i64)),
            ("18446744073709551615", JsonValue::Wide(u64::MAX)),
        ] {
            let parsed = parse_json(raw).unwrap_or_else(|e| panic!("failed to parse {raw}: {e}"));
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_canonical_string(), raw);
        }
        assert_eq!(JsonValue::from(0_u64), JsonValue::Int(0));
        assert_eq!(JsonValue::from(i64::MAX as u64), JsonValue::Int(i64::MAX));
        assert_eq!(
            JsonValue::from(just_over_i64),
            JsonValue::Wide(just_over_i64)
        );
        assert_eq!(JsonValue::from(u64::MAX), JsonValue::Wide(u64::MAX));
        assert_eq!(JsonValue::Wide(u64::MAX).as_u64(), Some(u64::MAX));
        assert_eq!(JsonValue::Wide(u64::MAX).as_i64(), None);
        assert_eq!(JsonValue::Int(-1).as_u64(), None);
        assert_eq!(JsonValue::Int(7).as_u64(), Some(7));

        let payload = parse_json(r#"{"records":[{"payload":{"amount":9223372036854775808,"max":18446744073709551615}}]}"#)
            .expect("valid plane reply with wide u64 payload");
        assert_eq!(
            payload.to_canonical_string(),
            r#"{"records":[{"payload":{"amount":9223372036854775808,"max":18446744073709551615}}]}"#
        );

        assert!(
            decode_strict_u64(&JsonValue::Wide(just_over_i64), "amount")
                .unwrap_err()
                .contains("bare JSON number")
        );

        for bad in ["18446744073709551616", "-9223372036854775809"] {
            let err = parse_json(bad).expect_err("out-of-range integer must fail");
            assert_eq!(err.code, "IntegerOverflow", "{bad}: {err}");
        }
    }
}
