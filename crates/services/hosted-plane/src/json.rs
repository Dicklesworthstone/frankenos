//! Minimal, deterministic, zero-dependency canonical JSON parser and serializer
//! for `hosted-plane` (`HST.02` G1). `#![forbid(unsafe_code)]`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    /// Only a number that is too large for `Int`, so that a number has one form.
    /// `JsonValue::from` makes it.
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

impl JsonValue {
    pub fn str_val(s: impl Into<String>) -> Self {
        Self::Str(s.into())
    }

    pub fn obj(pairs: Vec<(&str, JsonValue)>) -> Self {
        let mut map = BTreeMap::new();
        for (k, v) in pairs {
            map.insert(k.to_string(), v);
        }
        Self::Object(map)
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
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

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Every text in this value, also the names of its fields and its numbers.
    pub fn texts(&self) -> Vec<Cow<'_, str>> {
        match self {
            Self::Str(s) => vec![s.into()],
            Self::Int(n) => vec![n.to_string().into()],
            Self::Wide(n) => vec![n.to_string().into()],
            Self::Array(items) => items.iter().flat_map(Self::texts).collect(),
            Self::Object(map) => {
                let mut out = Vec::new();
                for (key, value) in map {
                    out.push(key.into());
                    out.extend(value.texts());
                }
                out
            }
            Self::Null | Self::Bool(_) => Vec::new(),
        }
    }

    pub fn to_canonical_string(&self) -> String {
        let mut out = String::new();
        self.write_canonical(&mut out);
        #[cfg(test)]
        crate::witness::settle_tests::record_encoded_bytes(out.len() as u64);
        out
    }

    fn write_canonical(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(n) => {
                #[expect(clippy::let_underscore_must_use, reason = "a String takes every text")]
                let _ = write!(out, "{n}");
            }
            Self::Wide(n) => {
                #[expect(clippy::let_underscore_must_use, reason = "a String takes every text")]
                let _ = write!(out, "{n}");
            }
            Self::Str(s) => write_escaped_str(s, out),
            Self::Array(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (idx, (k, v)) in map.iter().enumerate() {
                    if idx > 0 {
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
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                #[expect(clippy::let_underscore_must_use, reason = "a String takes every text")]
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_DEPTH {
            return Err("json nesting depth exceeded".into());
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of json".to_string())?;
        match b {
            b'n' => self.expect_lit(b"null").map(|()| JsonValue::Null),
            b't' => self.expect_lit(b"true").map(|()| JsonValue::Bool(true)),
            b'f' => self.expect_lit(b"false").map(|()| JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::Str),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_int(),
            other => Err(format!(
                "unexpected json byte 0x{other:02x} at {}",
                self.pos
            )),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        let end = self.pos.saturating_add(lit.len());
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(())
        } else {
            Err(format!("invalid json literal at {}", self.pos))
        }
    }

    fn parse_int(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("leading zero not permitted at {start}"));
                }
            }
            Some(b'1'..=b'9') => {
                while let Some(b'0'..=b'9') = self.peek() {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid integer at {start}")),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(format!("floating-point numbers forbidden at {start}"));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid utf8 in integer".to_string())?;
        if s == "-0" {
            return Err(format!("negative zero forbidden at {start}"));
        }
        let small = s.parse().map(JsonValue::Int);
        small
            .or_else(|_| s.parse::<u64>().map(JsonValue::from))
            .map_err(|e| format!("integer overflow at {start}: {e}"))
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self
                .next()
                .ok_or_else(|| "truncated \\u escape".to_string())?;
            let nib = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(format!("invalid hex digit in \\u escape at {}", self.pos)),
            };
            val = (val << 4) | nib;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next() != Some(b'"') {
            return Err("expected '\"'".into());
        }
        let mut out = String::new();
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next().ok_or_else(|| "truncated escape".to_string())?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = u32::from(self.parse_hex4()?);
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(format!("unpaired high surrogate 0x{code:04x}"));
                                }
                                self.pos += 2;
                                let low = u32::from(self.parse_hex4()?);
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(format!(
                                        "invalid low surrogate 0x{low:04x} after 0x{code:04x}"
                                    ));
                                }
                                let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                                let ch = char::from_u32(combined).ok_or_else(|| {
                                    format!("invalid unicode scalar 0x{combined:06x}")
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(format!("unpaired low surrogate 0x{code:04x}"));
                            } else {
                                let ch = char::from_u32(code).ok_or_else(|| {
                                    format!("invalid unicode scalar 0x{code:04x}")
                                })?;
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("invalid escape 0x{other:02x}")),
                    }
                }
                c if c < 0x20 => return Err(format!("unescaped control byte 0x{c:02x}")),
                _ => {
                    let start = self.pos - 1;
                    while let Some(nb) = self.peek() {
                        if nb == b'"' || nb == b'\\' || nb < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let seg = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid utf8 in json string".to_string())?;
                    out.push_str(seg);
                }
            }
        }
        Err("unterminated json string".into())
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_DEPTH {
            return Err("json nesting depth exceeded".into());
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
            match self.next() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_DEPTH {
            return Err("json nesting depth exceeded".into());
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
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(format!("expected ':' after key at {}", self.pos));
            }
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate json key `{key}`"));
            }
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(map)),
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser::new(input);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing json bytes at {}", parser.pos));
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::{JsonValue, parse_json};

    #[test]
    fn decodes_utf16_surrogate_pairs_and_rejects_unpaired_and_leading_zeros() {
        assert_eq!(
            parse_json(r#""emoji \uD83D\uDE00""#).unwrap(),
            JsonValue::Str("emoji 😀".into())
        );
        assert!(parse_json(r#""\uD83D""#).is_err());
        assert!(parse_json(r#""\uD83D\u0041""#).is_err());
        assert!(parse_json(r#""\uDE00""#).is_err());
        assert!(parse_json("01").is_err());
        assert!(parse_json("-01").is_err());
        assert!(parse_json("-0").is_err());
        assert_eq!(parse_json("0").unwrap(), JsonValue::Int(0));
        assert_eq!(parse_json("-42").unwrap(), JsonValue::Int(-42));
        for n in [0, i64::MAX as u64, i64::MAX as u64 + 1, u64::MAX] {
            let read = parse_json(&n.to_string()).unwrap();
            assert_eq!(read, JsonValue::from(n));
            assert_eq!(read.as_u64(), Some(n));
            assert_eq!(read.to_canonical_string(), n.to_string());
        }
        assert_eq!(parse_json("-1").unwrap().as_u64(), None);
        for too_far in ["18446744073709551616", "-9223372036854775809"] {
            assert!(parse_json(too_far).is_err(), "{too_far}");
        }
    }

    #[test]
    fn edge_cases_refuse_invalid_inputs_and_enforce_exact_max_depth() {
        // Doubled keys (raw, \u-escaped, and nested).
        for dup in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"outer":{"k":1,"\u006b":2}}"#,
        ] {
            assert!(parse_json(dup).is_err(), "duplicate key accepted: {dup}");
        }

        // Numbers outside i64/u64, -0, leading zeros, floats, scientific notation.
        assert_eq!(
            parse_json("-9223372036854775808").unwrap(),
            JsonValue::Int(i64::MIN)
        );
        assert_eq!(
            parse_json("9223372036854775807").unwrap(),
            JsonValue::Int(i64::MAX)
        );
        assert_eq!(
            parse_json("9223372036854775808").unwrap(),
            JsonValue::Wide(i64::MAX as u64 + 1)
        );
        assert_eq!(
            parse_json("18446744073709551615").unwrap(),
            JsonValue::Wide(u64::MAX)
        );
        for bad_num in [
            "-0",
            "01",
            "-01",
            "+1",
            "1.0",
            "0.0",
            "-1.5",
            "1e3",
            "1E3",
            "1e+3",
            "1e-1",
            "18446744073709551616",
            "99999999999999999999999999999",
            "-9223372036854775809",
        ] {
            assert!(
                parse_json(bad_num).is_err(),
                "bad number accepted: {bad_num}"
            );
        }

        // Lone surrogates and malformed surrogate pairs.
        for bad_surr in [
            r#""\ud800""#,
            r#""\uD800""#,
            r#""\uDBFF""#,
            r#""\uDC00""#,
            r#""\udfff""#,
            r#""\ud800\u0041""#,
            r#""\ud800\ud800""#,
            r#""\ud800\""#,
        ] {
            assert!(
                parse_json(bad_surr).is_err(),
                "bad surrogate accepted: {bad_surr}"
            );
        }

        // Every unescaped control character 0x00..=0x1f inside a string.
        for byte in 0x00u8..=0x1f {
            let s = format!("\"{}\"", char::from(byte));
            assert!(
                parse_json(&s).is_err(),
                "unescaped control byte 0x{byte:02x} accepted"
            );
        }

        // Trailing text after a complete JSON value.
        for trailing in [
            "{} x",
            "1 2",
            "true false",
            "[1],",
            r#""a""b""#,
            "0\u{FEFF}",
            "null\x0b",
        ] {
            assert!(
                parse_json(trailing).is_err(),
                "trailing bytes accepted: {trailing:?}"
            );
        }

        // Exact nesting depth limit: MAX_DEPTH (64) allowed, MAX_DEPTH + 1 (65) refused
        // for both populated AND empty arrays/objects.
        let nested_arr = |depth: usize, inner: &str| {
            format!("{}{}{}", "[".repeat(depth), inner, "]".repeat(depth))
        };
        let nested_obj = |depth: usize, inner: &str| {
            if depth == 0 {
                return inner.to_string();
            }
            let prefix = r#"{"a":"#.repeat(depth - 1);
            let suffix = "}".repeat(depth - 1);
            if inner.is_empty() {
                format!("{prefix}{{}}{suffix}")
            } else {
                format!("{prefix}{{\"a\":{inner}}}{suffix}")
            }
        };
        assert!(parse_json(&nested_arr(super::MAX_DEPTH, "")).is_ok());
        assert!(parse_json(&nested_arr(super::MAX_DEPTH, "0")).is_ok());
        assert!(parse_json(&nested_obj(super::MAX_DEPTH, "")).is_ok());
        assert!(parse_json(&nested_obj(super::MAX_DEPTH, "0")).is_ok());
        assert!(
            parse_json(&nested_arr(super::MAX_DEPTH + 1, "0")).is_err(),
            "depth 65 non-empty array must be refused"
        );
        assert!(
            parse_json(&nested_arr(super::MAX_DEPTH + 1, "")).is_err(),
            "depth 65 empty array must be refused"
        );
        assert!(
            parse_json(&nested_obj(super::MAX_DEPTH + 1, "")).is_err(),
            "depth 65 empty object must be refused"
        );
        assert!(
            parse_json(&nested_obj(super::MAX_DEPTH + 1, "0")).is_err(),
            "depth 65 non-empty object must be refused"
        );
        assert!(parse_json(&nested_arr(512, "")).is_err());
    }

    #[test]
    fn canonical_serialization_is_a_fixed_point_under_seeded_generation() {
        const SEED: u64 = 0x5f37_59df_c0de_1337;
        eprintln!("json fixed-point seed = 0x{SEED:016x}");

        struct Rng(u64);
        impl Rng {
            fn next_u64(&mut self) -> u64 {
                self.0 ^= self.0 >> 12;
                self.0 ^= self.0 << 25;
                self.0 ^= self.0 >> 27;
                self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
            }
            fn gen_str(&mut self) -> String {
                let len = (self.next_u64() % 16) as usize;
                let mut s = String::with_capacity(len);
                for _ in 0..len {
                    let pick = self.next_u64() % 10;
                    let ch = match pick {
                        0 => char::from((self.next_u64() % 0x20) as u8),
                        1 => '"',
                        2 => '\\',
                        3 => '/',
                        4 => 'é',
                        5 => '日',
                        6 => '😀',
                        _ => char::from(b'a' + (self.next_u64() % 26) as u8),
                    };
                    s.push(ch);
                }
                s
            }
            fn gen_val(&mut self, depth: usize) -> JsonValue {
                let kind = if depth >= 4 {
                    self.next_u64() % 5
                } else {
                    self.next_u64() % 8
                };
                match kind {
                    0 => JsonValue::Null,
                    1 => JsonValue::Bool((self.next_u64() & 1) == 1),
                    2 => {
                        let special = [i64::MIN, -1, 0, 1, i64::MAX];
                        let r = self.next_u64();
                        if r.is_multiple_of(3) {
                            JsonValue::Int(special[(r as usize / 3) % special.len()])
                        } else {
                            JsonValue::Int(r as i64)
                        }
                    }
                    3 => {
                        let base = i64::MAX as u64 + 1;
                        let r = self.next_u64();
                        let n = if r.is_multiple_of(4) {
                            u64::MAX
                        } else if r % 4 == 1 {
                            base
                        } else {
                            base | (r >> 1)
                        };
                        JsonValue::from(n)
                    }
                    4 => JsonValue::Str(self.gen_str()),
                    5 => {
                        let n = (self.next_u64() % 5) as usize;
                        JsonValue::Array((0..n).map(|_| self.gen_val(depth + 1)).collect())
                    }
                    _ => {
                        let n = (self.next_u64() % 5) as usize;
                        let mut map = std::collections::BTreeMap::new();
                        for _ in 0..n {
                            let k = self.gen_str();
                            let v = self.gen_val(depth + 1);
                            map.insert(k, v);
                        }
                        JsonValue::Object(map)
                    }
                }
            }
        }

        let mut rng = Rng(SEED);
        for case in 0..256 {
            let val = rng.gen_val(0);
            let canon = val.to_canonical_string();
            let reparsed = parse_json(&canon)
                .unwrap_or_else(|e| panic!("seed=0x{SEED:016x} case={case} failed reparse: {e}"));
            assert_eq!(reparsed, val, "seed=0x{SEED:016x} case={case}");
            assert_eq!(
                reparsed.to_canonical_string(),
                canon,
                "seed=0x{SEED:016x} case={case}"
            );
        }

        // Non-canonical valid JSON inputs must also reach a fixed point in one step.
        for raw in [
            " { \"b\" : 2 , \"a\" : [ true , null , \"\\/\\u0041\\uD83D\\uDE00\\u000A\" ] } ",
            "\t\n{\"z\":18446744073709551615,\"a\":-9223372036854775808}\r\n",
            r#"{"\u0000":"\u0008\u000c\u0009\u000d\u001f"}"#,
        ] {
            let c1 = parse_json(raw).unwrap().to_canonical_string();
            let c2 = parse_json(&c1).unwrap().to_canonical_string();
            assert_eq!(c1, c2, "not a fixed point for {raw}");
        }
    }
}
