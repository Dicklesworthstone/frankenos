//! Minimal strict RFC 8259 JSON parser for bounded proof records (`std`-only).
//! Rejects duplicate object keys, unescaped control bytes, oversized inputs, and trailing data.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

/// Maximum record payload accepted by `registry-check` (matches `fos-mir-gate`'s 64 KiB bound).
pub const MAX_JSON_BYTES: usize = 64 * 1024;
const MAX_JSON_DEPTH: usize = 32;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub fn as_obj(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Value]> {
        match self {
            Self::Array(arr) => Some(arr),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(n) if *n >= 0 => Some(*n as u64),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }
}

pub fn parse_object(input: &str) -> Result<BTreeMap<String, Value>, &'static str> {
    if input.len() > MAX_JSON_BYTES {
        return Err("oversized json");
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing bytes");
    }
    match val {
        Value::Object(map) => Ok(map),
        _ => Err("top-level json value must be an object"),
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth > MAX_JSON_DEPTH {
            return Err("json nesting limit exceeded");
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object_value(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(Value::Str),
            Some(b't') => self.expect_literal(b"true", Value::Bool(true)),
            Some(b'f') => self.expect_literal(b"false", Value::Bool(false)),
            Some(b'n') => self.expect_literal(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err("unexpected json token"),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: Value) -> Result<Value, &'static str> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid json literal")
        }
    }

    fn parse_object_value(&mut self, depth: usize) -> Result<Value, &'static str> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected json object key");
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after object key");
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key, val).is_some() {
                return Err("duplicate json object key");
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err("expected ',' or '}' in object"),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, &'static str> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(arr));
        }
        loop {
            arr.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(arr));
                }
                _ => return Err("expected ',' or ']' in array"),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                0x00..=0x1F => return Err("unescaped control byte in string"),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err("unterminated escape");
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self.read_hex4()?;
                            if (0xD800..=0xDBFF).contains(&hex) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("unpaired high surrogate");
                                }
                                self.pos += 2;
                                let low = self.read_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate");
                                }
                                let cp = 0x10000
                                    + (((u32::from(hex) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(cp).ok_or("invalid surrogate scalar")?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&hex) {
                                return Err("unpaired low surrogate");
                            } else {
                                let ch = char::from_u32(u32::from(hex))
                                    .ok_or("invalid unicode escape")?;
                                out.push(ch);
                            }
                        }
                        _ => return Err("invalid json escape"),
                    }
                }
                c if c < 0x80 => out.push(char::from(c)),
                lead => {
                    let start = self.pos - 1;
                    let width = if lead & 0xE0 == 0xC0 {
                        2
                    } else if lead & 0xF0 == 0xE0 {
                        3
                    } else if lead & 0xF8 == 0xF0 {
                        4
                    } else {
                        return Err("invalid utf-8 in string");
                    };
                    let end = start.checked_add(width).ok_or("invalid utf-8 in string")?;
                    let slice = self
                        .bytes
                        .get(start..end)
                        .ok_or("invalid utf-8 in string")?;
                    let s = std::str::from_utf8(slice).map_err(|_| "invalid utf-8 in string")?;
                    let ch = s.chars().next().ok_or("empty utf-8 char")?;
                    out.push(ch);
                    self.pos = end;
                }
            }
        }
        Err("unterminated json string")
    }

    fn read_hex4(&mut self) -> Result<u16, &'static str> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err("truncated unicode escape");
        };
        if !slice.iter().all(u8::is_ascii_hexdigit) {
            return Err("invalid hex digits");
        }
        let s = std::str::from_utf8(slice).map_err(|_| "invalid hex escape")?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| "invalid hex digits")
    }

    fn parse_number(&mut self) -> Result<Value, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    return Err("leading zero in json number");
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err("missing digits in json number"),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err("missing fractional digits");
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err("missing exponent digits");
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number utf-8")?;
        if is_float {
            let v = raw.parse::<f64>().map_err(|_| "invalid float")?;
            if !v.is_finite() {
                return Err("non-finite float");
            }
            Ok(Value::Float(v))
        } else {
            raw.parse::<i64>()
                .map(Value::Int)
                .map_err(|_| "invalid integer")
        }
    }
}
