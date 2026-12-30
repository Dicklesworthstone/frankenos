//! Lexer, recursive-descent parser, and semantic validator for `.nerve` sources (`fos-gad`).

use crate::ast::{
    EffectClass, EnumDef, ErrorDef, FieldDef, InterfaceDef, MethodDef, ParamDef, RecordDef,
    RequiresClause, ServiceDef, Span, TypeExpr,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub span: Span,
    pub method: Option<String>,
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.method {
            Some(m) => write!(
                f,
                "{} at {} (method `{}`): {}",
                self.code, self.span, m, self.message
            ),
            None => write!(f, "{} at {}: {}", self.code, self.span, self.message),
        }
    }
}

pub(crate) const BUILTIN_TYPES: &[&str] = &[
    "u8",
    "u16",
    "u32",
    "u64",
    "u128",
    "i32",
    "i64",
    "i128",
    "bool",
    "Text",
    // One line that only its caller and the plane may see. It goes into a method and comes out of none.
    "SecretText",
    "Duration",
    "Timestamp",
    "Hash",
    "RelPath",
    "FieldSet",
    "PrincipalRef",
    "ObjectAlias",
    "LeaseId",
    "DirHandle",
    "LeaseAdminHandle",
    // Visible ASCII without spaces, at most 256 bytes (FOS-INV-38).
    "Name",
    // A setting: a boolean, an integer or a text.
    "Scalar",
    // The payload of a Witness record, whose form its kind decides.
    "WitnessPayload",
];

const BUILTIN_ERRORS: &[&str] = &[
    "NotFound",
    "StaleFence",
    "BudgetExhausted",
    "IdempotencyConflict",
    "PermissionDenied",
    "InvalidArgument",
    "DeadlineExceeded",
];

pub const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOKENS: usize = 262_144;
const MAX_TYPE_DEPTH: usize = 64;

const FORBIDDEN_OPAQUE_TYPES: &[&str] = &["Opaque", "Any", "RawBytes", "UntypedChannel", "Blob"];

const UNSAFE_FALLBACK_NAMES: &[&str] = &[
    "Ready",
    "Ok",
    "Success",
    "Done",
    "Complete",
    "Completed",
    "Absent",
    "Retry",
    "Retryable",
    "Granted",
    "Allowed",
    "Durable",
];

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    Number(String),
    Str(String),
    DocComment(String),
    Sym(char),
    Arrow,
    Eof,
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokKind,
    span: Span,
}

fn lex(src: &str) -> Result<Vec<Token>, Diagnostic> {
    if src.len() > MAX_SOURCE_BYTES {
        return Err(Diagnostic {
            code: "InputTooLarge",
            span: Span { line: 1, col: 1 },
            method: None,
            message: format!(
                "source size {} bytes exceeds maximum {MAX_SOURCE_BYTES} bytes",
                src.len()
            ),
        });
    }
    if let Some(pos) = src.as_bytes().iter().position(|&b| b == 0) {
        return Err(Diagnostic {
            code: "NulByte",
            span: Span { line: 1, col: 1 },
            method: None,
            message: format!("embedded NUL byte at offset {pos} is forbidden"),
        });
    }
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        if tokens.len() >= MAX_TOKENS {
            return Err(Diagnostic {
                code: "InputTooLarge",
                span: Span { line, col },
                method: None,
                message: format!("token count exceeds maximum {MAX_TOKENS}"),
            });
        }
        let b = bytes[i];
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            col += 1;
            continue;
        }
        if b == b'\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start_span = Span { line, col };
            let is_doc = i + 2 < bytes.len() && bytes[i + 2] == b'/';
            i += if is_doc { 3 } else { 2 };
            col += if is_doc { 3 } else { 2 };
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
                col += 1;
            }
            if is_doc {
                let text = String::from_utf8_lossy(&bytes[start..i]).trim().to_string();
                tokens.push(Token {
                    kind: TokKind::DocComment(text),
                    span: start_span,
                });
            }
            continue;
        }
        let span = Span { line, col };
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
            tokens.push(Token {
                kind: TokKind::Arrow,
                span,
            });
            i += 2;
            col += 2;
            continue;
        }
        if b == b'"' {
            i += 1;
            col += 1;
            let mut val = String::new();
            let mut closed = false;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'"' {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == b'\n' {
                    break;
                }
                if c == b'\\' {
                    if i + 1 >= bytes.len() {
                        break;
                    }
                    i += 1;
                    col += 1;
                    let esc = match bytes[i] {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        _ => {
                            let bad = src[i..].chars().next().unwrap_or('\u{FFFD}');
                            return Err(Diagnostic {
                                code: "InvalidStringEscape",
                                span: Span { line, col },
                                method: None,
                                message: format!("unknown string escape \\{bad}"),
                            });
                        }
                    };
                    val.push(esc);
                    i += 1;
                    col += 1;
                } else if c < 0x20 {
                    return Err(Diagnostic {
                        code: "ControlCharInString",
                        span: Span { line, col },
                        method: None,
                        message: format!("unescaped control byte 0x{c:02x} inside string literal"),
                    });
                } else {
                    let Some(ch) = src[i..].chars().next() else {
                        break;
                    };
                    val.push(ch);
                    i += ch.len_utf8();
                    col += 1;
                }
            }
            if !closed {
                return Err(Diagnostic {
                    code: "UnterminatedString",
                    span,
                    method: None,
                    message: "unterminated string literal".to_string(),
                });
            }
            tokens.push(Token {
                kind: TokKind::Str(val),
                span,
            });
            continue;
        }
        if b.is_ascii_digit()
            || (b == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit())
        {
            let start = i;
            if b == b'-' {
                i += 1;
                col += 1;
            }
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
                col += 1;
            }
            let text = String::from_utf8_lossy(&bytes[start..i]).to_string();
            tokens.push(Token {
                kind: TokKind::Number(text),
                span,
            });
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
                col += 1;
            }
            let text = String::from_utf8_lossy(&bytes[start..i]).to_string();
            tokens.push(Token {
                kind: TokKind::Ident(text),
                span,
            });
            continue;
        }
        if matches!(
            b,
            b'@' | b'.'
                | b';'
                | b':'
                | b','
                | b'{'
                | b'}'
                | b'('
                | b')'
                | b'<'
                | b'>'
                | b'['
                | b']'
                | b'='
                | b'?'
        ) {
            tokens.push(Token {
                kind: TokKind::Sym(b as char),
                span,
            });
            i += 1;
            col += 1;
            continue;
        }
        let bad = src[i..].chars().next().unwrap_or('\u{FFFD}');
        return Err(Diagnostic {
            code: "UnexpectedChar",
            span,
            method: None,
            message: format!("unexpected character {bad:?}"),
        });
    }

    tokens.push(Token {
        kind: TokKind::Eof,
        span: Span { line, col },
    });
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn cur(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn take_docs(&mut self) -> Vec<String> {
        let mut docs = Vec::new();
        while let TokKind::DocComment(text) = &self.cur().kind {
            docs.push(text.clone());
            self.pos += 1;
        }
        docs
    }

    fn skip_docs(&mut self) {
        while matches!(self.cur().kind, TokKind::DocComment(_)) {
            self.pos += 1;
        }
    }

    fn expect_ident(&mut self, what: &str) -> Result<(String, Span), Diagnostic> {
        self.skip_docs();
        let tok = self.cur().clone();
        match tok.kind {
            TokKind::Ident(s) => {
                self.pos += 1;
                Ok((s, tok.span))
            }
            _ => Err(Diagnostic {
                code: "ExpectedIdent",
                span: tok.span,
                method: None,
                message: format!("expected {what}, got {:?}", tok.kind),
            }),
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<Span, Diagnostic> {
        let (ident, span) = self.expect_ident(kw)?;
        if ident == kw {
            Ok(span)
        } else {
            Err(Diagnostic {
                code: "ExpectedKeyword",
                span,
                method: None,
                message: format!("expected keyword `{kw}`, got `{ident}`"),
            })
        }
    }

    fn expect_sym(&mut self, sym: char) -> Result<Span, Diagnostic> {
        self.skip_docs();
        let tok = self.cur().clone();
        if tok.kind == TokKind::Sym(sym) {
            self.pos += 1;
            Ok(tok.span)
        } else {
            Err(Diagnostic {
                code: "ExpectedSymbol",
                span: tok.span,
                method: None,
                message: format!("expected `{sym}`, got {:?}", tok.kind),
            })
        }
    }

    fn eat_sym(&mut self, sym: char) -> bool {
        self.skip_docs();
        if self.cur().kind == TokKind::Sym(sym) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_type(&mut self) -> Result<TypeExpr, Diagnostic> {
        self.parse_type_depth(0)
    }

    fn parse_type_depth(&mut self, depth: usize) -> Result<TypeExpr, Diagnostic> {
        self.skip_docs();
        if depth > MAX_TYPE_DEPTH {
            return Err(Diagnostic {
                code: "TypeNestingLimit",
                span: self.cur().span,
                method: None,
                message: format!("type nesting depth exceeds {MAX_TYPE_DEPTH}"),
            });
        }
        if self.eat_sym('[') {
            let inner = self.parse_type_depth(depth + 1)?;
            self.expect_sym(']')?;
            return Ok(TypeExpr::List(Box::new(inner)));
        }
        let (name, span) = self.expect_ident("type name")?;
        let mut ty = if self.eat_sym('<') {
            let inner = self.parse_type_depth(depth + 1)?;
            self.expect_sym('>')?;
            match name.as_str() {
                "Option" => TypeExpr::Option(Box::new(inner)),
                "page" => TypeExpr::Page(Box::new(inner)),
                "Epistemic" => TypeExpr::Epistemic(Box::new(inner)),
                "Untrusted" => TypeExpr::Untrusted(Box::new(inner)),
                "Map" => TypeExpr::Map(Box::new(inner)),
                _ => {
                    return Err(Diagnostic {
                        code: "UnknownGenericType",
                        span,
                        method: None,
                        message: format!("unknown generic wrapper `{name}<...>`"),
                    });
                }
            }
        } else {
            TypeExpr::Named(name)
        };
        if self.eat_sym('?') {
            ty = TypeExpr::Option(Box::new(ty));
        }
        Ok(ty)
    }

    fn parse_fields(&mut self) -> Result<Vec<FieldDef>, Diagnostic> {
        self.expect_sym('{')?;
        let mut fields = Vec::new();
        loop {
            self.skip_docs();
            if self.eat_sym('}') {
                break;
            }
            let (name, span) = self.expect_ident("field name")?;
            self.expect_sym(':')?;
            let ty = self.parse_type()?;
            fields.push(FieldDef { name, ty, span });
            self.skip_docs();
            if !self.eat_sym(',') {
                self.skip_docs();
                self.expect_sym('}')?;
                break;
            }
        }
        Ok(fields)
    }

    fn parse_record(&mut self, doc: Vec<String>) -> Result<RecordDef, Diagnostic> {
        let span = self.expect_kw("record")?;
        let (name, _) = self.expect_ident("record name")?;
        let fields = self.parse_fields()?;
        Ok(RecordDef {
            name,
            doc,
            fields,
            span,
        })
    }

    fn parse_error_def(&mut self) -> Result<ErrorDef, Diagnostic> {
        let span = self.expect_kw("error")?;
        let (name, _) = self.expect_ident("error name")?;
        self.expect_sym(':')?;
        let (class, _) = self.expect_ident("error class")?;
        let fields = self.parse_fields()?;
        Ok(ErrorDef {
            name,
            class,
            fields,
            span,
        })
    }

    fn parse_enum_def(&mut self, is_open: bool) -> Result<EnumDef, Diagnostic> {
        let span = self.expect_kw("enum")?;
        let (name, _) = self.expect_ident("enum name")?;
        self.expect_sym('{')?;
        let mut variants = Vec::new();
        let mut unknown_fallback = None;
        loop {
            self.skip_docs();
            if self.eat_sym('}') {
                break;
            }
            let (ident, fspan) = self.expect_ident("enum variant or unknown_fallback")?;
            if ident == "unknown_fallback" {
                let (fb, _) = self.expect_ident("unknown_fallback variant")?;
                if unknown_fallback.is_some() {
                    return Err(Diagnostic {
                        code: "DuplicateUnknownFallback",
                        span: fspan,
                        method: None,
                        message: format!("duplicate unknown_fallback in enum `{name}`"),
                    });
                }
                unknown_fallback = Some(fb);
                self.eat_sym(';');
                self.eat_sym(',');
            } else {
                variants.push(ident);
                self.eat_sym(',');
            }
        }
        Ok(EnumDef {
            name,
            is_open,
            unknown_fallback,
            variants,
            span,
        })
    }

    fn parse_method(&mut self, doc: Vec<String>) -> Result<MethodDef, Diagnostic> {
        let span = self.expect_kw("method")?;
        let (name, _) = self.expect_ident("method name")?;
        self.expect_sym('(')?;
        let mut params = Vec::new();
        loop {
            self.skip_docs();
            if self.eat_sym(')') {
                break;
            }
            let (pname, pspan) = self.expect_ident("parameter name")?;
            self.expect_sym(':')?;
            let ty = self.parse_type()?;
            let default_value = if self.eat_sym('=') {
                self.skip_docs();
                let tok = self.cur().clone();
                match tok.kind {
                    TokKind::Number(n) | TokKind::Ident(n) | TokKind::Str(n) => {
                        self.pos += 1;
                        Some(n)
                    }
                    _ => {
                        return Err(Diagnostic {
                            code: "InvalidDefaultValue",
                            span: tok.span,
                            method: Some(name.clone()),
                            message: format!("invalid default value for `{pname}`"),
                        });
                    }
                }
            } else {
                None
            };
            params.push(ParamDef {
                name: pname,
                ty,
                default_value,
                span: pspan,
            });
            if !self.eat_sym(',') {
                self.expect_sym(')')?;
                break;
            }
        }
        self.skip_docs();
        if self.cur().kind != TokKind::Arrow {
            return Err(Diagnostic {
                code: "ExpectedReturnArrow",
                span: self.cur().span,
                method: Some(name.clone()),
                message: "expected `->` return type".to_string(),
            });
        }
        self.pos += 1;
        let ret = self.parse_type()?;
        self.expect_sym('{')?;

        let mut effect = None;
        let mut requires = Vec::new();
        let mut idempotency_key = false;
        let mut dry_run = false;
        let mut errors = Vec::new();
        let mut tier = None;
        let mut wire = None;

        loop {
            self.skip_docs();
            if self.eat_sym('}') {
                break;
            }
            let (clause, cspan) = self.expect_ident("method clause")?;
            match clause.as_str() {
                "effect" => {
                    if effect.is_some() {
                        return Err(Diagnostic {
                            code: "DuplicateEffectClass",
                            span: cspan,
                            method: Some(name.clone()),
                            message: format!("duplicate `effect` declaration on method `{name}`"),
                        });
                    }
                    let (eff_str, espan) = self.expect_ident("effect class")?;
                    let parsed_eff = EffectClass::parse(&eff_str).ok_or(Diagnostic {
                        code: "InvalidEffectClass",
                        span: espan,
                        method: Some(name.clone()),
                        message: format!(
                            "invalid effect class `{eff_str}` (expected R0, R1, R2, or R3)"
                        ),
                    })?;
                    effect = Some(parsed_eff);
                    self.expect_sym(';')?;
                }
                "requires" => {
                    let (param, _) = self.expect_ident("capability parameter")?;
                    self.expect_sym(':')?;
                    let (kind, _) = self.expect_ident("capability kind")?;
                    self.expect_sym('(')?;
                    let (right, _) = self.expect_ident("capability right")?;
                    self.expect_sym(')')?;
                    self.expect_sym(';')?;
                    requires.push(RequiresClause {
                        param,
                        kind,
                        right,
                        span: cspan,
                    });
                }
                "idempotency" => {
                    self.expect_kw("key")?;
                    self.expect_sym(';')?;
                    idempotency_key = true;
                }
                "dry_run" => {
                    self.expect_sym(';')?;
                    dry_run = true;
                }
                "errors" => {
                    loop {
                        let (ename, _) = self.expect_ident("error name")?;
                        errors.push(ename);
                        if !self.eat_sym(',') {
                            break;
                        }
                    }
                    self.expect_sym(';')?;
                }
                "tier" => {
                    if tier.is_some() {
                        return Err(Diagnostic {
                            code: "DuplicateTierClause",
                            span: cspan,
                            method: Some(name.clone()),
                            message: format!("duplicate `tier` declaration on method `{name}`"),
                        });
                    }
                    let (tname, _) = self.expect_ident("tier name")?;
                    self.expect_sym(';')?;
                    tier = Some(tname);
                }
                "wire" => {
                    let tok = self.cur().clone();
                    let TokKind::Str(wname) = tok.kind else {
                        return Err(Diagnostic {
                            code: "ExpectedWireName",
                            span: tok.span,
                            method: Some(name.clone()),
                            message: "expected a quoted name after `wire`".to_string(),
                        });
                    };
                    self.pos += 1;
                    if wire.is_some() {
                        return Err(Diagnostic {
                            code: "DuplicateWireClause",
                            span: cspan,
                            method: Some(name.clone()),
                            message: format!("duplicate `wire` declaration on method `{name}`"),
                        });
                    }
                    self.expect_sym(';')?;
                    wire = Some(wname);
                }
                other => {
                    return Err(Diagnostic {
                        code: "UnknownMethodClause",
                        span: cspan,
                        method: Some(name.clone()),
                        message: format!("unknown method clause `{other}`"),
                    });
                }
            }
        }

        Ok(MethodDef {
            name,
            doc,
            params,
            ret,
            effect,
            requires,
            idempotency_key,
            dry_run,
            errors,
            tier,
            wire,
            span,
        })
    }

    fn parse_service(&mut self) -> Result<ServiceDef, Diagnostic> {
        let span = self.expect_kw("service")?;
        let (name, _) = self.expect_ident("service name")?;
        self.expect_sym('{')?;
        let mut methods = Vec::new();
        loop {
            let doc = self.take_docs();
            if self.eat_sym('}') {
                break;
            }
            methods.push(self.parse_method(doc)?);
        }
        Ok(ServiceDef {
            name,
            methods,
            span,
        })
    }

    fn parse_interface(&mut self) -> Result<InterfaceDef, Diagnostic> {
        self.skip_docs();
        let span = self.expect_kw("interface")?;
        let mut parts = Vec::new();
        let (first, _) = self.expect_ident("interface name")?;
        parts.push(first);
        while self.eat_sym('.') {
            let (seg, _) = self.expect_ident("interface segment")?;
            parts.push(seg);
        }
        self.expect_sym('@')?;
        self.skip_docs();
        let maj_tok = self.cur().clone();
        let major = match maj_tok.kind {
            TokKind::Number(n) => {
                self.pos += 1;
                if !n.bytes().all(|b| b.is_ascii_digit()) || n.starts_with('0') {
                    return Err(Diagnostic {
                        code: "InvalidMajorVersion",
                        span: maj_tok.span,
                        method: None,
                        message: format!(
                            "invalid major version `{n}` (expected canonical positive integer)"
                        ),
                    });
                }
                n.parse::<u32>().map_err(|_| Diagnostic {
                    code: "InvalidMajorVersion",
                    span: maj_tok.span,
                    method: None,
                    message: format!("invalid major version `{n}`"),
                })?
            }
            _ => {
                return Err(Diagnostic {
                    code: "ExpectedMajorVersion",
                    span: maj_tok.span,
                    method: None,
                    message: "expected numeric major version after `@`".to_string(),
                });
            }
        };
        self.expect_sym(';')?;

        let mut records = Vec::new();
        let mut errors = Vec::new();
        let mut enums = Vec::new();
        let mut services = Vec::new();

        loop {
            let doc = self.take_docs();
            if self.cur().kind == TokKind::Eof {
                break;
            }
            match &self.cur().kind {
                TokKind::Ident(kw) if kw == "record" => records.push(self.parse_record(doc)?),
                TokKind::Ident(kw) if kw == "error" => errors.push(self.parse_error_def()?),
                TokKind::Ident(kw) if kw == "enum" => enums.push(self.parse_enum_def(false)?),
                TokKind::Ident(kw) if kw == "open" => {
                    self.pos += 1;
                    enums.push(self.parse_enum_def(true)?);
                }
                TokKind::Ident(kw) if kw == "service" => services.push(self.parse_service()?),
                other => {
                    return Err(Diagnostic {
                        code: "UnexpectedTopLevel",
                        span: self.cur().span,
                        method: None,
                        message: format!("unexpected top-level token {other:?}"),
                    });
                }
            }
        }

        Ok(InterfaceDef {
            name: parts.join("."),
            major,
            records,
            errors,
            enums,
            services,
            span,
        })
    }
}

/// Parse and semantically validate raw `.nerve` bytes (e.g., from a file or socket),
/// rejecting oversized inputs, non-UTF-8 sequences, and embedded NUL bytes fail-closed.
pub fn parse_and_validate_bytes(bytes: &[u8]) -> Result<InterfaceDef, Vec<Diagnostic>> {
    if bytes.len() > MAX_SOURCE_BYTES {
        return Err(vec![Diagnostic {
            code: "InputTooLarge",
            span: Span { line: 1, col: 1 },
            method: None,
            message: format!(
                "source size {} bytes exceeds maximum {MAX_SOURCE_BYTES} bytes",
                bytes.len()
            ),
        }]);
    }
    let src = std::str::from_utf8(bytes).map_err(|e| {
        vec![Diagnostic {
            code: "InvalidUtf8",
            span: Span { line: 1, col: 1 },
            method: None,
            message: format!("invalid UTF-8 at byte {}", e.valid_up_to()),
        }]
    })?;
    parse_and_validate(src)
}

/// Parse and semantically validate a `.nerve` interface source.
pub fn parse_and_validate(src: &str) -> Result<InterfaceDef, Vec<Diagnostic>> {
    let tokens = lex(src).map_err(|d| vec![d])?;
    let mut parser = Parser { tokens, pos: 0 };
    let iface = parser.parse_interface().map_err(|d| vec![d])?;
    let diagnostics = validate_interface(&iface);
    if diagnostics.is_empty() {
        Ok(iface)
    } else {
        Err(diagnostics)
    }
}

fn is_wire_name(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    let word = |w: &str| w.starts_with(|c: char| c.is_ascii_lowercase()) && w.bytes().all(plain);
    name.contains('.') && name.split('.').all(word)
}

pub fn validate_interface(iface: &InterfaceDef) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    let mut declared_types: BTreeSet<String> =
        BUILTIN_TYPES.iter().map(|s| (*s).to_string()).collect();
    let mut declared_errors: BTreeSet<String> =
        BUILTIN_ERRORS.iter().map(|s| (*s).to_string()).collect();

    for r in &iface.records {
        if !declared_types.insert(r.name.clone()) {
            diags.push(Diagnostic {
                code: "DuplicateType",
                span: r.span,
                method: None,
                message: format!("duplicate type `{}`", r.name),
            });
        }
    }
    for e in &iface.enums {
        if !declared_types.insert(e.name.clone()) {
            diags.push(Diagnostic {
                code: "DuplicateType",
                span: e.span,
                method: None,
                message: format!("duplicate enum `{}`", e.name),
            });
        }
        if e.variants.is_empty() {
            diags.push(Diagnostic {
                code: "EmptyEnum",
                span: e.span,
                method: None,
                message: format!("enum `{}` must declare at least one variant", e.name),
            });
        }
        let mut seen_variants = BTreeSet::new();
        for v in &e.variants {
            if !seen_variants.insert(v.as_str()) {
                diags.push(Diagnostic {
                    code: "DuplicateEnumVariant",
                    span: e.span,
                    method: None,
                    message: format!("duplicate variant `{v}` in enum `{}`", e.name),
                });
            }
        }
        if e.is_open {
            match &e.unknown_fallback {
                None => diags.push(Diagnostic {
                    code: "OpenEnumMissingFallback",
                    span: e.span,
                    method: None,
                    message: format!(
                        "open enum `{}` must declare a conservative `unknown_fallback` (§23.2)",
                        e.name
                    ),
                }),
                Some(fb) => {
                    if !e.variants.contains(fb) {
                        diags.push(Diagnostic {
                            code: "UnknownFallbackVariant",
                            span: e.span,
                            method: None,
                            message: format!(
                                "open enum `{}` unknown_fallback `{fb}` is not a declared variant",
                                e.name
                            ),
                        });
                    }
                    if UNSAFE_FALLBACK_NAMES.contains(&fb.as_str()) {
                        diags.push(Diagnostic {
                            code: "UnsafeUnknownFallback",
                            span: e.span,
                            method: None,
                            message: format!(
                                "open enum `{}` unknown_fallback `{fb}` implies success, absence, retry, or authority (§23.2)",
                                e.name
                            ),
                        });
                    }
                }
            }
        } else if e.unknown_fallback.is_some() {
            diags.push(Diagnostic {
                code: "ClosedEnumUnknownFallback",
                span: e.span,
                method: None,
                message: format!(
                    "closed enum `{}` cannot declare `unknown_fallback` without `open`",
                    e.name
                ),
            });
        }
    }
    for err in &iface.errors {
        if !declared_errors.insert(err.name.clone()) {
            diags.push(Diagnostic {
                code: "DuplicateError",
                span: err.span,
                method: None,
                message: format!("duplicate error `{}`", err.name),
            });
        }
        if crate::contract_kit::class_exit(&err.class).is_none() {
            let allowed: Vec<&str> = (2..=95_i64)
                .filter_map(crate::contract_kit::exit_class)
                .collect();
            diags.push(Diagnostic {
                code: "InvalidErrorClass",
                span: err.span,
                method: None,
                message: format!(
                    "error `{}` has unknown class `{}`; allowed classes: {}",
                    err.name,
                    err.class,
                    allowed.join(", ")
                ),
            });
        }
    }

    let check_type = |ty: &TypeExpr,
                      span: Span,
                      method: Option<&str>,
                      out: &mut Vec<Diagnostic>| {
        let mut names = Vec::new();
        ty.collect_named(&mut names);
        for n in names {
            if FORBIDDEN_OPAQUE_TYPES.contains(&n.as_str()) {
                out.push(Diagnostic {
                    code: "OpaqueChannelForbidden",
                    span,
                    method: method.map(ToOwned::to_owned),
                    message: format!("untyped/opaque type `{n}` is forbidden in Nerve contracts"),
                });
            } else if !declared_types.contains(&n) {
                out.push(Diagnostic {
                    code: "UnknownType",
                    span,
                    method: method.map(ToOwned::to_owned),
                    message: format!("unknown type `{n}`"),
                });
            }
        }
    };

    // A secret that a peer sends is a parameter and nothing else. A keyed method keeps a digest
    // of its request, on which anybody who reads the log could test their guesses.
    let holds_secret = |ty: &TypeExpr| {
        let mut names = Vec::new();
        ty.collect_named(&mut names);
        names.iter().any(|name| name == "SecretText")
    };
    let misplaced = |span: Span, method: Option<&str>, message: String| Diagnostic {
        code: "MisplacedSecret",
        span,
        method: method.map(ToOwned::to_owned),
        message,
    };
    let fields = iface.records.iter().flat_map(|r| &r.fields);
    for f in fields.chain(iface.errors.iter().flat_map(|e| &e.fields)) {
        if holds_secret(&f.ty) {
            let message = format!(
                "field `{}` cannot hold a secret, only a parameter can",
                f.name
            );
            diags.push(misplaced(f.span, None, message));
        }
    }
    for m in iface.services.iter().flat_map(|svc| &svc.methods) {
        let of = |message: String| misplaced(m.span, Some(&m.name), message);
        let secrets = m.params.iter().filter(|p| holds_secret(&p.ty)).count();
        let mut types = m.params.iter().map(|p| &p.ty);
        if holds_secret(&m.ret) || types.any(|ty| holds_secret(ty) != ty.is_secret()) {
            diags.push(of(format!(
                "`{}` can only take `SecretText` or `Option<SecretText>`",
                m.name
            )));
        }
        if secrets > 1 {
            diags.push(of(format!(
                "`{}` takes {secrets} secrets, and a command can read one",
                m.name
            )));
        }
        if secrets > 0 && m.idempotency_key {
            diags.push(of(format!(
                "`{}` has a key, so it cannot take a secret",
                m.name
            )));
        }
        if m.params
            .iter()
            .any(|p| holds_secret(&p.ty) && p.default_value.is_some())
        {
            diags.push(of(format!(
                "`{}` cannot give a secret parameter a default value",
                m.name
            )));
        }
    }

    for r in &iface.records {
        let mut seen = BTreeSet::new();
        for f in &r.fields {
            if !seen.insert(&f.name) {
                diags.push(Diagnostic {
                    code: "DuplicateField",
                    span: f.span,
                    method: None,
                    message: format!("duplicate field `{}` in record `{}`", f.name, r.name),
                });
            }
            check_type(&f.ty, f.span, None, &mut diags);
        }
    }

    for err in &iface.errors {
        let mut seen = BTreeSet::new();
        for f in &err.fields {
            if !seen.insert(&f.name) {
                diags.push(Diagnostic {
                    code: "DuplicateErrorField",
                    span: f.span,
                    method: None,
                    message: format!("duplicate field `{}` in error `{}`", f.name, err.name),
                });
            }
            check_type(&f.ty, f.span, None, &mut diags);
        }
    }

    let enum_map: BTreeMap<&str, &EnumDef> = iface
        .enums
        .iter()
        .map(|e| (e.name.as_str(), e))
        .collect();
    let record_map: BTreeMap<&str, &RecordDef> = iface
        .records
        .iter()
        .map(|r| (r.name.as_str(), r))
        .collect();
    let mut seen_services = BTreeSet::new();
    let mut seen_wire_names = BTreeSet::new();
    for svc in &iface.services {
        if !seen_services.insert(&svc.name) {
            diags.push(Diagnostic {
                code: "DuplicateService",
                span: svc.span,
                method: None,
                message: format!("duplicate service `{}`", svc.name),
            });
        }
        let mut seen_methods = BTreeSet::new();
        for m in &svc.methods {
            if !seen_methods.insert(&m.name) {
                diags.push(Diagnostic {
                    code: "DuplicateMethod",
                    span: m.span,
                    method: Some(m.name.clone()),
                    message: format!("duplicate method `{}` in service `{}`", m.name, svc.name),
                });
            }
            let wire = m.wire_name(&svc.name);
            if m.wire.is_some() && !is_wire_name(&wire) {
                diags.push(Diagnostic {
                    code: "InvalidWireName",
                    span: m.span,
                    method: Some(m.name.clone()),
                    message: format!(
                        "`{wire}` is no wire name: use words of a-z, 0-9 and `-`, joined by dots"
                    ),
                });
            }
            if !seen_wire_names.insert(wire.clone()) {
                diags.push(Diagnostic {
                    code: "DuplicateWireName",
                    span: m.span,
                    method: Some(m.name.clone()),
                    message: format!("two methods have the wire name `{wire}`"),
                });
            }
            // fos-gad core requirement: every method MUST declare an effect class!
            if m.effect.is_none() {
                diags.push(Diagnostic {
                    code: "MissingEffectClass",
                    span: m.span,
                    method: Some(m.name.clone()),
                    message: format!(
                        "method `{}` is missing a required `effect R0|R1|R2|R3;` declaration",
                        m.name
                    ),
                });
            }
            let mut param_names = BTreeSet::new();
            for p in &m.params {
                if !param_names.insert(p.name.clone()) {
                    diags.push(Diagnostic {
                        code: "DuplicateParam",
                        span: p.span,
                        method: Some(m.name.clone()),
                        message: format!("duplicate parameter `{}` in method `{}`", p.name, m.name),
                    });
                }
                check_type(&p.ty, p.span, Some(&m.name), &mut diags);
                if let Some(ref def_val) = p.default_value
                    && let Err(msg) = validate_default_value(&p.ty, def_val, &enum_map, &record_map)
                {
                    diags.push(Diagnostic {
                        code: "InvalidDefaultValue",
                        span: p.span,
                        method: Some(m.name.clone()),
                        message: format!("parameter `{}`: {msg}", p.name),
                    });
                }
            }
            check_type(&m.ret, m.span, Some(&m.name), &mut diags);

            for req in &m.requires {
                if !param_names.contains(&req.param) {
                    diags.push(Diagnostic {
                        code: "UnknownRequiresParam",
                        span: req.span,
                        method: Some(m.name.clone()),
                        message: format!(
                            "requires clause references unknown parameter `{}` in method `{}`",
                            req.param, m.name
                        ),
                    });
                }
            }
            if matches!(
                m.effect,
                Some(EffectClass::R1 | EffectClass::R2 | EffectClass::R3)
            ) {
                for p in &m.params {
                    if type_contains_capability_handle(&p.ty, &record_map)
                        && !m.requires.iter().any(|r| r.param == p.name)
                    {
                        diags.push(Diagnostic {
                            code: "MissingCapabilityRight",
                            span: p.span,
                            method: Some(m.name.clone()),
                            message: format!(
                                "mutating method `{}` takes capability handle `{}` without a `requires` right",
                                m.name, p.name
                            ),
                        });
                    }
                }
            }
            for e in &m.errors {
                if !declared_errors.contains(e) {
                    diags.push(Diagnostic {
                        code: "UnknownError",
                        span: m.span,
                        method: Some(m.name.clone()),
                        message: format!("method `{}` declares unknown error `{e}`", m.name),
                    });
                }
            }
        }
    }

    validate_rust_codegen_safety(iface, &record_map, &mut diags);

    diags
}

fn is_canonical_unsigned(s: &str) -> bool {
    s == "0" || (!s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
}

fn is_canonical_signed(s: &str) -> bool {
    if s == "-0" {
        return false;
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    is_canonical_unsigned(digits)
}

fn validate_default_value(
    ty: &TypeExpr,
    val: &str,
    enums: &BTreeMap<&str, &EnumDef>,
    records: &BTreeMap<&str, &RecordDef>,
) -> Result<(), String> {
    let base = match ty {
        TypeExpr::Option(inner) => inner.as_ref(),
        other => other,
    };
    let TypeExpr::Named(name) = base else {
        return Err(format!(
            "default values are not supported for `{}`",
            ty.canonical_name()
        ));
    };
    if name.ends_with("Handle") {
        return Err(format!(
            "capability handle `{name}` cannot declare a literal default value"
        ));
    }
    if records.contains_key(name.as_str()) {
        return Err(format!(
            "record `{name}` cannot declare a scalar literal default value"
        ));
    }
    if let Some(enum_def) = enums.get(name.as_str()) {
        if enum_def.variants.iter().any(|v| v == val) {
            return Ok(());
        }
        return Err(format!(
            "default `{val}` is not a declared variant of enum `{name}`"
        ));
    }
    let valid = match name.as_str() {
        "u8" => is_canonical_unsigned(val) && val.parse::<u8>().is_ok(),
        "u16" => is_canonical_unsigned(val) && val.parse::<u16>().is_ok(),
        "u32" => is_canonical_unsigned(val) && val.parse::<u32>().is_ok(),
        "u64" => is_canonical_unsigned(val) && val.parse::<u64>().is_ok(),
        "u128" => is_canonical_unsigned(val) && val.parse::<u128>().is_ok(),
        "i32" => is_canonical_signed(val) && val.parse::<i32>().is_ok(),
        "i64" => is_canonical_signed(val) && val.parse::<i64>().is_ok(),
        "i128" => is_canonical_signed(val) && val.parse::<i128>().is_ok(),
        "bool" => matches!(val, "true" | "false"),
        "Duration" => crate::codegen::is_valid_duration_str(val),
        _ => true,
    };
    if !valid {
        return Err(format!(
            "default `{val}` is invalid or out of range for {name}"
        ));
    }
    Ok(())
}

fn type_contains_capability_handle<'a>(
    ty: &'a TypeExpr,
    records: &BTreeMap<&'a str, &'a RecordDef>,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![ty];
    while let Some(cur) = stack.pop() {
        match cur {
            TypeExpr::Option(inner)
            | TypeExpr::Page(inner)
            | TypeExpr::List(inner)
            | TypeExpr::Epistemic(inner)
            | TypeExpr::Untrusted(inner)
            | TypeExpr::Map(inner) => stack.push(inner),
            TypeExpr::Named(n) => {
                if n.ends_with("Handle") {
                    return true;
                }
                if visited.insert(n.as_str())
                    && let Some(rec) = records.get(n.as_str())
                {
                    for field in &rec.fields {
                        stack.push(&field.ty);
                    }
                }
            }
        }
    }
    false
}

const RUST_RESERVED_KEYWORDS: &[&str] = &[
    "_", "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
    "extern", "false", "fn", "for", "gen", "if", "impl", "in", "let", "loop", "match", "mod",
    "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait",
    "true", "type", "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final",
    "macro", "override", "priv", "try", "typeof", "unsized", "virtual", "yield",
];

const RESERVED_GENERATED_NAMES: &[&str] = &[
    "str",
    "usize",
    "std",
    "Epistemic",
    "Untrusted",
    "ScalarInt",
    "IpcCallContext",
    "IpcTransportOutcome",
    "String",
    "Option",
    "Vec",
    "Result",
    "Box",
    "Clone",
    "Copy",
    "Debug",
    "Default",
    "PartialEq",
    "Eq",
    "Send",
    "Sync",
    "Sized",
    "Drop",
    "From",
    "Into",
    "TryFrom",
    "TryInto",
    "ToString",
    "BufRead",
    "BufReader",
    "Read",
    "Write",
    "UnixStream",
    "Path",
    "INTERFACE_NAME",
    "INTERFACE_MAJOR",
    "SOURCE_SHA256",
    "IPC_WIRE_SCHEMA_JSON",
    "WIRE_PROTOCOL",
    "generated_ipc_client",
    "is_single_json_object",
    "scan_root_object",
    "json_string_at",
    "NEXT_REQUEST_ID",
];

fn check_rust_keyword(
    role: &str,
    name: &str,
    span: Span,
    method: Option<&str>,
    diags: &mut Vec<Diagnostic>,
) {
    if RUST_RESERVED_KEYWORDS.contains(&name) {
        diags.push(Diagnostic {
            code: "ReservedRustKeyword",
            span,
            method: method.map(ToOwned::to_owned),
            message: format!(
                "{role} `{name}` is a reserved Rust keyword and cannot be compiled into Rust bindings"
            ),
        });
    }
}

fn leaf_type_name(mut ty: &TypeExpr) -> &str {
    loop {
        match ty {
            TypeExpr::Named(n) => return n.as_str(),
            TypeExpr::Option(inner)
            | TypeExpr::Page(inner)
            | TypeExpr::List(inner)
            | TypeExpr::Epistemic(inner)
            | TypeExpr::Untrusted(inner)
            | TypeExpr::Map(inner) => ty = inner,
        }
    }
}

fn pascal_case_stem(name: &str) -> String {
    let mut out = String::new();
    for part in name.split('_') {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    out
}

fn validate_rust_codegen_safety(
    iface: &InterfaceDef,
    record_map: &BTreeMap<&str, &RecordDef>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut user_type_spans: BTreeMap<&str, (&str, Span)> = BTreeMap::new();
    for r in &iface.records {
        check_rust_keyword("record", &r.name, r.span, None, diags);
        if RESERVED_GENERATED_NAMES.contains(&r.name.as_str()) {
            diags.push(Diagnostic {
                code: "GeneratedNameCollision",
                span: r.span,
                method: None,
                message: format!(
                    "record `{}` collides with a generated or prelude Rust name",
                    r.name
                ),
            });
        }
        user_type_spans
            .entry(r.name.as_str())
            .or_insert(("record", r.span));
        for f in &r.fields {
            check_rust_keyword("field", &f.name, f.span, None, diags);
        }
    }
    for e in &iface.enums {
        check_rust_keyword("enum", &e.name, e.span, None, diags);
        if RESERVED_GENERATED_NAMES.contains(&e.name.as_str()) {
            diags.push(Diagnostic {
                code: "GeneratedNameCollision",
                span: e.span,
                method: None,
                message: format!(
                    "enum `{}` collides with a generated or prelude Rust name",
                    e.name
                ),
            });
        }
        user_type_spans
            .entry(e.name.as_str())
            .or_insert(("enum", e.span));
        for v in &e.variants {
            check_rust_keyword("enum variant", v, e.span, None, diags);
            if v == "as_str" {
                diags.push(Diagnostic {
                    code: "GeneratedNameCollision",
                    span: e.span,
                    method: None,
                    message: format!(
                        "enum variant `{}::{v}` collides with generated method `{}::as_str`",
                        e.name, e.name
                    ),
                });
            }
        }
    }

    // Refuse the exact same record cycles that `method_table` refuses, iteratively so deep
    // acyclic record chains never overflow the stack.
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut reported_cycles: BTreeSet<&str> = BTreeSet::new();
    for root in &iface.records {
        if state.get(root.name.as_str()).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(&RecordDef, usize)> = vec![(root, 0)];
        state.insert(root.name.as_str(), 1);
        while let Some(&(rec, field_idx)) = stack.last() {
            if field_idx < rec.fields.len() {
                if let Some(top) = stack.last_mut() {
                    top.1 = field_idx + 1;
                }
                let target_name = leaf_type_name(&rec.fields[field_idx].ty);
                if let Some(&target_rec) = record_map.get(target_name) {
                    match state.get(target_rec.name.as_str()).copied().unwrap_or(0) {
                        1 => {
                            if reported_cycles.insert(target_rec.name.as_str()) {
                                diags.push(Diagnostic {
                                    code: "RecursiveRecord",
                                    span: target_rec.span,
                                    method: None,
                                    message: format!(
                                        "the record `{}` contains itself",
                                        target_rec.name
                                    ),
                                });
                            }
                        }
                        0 => {
                            state.insert(target_rec.name.as_str(), 1);
                            stack.push((target_rec, 0));
                        }
                        _ => {}
                    }
                }
            } else {
                state.insert(rec.name.as_str(), 2);
                stack.pop();
            }
        }
    }

    let multi_service = iface.services.len() > 1;
    let mut seen_stems: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_wire_args: BTreeMap<String, String> = BTreeMap::new();

    for svc in &iface.services {
        check_rust_keyword("service", &svc.name, svc.span, None, diags);
        let trait_name = format!("{}Service", svc.name);
        if let Some(&(role, _)) = user_type_spans.get(trait_name.as_str()) {
            diags.push(Diagnostic {
                code: "GeneratedNameCollision",
                span: svc.span,
                method: None,
                message: format!(
                    "service `{}` generates trait `{trait_name}` which collides with {role} `{trait_name}`",
                    svc.name
                ),
            });
        } else if RESERVED_GENERATED_NAMES.contains(&trait_name.as_str())
            || BUILTIN_TYPES.contains(&trait_name.as_str())
        {
            diags.push(Diagnostic {
                code: "GeneratedNameCollision",
                span: svc.span,
                method: None,
                message: format!(
                    "service `{}` generates trait `{trait_name}` which collides with a generated or builtin name",
                    svc.name
                ),
            });
        }
        for m in &svc.methods {
            check_rust_keyword("method", &m.name, m.span, Some(&m.name), diags);
            for p in &m.params {
                check_rust_keyword("parameter", &p.name, p.span, Some(&m.name), diags);
            }
            let stem_snake = if multi_service {
                m.wire_name(&svc.name).replace(['.', '-'], "_")
            } else {
                m.name.clone()
            };
            let label = format!("{}.{}", svc.name, m.name);
            if let Some(first) = seen_stems.insert(stem_snake.clone(), label.clone()) {
                diags.push(Diagnostic {
                    code: "GeneratedNameCollision",
                    span: m.span,
                    method: Some(m.name.clone()),
                    message: format!(
                        "method `{label}` generates IPC encoder stem `{stem_snake}` which collides with `{first}`"
                    ),
                });
            }
            let wire_args_name = format!("{}WireArgs", pascal_case_stem(&stem_snake));
            if let Some(first) = seen_wire_args.insert(wire_args_name.clone(), label.clone()) {
                diags.push(Diagnostic {
                    code: "GeneratedNameCollision",
                    span: m.span,
                    method: Some(m.name.clone()),
                    message: format!(
                        "method `{label}` generates `{wire_args_name}` which collides with `{first}`"
                    ),
                });
            }
            if let Some(&(role, _)) = user_type_spans.get(wire_args_name.as_str()) {
                diags.push(Diagnostic {
                    code: "GeneratedNameCollision",
                    span: m.span,
                    method: Some(m.name.clone()),
                    message: format!(
                        "method `{label}` generates `{wire_args_name}` which collides with {role} `{wire_args_name}`"
                    ),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_and_validate;

    #[test]
    fn refuses_underscore_reserved_primitives_and_as_str_enum_variant() {
        let underscore_cases = [
            "interface fos.u@1;\nrecord _ { x: u32 }\nservice S { method ok() -> bool { effect R0; } }\n",
            "interface fos.u@1;\nrecord R { _: u32 }\nservice S { method ok() -> bool { effect R0; } }\n",
            "interface fos.u@1;\nenum _ { A }\nservice S { method ok() -> bool { effect R0; } }\n",
            "interface fos.u@1;\nenum E { _ }\nservice S { method ok() -> bool { effect R0; } }\n",
            "interface fos.u@1;\nservice S { method _() -> bool { effect R0; } }\n",
            "interface fos.u@1;\nservice S { method ok(_: u32) -> bool { effect R0; } }\n",
        ];
        for src in underscore_cases {
            let diags = parse_and_validate(src).expect_err("bare `_` must be refused");
            assert!(
                diags.iter().any(|d| d.code == "ReservedRustKeyword"),
                "expected ReservedRustKeyword for {src}, got {diags:?}"
            );
        }

        for name in ["str", "usize", "std"] {
            for decl in [
                format!("interface fos.p@1;\nrecord {name} {{ x: u32 }}\nservice S {{ method ok() -> bool {{ effect R0; }} }}\n"),
                format!("interface fos.p@1;\nenum {name} {{ A }}\nservice S {{ method ok() -> bool {{ effect R0; }} }}\n"),
            ] {
                let diags = parse_and_validate(&decl)
                    .expect_err("reserved primitive/extern crate name must be refused");
                assert!(
                    diags.iter().any(|d| d.code == "GeneratedNameCollision" && d.message.contains(name)),
                    "expected GeneratedNameCollision for `{name}`, got {diags:?}"
                );
            }
        }

        let as_str_src =
            "interface fos.e@1;\nenum Mode { Fast, as_str }\nservice S { method ok() -> Mode { effect R0; } }\n";
        let diags = parse_and_validate(as_str_src).expect_err("enum variant `as_str` must be refused");
        assert!(
            diags
                .iter()
                .any(|d| d.code == "GeneratedNameCollision" && d.message.contains("as_str")),
            "expected GeneratedNameCollision for `as_str`, got {diags:?}"
        );

        let clean = "interface fos.ok@1;\nrecord Item { x: u32 }\nenum Mode { Fast, Safe }\nservice S { method ok(v: Item) -> Mode { effect R0; } }\n";
        assert!(parse_and_validate(clean).is_ok());
    }
}
