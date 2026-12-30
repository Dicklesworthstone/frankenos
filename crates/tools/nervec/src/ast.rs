//! Typed AST for the Nerve interface language (§23.2, Appendix D.10).

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub line: usize,
    pub col: usize,
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectClass {
    R0,
    R1,
    R2,
    R3,
}

impl EffectClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::R0 => "R0",
            Self::R1 => "R1",
            Self::R2 => "R2",
            Self::R3 => "R3",
        }
    }

    pub fn is_destructive(self) -> bool {
        matches!(self, Self::R3)
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "R0" => Some(Self::R0),
            "R1" => Some(Self::R1),
            "R2" => Some(Self::R2),
            "R3" => Some(Self::R3),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeExpr {
    Named(String),
    Option(Box<TypeExpr>),
    Page(Box<TypeExpr>),
    List(Box<TypeExpr>),
    Epistemic(Box<TypeExpr>),
    Untrusted(Box<TypeExpr>),
    /// Named values, all of one type.
    Map(Box<TypeExpr>),
}

impl TypeExpr {
    pub fn canonical_name(&self) -> String {
        match self {
            Self::Named(n) => n.clone(),
            Self::Option(inner) => format!("Option<{}>", inner.canonical_name()),
            Self::Page(inner) => format!("page<{}>", inner.canonical_name()),
            Self::List(inner) => format!("[{}]", inner.canonical_name()),
            Self::Epistemic(inner) => format!("Epistemic<{}>", inner.canonical_name()),
            Self::Untrusted(inner) => format!("Untrusted<{}>", inner.canonical_name()),
            Self::Map(inner) => format!("Map<{}>", inner.canonical_name()),
        }
    }

    pub fn is_optional(&self) -> bool {
        matches!(self, Self::Option(_))
    }

    /// Whether nobody but the caller and the plane may see it.
    pub fn is_secret(&self) -> bool {
        match self {
            Self::Named(name) => name == "SecretText",
            Self::Option(inner) => {
                matches!(inner.as_ref(), Self::Named(name) if name == "SecretText")
            }
            _ => false,
        }
    }

    pub fn wire_encoding(&self) -> &'static str {
        match self {
            Self::Named(n) => match n.as_str() {
                "u64" => "u64-decimal-string",
                "i64" => "i64-decimal-string",
                "u128" => "u128-decimal-string",
                "i128" => "i128-decimal-string",
                "u8" => "u8-integer",
                "u16" => "u16-integer",
                "u32" => "u32-integer",
                "i32" => "i32-integer",
                "bool" => "boolean",
                "Duration" => "duration-string",
                "Timestamp" => "rfc3339-timestamp",
                "Text" | "SecretText" | "RelPath" | "FieldSet" | "Hash" => "utf8-string",
                "Name" => "identifier-string",
                "Scalar" => "scalar",
                "WitnessPayload" => "object",
                s if s.ends_with("Handle") => "capability-handle",
                s if s.ends_with("Id") || s.ends_with("Alias") || s.ends_with("Ref") => {
                    "identifier-string"
                }
                _ => "record-or-enum",
            },
            // Optionality is tracked separately (`optional: true`); wire encoding reflects the inner type.
            Self::Option(inner) => inner.wire_encoding(),
            Self::Page(_) => "page",
            Self::List(_) => "array",
            Self::Epistemic(_) => "epistemic-tagged-record",
            Self::Untrusted(_) => "untrusted-string",
            Self::Map(_) => "object",
        }
    }

    pub fn collect_named(&self, out: &mut Vec<String>) {
        match self {
            Self::Named(n) => out.push(n.clone()),
            Self::Option(inner)
            | Self::Page(inner)
            | Self::List(inner)
            | Self::Epistemic(inner)
            | Self::Untrusted(inner)
            | Self::Map(inner) => inner.collect_named(out),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldDef {
    pub name: String,
    pub ty: TypeExpr,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordDef {
    pub name: String,
    pub doc: Vec<String>,
    pub fields: Vec<FieldDef>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorDef {
    pub name: String,
    pub class: String,
    pub fields: Vec<FieldDef>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnumDef {
    pub name: String,
    pub is_open: bool,
    pub unknown_fallback: Option<String>,
    pub variants: Vec<String>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamDef {
    pub name: String,
    pub ty: TypeExpr,
    pub default_value: Option<String>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiresClause {
    pub param: String,
    pub kind: String,
    pub right: String,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MethodDef {
    pub name: String,
    pub doc: Vec<String>,
    pub params: Vec<ParamDef>,
    pub ret: TypeExpr,
    pub effect: Option<EffectClass>,
    pub requires: Vec<RequiresClause>,
    pub idempotency_key: bool,
    pub dry_run: bool,
    pub errors: Vec<String>,
    pub tier: Option<String>,
    pub wire: Option<String>,
    pub span: Span,
}

impl MethodDef {
    /// The `method` of a request for it. A definition says so where the name is not
    /// simply `service.method`.
    pub fn wire_name(&self, service: &str) -> String {
        let plain = || format!("{}.{}", service.to_ascii_lowercase(), self.name);
        self.wire.clone().unwrap_or_else(plain)
    }

    /// The name of the schema of its replies, which every form of a call gives.
    pub fn schema_name(&self, service: &str, major: u32) -> String {
        format!("fos.{}.v{major}", self.wire_name(service))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceDef {
    pub name: String,
    pub methods: Vec<MethodDef>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceDef {
    pub name: String,
    pub major: u32,
    pub records: Vec<RecordDef>,
    pub errors: Vec<ErrorDef>,
    pub enums: Vec<EnumDef>,
    pub services: Vec<ServiceDef>,
    pub span: Span,
}
