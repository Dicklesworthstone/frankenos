//! Deterministic 8-artifact generator (`fos-ixi`, §23.2, Appendix D.10) and
//! generated-binding wire verifier across IPC, MCP, and CLI surfaces.

use crate::ast::{EffectClass, InterfaceDef, MethodDef, ParamDef, RecordDef, TypeExpr};
use crate::contract_kit::{EpistemicValue, is_foreign_text_wrapper};
use crate::json::{JsonValue, parse_canonical_u64_str, parse_json};
use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct GeneratedBundle {
    pub files: BTreeMap<String, String>,
    pub manifest_sha256: String,
    pub source_sha256: String,
}

/// Exact eight required outputs of `nervec generate` (§23.2, `fos-5pe`).
pub const REQUIRED_EIGHT_ARTIFACTS: [&str; 8] = [
    "ipc_binding.rs",
    "mcp_tools.json",
    "cli_surface.json",
    "contract_tests.json",
    "fuzz_grammar.json",
    "confused_deputy.json",
    "reference.md",
    "manifest.json",
];

/// Independent eight-artifact bundle inventory verification report (`fos-5pe`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleInventoryReport {
    pub expected: usize,
    pub present: Vec<String>,
    pub missing: Vec<String>,
    pub digest_mismatches: Vec<String>,
    pub unexpected_files: Vec<String>,
    pub interface: Option<String>,
    pub manifest_sha256: Option<String>,
    pub first_mismatch: Option<String>,
}

fn jstr(s: &str) -> JsonValue {
    JsonValue::Str(s.to_string())
}

fn jobj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

pub(crate) const MAX_SCALAR_ABS: i64 = (1_i64 << 53) - 1;

pub(crate) fn is_valid_scalar_int(n: i64) -> bool {
    n.unsigned_abs() < (1_u64 << 53)
}

fn is_optional_workspace_field(name: &str, ty: &TypeExpr) -> bool {
    name == "workspace" && matches!(ty, TypeExpr::Named(n) if n == "DirHandle")
}

fn is_optional_workspace(p: &ParamDef) -> bool {
    is_optional_workspace_field(&p.name, &p.ty)
}

fn is_nullable_param(p: &ParamDef) -> bool {
    p.ty.is_optional() || p.default_value.is_some() || is_optional_workspace(p)
}

fn mcp_default_json(ty: &TypeExpr, default: &str) -> JsonValue {
    let base = match ty {
        TypeExpr::Option(inner) => inner.as_ref(),
        other => other,
    };
    match base {
        TypeExpr::Named(n) => match n.as_str() {
            "bool" => JsonValue::Bool(default == "true"),
            "u8" | "u16" | "u32" | "i32" => default
                .parse::<i64>()
                .map_or_else(|_| jstr(default), JsonValue::Int),
            _ => jstr(default),
        },
        _ => jstr(default),
    }
}

fn method_schema_json(iface: &InterfaceDef, svc_name: &str, m: &MethodDef) -> JsonValue {
    let mut params = Vec::new();
    for p in &m.params {
        let nullable = is_nullable_param(p);
        params.push(jobj(vec![
            ("name", jstr(&p.name)),
            ("type", jstr(&p.ty.canonical_name())),
            ("wire_encoding", jstr(p.ty.wire_encoding())),
            ("optional", JsonValue::Bool(nullable)),
            ("nullable", JsonValue::Bool(nullable)),
            (
                "default",
                match &p.default_value {
                    Some(d) => jstr(d),
                    None => JsonValue::Null,
                },
            ),
        ]));
    }
    let reqs: Vec<JsonValue> = m
        .requires
        .iter()
        .map(|r| {
            jobj(vec![
                ("param", jstr(&r.param)),
                ("kind", jstr(&r.kind)),
                ("right", jstr(&r.right)),
            ])
        })
        .collect();
    let errs: Vec<JsonValue> = m.errors.iter().map(|e| jstr(e)).collect();
    let eff = m.effect.map(|e| e.as_str()).unwrap_or("UNSET");
    jobj(vec![
        (
            "interface",
            jstr(&format!("{}@{}", iface.name, iface.major)),
        ),
        ("service", jstr(svc_name)),
        ("method", jstr(&m.name)),
        ("schema_id", jstr(&m.schema_name(svc_name, iface.major))),
        ("effect", jstr(eff)),
        (
            "destructive",
            JsonValue::Bool(m.effect.is_some_and(|e| e.is_destructive())),
        ),
        ("idempotency_key", JsonValue::Bool(m.idempotency_key)),
        ("dry_run", JsonValue::Bool(m.dry_run)),
        ("tier", jstr(m.tier.as_deref().unwrap_or("core"))),
        ("params", JsonValue::Array(params)),
        ("returns", jstr(&m.ret.canonical_name())),
        ("requires", JsonValue::Array(reqs)),
        ("errors", JsonValue::Array(errs)),
    ])
}

fn rust_type_for(ty: &TypeExpr) -> String {
    match ty {
        TypeExpr::Named(n) => match n.as_str() {
            "u8" | "u16" | "u32" | "u64" | "u128" | "i32" | "i64" | "i128" | "bool" => {
                n.to_string()
            }
            "Text" | "SecretText" | "Hash" | "RelPath" | "Duration" | "Timestamp" | "FieldSet"
            | "PrincipalRef" | "ObjectAlias" | "LeaseId" | "DirHandle" | "LeaseAdminHandle"
            | "Name" => "String".to_string(),
            "WitnessPayload" => "WitnessPayload".to_string(),
            "Scalar" => "Scalar".to_string(),
            other => other.to_string(),
        },
        TypeExpr::Option(inner) => format!("Option<{}>", rust_type_for(inner)),
        TypeExpr::Page(inner) | TypeExpr::List(inner) => format!("Vec<{}>", rust_type_for(inner)),
        TypeExpr::Epistemic(inner) => format!("Epistemic<{}>", rust_type_for(inner)),
        TypeExpr::Untrusted(inner) => format!("Untrusted<{}>", rust_type_for(inner)),
        TypeExpr::Map(inner) => format!(
            "std::collections::BTreeMap<String, {}>",
            rust_type_for(inner)
        ),
    }
}

fn type_contains_untrusted(
    ty: &TypeExpr,
    records: &BTreeMap<&str, &crate::ast::RecordDef>,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![ty];
    while let Some(cur) = stack.pop() {
        match cur {
            TypeExpr::Untrusted(_) => return true,
            TypeExpr::Option(inner)
            | TypeExpr::Page(inner)
            | TypeExpr::List(inner)
            | TypeExpr::Map(inner)
            | TypeExpr::Epistemic(inner) => stack.push(inner),
            TypeExpr::Named(n) => {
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

fn to_pascal_case(name: &str) -> String {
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

fn shared_record_signature(
    iface: &InterfaceDef,
    rec_name: &str,
    open: &mut Vec<String>,
) -> Result<String, String> {
    let Some(rec) = iface.records.iter().find(|r| r.name == rec_name) else {
        return Err(format!("missing record `{rec_name}`"));
    };
    if open.iter().any(|n| n == rec_name) {
        return Err(format!("the record `{rec_name}` contains itself"));
    }
    open.push(rec_name.to_string());
    let mut parts = Vec::with_capacity(rec.fields.len());
    for f in &rec.fields {
        let sig = shared_type_signature(iface, &f.ty, open)?;
        parts.push(format!("{}:{sig}", f.name));
    }
    open.pop();
    Ok(format!("{{{}}}", parts.join(",")))
}

fn shared_type_signature(
    iface: &InterfaceDef,
    ty: &TypeExpr,
    open: &mut Vec<String>,
) -> Result<String, String> {
    Ok(match ty {
        TypeExpr::Option(inner) => {
            format!("Option<{}>", shared_type_signature(iface, inner, open)?)
        }
        TypeExpr::List(inner) => format!("[{}]", shared_type_signature(iface, inner, open)?),
        TypeExpr::Page(inner) => format!("page<{}>", shared_type_signature(iface, inner, open)?),
        TypeExpr::Map(inner) => format!("Map<{}>", shared_type_signature(iface, inner, open)?),
        TypeExpr::Epistemic(inner) => {
            format!("Epistemic<{}>", shared_type_signature(iface, inner, open)?)
        }
        TypeExpr::Untrusted(inner) => {
            format!("Untrusted<{}>", shared_type_signature(iface, inner, open)?)
        }
        TypeExpr::Named(name) => {
            if iface.records.iter().any(|r| r.name == *name) {
                shared_record_signature(iface, name, open)?
            } else {
                name.clone()
            }
        }
    })
}

/// The Rust table of every method of these interfaces. The hosted plane is built from it, so it
/// serves these methods and no other (`fos-zckc7.6`).
pub fn method_table(ifaces: &[InterfaceDef]) -> Result<String, String> {
    let mut rows = BTreeMap::new();
    let mut records = BTreeMap::new();
    for iface in ifaces {
        let mut types = TableTypes {
            iface,
            records,
            open: Vec::new(),
        };
        for svc in &iface.services {
            for m in &svc.methods {
                let name = m.wire_name(&svc.name);
                let variant = to_pascal_case(&name.replace(['.', '-'], "_"));
                let params = m.params.iter().map(|p| {
                    let default = p.default_value.as_deref();
                    types.field(&p.name, &p.ty, default, false)
                });
                let params = params.collect::<Result<Vec<_>, _>>();
                let params = params.map_err(|why| format!("`{name}`: {why}"))?;
                let data = types.kind(&m.ret, true);
                let data = data.map_err(|why| format!("`{name}`: {why}"))?;
                let effect = m.effect.map_or("UNSET", |e| e.as_str());
                let authority = table_authority(m).map_err(|why| format!("`{name}`: {why}"))?;
                let core = match m.tier.as_deref() {
                    Some("core") => true,
                    Some("extended") => false,
                    _ => return Err(format!("`{name}` needs `tier core` or `tier extended`")),
                };
                let row = format!(
                    "    Contract {{ method: Method::{variant}, name: {name:?}, interface: \"{}@{}\", effect: Effect::{effect}, authority: Authority::{authority}, core: {core}, keyed: {}, dry_run: {}, about: {:?}, params: &[{}], data: {data} }},\n",
                    iface.name,
                    iface.major,
                    m.idempotency_key,
                    m.dry_run,
                    m.doc.join(" "),
                    params.join(", "),
                );
                if rows.insert(name.clone(), (variant, row)).is_some() {
                    return Err(format!("`{name}` is defined twice"));
                }
            }
        }
        records = types.records;
    }
    let mut shared_consts = String::new();
    for (rec_name, const_name) in [
        ("PreviewReport", "PREVIEW_REPORT"),
        ("ReplayFields", "REPLAY_FIELDS"),
    ] {
        let declarers: Vec<&InterfaceDef> = ifaces
            .iter()
            .filter(|iface| iface.records.iter().any(|r| r.name == rec_name))
            .collect();
        if let Some(&first_iface) = declarers.first() {
            let expected_sig = shared_record_signature(first_iface, rec_name, &mut Vec::new())?;
            for other in declarers.iter().skip(1) {
                let sig = shared_record_signature(other, rec_name, &mut Vec::new())?;
                if sig != expected_sig {
                    return Err(format!(
                        "two interfaces disagree on `{rec_name}` (`{}` vs `{}`)",
                        first_iface.name, other.name
                    ));
                }
            }
            let rec = first_iface
                .records
                .iter()
                .find(|r| r.name == rec_name)
                .expect("checked declarer");
            let mut types = TableTypes {
                iface: first_iface,
                records,
                open: vec![rec.name.as_str()],
            };
            let fields = rec
                .fields
                .iter()
                .map(|f| types.field(&f.name, &f.ty, None, true))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|why| format!("`{rec_name}`: {why}"))?;
            records = types.records;
            shared_consts.push_str(&format!(
                "pub(crate) const {const_name}: &[Param] = &[{}];\n",
                fields.join(", ")
            ));
        }
    }
    let count = rows.len();
    let records: String = records
        .into_iter()
        .map(|(name, fields)| format!("const {name}: {fields}\n"))
        .collect();
    let variants: String = rows
        .values()
        .map(|(variant, _)| format!("    {variant},\n"))
        .collect();
    let rows: String = rows.into_values().map(|(_, row)| row).collect();
    Ok(format!(
        "// `nervec method-table nerve/workspace.nerve nerve/plane.nerve` wrote this file. Do not edit it.\n\
         use super::{{Authority, Contract, Effect, Param, Type}};\n\n\
         {records}{shared_consts}\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq)]\n\
         pub(crate) enum Method {{\n{variants}}}\n\n\
         pub(crate) const CONTRACTS: [Contract; {count}] = [\n{rows}];\n"
    ))
}

/// Who may make a call (plan §22.5). A method that can do lasting harm has to say so.
fn table_authority(m: &MethodDef) -> Result<&'static str, String> {
    const APPROVAL: &str = "approval_op_id";
    let clauses = m
        .requires
        .iter()
        .filter(|r| r.kind == "approval" || r.kind == "session");
    let clauses: Vec<_> = clauses.collect();
    let takes_one = m.params.iter().any(|p| p.name == APPROVAL);
    let authority = match clauses.as_slice() {
        [] if matches!(m.effect, Some(EffectClass::R0 | EffectClass::R1)) => "Session",
        [] => {
            return Err(
                "an R2 or R3 method needs `requires …: approval(…)` or `session(…)`".into(),
            );
        }
        [only] => match (only.kind.as_str(), only.right.as_str()) {
            ("session", _) => "Session",
            (_, "always") => "Always",
            (_, "others") => "Others",
            (_, "vote") => "Vote",
            (_, "never") => "Never",
            (_, right) => return Err(format!("nothing says what `approval({right})` means")),
        },
        _ => return Err("it names its authority twice".into()),
    };
    let asks = matches!(authority, "Always" | "Others");
    if asks != takes_one || asks && clauses[0].param != APPROVAL {
        let why = "and `requires approval_op_id: approval(always)` or `(others)` go together";
        return Err(format!("the parameter `{APPROVAL}` {why}"));
    }
    Ok(authority)
}

/// What the rows of the table need of the definitions. A record is written once and
/// named by each type that has it.
struct TableTypes<'a> {
    iface: &'a InterfaceDef,
    records: BTreeMap<String, String>,
    open: Vec<&'a str>,
}

impl<'a> TableTypes<'a> {
    fn field(
        &mut self,
        name: &str,
        ty: &'a TypeExpr,
        default: Option<&str>,
        reply: bool,
    ) -> Result<String, String> {
        let kind = self.kind(ty, reply)?;
        let optional_workspace =
            !reply && self.open.is_empty() && is_optional_workspace_field(name, ty);
        let required = !ty.is_optional() && default.is_none() && !optional_workspace;
        Ok(format!(
            "Param {{ name: {name:?}, ty: {kind}, required: {required}, default: {default:?} }}"
        ))
    }

    /// A type of the table. Some are only for a reply.
    fn kind(&mut self, ty: &'a TypeExpr, reply: bool) -> Result<String, String> {
        let of = if reply { "a reply" } else { "a parameter" };
        let plain = match ty {
            TypeExpr::Option(inner) => return self.kind(inner, reply),
            TypeExpr::List(inner) => {
                return Ok(format!("Type::List(&{})", self.kind(inner, reply)?));
            }
            TypeExpr::Map(inner) => {
                return Ok(format!("Type::Map(&{})", self.kind(inner, reply)?));
            }
            TypeExpr::Epistemic(inner) if reply => {
                return Ok(format!("Type::Epistemic(&{})", self.kind(inner, reply)?));
            }
            // The mark goes around a text and nothing else.
            TypeExpr::Untrusted(inner) if reply && inner.canonical_name() == "Text" => "Text",
            TypeExpr::Named(n) => match n.as_str() {
                "bool" => "Bool",
                "u32" => "U32",
                "u64" => "U64",
                "Text" => "Text",
                "SecretText" => "Secret",
                "Name" | "PrincipalRef" | "LeaseId" | "FieldSet" => "Name",
                "Hash" => "Hash",
                "RelPath" => "RelPath",
                "DirHandle" => "Handle",
                "Scalar" => "Scalar",
                "WitnessPayload" if reply => "Payload",
                other => return self.record(other, reply),
            },
            other => {
                let other = other.canonical_name();
                return Err(format!("{of} cannot be `{other}`"));
            }
        };
        Ok(format!("Type::{plain}"))
    }

    fn record(&mut self, name: &str, reply: bool) -> Result<String, String> {
        let iface = self.iface;
        let Some(record) = iface.records.iter().find(|r| r.name == name) else {
            let of = if reply { "a reply" } else { "a parameter" };
            return Err(format!("{of} cannot be `{name}` yet"));
        };
        if self.open.contains(&record.name.as_str()) {
            return Err(format!("the record `{name}` contains itself"));
        }
        self.open.push(&record.name);
        let fields = record.fields.iter();
        let fields = fields.map(|f| self.field(&f.name, &f.ty, None, reply));
        let fields = fields.collect::<Result<Vec<_>, _>>();
        self.open.pop();
        // Two interfaces can each have a record of this name.
        let mut constant = iface.name.rsplit('.').next().unwrap_or("").to_uppercase();
        for c in name.chars() {
            constant.extend(c.is_ascii_uppercase().then_some('_'));
            constant.push(c.to_ascii_uppercase());
        }
        let fields = format!("&[Param] = &[{}];", fields?.join(", "));
        let first = self
            .records
            .entry(constant.clone())
            .or_insert(fields.clone());
        if *first != fields {
            return Err(format!("two records are `{constant}` in the table"));
        }
        Ok(format!("Type::Record({constant})"))
    }
}

fn ipc_wire_arg_type(p: &ParamDef) -> String {
    if p.ty.is_optional() {
        rust_type_for(&p.ty)
    } else if is_nullable_param(p) {
        format!("Option<{}>", rust_type_for(&p.ty))
    } else {
        rust_type_for(&p.ty)
    }
}

fn ipc_field_serializer(
    expr: &str,
    ty: &TypeExpr,
    enums: &BTreeSet<&str>,
    records: &BTreeSet<&str>,
    depth: usize,
) -> String {
    match ty {
        TypeExpr::Named(n) => match n.as_str() {
            "u64" | "i64" | "u128" | "i128" => {
                format!("Ok::<String, String>(format!(\"\\\"{{}}\\\"\", {expr}))")
            }
            "u8" | "u16" | "u32" | "i32" => {
                format!("Ok::<String, String>(format!(\"{{}}\", {expr}))")
            }
            "bool" => format!("Ok::<String, String>(serialize_bool({expr}))"),
            "Scalar" => format!("Ok::<String, String>(serialize_scalar({expr}))"),
            "WitnessPayload" => format!("Ok::<String, String>(serialize_witness_payload({expr}))"),
            "Name" | "Hash" | "PrincipalRef" | "LeaseId" | "FieldSet" => {
                format!("validate_name({expr}, \"{n}\")")
            }
            "RelPath" | "DirHandle" | "SecretText" => {
                format!("validate_non_empty({expr}, \"{n}\")")
            }
            "Duration" => format!("validate_duration({expr})"),
            "Timestamp" | "ObjectAlias" | "LeaseAdminHandle" => {
                format!("validate_clean_non_empty({expr}, \"{n}\")")
            }
            "Text" => format!("Ok::<String, String>(escape_json_str({expr}))"),
            other if enums.contains(other) => {
                format!("Ok::<String, String>(escape_json_str({other}::as_str({expr})))")
            }
            other if records.contains(other) => format!("serialize_record_{other}({expr})"),
            other
                if other.ends_with("Handle")
                    || other.ends_with("Id")
                    || other.ends_with("Alias")
                    || other.ends_with("Ref") =>
            {
                format!("validate_clean_non_empty({expr}, \"{other}\")")
            }
            _ => format!("Ok::<String, String>(escape_json_str({expr}))"),
        },
        TypeExpr::Option(inner) => {
            let bind = format!("opt{depth}");
            let inner_ser = ipc_field_serializer(&bind, inner, enums, records, depth + 1);
            format!(
                "match {expr} {{ Some({bind}) => {inner_ser}, None => Ok::<String, String>(\"null\".to_string()) }}"
            )
        }
        TypeExpr::List(inner) | TypeExpr::Page(inner) => {
            let list = format!("list{depth}");
            let item = format!("item{depth}");
            let parts = format!("parts{depth}");
            let item_ser = ipc_field_serializer(&item, inner, enums, records, depth + 1);
            format!(
                "{{ let {list} = {expr}; let mut {parts}: Vec<String> = Vec::with_capacity({list}.len()); for {item} in {list}.iter() {{ {parts}.push({item_ser}?); }} Ok::<String, String>(format!(\"[{arr}]\", {parts}.join(\",\"))) }}",
                arr = "{}",
            )
        }
        TypeExpr::Map(inner) => {
            let map = format!("map{depth}");
            let k = format!("k{depth}");
            let v = format!("v{depth}");
            let parts = format!("parts{depth}");
            let val_ser = ipc_field_serializer(&v, inner, enums, records, depth + 1);
            format!(
                "{{ let {map} = {expr}; let mut {parts}: Vec<String> = Vec::with_capacity({map}.len()); for ({k}, {v}) in {map}.iter() {{ let {k}_json = validate_name({k}, \"map key\")?; {parts}.push(format!(\"{kv}\", {k}_json, {val_ser}?)); }} Ok::<String, String>(format!(\"{obj}\", {parts}.join(\",\"))) }}",
                obj = "{{{}}}",
                kv = "{}:{}",
            )
        }
        TypeExpr::Untrusted(inner) => {
            let u = format!("u{depth}");
            let lbl = format!("label{depth}");
            let orig = format!("origin{depth}");
            let inner_ser =
                ipc_field_serializer(&format!("&{u}.untrusted"), inner, enums, records, depth + 1);
            format!(
                "{{ let {u} = {expr}; let {lbl} = validate_clean_non_empty(&{u}.label, \"Untrusted.label\")?; let {orig} = validate_clean_non_empty(&{u}.origin, \"Untrusted.origin\")?; Ok::<String, String>(format!(\"{tmpl}\", {lbl}, {orig}, {inner_ser}?)) }}",
                tmpl = r#"{{\"label\":{},\"origin\":{},\"untrusted\":{}}}"#,
            )
        }
        TypeExpr::Epistemic(inner) => {
            let v = format!("ep{depth}");
            let how = format!("how{depth}");
            let reason = format!("reason{depth}");
            let as_of = format!("as_of{depth}");
            let inner_ser = ipc_field_serializer(&v, inner, enums, records, depth + 1);
            format!(
                "match {expr} {{ Epistemic::Known({v}) => Ok::<String, String>(format!(\"{k}\", {inner_ser}?)), Epistemic::Pending {{ how: {how} }} => Ok::<String, String>(format!(\"{p}\", escape_json_str({how}))), Epistemic::Unknown {{ reason: {reason} }} => Ok::<String, String>(format!(\"{u}\", escape_json_str({reason}))), Epistemic::Withheld {{ how: {how} }} => Ok::<String, String>(format!(\"{w}\", escape_json_str({how}))), Epistemic::Stale {{ value: {v}, as_of: {as_of} }} => Ok::<String, String>(format!(\"{s}\", {inner_ser}?, escape_json_str({as_of}))), Epistemic::Absent => Ok::<String, String>(\"{a}\".to_string()) }}",
                k = r#"{{\"state\":\"Known\",\"value\":{}}}"#,
                p = r#"{{\"state\":\"Pending\",\"how\":{}}}"#,
                u = r#"{{\"state\":\"Unknown\",\"reason\":{}}}"#,
                w = r#"{{\"state\":\"Withheld\",\"how\":{}}}"#,
                s = r#"{{\"state\":\"Stale\",\"value\":{},\"as_of\":{}}}"#,
                a = r#"{\"state\":\"Absent\"}"#,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_ipc_param_types<'a>(
    ty: &'a TypeExpr,
    records_by_name: &BTreeMap<&'a str, &'a RecordDef>,
    enum_set: &BTreeSet<&'a str>,
    in_record: bool,
    used_custom: &mut BTreeSet<&'a str>,
    used_records: &mut BTreeSet<&'a str>,
    used_scalar: &mut bool,
    used_witness_payload: &mut bool,
    used_untrusted: &mut bool,
    used_epistemic: &mut bool,
) {
    match ty {
        TypeExpr::Option(inner)
        | TypeExpr::List(inner)
        | TypeExpr::Page(inner)
        | TypeExpr::Map(inner) => {
            collect_ipc_param_types(
                inner,
                records_by_name,
                enum_set,
                in_record,
                used_custom,
                used_records,
                used_scalar,
                used_witness_payload,
                used_untrusted,
                used_epistemic,
            );
        }
        TypeExpr::Untrusted(inner) => {
            if !in_record {
                *used_untrusted = true;
            }
            collect_ipc_param_types(
                inner,
                records_by_name,
                enum_set,
                in_record,
                used_custom,
                used_records,
                used_scalar,
                used_witness_payload,
                used_untrusted,
                used_epistemic,
            );
        }
        TypeExpr::Epistemic(inner) => {
            *used_epistemic = true;
            collect_ipc_param_types(
                inner,
                records_by_name,
                enum_set,
                in_record,
                used_custom,
                used_records,
                used_scalar,
                used_witness_payload,
                used_untrusted,
                used_epistemic,
            );
        }
        TypeExpr::Named(n) => {
            if n == "Scalar" {
                *used_scalar = true;
            } else if n == "WitnessPayload" {
                *used_witness_payload = true;
            } else if let Some(&decl) = enum_set.get(n.as_str()) {
                used_custom.insert(decl);
            } else if let Some(&rec) = records_by_name.get(n.as_str()) {
                used_custom.insert(rec.name.as_str());
                if used_records.insert(rec.name.as_str()) {
                    for f in &rec.fields {
                        collect_ipc_param_types(
                            &f.ty,
                            records_by_name,
                            enum_set,
                            true,
                            used_custom,
                            used_records,
                            used_scalar,
                            used_witness_payload,
                            used_untrusted,
                            used_epistemic,
                        );
                    }
                }
            }
        }
    }
}

fn types_catalog_json(iface: &InterfaceDef) -> JsonValue {
    let mut enums = BTreeMap::new();
    for e in &iface.enums {
        enums.insert(
            e.name.clone(),
            JsonValue::Array(e.variants.iter().map(|v| jstr(v)).collect()),
        );
    }
    let mut records = BTreeMap::new();
    for r in &iface.records {
        let fields = r
            .fields
            .iter()
            .map(|f| {
                jobj(vec![
                    ("name", jstr(&f.name)),
                    ("type", jstr(&f.ty.canonical_name())),
                    ("nullable", JsonValue::Bool(f.ty.is_optional())),
                ])
            })
            .collect();
        records.insert(r.name.clone(), JsonValue::Array(fields));
    }
    jobj(vec![
        ("enums", JsonValue::Object(enums)),
        ("records", JsonValue::Object(records)),
    ])
}

fn raw_string_hashes(s: &str) -> usize {
    let mut hashes = 1usize;
    loop {
        let close = format!("\"{}", "#".repeat(hashes));
        if !s.contains(&close) {
            return hashes;
        }
        hashes += 1;
    }
}

fn ipc_method_stem_snake(multi_service: bool, svc_name: &str, m: &MethodDef) -> String {
    if multi_service {
        m.wire_name(svc_name).replace(['.', '-'], "_")
    } else {
        m.name.clone()
    }
}

fn ipc_wire_method_name(multi_service: bool, svc_name: &str, m: &MethodDef) -> String {
    if multi_service {
        m.wire_name(svc_name)
    } else {
        m.wire.clone().unwrap_or_else(|| m.name.clone())
    }
}

fn mcp_tool_name(iface: &InterfaceDef, svc_name: &str, m: &MethodDef) -> String {
    if iface.services.len() > 1 {
        let root = iface.name.split('.').next().unwrap_or(&iface.name);
        format!("{root}_{}", m.wire_name(svc_name).replace(['.', '-'], "_"))
    } else {
        let prefix = iface.name.replace('.', "_");
        format!("{prefix}_{}", m.name)
    }
}

/// The one interface that `nervec hosted-sample` serves. It is here and not in `hosted`, because the
/// website's engine includes this file and has no Unix sockets.
pub(crate) const INTERFACE_MAJOR: &str = "fos.lease@1";

/// Whether `nervec hosted-sample` serves this interface. Only that server knows the test controls
/// in the call context and the `status` call. A plane refuses them or takes no notice.
fn served_by_the_sample(iface: &InterfaceDef) -> bool {
    format!("{}@{}", iface.name, iface.major) == INTERFACE_MAJOR
}

fn generate_ipc_client_module(iface: &InterfaceDef) -> String {
    let multi_service = iface.services.len() > 1;
    let for_sample = served_by_the_sample(iface);
    let emit_status_helper = for_sample
        && !multi_service
        && !iface
            .services
            .iter()
            .flat_map(|svc| &svc.methods)
            .any(|m| m.name == "status");
    let records_by_name: BTreeMap<&str, &RecordDef> =
        iface.records.iter().map(|r| (r.name.as_str(), r)).collect();
    let record_set: BTreeSet<&str> = records_by_name.keys().copied().collect();
    let enum_set: BTreeSet<&str> = iface.enums.iter().map(|e| e.name.as_str()).collect();
    let mut used_custom: BTreeSet<&str> = BTreeSet::new();
    let mut used_records: BTreeSet<&str> = BTreeSet::new();
    let mut used_scalar = false;
    let mut used_witness_payload = false;
    let mut used_untrusted = false;
    let mut used_epistemic = false;
    for svc in &iface.services {
        for m in &svc.methods {
            for p in &m.params {
                collect_ipc_param_types(
                    &p.ty,
                    &records_by_name,
                    &enum_set,
                    false,
                    &mut used_custom,
                    &mut used_records,
                    &mut used_scalar,
                    &mut used_witness_payload,
                    &mut used_untrusted,
                    &mut used_epistemic,
                );
            }
        }
    }

    let mut out = String::new();
    out.push_str("\n#[allow(dead_code)]\npub mod generated_ipc_client {\n");
    if !used_custom.is_empty() {
        let imports: Vec<&str> = used_custom.into_iter().collect();
        if imports.len() == 1 {
            out.push_str(&format!("    use super::{};\n", imports[0]));
        } else {
            out.push_str(&format!("    use super::{{{}}};\n", imports.join(", ")));
        }
    }
    if used_scalar {
        out.push_str("    use super::Scalar;\n");
    }
    if used_witness_payload {
        out.push_str("    use super::WitnessPayload;\n");
    }
    if used_untrusted {
        out.push_str("    use super::Untrusted;\n");
    }
    if used_epistemic {
        out.push_str("    use super::Epistemic;\n");
    }
    out.push_str("    use std::io::{BufRead, BufReader, Read, Write};\n");
    out.push_str("    use std::os::unix::net::UnixStream;\n");
    out.push_str("    use std::path::Path;\n");
    out.push_str("    use std::time::Duration;\n\n");
    out.push_str("    pub const WIRE_PROTOCOL: &str = \"nerve-ipc-v1\";\n\n");
    out.push_str("    #[derive(Clone, Debug, Default)]\n");
    out.push_str("    pub struct IpcCallContext {\n");
    out.push_str("        pub principal: String,\n");
    out.push_str("        pub grants: Vec<String>,\n");
    out.push_str("        pub session: Option<String>,\n");
    out.push_str("        pub epoch: Option<u64>,\n");
    out.push_str("        pub session_mac: Option<String>,\n");
    out.push_str("        pub mode: Option<String>,\n");
    out.push_str("        pub request_id: Option<String>,\n");
    out.push_str(
        "        /// Operation id for loss-of-reply reconciliation (`hosted-plane/src/bus.rs`):\n",
    );
    out.push_str("        /// when `None`, omitted on the wire so the plane defaults `op_id` to `request_id`;\n");
    out.push_str("        /// when `Some`, must be a name so retries carry one `op_id` across distinct `request_id`s.\n");
    out.push_str("        pub op_id: Option<String>,\n");
    if for_sample {
        for field in [
            "drop_reply: bool",
            "drop_reply_on_commit: bool",
            "require_approval: bool",
            "approval_id: Option<String>",
            "approval_token: Option<String>",
            "withhold_holder: Option<bool>",
            "clearance: Option<bool>",
        ] {
            out.push_str(&format!("        pub {field},\n"));
        }
    }
    out.push_str("    }\n\n");
    out.push_str("    static NEXT_REQUEST_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);\n\n");
    out.push_str("    fn next_request_id() -> String {\n");
    out.push_str(
        "        let seq = NEXT_REQUEST_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);\n",
    );
    out.push_str("        format!(\"ipc-{}-{seq}\", std::process::id())\n");
    out.push_str("    }\n\n");
    out.push_str("    #[derive(Clone, Debug, PartialEq, Eq)]\n");
    out.push_str("    pub enum IpcTransportOutcome {\n");
    out.push_str("        Reply(String),\n");
    out.push_str("        /// Nothing was sent.\n");
    out.push_str("        UnavailableBeforeAdmission(String),\n");
    out.push_str("        /// A read was sent, or part of it, and no whole answer came. It can be repeated.\n");
    out.push_str("        ReadUnanswered(String),\n");
    out.push_str("        /// The answer to a read does not name this request.\n");
    out.push_str("        MismatchedReply(String),\n");
    out.push_str(
        "        /// A change was sent, or part of it, and nobody said what became of it.\n",
    );
    out.push_str("        ReplyLostUnknown(String),\n");
    out.push_str("    }\n\n");
    out.push_str("    pub fn escape_json_str(s: &str) -> String {\n");
    out.push_str("        let mut out = String::with_capacity(s.len() + 2);\n");
    out.push_str("        out.push('\"');\n");
    out.push_str("        for ch in s.chars() {\n");
    out.push_str("            match ch {\n");
    out.push_str("                '\"' => out.push_str(\"\\\\\\\"\"),\n");
    out.push_str("                '\\\\' => out.push_str(\"\\\\\\\\\"),\n");
    out.push_str("                '\\n' => out.push_str(\"\\\\n\"),\n");
    out.push_str("                '\\r' => out.push_str(\"\\\\r\"),\n");
    out.push_str("                '\\t' => out.push_str(\"\\\\t\"),\n");
    out.push_str("                c if (c as u32) < 0x20 => out.push_str(&format!(\"\\\\u{:04x}\", c as u32)),\n");
    out.push_str("                c => out.push(c),\n");
    out.push_str("            }\n");
    out.push_str("        }\n");
    out.push_str("        out.push('\"');\n");
    out.push_str("        out\n");
    out.push_str("    }\n\n");
    out.push_str("    fn validate_name(s: &str, kind: &str) -> Result<String, String> {\n");
    out.push_str(
        "        if !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_graphic()) {\n",
    );
    out.push_str("            Ok(escape_json_str(s))\n");
    out.push_str("        } else {\n");
    out.push_str("            Err(format!(\"invalid {kind}: expected 1..=256 visible ASCII bytes without spaces\"))\n");
    out.push_str("        }\n");
    out.push_str("    }\n\n");
    out.push_str("    fn validate_non_empty(s: &str, kind: &str) -> Result<String, String> {\n");
    out.push_str("        if !s.is_empty() {\n");
    out.push_str("            Ok(escape_json_str(s))\n");
    out.push_str("        } else {\n");
    out.push_str("            Err(format!(\"invalid {kind}: must be non-empty\"))\n");
    out.push_str("        }\n");
    out.push_str("    }\n\n");
    out.push_str(
        "    fn validate_clean_non_empty(s: &str, kind: &str) -> Result<String, String> {\n",
    );
    out.push_str("        if !s.trim().is_empty() && !s.chars().any(|c| c.is_control()) {\n");
    out.push_str("            Ok(escape_json_str(s))\n");
    out.push_str("        } else {\n");
    out.push_str("            Err(format!(\"invalid {kind}: must be non-empty and free of control characters\"))\n");
    out.push_str("        }\n");
    out.push_str("    }\n\n");
    out.push_str("    fn validate_duration(s: &str) -> Result<String, String> {\n");
    out.push_str("        let parsed = if let Some(d) = s.strip_suffix(\"ms\") {\n");
    out.push_str("            Some((d, 1_u64))\n");
    out.push_str("        } else {\n");
    out.push_str("            s.as_bytes().split_last().and_then(|(unit, digits)| {\n");
    out.push_str("                let scale = match unit {\n");
    out.push_str("                    b's' => 1_000_u64,\n");
    out.push_str("                    b'm' => 60_000_u64,\n");
    out.push_str("                    b'h' => 3_600_000_u64,\n");
    out.push_str("                    b'd' => 86_400_000_u64,\n");
    out.push_str("                    _ => return None,\n");
    out.push_str("                };\n");
    out.push_str("                std::str::from_utf8(digits).ok().map(|d| (d, scale))\n");
    out.push_str("            })\n");
    out.push_str("        };\n");
    out.push_str("        let ok = parsed.is_some_and(|(digits, scale)| {\n");
    out.push_str("            !digits.is_empty()\n");
    out.push_str("                && !digits.starts_with('0')\n");
    out.push_str("                && digits.bytes().all(|b| b.is_ascii_digit())\n");
    out.push_str("                && digits\n");
    out.push_str("                    .parse::<u64>()\n");
    out.push_str("                    .ok()\n");
    out.push_str("                    .and_then(|n| n.checked_mul(scale))\n");
    out.push_str("                    .is_some_and(|ms| ms > 0)\n");
    out.push_str("        });\n");
    out.push_str("        if ok {\n");
    out.push_str("            Ok(escape_json_str(s))\n");
    out.push_str("        } else {\n");
    out.push_str("            Err(\"invalid Duration: expected positive duration within u64 milliseconds\".to_string())\n");
    out.push_str("        }\n");
    out.push_str("    }\n\n");
    out.push_str("    fn serialize_bool(v: &bool) -> String {\n");
    out.push_str("        if *v {\n");
    out.push_str("            \"true\".to_string()\n");
    out.push_str("        } else {\n");
    out.push_str("            \"false\".to_string()\n");
    out.push_str("        }\n");
    out.push_str("    }\n\n");
    if used_scalar {
        out.push_str("    fn serialize_scalar(v: &Scalar) -> String {\n");
        out.push_str("        match v {\n");
        out.push_str("            Scalar::Bool(b) => serialize_bool(b),\n");
        out.push_str("            Scalar::Int(n) => n.get().to_string(),\n");
        out.push_str("            Scalar::Str(s) => escape_json_str(s),\n");
        out.push_str("        }\n");
        out.push_str("    }\n\n");
    }
    if used_witness_payload {
        out.push_str("    fn serialize_witness_payload(v: &WitnessPayload) -> String {\n");
        out.push_str("        v.as_json().to_string()\n");
        out.push_str("    }\n\n");
    }
    for rec_name in &used_records {
        if let Some(rec) = records_by_name.get(rec_name) {
            out.push_str("    #[allow(non_snake_case)]\n");
            if rec.fields.is_empty() {
                out.push_str(&format!(
                    "    fn serialize_record_{}(_v: &{}) -> Result<String, String> {{\n        Ok(\"{{}}\".to_string())\n    }}\n\n",
                    rec.name, rec.name
                ));
            } else {
                out.push_str(&format!(
                    "    fn serialize_record_{}(v: &{}) -> Result<String, String> {{\n",
                    rec.name, rec.name
                ));
                out.push_str("        let mut pairs: Vec<(String, String)> = Vec::new();\n");
                for f in &rec.fields {
                    if let TypeExpr::Option(inner) = &f.ty {
                        let ser = ipc_field_serializer("val", inner, &enum_set, &record_set, 0);
                        out.push_str(&format!(
                            "        if let Some(val) = v.{}.as_ref() {{\n            pairs.push((\"{}\".to_string(), {ser}?));\n        }}\n",
                            f.name, f.name
                        ));
                    } else {
                        let ser = ipc_field_serializer(
                            &format!("&v.{}", f.name),
                            &f.ty,
                            &enum_set,
                            &record_set,
                            0,
                        );
                        out.push_str(&format!(
                            "        pairs.push((\"{}\".to_string(), {ser}?));\n",
                            f.name
                        ));
                    }
                }
                out.push_str("        let body: Vec<String> = pairs.iter().map(|(k, val)| format!(\"{}:{val}\", escape_json_str(k))).collect();\n");
                out.push_str("        Ok(format!(\"{{{}}}\", body.join(\",\")))\n");
                out.push_str("    }\n\n");
            }
        }
    }
    out.push_str("    fn encode_frame(ctx: &IpcCallContext, method: &str, args_pairs: &[(String, String)]) -> Result<String, String> {\n");
    out.push_str("        let principal_json = validate_name(&ctx.principal, \"principal\")?;\n");
    out.push_str("        let request_id_json = match ctx.request_id.as_deref() {\n");
    out.push_str("            Some(id) => validate_name(id, \"request_id\")?,\n");
    out.push_str("            None => escape_json_str(&next_request_id()),\n");
    out.push_str("        };\n");
    out.push_str("        let mut fields: Vec<(String, String)> = vec![\n");
    out.push_str("            (\"surface\".to_string(), escape_json_str(\"ipc\")),\n");
    out.push_str("            (\"wire_protocol\".to_string(), escape_json_str(WIRE_PROTOCOL)),\n");
    out.push_str("            (\"request_id\".to_string(), request_id_json),\n");
    out.push_str("            (\"method\".to_string(), escape_json_str(method)),\n");
    out.push_str("            (\"principal\".to_string(), principal_json),\n");
    out.push_str("        ];\n");
    out.push_str("        if let Some(ref op) = ctx.op_id {\n");
    out.push_str(
        "            fields.push((\"op_id\".to_string(), validate_name(op, \"op_id\")?));\n",
    );
    out.push_str("        }\n");
    out.push_str("        let grants_json: Vec<String> = ctx.grants.iter().map(|g| escape_json_str(g)).collect();\n");
    out.push_str("        fields.push((\"grants\".to_string(), format!(\"[{}]\", grants_json.join(\",\"))));\n");
    out.push_str("        if let Some(ref s) = ctx.session {\n");
    out.push_str("            fields.push((\"session\".to_string(), escape_json_str(s)));\n");
    out.push_str("        }\n");
    out.push_str("        if let Some(ep) = ctx.epoch {\n");
    out.push_str("            fields.push((\"epoch\".to_string(), format!(\"\\\"{ep}\\\"\")));\n");
    out.push_str("        }\n");
    out.push_str("        if let Some(ref mac) = ctx.session_mac {\n");
    out.push_str("            fields.push((\"session_mac\".to_string(), escape_json_str(mac)));\n");
    out.push_str("        }\n");
    out.push_str("        if let Some(ref mode) = ctx.mode {\n");
    out.push_str("            fields.push((\"mode\".to_string(), escape_json_str(mode)));\n");
    out.push_str("        }\n");
    if for_sample {
        for flag in ["drop_reply", "drop_reply_on_commit", "require_approval"] {
            out.push_str(&format!("        if ctx.{flag} {{\n"));
            out.push_str(&format!(
                "            fields.push((\"{flag}\".to_string(), \"true\".to_string()));\n"
            ));
            out.push_str("        }\n");
        }
        out.push_str("        let mut merged_args: Vec<(String, String)> = args_pairs.to_vec();\n");
        out.push_str("        let has_arg = |pairs: &[(String, String)], key: &str| pairs.iter().any(|(k, _)| k == key);\n");
        out.push_str("        if let Some(ref aid) = ctx.approval_id {\n");
        out.push_str("            if !has_arg(&merged_args, \"approval_id\") {\n");
        out.push_str("                merged_args.push((\"approval_id\".to_string(), validate_clean_non_empty(aid, \"approval_id\")?));\n");
        out.push_str("            }\n");
        out.push_str("        }\n");
        out.push_str("        if let Some(ref atok) = ctx.approval_token {\n");
        out.push_str("            if !has_arg(&merged_args, \"approval_token\") {\n");
        out.push_str("                merged_args.push((\"approval_token\".to_string(), validate_clean_non_empty(atok, \"approval_token\")?));\n");
        out.push_str("            }\n");
        out.push_str("        }\n");
        out.push_str("        if let Some(wh) = ctx.withhold_holder {\n");
        out.push_str("            if !has_arg(&merged_args, \"withhold_holder\") {\n");
        out.push_str("                merged_args.push((\"withhold_holder\".to_string(), serialize_bool(&wh)));\n");
        out.push_str("            }\n");
        out.push_str("        }\n");
        out.push_str("        if let Some(cl) = ctx.clearance {\n");
        out.push_str("            if !has_arg(&merged_args, \"clearance\") {\n");
        out.push_str(
            "                merged_args.push((\"clearance\".to_string(), serialize_bool(&cl)));\n",
        );
        out.push_str("            }\n");
        out.push_str("        }\n");
    } else {
        out.push_str("        let merged_args = args_pairs;\n");
    }
    out.push_str("        let args_str: Vec<String> = merged_args.iter().map(|(k, v)| format!(\"{}:{v}\", escape_json_str(k))).collect();\n");
    out.push_str(
        "        fields.push((\"args\".to_string(), format!(\"{{{}}}\", args_str.join(\",\"))));\n",
    );
    out.push_str("        let body: Vec<String> = fields.iter().map(|(k, v)| format!(\"{}:{v}\", escape_json_str(k))).collect();\n");
    out.push_str("        Ok(format!(\"{{{}}}\", body.join(\",\")))\n");
    out.push_str("    }\n\n");
    if emit_status_helper {
        out.push_str("    pub fn encode_status_ipc_frame(\n");
        out.push_str("        ctx: &IpcCallContext,\n");
        out.push_str("        operation: &str,\n");
        out.push_str("        idempotency_key: &str,\n");
        out.push_str("    ) -> Result<String, String> {\n");
        out.push_str("        let args = vec![\n");
        out.push_str("            (\"operation\".to_string(), validate_non_empty(operation, \"operation\")?),\n");
        out.push_str(
            "            (\"idempotency_key\".to_string(), validate_non_empty(idempotency_key, \"idempotency_key\")?),\n",
        );
        out.push_str("        ];\n");
        out.push_str("        encode_frame(ctx, \"status\", &args)\n");
        out.push_str("    }\n\n");
    }
    out.push_str("    pub fn invoke_ipc_unix(sock_path: &Path, frame_json: &str, is_mutation: bool) -> IpcTransportOutcome {\n");
    out.push_str("        if frame_json.contains(['\\n', '\\r']) {\n");
    out.push_str("            return IpcTransportOutcome::UnavailableBeforeAdmission(\"request frame must be a single line\".to_string());\n");
    out.push_str("        }\n");
    out.push_str("        let expected_request_id = match super::json_string_at(frame_json, &[\"request_id\"]) {\n");
    out.push_str("            Some(id) if !id.is_empty() => id,\n");
    out.push_str("            _ => {\n");
    out.push_str("                return IpcTransportOutcome::UnavailableBeforeAdmission(\n");
    out.push_str(
        "                    \"request frame missing non-empty request_id\".to_string(),\n",
    );
    out.push_str("                );\n");
    out.push_str("            }\n");
    out.push_str("        };\n");
    out.push_str("        let mut stream = match UnixStream::connect(sock_path) {\n");
    out.push_str("            Ok(s) => s,\n");
    out.push_str("            Err(e) => return IpcTransportOutcome::UnavailableBeforeAdmission(format!(\"connect failed: {e}\")),\n");
    out.push_str("        };\n");
    out.push_str("        let timeout = Some(Duration::from_secs(5));\n");
    out.push_str("        if let Err(e) = stream.set_read_timeout(timeout).and_then(|()| stream.set_write_timeout(timeout)) {\n");
    out.push_str("            return IpcTransportOutcome::UnavailableBeforeAdmission(format!(\"no time limit: {e}\"));\n");
    out.push_str("        }\n");
    out.push_str("        if let Err(e) = stream.write_all(format!(\"{frame_json}\\n\").as_bytes()).and_then(|()| stream.flush()) {\n");
    out.push_str("            return if is_mutation {\n");
    out.push_str("                IpcTransportOutcome::ReplyLostUnknown(format!(\"write interrupted: {e}\"))\n");
    out.push_str("            } else {\n");
    out.push_str("                IpcTransportOutcome::ReadUnanswered(format!(\"write interrupted: {e}\"))\n");
    out.push_str("            };\n");
    out.push_str("        }\n");
    out.push_str("        let mut reader = BufReader::new(stream).take(1 << 20);\n");
    out.push_str("        let mut line = String::new();\n");
    out.push_str("        match reader.read_line(&mut line) {\n");
    out.push_str("            Ok(n) if n > 0 && line.ends_with('\\n') => {\n");
    out.push_str("                let trimmed = line.trim();\n");
    out.push_str(
        "                match super::json_string_at(trimmed, &[\"meta\", \"request_id\"]) {\n",
    );
    out.push_str("                    Some(reply_id) if reply_id == expected_request_id => {\n");
    out.push_str("                        IpcTransportOutcome::Reply(trimmed.to_string())\n");
    out.push_str("                    }\n");
    out.push_str("                    _ => {\n");
    out.push_str("                        if is_mutation {\n");
    out.push_str("                            IpcTransportOutcome::ReplyLostUnknown(\"reply meta.request_id missing or mismatched after possible mutation dispatch\".to_string())\n");
    out.push_str("                        } else {\n");
    out.push_str("                            IpcTransportOutcome::MismatchedReply(\"reply meta.request_id missing or mismatched on read-only query\".to_string())\n");
    out.push_str("                        }\n");
    out.push_str("                    }\n");
    out.push_str("                }\n");
    out.push_str("            }\n");
    out.push_str("            _ => {\n");
    out.push_str("                if is_mutation {\n");
    out.push_str("                    IpcTransportOutcome::ReplyLostUnknown(\"lost reply after possible mutation dispatch\".to_string())\n");
    out.push_str("                } else {\n");
    out.push_str("                    IpcTransportOutcome::ReadUnanswered(\"lost or cut reply on read-only query\".to_string())\n");
    out.push_str("                }\n");
    out.push_str("            }\n");
    out.push_str("        }\n");
    out.push_str("    }\n\n");

    for svc in &iface.services {
        for m in &svc.methods {
            let stem_snake = ipc_method_stem_snake(multi_service, &svc.name, m);
            let wire_method = ipc_wire_method_name(multi_service, &svc.name, m);
            let struct_name = format!("{}WireArgs", to_pascal_case(&stem_snake));
            let has_param = |name: &str| m.params.iter().any(|p| p.name == name);
            let extra_dry_run = m.dry_run && !has_param("dry_run");
            let extra_idem = m.idempotency_key && !has_param("idempotency_key");
            let has_any_arg = !m.params.is_empty() || extra_dry_run || extra_idem;

            out.push_str("    #[derive(Clone, Debug)]\n");
            out.push_str(&format!("    pub struct {struct_name} {{\n"));
            for p in &m.params {
                out.push_str(&format!(
                    "        pub {}: {},\n",
                    p.name,
                    ipc_wire_arg_type(p)
                ));
            }
            if extra_dry_run {
                out.push_str("        pub dry_run: Option<bool>,\n");
            }
            if extra_idem {
                out.push_str("        pub idempotency_key: Option<String>,\n");
            }
            out.push_str("    }\n\n");

            let args_ident = if has_any_arg { "args" } else { "_args" };
            out.push_str(&format!(
                "    pub fn encode_{stem_snake}_ipc_frame(ctx: &IpcCallContext, {args_ident}: &{struct_name}) -> Result<String, String> {{\n"
            ));
            if !has_any_arg {
                out.push_str(&format!(
                    "        encode_frame(ctx, \"{wire_method}\", &[])\n"
                ));
                out.push_str("    }\n\n");
                continue;
            }
            out.push_str("        let mut pairs: Vec<(String, String)> = Vec::new();\n");
            for p in &m.params {
                let is_declared_idem = p.name == "idempotency_key"
                    && matches!(
                        match &p.ty {
                            TypeExpr::Option(inner) => inner.as_ref(),
                            other => other,
                        },
                        TypeExpr::Named(n) if n == "Text"
                    );
                if let TypeExpr::Option(inner) = &p.ty {
                    let ser = if is_declared_idem {
                        "validate_non_empty(v, \"idempotency_key\")".to_string()
                    } else {
                        ipc_field_serializer("v", inner, &enum_set, &record_set, 0)
                    };
                    out.push_str(&format!(
                        "        if let Some(v) = args.{}.as_ref() {{\n            pairs.push((\"{}\".to_string(), {ser}?));\n        }}\n",
                        p.name, p.name
                    ));
                } else if is_nullable_param(p) {
                    let ser = if is_declared_idem {
                        "validate_non_empty(v, \"idempotency_key\")".to_string()
                    } else {
                        ipc_field_serializer("v", &p.ty, &enum_set, &record_set, 0)
                    };
                    out.push_str(&format!(
                        "        if let Some(v) = args.{}.as_ref() {{\n            pairs.push((\"{}\".to_string(), {ser}?));\n        }}\n",
                        p.name, p.name
                    ));
                } else {
                    let ser = if is_declared_idem {
                        format!("validate_non_empty(&args.{}, \"idempotency_key\")", p.name)
                    } else {
                        ipc_field_serializer(
                            &format!("&args.{}", p.name),
                            &p.ty,
                            &enum_set,
                            &record_set,
                            0,
                        )
                    };
                    out.push_str(&format!(
                        "        pairs.push((\"{}\".to_string(), {ser}?));\n",
                        p.name
                    ));
                }
            }
            if extra_dry_run {
                out.push_str("        if let Some(dr) = args.dry_run {\n            pairs.push((\"dry_run\".to_string(), serialize_bool(&dr)));\n        }\n");
            }
            if extra_idem {
                out.push_str("        if let Some(ref k) = args.idempotency_key {\n            pairs.push((\"idempotency_key\".to_string(), validate_non_empty(k, \"idempotency_key\")?));\n        }\n");
            }
            out.push_str(&format!(
                "        encode_frame(ctx, \"{wire_method}\", &pairs)\n"
            ));
            out.push_str("    }\n\n");
        }
    }
    out.push_str("}\n");
    out
}

fn generate_ipc_rust(iface: &InterfaceDef, source_sha256: &str) -> String {
    let mut out = String::new();
    out.push_str("// GENERATED BY nervec 0.1.0 — DO NOT EDIT BY HAND.\n");
    out.push_str(&format!(
        "// interface: {}@{}  source_sha256: {}\n",
        iface.name, iface.major, source_sha256
    ));
    out.push_str("#![forbid(unsafe_code)]\n");
    out.push_str("#![allow(non_camel_case_types, non_snake_case)]\n\n");
    out.push_str("pub const INTERFACE_NAME: &str = \"");
    out.push_str(&iface.name);
    out.push_str("\";\n");
    out.push_str(&format!(
        "pub const INTERFACE_MAJOR: u32 = {};\n",
        iface.major
    ));
    out.push_str(&format!(
        "pub const SOURCE_SHA256: &str = \"{source_sha256}\";\n\n"
    ));

    // Embed deterministic machine-readable IPC wire table for independent verification.
    let mut ipc_methods = Vec::new();
    for svc in &iface.services {
        for m in &svc.methods {
            ipc_methods.push(method_schema_json(iface, &svc.name, m));
        }
    }
    let ipc_meta = jobj(vec![
        ("surface", jstr("ipc")),
        (
            "interface",
            jstr(&format!("{}@{}", iface.name, iface.major)),
        ),
        ("methods", JsonValue::Array(ipc_methods)),
        ("types", types_catalog_json(iface)),
    ]);
    let ipc_json = ipc_meta.to_canonical_string();
    let hashes = "#".repeat(raw_string_hashes(&ipc_json));
    out.push_str(&format!(
        "pub const IPC_WIRE_SCHEMA_JSON: &str = r{hashes}\"{ipc_json}\"{hashes};\n\n"
    ));

    out.push_str("#[derive(Clone, Debug, PartialEq, Eq)]\n");
    out.push_str("pub enum Epistemic<T> {\n    Known(T),\n    Pending { how: String },\n    Unknown { reason: String },\n    Withheld { how: String },\n    Stale { value: T, as_of: String },\n    Absent,\n}\n\n");
    out.push_str("#[derive(Clone, Debug, PartialEq, Eq)]\n");
    out.push_str(
        "pub struct Untrusted<T> {\n    pub label: String,\n    pub origin: String,\n    pub untrusted: T,\n}\n\n",
    );
    out.push_str("#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]\n");
    out.push_str("pub struct ScalarInt(i64);\n\n");
    out.push_str("impl ScalarInt {\n");
    out.push_str("    pub const MAX_ABS: i64 = (1_i64 << 53) - 1;\n\n");
    out.push_str("    pub fn new(n: i64) -> Result<Self, String> {\n");
    out.push_str("        if n.unsigned_abs() < (1_u64 << 53) {\n");
    out.push_str("            Ok(Self(n))\n");
    out.push_str("        } else {\n");
    out.push_str("            Err(format!(\n");
    out.push_str(
        "                \"Scalar::Int({n}) must be between -(2^53 - 1) and (2^53 - 1)\"\n",
    );
    out.push_str("            ))\n");
    out.push_str("        }\n");
    out.push_str("    }\n\n");
    out.push_str("    pub fn get(self) -> i64 {\n");
    out.push_str("        self.0\n");
    out.push_str("    }\n");
    out.push_str("}\n\n");
    out.push_str("impl std::fmt::Display for ScalarInt {\n");
    out.push_str("    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n");
    out.push_str("        write!(f, \"{}\", self.0)\n");
    out.push_str("    }\n");
    out.push_str("}\n\n");
    out.push_str("impl TryFrom<i64> for ScalarInt {\n");
    out.push_str("    type Error = String;\n\n");
    out.push_str("    fn try_from(n: i64) -> Result<Self, Self::Error> {\n");
    out.push_str("        Self::new(n)\n");
    out.push_str("    }\n");
    out.push_str("}\n\n");
    out.push_str("#[derive(Clone, Debug, PartialEq, Eq)]\n");
    out.push_str(
        "pub enum Scalar {\n    Bool(bool),\n    Int(ScalarInt),\n    Str(String),\n}\n\n",
    );
    out.push_str("impl Scalar {\n");
    out.push_str("    pub fn int(n: i64) -> Result<Self, String> {\n");
    out.push_str("        ScalarInt::new(n).map(Self::Int)\n");
    out.push_str("    }\n");
    out.push_str("}\n\n");
    out.push_str("impl TryFrom<i64> for Scalar {\n");
    out.push_str("    type Error = String;\n\n");
    out.push_str("    fn try_from(n: i64) -> Result<Self, Self::Error> {\n");
    out.push_str("        Self::int(n)\n");
    out.push_str("    }\n");
    out.push_str("}\n\n");
    out.push_str("#[derive(Clone, Debug, PartialEq, Eq)]\n");
    out.push_str("pub struct WitnessPayload(String);\n\n");
    out.push_str("impl WitnessPayload {\n");
    out.push_str("    pub fn parse(raw: &str) -> Result<Self, String> {\n");
    out.push_str("        if is_single_json_object(raw) {\n");
    out.push_str("            // A request is one line. No string holds a raw line break, so each one is mere spacing.\n");
    out.push_str("            Ok(Self(raw.trim().replace(['\\n', '\\r'], \" \")))\n");
    out.push_str("        } else {\n");
    out.push_str("            Err(\"WitnessPayload must be a single JSON object\".to_string())\n");
    out.push_str("        }\n");
    out.push_str("    }\n\n");
    out.push_str("    pub fn as_json(&self) -> &str {\n");
    out.push_str("        &self.0\n");
    out.push_str("    }\n");
    out.push_str("}\n\n");
    out.push_str(
        "fn scan_root_object(raw: &str, target: Option<&[&str]>) -> Option<Option<String>> {\n",
    );
    out.push_str("    fn skip_ws(b: &[u8], mut i: usize) -> usize {\n");
    out.push_str(
        "        while i < b.len() && matches!(b[i], b' ' | b'\\t' | b'\\r' | b'\\n') {\n",
    );
    out.push_str("            i += 1;\n");
    out.push_str("        }\n");
    out.push_str("        i\n");
    out.push_str("    }\n");
    out.push_str("    fn parse_hex4(b: &[u8], i: usize) -> Option<u32> {\n");
    out.push_str(
        "        if i + 4 > b.len() || !b[i..i + 4].iter().all(u8::is_ascii_hexdigit) {\n",
    );
    out.push_str("            return None;\n");
    out.push_str("        }\n");
    out.push_str("        let hex = std::str::from_utf8(&b[i..i + 4]).ok()?;\n");
    out.push_str("        u32::from_str_radix(hex, 16).ok()\n");
    out.push_str("    }\n");
    out.push_str("    fn scan_string(b: &[u8], mut i: usize) -> Option<(usize, String)> {\n");
    out.push_str("        if b.get(i) != Some(&b'\"') {\n");
    out.push_str("            return None;\n");
    out.push_str("        }\n");
    out.push_str("        i += 1;\n");
    out.push_str("        let mut out = String::new();\n");
    out.push_str("        while i < b.len() {\n");
    out.push_str("            match b[i] {\n");
    out.push_str("                b'\"' => return Some((i + 1, out)),\n");
    out.push_str("                b'\\\\' => {\n");
    out.push_str("                    i += 1;\n");
    out.push_str("                    let esc = *b.get(i)?;\n");
    out.push_str("                    i += 1;\n");
    out.push_str("                    match esc {\n");
    out.push_str("                        b'\"' => out.push('\"'),\n");
    out.push_str("                        b'\\\\' => out.push('\\\\'),\n");
    out.push_str("                        b'/' => out.push('/'),\n");
    out.push_str("                        b'b' => out.push('\\x08'),\n");
    out.push_str("                        b'f' => out.push('\\x0c'),\n");
    out.push_str("                        b'n' => out.push('\\n'),\n");
    out.push_str("                        b'r' => out.push('\\r'),\n");
    out.push_str("                        b't' => out.push('\\t'),\n");
    out.push_str("                        b'u' => {\n");
    out.push_str("                            let code = parse_hex4(b, i)?;\n");
    out.push_str("                            i += 4;\n");
    out.push_str("                            if (0xD800..=0xDBFF).contains(&code) {\n");
    out.push_str("                                if b.get(i..i + 2) != Some(b\"\\\\u\") {\n");
    out.push_str("                                    return None;\n");
    out.push_str("                                }\n");
    out.push_str("                                i += 2;\n");
    out.push_str("                                let low = parse_hex4(b, i)?;\n");
    out.push_str("                                i += 4;\n");
    out.push_str("                                if !(0xDC00..=0xDFFF).contains(&low) {\n");
    out.push_str("                                    return None;\n");
    out.push_str("                                }\n");
    out.push_str("                                let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));\n");
    out.push_str(
        "                                out.push(std::primitive::char::from_u32(combined)?);\n",
    );
    out.push_str("                            } else if (0xDC00..=0xDFFF).contains(&code) {\n");
    out.push_str("                                return None;\n");
    out.push_str("                            } else {\n");
    out.push_str(
        "                                out.push(std::primitive::char::from_u32(code)?);\n",
    );
    out.push_str("                            }\n");
    out.push_str("                        }\n");
    out.push_str("                        _ => return None,\n");
    out.push_str("                    }\n");
    out.push_str("                }\n");
    out.push_str("                c if c < 0x20 => return None,\n");
    out.push_str("                _ => {\n");
    out.push_str("                    let start = i;\n");
    out.push_str("                    while i < b.len() && b[i] != b'\"' && b[i] != b'\\\\' && b[i] >= 0x20 {\n");
    out.push_str("                        i += 1;\n");
    out.push_str("                    }\n");
    out.push_str("                    out.push_str(std::str::from_utf8(&b[start..i]).ok()?);\n");
    out.push_str("                }\n");
    out.push_str("            }\n");
    out.push_str("        }\n");
    out.push_str("        None\n");
    out.push_str("    }\n");
    out.push_str("    fn scan_number(b: &[u8], mut i: usize) -> Option<usize> {\n");
    out.push_str("        let start = i;\n");
    out.push_str("        if b.get(i) == Some(&b'-') {\n");
    out.push_str("            i += 1;\n");
    out.push_str("        }\n");
    out.push_str("        match *b.get(i)? {\n");
    out.push_str("            b'0' => {\n");
    out.push_str("                i += 1;\n");
    out.push_str("                if b.get(i).is_some_and(u8::is_ascii_digit) {\n");
    out.push_str("                    return None;\n");
    out.push_str("                }\n");
    out.push_str("            }\n");
    out.push_str("            b'1'..=b'9' => {\n");
    out.push_str("                i += 1;\n");
    out.push_str("                while i < b.len() && b[i].is_ascii_digit() {\n");
    out.push_str("                    i += 1;\n");
    out.push_str("                }\n");
    out.push_str("            }\n");
    out.push_str("            _ => return None,\n");
    out.push_str("        }\n");
    out.push_str("        if matches!(b.get(i), Some(b'.' | b'e' | b'E')) {\n");
    out.push_str("            return None;\n");
    out.push_str("        }\n");
    out.push_str("        let s = std::str::from_utf8(&b[start..i]).ok()?;\n");
    out.push_str(
        "        if s == \"-0\" || (s.parse::<i64>().is_err() && s.parse::<u64>().is_err()) {\n",
    );
    out.push_str("            return None;\n");
    out.push_str("        }\n");
    out.push_str("        Some(i)\n");
    out.push_str("    }\n");
    out.push_str("    fn scan_value(b: &[u8], i: usize, depth: usize, target: Option<&[&str]>, found: &mut Option<String>) -> Option<usize> {\n");
    out.push_str("        if depth > 64 {\n");
    out.push_str("            return None;\n");
    out.push_str("        }\n");
    out.push_str("        let i = skip_ws(b, i);\n");
    out.push_str("        match *b.get(i)? {\n");
    out.push_str("            b'{' => scan_object(b, i, depth + 1, target, found),\n");
    out.push_str("            b'[' => scan_array(b, i, depth + 1),\n");
    out.push_str("            b'\"' => scan_string(b, i).map(|(next, _)| next),\n");
    out.push_str("            b't' if b[i..].starts_with(b\"true\") => Some(i + 4),\n");
    out.push_str("            b'f' if b[i..].starts_with(b\"false\") => Some(i + 5),\n");
    out.push_str("            b'n' if b[i..].starts_with(b\"null\") => Some(i + 4),\n");
    out.push_str("            b'-' | b'0'..=b'9' => scan_number(b, i),\n");
    out.push_str("            _ => None,\n");
    out.push_str("        }\n");
    out.push_str("    }\n");
    out.push_str("    fn scan_array(b: &[u8], mut i: usize, depth: usize) -> Option<usize> {\n");
    out.push_str("        if depth > 64 || b.get(i) != Some(&b'[') {\n");
    out.push_str("            return None;\n");
    out.push_str("        }\n");
    out.push_str("        i = skip_ws(b, i + 1);\n");
    out.push_str("        if b.get(i) == Some(&b']') {\n");
    out.push_str("            return Some(i + 1);\n");
    out.push_str("        }\n");
    out.push_str("        let mut ignore = None;\n");
    out.push_str("        loop {\n");
    out.push_str("            i = scan_value(b, i, depth, None, &mut ignore)?;\n");
    out.push_str("            i = skip_ws(b, i);\n");
    out.push_str("            match *b.get(i)? {\n");
    out.push_str("                b',' => i += 1,\n");
    out.push_str("                b']' => return Some(i + 1),\n");
    out.push_str("                _ => return None,\n");
    out.push_str("            }\n");
    out.push_str("        }\n");
    out.push_str("    }\n");
    out.push_str("    fn scan_object(b: &[u8], mut i: usize, depth: usize, target: Option<&[&str]>, found: &mut Option<String>) -> Option<usize> {\n");
    out.push_str("        if depth > 64 || b.get(i) != Some(&b'{') {\n");
    out.push_str("            return None;\n");
    out.push_str("        }\n");
    out.push_str("        i = skip_ws(b, i + 1);\n");
    out.push_str("        if b.get(i) == Some(&b'}') {\n");
    out.push_str("            return Some(i + 1);\n");
    out.push_str("        }\n");
    out.push_str("        let mut keys = std::collections::BTreeSet::new();\n");
    out.push_str("        loop {\n");
    out.push_str("            i = skip_ws(b, i);\n");
    out.push_str("            let (next, key) = scan_string(b, i)?;\n");
    out.push_str("            if !keys.insert(key.clone()) {\n");
    out.push_str("                return None;\n");
    out.push_str("            }\n");
    out.push_str("            i = skip_ws(b, next);\n");
    out.push_str("            if b.get(i) != Some(&b':') {\n");
    out.push_str("                return None;\n");
    out.push_str("            }\n");
    out.push_str("            let matched = match target {\n");
    out.push_str(
        "                Some([head, rest @ ..]) if key.as_str() == *head => Some(rest),\n",
    );
    out.push_str("                _ => None,\n");
    out.push_str("            };\n");
    out.push_str("            if let Some([]) = matched {\n");
    out.push_str("                let val_i = skip_ws(b, i + 1);\n");
    out.push_str("                if b.get(val_i) == Some(&b'\"') {\n");
    out.push_str("                    let (after, val) = scan_string(b, val_i)?;\n");
    out.push_str("                    *found = Some(val);\n");
    out.push_str("                    i = after;\n");
    out.push_str("                } else {\n");
    out.push_str("                    i = scan_value(b, i + 1, depth, None, found)?;\n");
    out.push_str("                }\n");
    out.push_str("            } else {\n");
    out.push_str("                i = scan_value(b, i + 1, depth, matched, found)?;\n");
    out.push_str("            }\n");
    out.push_str("            i = skip_ws(b, i);\n");
    out.push_str("            match *b.get(i)? {\n");
    out.push_str("                b',' => i += 1,\n");
    out.push_str("                b'}' => return Some(i + 1),\n");
    out.push_str("                _ => return None,\n");
    out.push_str("            }\n");
    out.push_str("        }\n");
    out.push_str("    }\n");
    out.push_str("    let b = raw.as_bytes();\n");
    out.push_str("    let start = skip_ws(b, 0);\n");
    out.push_str("    let mut found = None;\n");
    out.push_str("    let end = scan_object(b, start, 1, target, &mut found)?;\n");
    out.push_str("    (skip_ws(b, end) == b.len()).then_some(found)\n");
    out.push_str("}\n\n");
    out.push_str("fn is_single_json_object(raw: &str) -> bool {\n");
    out.push_str("    scan_root_object(raw, None).is_some()\n");
    out.push_str("}\n\n");
    out.push_str("fn json_string_at(raw: &str, path: &[&str]) -> Option<String> {\n");
    out.push_str("    scan_root_object(raw, Some(path)).flatten()\n");
    out.push_str("}\n\n");

    for e in &iface.enums {
        out.push_str("#[derive(Clone, Debug, PartialEq, Eq)]\n");
        out.push_str(&format!("pub enum {} {{\n", e.name));
        for v in &e.variants {
            out.push_str(&format!("    {v},\n"));
        }
        out.push_str("}\n\n");
        out.push_str(&format!("impl {} {{\n", e.name));
        out.push_str("    pub fn as_str(&self) -> &'static str {\n");
        if e.variants.is_empty() {
            out.push_str("        match *self {}\n");
        } else {
            out.push_str("        match self {\n");
            for v in &e.variants {
                out.push_str(&format!("            Self::{v} => \"{v}\",\n"));
            }
            out.push_str("        }\n");
        }
        out.push_str("    }\n");
        out.push_str("}\n\n");
    }

    for r in &iface.records {
        out.push_str("#[derive(Clone, Debug, PartialEq, Eq)]\n");
        out.push_str(&format!("pub struct {} {{\n", r.name));
        for f in &r.fields {
            out.push_str(&format!("    pub {}: {},\n", f.name, rust_type_for(&f.ty)));
        }
        out.push_str("}\n\n");
    }

    for svc in &iface.services {
        out.push_str(&format!("pub trait {}Service {{\n", svc.name));
        for m in &svc.methods {
            let eff = m.effect.map(|e| e.as_str()).unwrap_or("R0");
            out.push_str(&format!("    /// Effect class: {eff}\n"));
            let params_str: Vec<String> = m
                .params
                .iter()
                .map(|p| format!("{}: {}", p.name, rust_type_for(&p.ty)))
                .collect();
            out.push_str(&format!(
                "    fn {}(&mut self, {}) -> Result<{}, String>;\n",
                m.name,
                params_str.join(", "),
                rust_type_for(&m.ret)
            ));
        }
        out.push_str("}\n");
    }
    out.push_str(&generate_ipc_client_module(iface));
    out
}

const NON_EMPTY_CLEAN_PATTERN: &str =
    r"^[^\x00-\x1f\x7f-\x9f]*[^\s\x00-\x1f\x7f-\x9f][^\x00-\x1f\x7f-\x9f]*$";
const NERVE_NAME_PATTERN: &str = "^[!-~]{1,256}$";
const DURATION_PATTERN: &str = "^([1-9][0-9]{0,19}ms|[1-9][0-9]{0,16}s|[1-9][0-9]{0,14}m|[1-9][0-9]{0,12}h|[1-9][0-9]{0,11}d)$";
const DURATION_DESCRIPTION: &str = "Positive canonical duration fitting in u64 milliseconds (1ms..=18446744073709551615ms; units ms, s, m, h, d).";
const U64_PATTERN: &str = "^(0|[1-9][0-9]{0,19})$";
const I64_PATTERN: &str = "^(0|-?[1-9][0-9]{0,18})$";
const U128_PATTERN: &str = "^(0|[1-9][0-9]{0,38})$";
const I128_PATTERN: &str = "^(0|-?[1-9][0-9]{0,38})$";
const U64_DESCRIPTION: &str =
    "Canonical unsigned 64-bit decimal integer string (0..=18446744073709551615).";
const I64_DESCRIPTION: &str =
    "Canonical signed 64-bit decimal integer string (-9223372036854775808..=9223372036854775807).";
const U128_DESCRIPTION: &str = "Canonical unsigned 128-bit decimal integer string (0..=340282366920938463463374607431768211455).";
const I128_DESCRIPTION: &str = "Canonical signed 128-bit decimal integer string (-170141183460469231731687303715884105728..=170141183460469231731687303715884105727).";

fn non_empty_clean_schema() -> BTreeMap<String, JsonValue> {
    let mut s = BTreeMap::new();
    s.insert("type".to_string(), jstr("string"));
    s.insert("minLength".to_string(), JsonValue::Int(1));
    s.insert("pattern".to_string(), jstr(NON_EMPTY_CLEAN_PATTERN));
    s
}

fn mcp_type_schema<'a>(
    ty: &'a TypeExpr,
    iface: &'a InterfaceDef,
    depth: usize,
    seen: &mut BTreeSet<&'a str>,
) -> BTreeMap<String, JsonValue> {
    let mut out = BTreeMap::new();
    match ty {
        TypeExpr::Option(inner) => {
            let inner_schema = JsonValue::Object(mcp_type_schema(inner, iface, depth + 1, seen));
            let null_schema = jobj(vec![("type", jstr("null"))]);
            out.insert(
                "anyOf".to_string(),
                JsonValue::Array(vec![inner_schema, null_schema]),
            );
            if inner.is_secret() {
                out.insert("writeOnly".to_string(), JsonValue::Bool(true));
            }
        }
        TypeExpr::List(inner) => {
            out.insert("type".to_string(), jstr("array"));
            out.insert(
                "items".to_string(),
                JsonValue::Object(mcp_type_schema(inner, iface, depth + 1, seen)),
            );
        }
        TypeExpr::Map(inner) => {
            out.insert("type".to_string(), jstr("object"));
            out.insert(
                "propertyNames".to_string(),
                jobj(vec![
                    ("type", jstr("string")),
                    ("minLength", JsonValue::Int(1)),
                    ("maxLength", JsonValue::Int(256)),
                    ("pattern", jstr(NERVE_NAME_PATTERN)),
                ]),
            );
            out.insert(
                "additionalProperties".to_string(),
                JsonValue::Object(mcp_type_schema(inner, iface, depth + 1, seen)),
            );
        }
        TypeExpr::Untrusted(inner) => {
            let mut props = BTreeMap::new();
            props.insert(
                "label".to_string(),
                JsonValue::Object(non_empty_clean_schema()),
            );
            props.insert(
                "origin".to_string(),
                JsonValue::Object(non_empty_clean_schema()),
            );
            props.insert(
                "untrusted".to_string(),
                JsonValue::Object(mcp_type_schema(inner, iface, depth + 1, seen)),
            );
            out.insert("type".to_string(), jstr("object"));
            out.insert("additionalProperties".to_string(), JsonValue::Bool(false));
            out.insert(
                "required".to_string(),
                JsonValue::Array(vec![jstr("label"), jstr("origin"), jstr("untrusted")]),
            );
            out.insert("properties".to_string(), JsonValue::Object(props));
        }
        TypeExpr::Epistemic(inner) => {
            let inner_val = JsonValue::Object(mcp_type_schema(inner, iface, depth + 1, seen));
            let tag = |name: &str| {
                jobj(vec![
                    ("type", jstr("string")),
                    ("enum", JsonValue::Array(vec![jstr(name)])),
                ])
            };
            let str_schema = jobj(vec![("type", jstr("string"))]);
            let variant = |req: Vec<&str>, props: Vec<(&str, JsonValue)>| {
                jobj(vec![
                    ("type", jstr("object")),
                    ("additionalProperties", JsonValue::Bool(false)),
                    (
                        "required",
                        JsonValue::Array(req.into_iter().map(jstr).collect()),
                    ),
                    ("properties", jobj(props)),
                ])
            };
            out.insert(
                "anyOf".to_string(),
                JsonValue::Array(vec![
                    variant(
                        vec!["state", "value"],
                        vec![("state", tag("Known")), ("value", inner_val.clone())],
                    ),
                    variant(
                        vec!["state", "how"],
                        vec![("state", tag("Pending")), ("how", str_schema.clone())],
                    ),
                    variant(
                        vec!["state", "reason"],
                        vec![("state", tag("Unknown")), ("reason", str_schema.clone())],
                    ),
                    variant(
                        vec!["state", "how"],
                        vec![("state", tag("Withheld")), ("how", str_schema.clone())],
                    ),
                    variant(
                        vec!["state", "value", "as_of"],
                        vec![
                            ("state", tag("Stale")),
                            ("value", inner_val),
                            ("as_of", str_schema),
                        ],
                    ),
                    variant(vec!["state"], vec![("state", tag("Absent"))]),
                ]),
            );
        }
        TypeExpr::Page(inner) => {
            let arr = jobj(vec![
                ("type", jstr("array")),
                (
                    "items",
                    JsonValue::Object(mcp_type_schema(inner, iface, depth + 1, seen)),
                ),
            ]);
            let page_obj = jobj(vec![
                ("type", jstr("object")),
                ("required", JsonValue::Array(vec![jstr("items")])),
                ("properties", jobj(vec![("items", arr.clone())])),
            ]);
            out.insert("anyOf".to_string(), JsonValue::Array(vec![arr, page_obj]));
        }
        TypeExpr::Named(n) => match n.as_str() {
            "u8" => {
                out.insert("type".to_string(), jstr("integer"));
                out.insert("minimum".to_string(), JsonValue::Int(0));
                out.insert("maximum".to_string(), JsonValue::Int(i64::from(u8::MAX)));
            }
            "u16" => {
                out.insert("type".to_string(), jstr("integer"));
                out.insert("minimum".to_string(), JsonValue::Int(0));
                out.insert("maximum".to_string(), JsonValue::Int(i64::from(u16::MAX)));
            }
            "u32" => {
                out.insert("type".to_string(), jstr("integer"));
                out.insert("minimum".to_string(), JsonValue::Int(0));
                out.insert("maximum".to_string(), JsonValue::Int(i64::from(u32::MAX)));
            }
            "i32" => {
                out.insert("type".to_string(), jstr("integer"));
                out.insert("minimum".to_string(), JsonValue::Int(i64::from(i32::MIN)));
                out.insert("maximum".to_string(), JsonValue::Int(i64::from(i32::MAX)));
            }
            "u64" => {
                out.insert("type".to_string(), jstr("string"));
                out.insert("pattern".to_string(), jstr(U64_PATTERN));
                out.insert("description".to_string(), jstr(U64_DESCRIPTION));
            }
            "i64" => {
                out.insert("type".to_string(), jstr("string"));
                out.insert("pattern".to_string(), jstr(I64_PATTERN));
                out.insert("description".to_string(), jstr(I64_DESCRIPTION));
            }
            "u128" => {
                out.insert("type".to_string(), jstr("string"));
                out.insert("pattern".to_string(), jstr(U128_PATTERN));
                out.insert("description".to_string(), jstr(U128_DESCRIPTION));
            }
            "i128" => {
                out.insert("type".to_string(), jstr("string"));
                out.insert("pattern".to_string(), jstr(I128_PATTERN));
                out.insert("description".to_string(), jstr(I128_DESCRIPTION));
            }
            "bool" => {
                out.insert("type".to_string(), jstr("boolean"));
            }
            "Duration" => {
                out.insert("type".to_string(), jstr("string"));
                out.insert("pattern".to_string(), jstr(DURATION_PATTERN));
                out.insert("description".to_string(), jstr(DURATION_DESCRIPTION));
            }
            "Text" => {
                out.insert("type".to_string(), jstr("string"));
            }
            "SecretText" => {
                out.insert("type".to_string(), jstr("string"));
                out.insert("minLength".to_string(), JsonValue::Int(1));
                out.insert("writeOnly".to_string(), JsonValue::Bool(true));
            }
            "Name" | "Hash" | "PrincipalRef" | "LeaseId" | "FieldSet" => {
                out.insert("type".to_string(), jstr("string"));
                out.insert("minLength".to_string(), JsonValue::Int(1));
                out.insert("maxLength".to_string(), JsonValue::Int(256));
                out.insert("pattern".to_string(), jstr(NERVE_NAME_PATTERN));
            }
            "RelPath" | "DirHandle" => {
                out.insert("type".to_string(), jstr("string"));
                out.insert("minLength".to_string(), JsonValue::Int(1));
            }
            "Scalar" => {
                out.insert(
                    "anyOf".to_string(),
                    JsonValue::Array(vec![
                        jobj(vec![("type", jstr("boolean"))]),
                        jobj(vec![
                            ("type", jstr("integer")),
                            ("minimum", JsonValue::Int(-MAX_SCALAR_ABS)),
                            ("maximum", JsonValue::Int(MAX_SCALAR_ABS)),
                        ]),
                        jobj(vec![("type", jstr("string"))]),
                    ]),
                );
            }
            "WitnessPayload" => {
                out.insert("type".to_string(), jstr("object"));
            }
            "Timestamp" | "ObjectAlias" | "LeaseAdminHandle" => {
                return non_empty_clean_schema();
            }
            other => {
                if let Some(en) = iface.enums.iter().find(|e| e.name == other) {
                    out.insert("type".to_string(), jstr("string"));
                    out.insert(
                        "enum".to_string(),
                        JsonValue::Array(en.variants.iter().map(|v| jstr(v)).collect()),
                    );
                } else if let Some(rec) = iface.records.iter().find(|r| r.name == other) {
                    out.insert("type".to_string(), jstr("object"));
                    if depth < 32 && seen.insert(rec.name.as_str()) {
                        let mut props = BTreeMap::new();
                        let mut req = Vec::new();
                        for f in &rec.fields {
                            props.insert(
                                f.name.clone(),
                                JsonValue::Object(mcp_type_schema(&f.ty, iface, depth + 1, seen)),
                            );
                            if !f.ty.is_optional() {
                                req.push(jstr(&f.name));
                            }
                        }
                        seen.remove(rec.name.as_str());
                        out.insert("additionalProperties".to_string(), JsonValue::Bool(false));
                        out.insert("properties".to_string(), JsonValue::Object(props));
                        out.insert("required".to_string(), JsonValue::Array(req));
                    }
                } else if other.ends_with("Handle")
                    || other.ends_with("Id")
                    || other.ends_with("Alias")
                    || other.ends_with("Ref")
                {
                    return non_empty_clean_schema();
                } else {
                    out.insert("type".to_string(), jstr("string"));
                }
            }
        },
    }
    out
}

fn generate_mcp_tools(iface: &InterfaceDef) -> String {
    let mut tools = Vec::new();
    for svc in &iface.services {
        for m in &svc.methods {
            let mut props = BTreeMap::new();
            let mut required = Vec::new();
            for p in &m.params {
                let nullable = is_nullable_param(p);
                let mut seen = BTreeSet::new();
                let mut field_schema = mcp_type_schema(&p.ty, iface, 0, &mut seen);
                if nullable && !p.ty.is_optional() {
                    let inner = JsonValue::Object(field_schema);
                    let null_schema = jobj(vec![("type", jstr("null"))]);
                    field_schema = BTreeMap::new();
                    field_schema.insert(
                        "anyOf".to_string(),
                        JsonValue::Array(vec![inner, null_schema]),
                    );
                }
                if let Some(def) = &p.default_value {
                    field_schema.insert("default".to_string(), mcp_default_json(&p.ty, def));
                }
                let wire = p.ty.wire_encoding();
                field_schema.insert("nerve_type".to_string(), jstr(&p.ty.canonical_name()));
                field_schema.insert("wire_encoding".to_string(), jstr(wire));
                if p.ty.is_secret() {
                    field_schema.insert("writeOnly".to_string(), JsonValue::Bool(true));
                }
                props.insert(p.name.clone(), JsonValue::Object(field_schema));
                if !nullable {
                    required.push(jstr(&p.name));
                }
            }
            if m.dry_run && !props.contains_key("dry_run") {
                props.insert(
                    "dry_run".to_string(),
                    jobj(vec![
                        (
                            "anyOf",
                            JsonValue::Array(vec![
                                jobj(vec![("type", jstr("boolean"))]),
                                jobj(vec![("type", jstr("null"))]),
                            ]),
                        ),
                        ("nerve_type", jstr("bool")),
                        ("wire_encoding", jstr("boolean")),
                    ]),
                );
            }
            if m.idempotency_key && !props.contains_key("idempotency_key") {
                props.insert(
                    "idempotency_key".to_string(),
                    jobj(vec![
                        (
                            "anyOf",
                            JsonValue::Array(vec![
                                jobj(vec![("type", jstr("string"))]),
                                jobj(vec![("type", jstr("null"))]),
                            ]),
                        ),
                        ("nerve_type", jstr("Text")),
                        ("wire_encoding", jstr("utf8-string")),
                    ]),
                );
            }
            tools.push(jobj(vec![
                ("name", jstr(&mcp_tool_name(iface, &svc.name, m))),
                ("service", jstr(&svc.name)),
                ("method", jstr(&m.name)),
                (
                    "effect",
                    jstr(m.effect.map(|e| e.as_str()).unwrap_or("UNSET")),
                ),
                ("schema", method_schema_json(iface, &svc.name, m)),
                (
                    "inputSchema",
                    jobj(vec![
                        ("type", jstr("object")),
                        ("additionalProperties", JsonValue::Bool(false)),
                        ("properties", JsonValue::Object(props)),
                        ("required", JsonValue::Array(required)),
                    ]),
                ),
            ]));
        }
    }
    jobj(vec![
        ("surface", jstr("mcp")),
        (
            "interface",
            jstr(&format!("{}@{}", iface.name, iface.major)),
        ),
        ("tools", JsonValue::Array(tools)),
        ("types", types_catalog_json(iface)),
    ])
    .to_canonical_string()
}

pub(crate) fn cli_commands(iface: &InterfaceDef) -> Vec<JsonValue> {
    let mut commands = Vec::new();
    for svc in &iface.services {
        let svc_lower = svc.name.to_ascii_lowercase();
        for m in &svc.methods {
            let mut flags = Vec::new();
            for p in &m.params {
                flags.push(jobj(vec![
                    ("name", jstr(&p.name)),
                    ("flag", jstr(&format!("--{}", p.name.replace('_', "-")))),
                    ("nerve_type", jstr(&p.ty.canonical_name())),
                    ("wire_encoding", jstr(p.ty.wire_encoding())),
                    ("optional", JsonValue::Bool(is_nullable_param(p))),
                ]));
            }
            let has_param = |name: &str| m.params.iter().any(|p| p.name == name);
            if m.dry_run && !has_param("dry_run") {
                flags.push(jobj(vec![
                    ("name", jstr("dry_run")),
                    ("flag", jstr("--dry-run")),
                    ("nerve_type", jstr("bool")),
                    ("wire_encoding", jstr("boolean")),
                    ("optional", JsonValue::Bool(true)),
                ]));
            }
            if m.idempotency_key && !has_param("idempotency_key") {
                flags.push(jobj(vec![
                    ("name", jstr("idempotency_key")),
                    ("flag", jstr("--idempotency-key")),
                    ("nerve_type", jstr("Text")),
                    ("wire_encoding", jstr("utf8-string")),
                    ("optional", JsonValue::Bool(true)),
                ]));
            }
            commands.push(jobj(vec![
                ("command", jstr(&format!("fos {svc_lower} {}", m.name))),
                ("service", jstr(&svc.name)),
                ("method", jstr(&m.name)),
                (
                    "effect",
                    jstr(m.effect.map(|e| e.as_str()).unwrap_or("UNSET")),
                ),
                (
                    "formats",
                    JsonValue::Array(vec![jstr("toon"), jstr("json"), jstr("human")]),
                ),
                ("flags", JsonValue::Array(flags)),
                ("schema", method_schema_json(iface, &svc.name, m)),
            ]));
        }
    }
    commands
}

fn generate_cli_surface(iface: &InterfaceDef) -> String {
    let commands = cli_commands(iface);
    jobj(vec![
        ("surface", jstr("cli")),
        (
            "interface",
            jstr(&format!("{}@{}", iface.name, iface.major)),
        ),
        ("commands", JsonValue::Array(commands)),
        ("types", types_catalog_json(iface)),
    ])
    .to_canonical_string()
}

fn generate_contract_tests(iface: &InterfaceDef) -> String {
    let mut cases = Vec::new();
    for svc in &iface.services {
        for m in &svc.methods {
            cases.push(jobj(vec![
                (
                    "case",
                    jstr(&format!(
                        "{}-{}-surfaces-agree",
                        svc.name.to_ascii_lowercase(),
                        m.name
                    )),
                ),
                ("method", jstr(&m.name)),
                ("invariant", jstr("FOS-INV-21")),
                (
                    "surfaces",
                    JsonValue::Array(vec![jstr("ipc"), jstr("mcp"), jstr("cli")]),
                ),
            ]));
            if !m.requires.is_empty() {
                cases.push(jobj(vec![
                    (
                        "case",
                        jstr(&format!(
                            "{}-{}-missing-grant-denied",
                            svc.name.to_ascii_lowercase(),
                            m.name
                        )),
                    ),
                    ("method", jstr(&m.name)),
                    ("expected_exit", JsonValue::Int(5)),
                    ("expected_class", jstr("denied")),
                    ("expected_wrote", jstr("none")),
                ]));
            }
        }
    }
    jobj(vec![
        (
            "interface",
            jstr(&format!("{}@{}", iface.name, iface.major)),
        ),
        (
            "wide_int_vectors",
            JsonValue::Array(vec![
                jstr("0"),
                jstr("9007199254740992"),
                jstr("9007199254740993"),
                jstr("18446744073709551615"),
            ]),
        ),
        ("wide_int_overflow_reject", jstr("18446744073709551616")),
        ("cases", JsonValue::Array(cases)),
    ])
    .to_canonical_string()
}

fn generate_fuzz_grammar(iface: &InterfaceDef) -> String {
    let mut productions = Vec::new();
    for svc in &iface.services {
        for m in &svc.methods {
            productions.push(method_schema_json(iface, &svc.name, m));
        }
    }
    jobj(vec![
        ("schema", JsonValue::Int(1)),
        (
            "interface",
            jstr(&format!("{}@{}", iface.name, iface.major)),
        ),
        ("productions", JsonValue::Array(productions)),
    ])
    .to_canonical_string()
}

fn generate_confused_deputy(iface: &InterfaceDef) -> String {
    let records: BTreeMap<&str, &crate::ast::RecordDef> =
        iface.records.iter().map(|r| (r.name.as_str(), r)).collect();
    let mut cases = Vec::new();
    for svc in &iface.services {
        for m in &svc.methods {
            for r in &m.requires {
                cases.push(jobj(vec![
                    ("method", jstr(&m.name)),
                    ("attack", jstr("missing-or-foreign-capability")),
                    ("param", jstr(&r.param)),
                    ("required_right", jstr(&format!("{}({})", r.kind, r.right))),
                    ("expected_exit", JsonValue::Int(5)),
                    ("expected_class", jstr("denied")),
                ]));
            }
            if type_contains_untrusted(&m.ret, &records) {
                cases.push(jobj(vec![
                    ("method", jstr(&m.name)),
                    ("attack", jstr("foreign-untrusted-text-prompt-injection")),
                    ("invariant", jstr("FOS-INV-38")),
                    (
                        "rule",
                        jstr("foreign text omitted by default and never enters error.message or commands"),
                    ),
                ]));
            }
        }
    }
    jobj(vec![
        (
            "interface",
            jstr(&format!("{}@{}", iface.name, iface.major)),
        ),
        ("cases", JsonValue::Array(cases)),
    ])
    .to_canonical_string()
}

fn cli_synopsis(service: &str, method: &MethodDef) -> String {
    let mut parts = vec![format!(
        "fos {} {}",
        service.to_ascii_lowercase(),
        method.name
    )];
    for p in &method.params {
        let flag = format!("--{} <{}>", p.name.replace('_', "-"), p.ty.canonical_name());
        parts.push(if p.ty.is_optional() || p.default_value.is_some() {
            format!("[{flag}]")
        } else {
            flag
        });
    }
    let has_param = |name: &str| method.params.iter().any(|p| p.name == name);
    if method.idempotency_key && !has_param("idempotency_key") {
        parts.push("[--idempotency-key <Key>]".into());
    }
    if method.dry_run && !has_param("dry_run") {
        parts.push("[--dry-run]".into());
    }
    parts.push("[--format toon|json|human]".into());
    parts.join(" ")
}

fn generate_reference_md(iface: &InterfaceDef) -> String {
    let mut out = format!(
        "# Nerve interface `{}@{}`\n\nUse `fos capabilities` to check availability and held grants. Save an idempotency key before a live keyed operation. A preview changes no state.\n\n",
        iface.name, iface.major
    );
    for svc in &iface.services {
        out.push_str(&format!("## Service `{}`\n\n", svc.name));
        for m in &svc.methods {
            let eff = m.effect.map(|e| e.as_str()).unwrap_or("UNSET");
            out.push_str(&format!("### `{}` (`{eff}`)\n\n", m.name));
            out.push_str(&format!("`{}`\n\n", cli_synopsis(&svc.name, m)));
            for d in &m.doc {
                out.push_str(&format!("{d}\n"));
            }
            out.push_str("\n- Returns `");
            out.push_str(&m.ret.canonical_name());
            out.push_str("`\n");
            if !m.params.is_empty() {
                out.push_str("- Parameters\n");
                for p in &m.params {
                    out.push_str(&format!(
                        "  - `{}` uses `{}` (`{}`){}\n",
                        p.name,
                        p.ty.canonical_name(),
                        p.ty.wire_encoding(),
                        p.default_value
                            .as_ref()
                            .map_or_else(String::new, |v| format!(", default `{v}`"))
                    ));
                }
            }
            out.push('\n');
        }
    }
    out
}

/// Generate all 8 deterministic Nerve artifacts from a validated AST.
pub fn generate_bundle(iface: &InterfaceDef, source_text: &str) -> GeneratedBundle {
    let source_sha256 = sha256_hex(source_text.as_bytes());
    let mut files = BTreeMap::new();
    files.insert(
        "ipc_binding.rs".to_string(),
        generate_ipc_rust(iface, &source_sha256),
    );
    files.insert("mcp_tools.json".to_string(), generate_mcp_tools(iface));
    files.insert("cli_surface.json".to_string(), generate_cli_surface(iface));
    files.insert(
        "contract_tests.json".to_string(),
        generate_contract_tests(iface),
    );
    files.insert(
        "fuzz_grammar.json".to_string(),
        generate_fuzz_grammar(iface),
    );
    files.insert(
        "confused_deputy.json".to_string(),
        generate_confused_deputy(iface),
    );
    files.insert("reference.md".to_string(), generate_reference_md(iface));

    let mut artifact_hashes = BTreeMap::new();
    for (name, body) in &files {
        artifact_hashes.insert(name.clone(), jstr(&sha256_hex(body.as_bytes())));
    }
    let manifest_val = jobj(vec![
        ("schema", JsonValue::Int(1)),
        ("compiler", jstr("nervec-0.1.0")),
        (
            "interface",
            jstr(&format!("{}@{}", iface.name, iface.major)),
        ),
        ("source_sha256", jstr(&source_sha256)),
        ("artifact_count", JsonValue::Int((files.len() + 1) as i64)),
        ("artifacts", JsonValue::Object(artifact_hashes)),
    ]);
    let manifest_str = manifest_val.to_canonical_string();
    let manifest_sha256 = sha256_hex(manifest_str.as_bytes());
    files.insert("manifest.json".to_string(), manifest_str);

    GeneratedBundle {
        files,
        manifest_sha256,
        source_sha256,
    }
}

pub fn write_bundle(bundle: &GeneratedBundle, out_dir: &Path) -> Result<(), String> {
    if bundle.files.len() != REQUIRED_EIGHT_ARTIFACTS.len()
        || !REQUIRED_EIGHT_ARTIFACTS
            .iter()
            .all(|name| bundle.files.contains_key(*name))
    {
        return Err("expected the exact generated artifact inventory".into());
    }
    fs::create_dir_all(out_dir).map_err(|e| {
        format!(
            "failed to create output directory {}: {e}",
            out_dir.display()
        )
    })?;
    if !out_dir.symlink_metadata().is_ok_and(|m| m.is_dir())
        || fs::read_dir(out_dir)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        return Err("select a fresh, empty output directory for the bundle".into());
    }
    // The fixed inventory puts the manifest last. Never truncate an existing output.
    for name in REQUIRED_EIGHT_ARTIFACTS {
        let dest = out_dir.join(name);
        fs::File::create_new(&dest)
            .and_then(|mut file| {
                file.write_all(bundle.files[name].as_bytes())?;
                file.sync_all()
            })
            .map_err(|e| format!("failed to write {}: {e}", dest.display()))?;
    }
    fs::File::open(out_dir)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| format!("failed to sync output directory {}: {e}", out_dir.display()))?;
    Ok(())
}

/// Independently verify all eight generated Nerve outputs in `out_dir` (`fos-5pe`, §23.2).
/// Checks presence and non-emptiness of all eight artifacts independently of `manifest.json`
/// (so dropping `manifest.json` itself is diagnosed cleanly), verifies SHA-256 digests of the
/// seven sibling artifacts against `manifest.json`, and rejects unexpected/foreign files.
pub fn verify_bundle_inventory(
    out_dir: &Path,
) -> Result<BundleInventoryReport, Box<BundleInventoryReport>> {
    read_verified_bundle(out_dir).map(|(report, _)| report)
}

type ArtifactBytes = BTreeMap<&'static str, Vec<u8>>;

fn read_verified_bundle(
    out_dir: &Path,
) -> Result<(BundleInventoryReport, ArtifactBytes), Box<BundleInventoryReport>> {
    let mut present = Vec::new();
    let mut missing = Vec::new();
    let mut digest_mismatches = Vec::new();
    let mut unexpected_files = Vec::new();
    let mut first_mismatch: Option<String> = None;

    let mut set_first = |msg: String| {
        if first_mismatch.is_none() {
            first_mismatch = Some(msg);
        }
    };

    // 1. Check all eight required files independently by canonical filename.
    let mut file_bytes = ArtifactBytes::new();
    let regular_dir = out_dir.symlink_metadata().is_ok_and(|m| m.is_dir());
    for &artifact in &REQUIRED_EIGHT_ARTIFACTS {
        let p = out_dir.join(artifact);
        if !regular_dir || !p.symlink_metadata().is_ok_and(|m| m.is_file()) {
            missing.push(artifact.to_string());
            set_first(format!("MissingArtifact:{artifact}"));
            continue;
        }
        match fs::read(&p) {
            Ok(bytes) if !bytes.is_empty() => {
                present.push(artifact.to_string());
                file_bytes.insert(artifact, bytes);
            }
            Ok(_) => {
                missing.push(artifact.to_string());
                set_first(format!("EmptyArtifact:{artifact}"));
            }
            Err(_) => {
                missing.push(artifact.to_string());
                set_first(format!("MissingArtifact:{artifact}"));
            }
        }
    }

    // 2. Reject any unexpected/foreign files inside `out_dir`.
    if regular_dir && let Ok(entries) = fs::read_dir(out_dir) {
        let mut names = Vec::new();
        for entry in entries {
            match entry {
                Ok(e) => names.push(e.file_name().to_string_lossy().into_owned()),
                Err(_) => set_first("UnreadableBundleEntry".into()),
            }
        }
        names.sort();
        for name in names {
            if !REQUIRED_EIGHT_ARTIFACTS.contains(&name.as_str()) {
                set_first(format!("UnexpectedArtifact:{name}"));
                unexpected_files.push(name);
            }
        }
    } else {
        set_first("UnreadableBundle".into());
    }

    // 3. Validate manifest.json structure, artifact_count == 8, and exact SHA-256 digests.
    let mut interface = None;
    let mut manifest_sha256 = None;
    if let Some(mbytes) = file_bytes.get("manifest.json") {
        manifest_sha256 = Some(sha256_hex(mbytes));
        match std::str::from_utf8(mbytes)
            .ok()
            .and_then(|s| parse_json(s).ok())
        {
            Some(manifest) => {
                interface = manifest
                    .get("interface")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string);
                let source = manifest.get("source_sha256").and_then(JsonValue::as_str);
                let header = format!(
                    "// interface: {}  source_sha256: {}",
                    interface.as_deref().unwrap_or_default(),
                    source.unwrap_or_default()
                );
                if manifest.get("schema").and_then(JsonValue::as_i64) != Some(1)
                    || manifest.get("compiler").and_then(JsonValue::as_str) != Some("nervec-0.1.0")
                    || interface.as_deref().is_none_or(str::is_empty)
                    || source
                        .is_none_or(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
                    || file_bytes.get("ipc_binding.rs").is_some_and(|bytes| {
                        std::str::from_utf8(bytes)
                            .ok()
                            .and_then(|s| s.lines().nth(1))
                            != Some(header.as_str())
                    })
                {
                    set_first("ManifestIdentityMismatch".into());
                    digest_mismatches.push("manifest.json:identity".into());
                }
                if manifest.get("artifact_count").and_then(JsonValue::as_i64)
                    != Some(REQUIRED_EIGHT_ARTIFACTS.len() as i64)
                {
                    set_first("ManifestArtifactCountMismatch".to_string());
                    digest_mismatches.push("manifest.json:artifact_count".to_string());
                }
                match manifest.get("artifacts").and_then(JsonValue::as_object) {
                    Some(art_map) => {
                        for &artifact in &REQUIRED_EIGHT_ARTIFACTS {
                            if artifact == "manifest.json" {
                                continue;
                            }
                            let expected_hex = art_map.get(artifact).and_then(JsonValue::as_str);
                            match (expected_hex, file_bytes.get(artifact)) {
                                (Some(exp), Some(bytes)) => {
                                    let obs = sha256_hex(bytes);
                                    if obs != exp {
                                        set_first(format!("DigestMismatch:{artifact}"));
                                        digest_mismatches.push(artifact.to_string());
                                    } else if artifact.ends_with(".json") {
                                        let doc = std::str::from_utf8(bytes)
                                            .ok()
                                            .and_then(|s| parse_json(s).ok());
                                        if doc
                                            .as_ref()
                                            .and_then(|v| v.get("interface"))
                                            .and_then(JsonValue::as_str)
                                            != interface.as_deref()
                                        {
                                            set_first(format!("InterfaceMismatch:{artifact}"));
                                            digest_mismatches.push(format!("{artifact}:interface"));
                                        }
                                    }
                                }
                                (None, _) => {
                                    set_first(format!("ManifestOmitsArtifact:{artifact}"));
                                    digest_mismatches.push(artifact.to_string());
                                }
                                (Some(_), None) => {
                                    // Already recorded in `missing` above.
                                }
                            }
                        }
                        for key in art_map.keys() {
                            if !REQUIRED_EIGHT_ARTIFACTS.contains(&key.as_str())
                                || key == "manifest.json"
                            {
                                set_first(format!("ManifestUnexpectedArtifact:{key}"));
                                digest_mismatches.push(format!("manifest.json:{key}"));
                            }
                        }
                    }
                    None => {
                        set_first("MalformedManifest:missing_artifacts_map".to_string());
                        digest_mismatches.push("manifest.json:artifacts".to_string());
                    }
                }
            }
            None => {
                set_first("MalformedManifest:invalid_json".to_string());
                digest_mismatches.push("manifest.json".to_string());
            }
        }
    }

    let report = BundleInventoryReport {
        expected: REQUIRED_EIGHT_ARTIFACTS.len(),
        present,
        missing,
        digest_mismatches,
        unexpected_files,
        interface,
        manifest_sha256,
        first_mismatch,
    };
    if report.missing.is_empty()
        && report.digest_mismatches.is_empty()
        && report.unexpected_files.is_empty()
        && report.present.len() == REQUIRED_EIGHT_ARTIFACTS.len()
        && report.first_mismatch.is_none()
    {
        Ok((report, file_bytes))
    } else {
        Err(Box::new(report))
    }
}

fn is_canonical_signed_int_str<T: std::str::FromStr>(s: &str) -> bool {
    if s == "0" {
        return true;
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    s.parse::<T>().is_ok()
}

fn is_canonical_u128_str(s: &str) -> bool {
    if s == "0" {
        return true;
    }
    if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    s.parse::<u128>().is_ok()
}

pub fn is_valid_duration_str(s: &str) -> bool {
    duration_ms(s).is_some()
}

pub(crate) fn duration_ms(s: &str) -> Option<u64> {
    let (digits, scale) = if let Some(d) = s.strip_suffix("ms") {
        (d, 1)
    } else {
        let (unit, digits) = s.as_bytes().split_last()?;
        let scale = match unit {
            b's' => 1_000,
            b'm' => 60_000,
            b'h' => 3_600_000,
            b'd' => 86_400_000,
            _ => return None,
        };
        (std::str::from_utf8(digits).ok()?, scale)
    };
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits
        .parse::<u64>()
        .ok()?
        .checked_mul(scale)
        .filter(|ms| *ms > 0)
}

pub(crate) fn is_valid_nerve_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_graphic())
}

pub(crate) fn is_non_empty_clean_str(s: &str) -> bool {
    !s.trim().is_empty() && !s.chars().any(char::is_control)
}

#[derive(Clone, Debug)]
pub(crate) struct WireRecordField {
    pub name: String,
    pub ty: TypeExpr,
    pub nullable: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct WireTypeCatalog {
    pub enums: BTreeMap<String, Vec<String>>,
    pub records: BTreeMap<String, Vec<WireRecordField>>,
}

impl WireTypeCatalog {
    pub(crate) fn from_interface(iface: &InterfaceDef) -> Self {
        let mut enums = BTreeMap::new();
        for e in &iface.enums {
            enums.insert(e.name.clone(), e.variants.clone());
        }
        let mut records = BTreeMap::new();
        for r in &iface.records {
            let fields = r
                .fields
                .iter()
                .map(|f| WireRecordField {
                    name: f.name.clone(),
                    ty: f.ty.clone(),
                    nullable: f.ty.is_optional(),
                })
                .collect();
            records.insert(r.name.clone(), fields);
        }
        Self { enums, records }
    }

    fn from_artifact_root(root: &JsonValue) -> Result<Self, String> {
        let mut out = Self::default();
        let Some(types) = root.get("types").and_then(JsonValue::as_object) else {
            return Ok(out);
        };
        if let Some(enums_obj) = types.get("enums").and_then(JsonValue::as_object) {
            for (ename, variants_val) in enums_obj {
                let arr = variants_val
                    .as_array()
                    .ok_or_else(|| format!("enum `{ename}` variants must be an array"))?;
                let mut variants = Vec::with_capacity(arr.len());
                for v in arr {
                    variants.push(
                        v.as_str()
                            .ok_or_else(|| format!("enum `{ename}` variant must be a string"))?
                            .to_string(),
                    );
                }
                out.enums.insert(ename.clone(), variants);
            }
        }
        if let Some(records_obj) = types.get("records").and_then(JsonValue::as_object) {
            for (rname, fields_val) in records_obj {
                let arr = fields_val
                    .as_array()
                    .ok_or_else(|| format!("record `{rname}` fields must be an array"))?;
                let mut fields = Vec::with_capacity(arr.len());
                for f in arr {
                    let fname = f
                        .get("name")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| format!("record `{rname}` field missing name"))?
                        .to_string();
                    let ftype_str = f
                        .get("type")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| format!("record `{rname}` field `{fname}` missing type"))?;
                    let ty = parse_canonical_type_expr(ftype_str)?;
                    let nullable = f
                        .get("nullable")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or_else(|| ty.is_optional());
                    fields.push(WireRecordField {
                        name: fname,
                        ty,
                        nullable,
                    });
                }
                out.records.insert(rname.clone(), fields);
            }
        }
        Ok(out)
    }
}

pub(crate) fn parse_canonical_type_expr(s: &str) -> Result<TypeExpr, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty type expression".into());
    }
    if let Some(inner) = s.strip_prefix("Option<").and_then(|r| r.strip_suffix('>')) {
        return Ok(TypeExpr::Option(Box::new(parse_canonical_type_expr(
            inner,
        )?)));
    }
    if let Some(inner) = s.strip_prefix("page<").and_then(|r| r.strip_suffix('>')) {
        return Ok(TypeExpr::Page(Box::new(parse_canonical_type_expr(inner)?)));
    }
    if let Some(inner) = s.strip_prefix("Map<").and_then(|r| r.strip_suffix('>')) {
        return Ok(TypeExpr::Map(Box::new(parse_canonical_type_expr(inner)?)));
    }
    if let Some(inner) = s
        .strip_prefix("Epistemic<")
        .and_then(|r| r.strip_suffix('>'))
    {
        return Ok(TypeExpr::Epistemic(Box::new(parse_canonical_type_expr(
            inner,
        )?)));
    }
    if let Some(inner) = s
        .strip_prefix("Untrusted<")
        .and_then(|r| r.strip_suffix('>'))
    {
        return Ok(TypeExpr::Untrusted(Box::new(parse_canonical_type_expr(
            inner,
        )?)));
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return Ok(TypeExpr::List(Box::new(parse_canonical_type_expr(inner)?)));
    }
    Ok(TypeExpr::Named(s.to_string()))
}

pub(crate) fn validate_wire_type_value(
    name: &str,
    ty: &TypeExpr,
    nullable: bool,
    val: &JsonValue,
    catalog: &WireTypeCatalog,
) -> Result<(), String> {
    validate_wire_type_value_depth(name, ty, nullable, val, catalog, 0)
}

fn validate_wire_type_value_depth(
    name: &str,
    ty: &TypeExpr,
    nullable: bool,
    val: &JsonValue,
    catalog: &WireTypeCatalog,
    depth: usize,
) -> Result<(), String> {
    if depth > 64 {
        return Err(format!("argument `{name}` exceeds maximum nesting depth"));
    }
    if matches!(val, JsonValue::Null) {
        if nullable || ty.is_optional() {
            return Ok(());
        }
        return Err(format!(
            "argument `{name}` does not allow null (not an Option<...> type)"
        ));
    }
    match ty {
        TypeExpr::Option(inner) => {
            validate_wire_type_value_depth(name, inner, false, val, catalog, depth + 1)
        }
        TypeExpr::List(inner) => match val {
            JsonValue::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    validate_wire_type_value_depth(
                        &format!("{name}[{idx}]"),
                        inner,
                        inner.is_optional(),
                        item,
                        catalog,
                        depth + 1,
                    )?;
                }
                Ok(())
            }
            _ => Err(format!(
                "argument `{name}` expected JSON array, got {val:?}"
            )),
        },
        TypeExpr::Map(inner) => match val {
            JsonValue::Object(map) => {
                for (k, v) in map {
                    if !is_valid_nerve_name(k) {
                        return Err(format!(
                            "argument `{name}` has invalid map key `{k}`: expected Name of 1..=256 visible ASCII chars without spaces"
                        ));
                    }
                    validate_wire_type_value_depth(
                        &format!("{name}.{k}"),
                        inner,
                        inner.is_optional(),
                        v,
                        catalog,
                        depth + 1,
                    )?;
                }
                Ok(())
            }
            _ => Err(format!(
                "argument `{name}` expected JSON object, got {val:?}"
            )),
        },
        TypeExpr::Untrusted(inner) => {
            if matches!(inner.as_ref(), TypeExpr::Named(n) if n == "Text") {
                if is_foreign_text_wrapper(val) {
                    Ok(())
                } else {
                    Err(format!(
                        "argument `{name}` expected foreign-text wrapper {{label, origin, untrusted}}, got {val:?}"
                    ))
                }
            } else {
                let Some(map) = val.as_object() else {
                    return Err(format!(
                        "argument `{name}` expected foreign-text wrapper {{label, origin, untrusted}}, got {val:?}"
                    ));
                };
                let label_ok = map
                    .get("label")
                    .and_then(JsonValue::as_str)
                    .is_some_and(is_non_empty_clean_str);
                let origin_ok = map
                    .get("origin")
                    .and_then(JsonValue::as_str)
                    .is_some_and(is_non_empty_clean_str);
                let Some(inner_val) = map.get("untrusted") else {
                    return Err(format!(
                        "argument `{name}` missing `untrusted` wrapper field"
                    ));
                };
                if map.len() != 3 || !label_ok || !origin_ok {
                    return Err(format!(
                        "argument `{name}` expected foreign-text wrapper {{label, origin, untrusted}}, got {val:?}"
                    ));
                }
                validate_wire_type_value_depth(
                    &format!("{name}.untrusted"),
                    inner,
                    inner.is_optional(),
                    inner_val,
                    catalog,
                    depth + 1,
                )
            }
        }
        TypeExpr::Epistemic(inner) => match EpistemicValue::from_json(val) {
            Ok(EpistemicValue::Known(v) | EpistemicValue::Stale { value: v, .. }) => {
                validate_wire_type_value_depth(
                    &format!("{name}.value"),
                    inner,
                    inner.is_optional(),
                    &v,
                    catalog,
                    depth + 1,
                )
            }
            Ok(
                EpistemicValue::Pending { .. }
                | EpistemicValue::Unknown { .. }
                | EpistemicValue::Withheld { .. }
                | EpistemicValue::Absent,
            ) => Ok(()),
            Err(why) => Err(format!("argument `{name}` invalid epistemic value: {why}")),
        },
        TypeExpr::Page(inner) => match val {
            JsonValue::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    validate_wire_type_value_depth(
                        &format!("{name}[{idx}]"),
                        inner,
                        inner.is_optional(),
                        item,
                        catalog,
                        depth + 1,
                    )?;
                }
                Ok(())
            }
            JsonValue::Object(map) => match map.get("items").and_then(JsonValue::as_array) {
                Some(items) => {
                    for (idx, item) in items.iter().enumerate() {
                        validate_wire_type_value_depth(
                            &format!("{name}.items[{idx}]"),
                            inner,
                            inner.is_optional(),
                            item,
                            catalog,
                            depth + 1,
                        )?;
                    }
                    Ok(())
                }
                None => Err(format!(
                    "argument `{name}` expected page array or object with `items` array"
                )),
            },
            _ => Err(format!("argument `{name}` expected page, got {val:?}")),
        },
        TypeExpr::Named(n) => match n.as_str() {
            "u8" => check_wire_value(name, "u8-integer", false, val),
            "u16" => check_wire_value(name, "u16-integer", false, val),
            "u32" => check_wire_value(name, "u32-integer", false, val),
            "i32" => check_wire_value(name, "i32-integer", false, val),
            "u64" => check_wire_value(name, "u64-decimal-string", false, val),
            "i64" => check_wire_value(name, "i64-decimal-string", false, val),
            "u128" => check_wire_value(name, "u128-decimal-string", false, val),
            "i128" => check_wire_value(name, "i128-decimal-string", false, val),
            "bool" => check_wire_value(name, "boolean", false, val),
            "Duration" => check_wire_value(name, "duration-string", false, val),
            "Text" => check_wire_value(name, "utf8-string", false, val),
            "SecretText" => match val {
                JsonValue::Str(s) if !s.is_empty() => Ok(()),
                _ => Err(format!(
                    "argument `{name}` expected non-empty secret string, got {val:?}"
                )),
            },
            "Name" | "Hash" | "PrincipalRef" | "LeaseId" | "FieldSet" => match val {
                JsonValue::Str(s) if is_valid_nerve_name(s) => Ok(()),
                _ => Err(format!(
                    "argument `{name}` expected non-empty {n} of 1..=256 visible ASCII chars without spaces, got {val:?}"
                )),
            },
            "RelPath" | "DirHandle" => match val {
                JsonValue::Str(s) if !s.is_empty() => Ok(()),
                _ => Err(format!(
                    "argument `{name}` expected non-empty {n} string, got {val:?}"
                )),
            },
            "Scalar" => check_wire_value(name, "scalar", false, val),
            "WitnessPayload" => check_wire_value(name, "object", false, val),
            "Timestamp" | "ObjectAlias" | "LeaseAdminHandle" => match val {
                JsonValue::Str(s) if is_non_empty_clean_str(s) => Ok(()),
                _ => Err(format!(
                    "argument `{name}` expected non-empty control-free {n} string, got {val:?}"
                )),
            },
            other => {
                if let Some(variants) = catalog.enums.get(other) {
                    match val {
                        JsonValue::Str(s) if variants.iter().any(|v| v == s) => Ok(()),
                        _ => Err(format!(
                            "argument `{name}` expected declared variant of enum `{other}` ({:?}), got {val:?}",
                            variants
                        )),
                    }
                } else if let Some(fields) = catalog.records.get(other) {
                    let Some(map) = val.as_object() else {
                        return Err(format!(
                            "argument `{name}` expected JSON object for record `{other}`, got {val:?}"
                        ));
                    };
                    for k in map.keys() {
                        if !fields.iter().any(|f| f.name == *k) {
                            return Err(format!(
                                "argument `{name}` record `{other}` rejected unknown field `{k}`"
                            ));
                        }
                    }
                    for f in fields {
                        match map.get(&f.name) {
                            Some(fval) => validate_wire_type_value_depth(
                                &format!("{name}.{}", f.name),
                                &f.ty,
                                f.nullable,
                                fval,
                                catalog,
                                depth + 1,
                            )?,
                            None if !f.nullable => {
                                return Err(format!(
                                    "argument `{name}` record `{other}` missing required field `{}`",
                                    f.name
                                ));
                            }
                            None => {}
                        }
                    }
                    Ok(())
                } else if other.ends_with("Handle")
                    || other.ends_with("Id")
                    || other.ends_with("Alias")
                    || other.ends_with("Ref")
                {
                    match val {
                        JsonValue::Str(s) if is_non_empty_clean_str(s) => Ok(()),
                        _ => Err(format!(
                            "argument `{name}` expected non-empty control-free {other} string, got {val:?}"
                        )),
                    }
                } else {
                    Err(format!(
                        "argument `{name}` references undeclared type `{other}`"
                    ))
                }
            }
        },
    }
}

fn check_wire_value(
    name: &str,
    encoding: &str,
    nullable: bool,
    val: &JsonValue,
) -> Result<(), String> {
    if nullable && matches!(val, JsonValue::Null) {
        return Ok(());
    }
    match encoding {
        "u64-decimal-string" => match val {
            JsonValue::Str(s) => parse_canonical_u64_str(s).map(|_| ()),
            _ => Err(format!(
                "argument `{name}` expected quoted canonical u64 decimal string, got {val:?}"
            )),
        },
        "i64-decimal-string" => match val {
            JsonValue::Str(s) if is_canonical_signed_int_str::<i64>(s) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected quoted canonical i64 decimal string, got {val:?}"
            )),
        },
        "u128-decimal-string" => match val {
            JsonValue::Str(s) if is_canonical_u128_str(s) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected quoted canonical u128 decimal string, got {val:?}"
            )),
        },
        "i128-decimal-string" => match val {
            JsonValue::Str(s) if is_canonical_signed_int_str::<i128>(s) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected quoted canonical i128 decimal string, got {val:?}"
            )),
        },
        "u8-integer" => match val {
            JsonValue::Int(n) if *n >= 0 && *n <= i64::from(u8::MAX) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected unsigned u8 integer (0..=255), got {val:?}"
            )),
        },
        "u16-integer" => match val {
            JsonValue::Int(n) if *n >= 0 && *n <= i64::from(u16::MAX) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected unsigned u16 integer (0..=65535), got {val:?}"
            )),
        },
        "u32-integer" => match val {
            JsonValue::Int(n) if *n >= 0 && *n <= i64::from(u32::MAX) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected unsigned u32 integer, got {val:?}"
            )),
        },
        "i32-integer" => match val {
            JsonValue::Int(n) if *n >= i64::from(i32::MIN) && *n <= i64::from(i32::MAX) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected signed i32 integer, got {val:?}"
            )),
        },
        "boolean" => match val {
            JsonValue::Bool(_) => Ok(()),
            _ => Err(format!("argument `{name}` expected boolean, got {val:?}")),
        },
        "duration-string" => match val {
            JsonValue::Str(s) if is_valid_duration_str(s) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected positive duration string like \"30m\", got {val:?}"
            )),
        },
        "utf8-string" => match val {
            JsonValue::Str(_) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected string ({encoding}), got {val:?}"
            )),
        },
        "untrusted-string" => {
            if is_foreign_text_wrapper(val) {
                Ok(())
            } else {
                Err(format!(
                    "argument `{name}` expected foreign-text wrapper {{label, origin, untrusted}}, got {val:?}"
                ))
            }
        }
        "identifier-string" | "capability-handle" | "rfc3339-timestamp" => match val {
            JsonValue::Str(s) if is_non_empty_clean_str(s) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected non-empty control-free string ({encoding}), got {val:?}"
            )),
        },
        "array" => match val {
            JsonValue::Array(_) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected JSON array, got {val:?}"
            )),
        },
        "object" => match val {
            JsonValue::Object(_) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected JSON object, got {val:?}"
            )),
        },
        "scalar" => match val {
            JsonValue::Bool(_) | JsonValue::Str(_) => Ok(()),
            JsonValue::Int(n) if is_valid_scalar_int(*n) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected boolean, integer in -{MAX_SCALAR_ABS}..={MAX_SCALAR_ABS}, or string, got {val:?}"
            )),
        },
        "record-or-enum" | "epistemic-tagged-record" | "page" => match val {
            JsonValue::Object(_) | JsonValue::Str(_) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected object or enum string ({encoding}), got {val:?}"
            )),
        },
        other => Err(format!(
            "argument `{name}` has unrecognized wire encoding `{other}`"
        )),
    }
}

struct ExtractedParam {
    name: String,
    ty: TypeExpr,
    encoding: String,
    optional: bool,
    nullable: bool,
}

struct ExtractedMethodSchema {
    params: Vec<ExtractedParam>,
    ret: TypeExpr,
    dry_run: bool,
    idempotency_key: bool,
}

/// Keys that distinguish a generic replay wrapper (`ReplayFields`) from a method's own reply.
pub(crate) const REPLAY_WRAPPER_TRIGGER_KEYS: [&str; 4] = [
    "effect_repeated",
    "request_compared",
    "execution_count",
    "receipt",
];

pub(crate) fn has_replay_wrapper(
    data: &JsonValue,
    ret: &TypeExpr,
    catalog: &WireTypeCatalog,
) -> bool {
    let Some(map) = data.as_object() else {
        return false;
    };
    if !catalog.records.contains_key("ReplayFields")
        || matches!(ret, TypeExpr::Named(n) if n == "OperationReport")
    {
        return false;
    }
    REPLAY_WRAPPER_TRIGGER_KEYS
        .iter()
        .any(|k| map.contains_key(*k))
}

pub(crate) fn record_declares_field(
    ty: &TypeExpr,
    field_name: &str,
    catalog: &WireTypeCatalog,
) -> bool {
    let TypeExpr::Named(rec_name) = ty else {
        return false;
    };
    catalog
        .records
        .get(rec_name.as_str())
        .is_some_and(|fields| fields.iter().any(|f| f.name == field_name))
}

/// Validate all six fields declared in `ReplayFields` on a repeated-call reply object.
pub(crate) fn validate_replay_fields(
    map: &BTreeMap<String, JsonValue>,
    catalog: &WireTypeCatalog,
) -> Result<(), String> {
    let Some(fields) = catalog.records.get("ReplayFields") else {
        return Err("interface does not declare `ReplayFields`".to_string());
    };
    for f in fields {
        match map.get(&f.name) {
            Some(val) => validate_wire_type_value(
                &format!("data.{}", f.name),
                &f.ty,
                f.nullable,
                val,
                catalog,
            )?,
            None if !f.nullable => {
                return Err(format!("replay reply missing required field `{}`", f.name));
            }
            None => {}
        }
    }
    if map.get("replayed") != Some(&JsonValue::Bool(true)) {
        return Err("replay reply must set `replayed` to true".to_string());
    }
    if map.get("effect_repeated") != Some(&JsonValue::Bool(false)) {
        return Err("replay reply must set `effect_repeated` to false".to_string());
    }
    Ok(())
}

fn validate_reply_against_schema(
    label: &str,
    ret: &TypeExpr,
    dry_run: bool,
    method_dry_run: bool,
    method_keyed: bool,
    data: &JsonValue,
    catalog: &WireTypeCatalog,
) -> Result<(), String> {
    if dry_run {
        if !method_dry_run {
            return Err(format!("{label}: method does not declare `dry_run`"));
        }
        if data.get("dry_run") != Some(&JsonValue::Bool(true)) {
            return Err(format!("{label}: preview reply must set `dry_run` to true"));
        }
        if catalog.records.contains_key("PreviewReport")
            && (data.get("effect").is_some() || !record_declares_field(ret, "dry_run", catalog))
        {
            return validate_wire_type_value(
                "data",
                &TypeExpr::Named("PreviewReport".to_string()),
                false,
                data,
                catalog,
            )
            .map_err(|e| format!("{label}: preview reply mismatch: {e}"));
        }
        return validate_wire_type_value("data", ret, false, data, catalog)
            .map_err(|e| format!("{label}: self-preview reply mismatch: {e}"));
    }

    if has_replay_wrapper(data, ret, catalog) {
        if !method_keyed {
            return Err(format!(
                "{label}: non-keyed method returned replay wrapper fields"
            ));
        }
        let map = data.as_object().expect("replay wrapper is object");
        validate_replay_fields(map, catalog)
            .map_err(|e| format!("{label}: replay fields mismatch: {e}"))?;
        let receipt = map
            .get("receipt")
            .ok_or_else(|| format!("{label}: replay reply missing `receipt`"))?;
        validate_wire_type_value("data.receipt", ret, false, receipt, catalog)
            .map_err(|e| format!("{label}: replay `receipt` mismatch: {e}"))?;
        let replay_names: BTreeSet<&str> = catalog
            .records
            .get("ReplayFields")
            .map(|fs| fs.iter().map(|f| f.name.as_str()).collect())
            .unwrap_or_default();
        let ret_fields: BTreeSet<&str> = match ret {
            TypeExpr::Named(name) => catalog
                .records
                .get(name.as_str())
                .map(|fs| fs.iter().map(|f| f.name.as_str()).collect())
                .unwrap_or_default(),
            _ => BTreeSet::new(),
        };
        let stripped: BTreeMap<String, JsonValue> = map
            .iter()
            .filter(|(k, _)| !replay_names.contains(k.as_str()) || ret_fields.contains(k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        return validate_wire_type_value("data", ret, false, &JsonValue::Object(stripped), catalog)
            .map_err(|e| format!("{label}: replay top-level reply mismatch: {e}"));
    }

    validate_wire_type_value("data", ret, false, data, catalog)
        .map_err(|e| format!("{label}: reply mismatch: {e}"))
}

/// Strictly validate a reply `data` value against the declared interface record (including
/// `PreviewReport` for previews and `ReplayFields` + `receipt` for repeated calls).
pub fn validate_reply_data(
    iface: &InterfaceDef,
    method: &str,
    dry_run: bool,
    data: &JsonValue,
) -> Result<(), String> {
    let catalog = WireTypeCatalog::from_interface(iface);
    let mut found = None;
    for svc in &iface.services {
        for m in &svc.methods {
            let wire = m.wire_name(&svc.name);
            let qualified = format!("{}.{}", svc.name, m.name);
            if wire == method || qualified == method || m.name == method {
                if found.is_some() {
                    return Err(format!("ambiguous method `{method}`"));
                }
                found = Some(m);
            }
        }
    }
    let m = found.ok_or_else(|| format!("method `{method}` not found in `{}`", iface.name))?;
    validate_reply_against_schema(
        &format!("method `{method}`"),
        &m.ret,
        dry_run,
        m.dry_run,
        m.idempotency_key,
        data,
        &catalog,
    )
}

fn load_surface_method_schema(
    out_dir: &Path,
    surface: &str,
    method: &str,
) -> Result<(WireTypeCatalog, ExtractedMethodSchema), String> {
    let (_, files) = read_verified_bundle(out_dir).map_err(|report| {
        format!(
            "invalid generated bundle: {}",
            report
                .first_mismatch
                .as_deref()
                .unwrap_or("inventory mismatch")
        )
    })?;
    let artifact = |name: &str| {
        files
            .get(name)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .ok_or_else(|| format!("invalid generated text in {name}"))
    };
    match surface {
        "ipc" => {
            let src = artifact("ipc_binding.rs")?;
            let prefix = "pub const IPC_WIRE_SCHEMA_JSON: &str = r";
            let after_r = src
                .find(prefix)
                .ok_or_else(|| "missing IPC_WIRE_SCHEMA_JSON in ipc_binding.rs".to_string())?
                + prefix.len();
            let rest = &src[after_r..];
            let hashes = rest.bytes().take_while(|&b| b == b'#').count();
            if hashes == 0 || !rest[hashes..].starts_with('"') {
                return Err("malformed IPC_WIRE_SCHEMA_JSON raw string".to_string());
            }
            let body = &rest[hashes + 1..];
            let close = format!("\"{};", "#".repeat(hashes));
            let end = body
                .find(&close)
                .ok_or_else(|| "unterminated IPC_WIRE_SCHEMA_JSON".to_string())?;
            let schema =
                parse_json(&body[..end]).map_err(|e| format!("invalid IPC schema JSON: {e}"))?;
            let arr = schema
                .get("methods")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| "missing `methods` array".to_string())?;
            let cat = WireTypeCatalog::from_artifact_root(&schema)?;
            let ext =
                extract_from_method_schema(select_method_schema(arr, "methods", method, None)?)?;
            Ok((cat, ext))
        }
        "mcp" => {
            let schema = parse_json(artifact("mcp_tools.json")?)
                .map_err(|e| format!("invalid mcp_tools.json: {e}"))?;
            let tools = schema
                .get("tools")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| "missing tools array".to_string())?;
            let cat = WireTypeCatalog::from_artifact_root(&schema)?;
            let ext = extract_from_method_schema(select_method_schema(
                tools,
                "tools",
                method,
                Some("name"),
            )?)?;
            Ok((cat, ext))
        }
        "cli" => {
            let schema = parse_json(artifact("cli_surface.json")?)
                .map_err(|e| format!("invalid cli_surface.json: {e}"))?;
            let cmds = schema
                .get("commands")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| "missing commands array".to_string())?;
            let cat = WireTypeCatalog::from_artifact_root(&schema)?;
            let ext = extract_from_method_schema(select_method_schema(
                cmds,
                "commands",
                method,
                Some("command"),
            )?)?;
            Ok((cat, ext))
        }
        other => Err(format!(
            "unknown surface `{other}` (expected ipc, mcp, or cli)"
        )),
    }
}

/// Validate a reply `data` JSON payload strictly against the generated artifact for `surface`
/// (`ipc`, `mcp`, `cli`), checking `PreviewReport`, `ReplayFields`, `Epistemic`, `Untrusted`,
/// and exact wire types.
pub fn verify_reply_against_generated(
    out_dir: &Path,
    surface: &str,
    method: &str,
    dry_run: bool,
    payload_json: &str,
) -> Result<(), String> {
    let payload = parse_json(payload_json).map_err(|e| format!("invalid reply JSON: {e}"))?;
    let (catalog, extracted) = load_surface_method_schema(out_dir, surface, method)?;
    validate_reply_against_schema(
        &format!("surface `{surface}` method `{method}`"),
        &extracted.ret,
        dry_run,
        extracted.dry_run,
        extracted.idempotency_key,
        &payload,
        &catalog,
    )
}

/// Validate a wire payload against the generated artifact for `surface` (`ipc`, `mcp`, `cli`).
/// Proves that changing an argument type in `.nerve` causes all three generated bindings
/// to reject the old wire type (`fos-ixi`).
pub fn verify_wire_against_generated(
    out_dir: &Path,
    surface: &str,
    method: &str,
    payload_json: &str,
) -> Result<(), String> {
    let payload = parse_json(payload_json).map_err(|e| format!("invalid payload JSON: {e}"))?;
    let args_map = payload
        .as_object()
        .ok_or_else(|| "wire payload root must be a JSON object".to_string())?;
    let (catalog, extracted) = load_surface_method_schema(out_dir, surface, method)?;

    let mut allowed: BTreeMap<String, ExtractedParam> = BTreeMap::new();
    for p in extracted.params {
        allowed.insert(p.name.clone(), p);
    }
    for (k, val) in args_map {
        if k == "dry_run" && !allowed.contains_key(k) {
            if !extracted.dry_run {
                return Err(format!(
                    "surface `{surface}` method `{method}` does not declare `dry_run`"
                ));
            }
            check_wire_value("dry_run", "boolean", true, val).map_err(|e| {
                format!("surface `{surface}` method `{method}` wire type mismatch: {e}")
            })?;
            continue;
        }
        if k == "idempotency_key" && !allowed.contains_key(k) {
            if !extracted.idempotency_key {
                return Err(format!(
                    "surface `{surface}` method `{method}` does not declare `idempotency key`"
                ));
            }
            check_wire_value("idempotency_key", "utf8-string", true, val).map_err(|e| {
                format!("surface `{surface}` method `{method}` wire type mismatch: {e}")
            })?;
            continue;
        }
        if !allowed.contains_key(k) {
            return Err(format!(
                "surface `{surface}` method `{method}` rejected unknown request field `{k}`"
            ));
        }
    }
    for (pname, param) in &allowed {
        if param.ty.wire_encoding() != param.encoding {
            return Err(format!(
                "surface `{surface}` method `{method}` wire encoding mismatch for `{pname}`: schema says `{}` for `{}`",
                param.encoding,
                param.ty.canonical_name()
            ));
        }
        match args_map.get(pname) {
            Some(val) => {
                validate_wire_type_value(pname, &param.ty, param.nullable, val, &catalog).map_err(
                    |e| format!("surface `{surface}` method `{method}` wire type mismatch: {e}"),
                )?;
            }
            None if !param.optional => {
                return Err(format!(
                    "surface `{surface}` method `{method}` missing required argument `{pname}`"
                ));
            }
            None => {}
        }
    }
    Ok(())
}

pub fn wire_from_schema_id(schema_id: &str) -> Option<&str> {
    let rest = schema_id.strip_prefix("fos.")?;
    let (wire, ver) = rest.rsplit_once(".v")?;
    if !wire.is_empty() && !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit()) {
        Some(wire)
    } else {
        None
    }
}

fn select_method_schema<'a>(
    entries: &'a [JsonValue],
    list_key: &str,
    method: &str,
    surface_name_key: Option<&str>,
) -> Result<&'a JsonValue, String> {
    let mut exact_matches: Vec<&JsonValue> = Vec::new();
    let mut bare_matches: Vec<(&str, &JsonValue)> = Vec::new();
    for entry in entries {
        let schema = if surface_name_key.is_some() {
            entry
                .get("schema")
                .ok_or_else(|| format!("missing entry schema in `{list_key}`"))?
        } else {
            entry
        };
        let m_name = schema
            .get("method")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let svc_name = schema
            .get("service")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let wire_name = schema
            .get("schema_id")
            .and_then(JsonValue::as_str)
            .and_then(wire_from_schema_id);
        let surface_name = surface_name_key
            .and_then(|k| entry.get(k))
            .and_then(JsonValue::as_str);

        let qualified = format!("{svc_name}.{m_name}");
        let qualified_lower = format!("{}.{m_name}", svc_name.to_ascii_lowercase());
        let is_qualified_match = (!svc_name.is_empty()
            && (method == qualified || method == qualified_lower))
            || wire_name == Some(method)
            || surface_name == Some(method);
        if is_qualified_match {
            exact_matches.push(schema);
        } else if m_name == method {
            bare_matches.push((svc_name, schema));
        }
    }
    if exact_matches.len() == 1 {
        return Ok(exact_matches[0]);
    }
    if exact_matches.len() > 1 {
        return Err(format!("ambiguous method `{method}` in `{list_key}`"));
    }
    match bare_matches.as_slice() {
        [(_, only)] => Ok(only),
        [] => Err(format!("method `{method}` not found in `{list_key}`")),
        many => {
            let services: Vec<&str> = many.iter().map(|(s, _)| *s).collect();
            Err(format!(
                "ambiguous method `{method}` in `{list_key}` (matches services: {}); qualify as `<Service>.<method>` or wire name",
                services.join(", ")
            ))
        }
    }
}

fn extract_from_method_schema(m: &JsonValue) -> Result<ExtractedMethodSchema, String> {
    let params = m
        .get("params")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "missing params array".to_string())?;
    let mut out = Vec::new();
    for p in params {
        let name = p
            .get("name")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "param missing name".to_string())?
            .to_string();
        let type_str = p
            .get("type")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "param missing type".to_string())?;
        let ty = parse_canonical_type_expr(type_str)?;
        let encoding = p
            .get("wire_encoding")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "param missing wire_encoding".to_string())?
            .to_string();
        let optional = p
            .get("optional")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let nullable = p
            .get("nullable")
            .and_then(JsonValue::as_bool)
            .unwrap_or_else(|| ty.is_optional());
        out.push(ExtractedParam {
            name,
            ty,
            encoding,
            optional,
            nullable,
        });
    }
    let ret_str = m
        .get("returns")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "method missing returns type".to_string())?;
    let ret = parse_canonical_type_expr(ret_str)?;
    let dry_run = m
        .get("dry_run")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let idempotency_key = m
        .get("idempotency_key")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    Ok(ExtractedMethodSchema {
        params: out,
        ret,
        dry_run,
        idempotency_key,
    })
}

#[cfg(test)]
mod tests {
    use super::{generate_bundle, method_table};
    use crate::json::{JsonValue, parse_json};
    use crate::parser::parse_and_validate;

    #[test]
    fn dir_handle_is_optional_only_for_workspace_param_in_table_and_surfaces() {
        const SRC: &str = r#"interface fos.handles@1;

record DirBox {
  dir: DirHandle,
  workspace: DirHandle,
}

service Handles {
  method with_ws(workspace: DirHandle) -> bool { effect R0; tier core; }
  method with_dir(dir: DirHandle) -> bool { effect R0; tier core; }
  method with_box(item: DirBox) -> bool { effect R0; tier core; }
}
"#;
        let iface = parse_and_validate(SRC).expect("parse handles");
        let table = method_table(std::slice::from_ref(&iface)).expect("method_table");
        assert!(
            table.contains(
                r#"name: "handles.with_ws", interface: "fos.handles@1", effect: Effect::R0, authority: Authority::Session, core: true, keyed: false, dry_run: false, about: "", params: &[Param { name: "workspace", ty: Type::Handle, required: false, default: None }]"#
            ),
            "workspace: DirHandle param must be optional in method_table:\n{table}"
        );
        assert!(
            table.contains(
                r#"name: "handles.with_dir", interface: "fos.handles@1", effect: Effect::R0, authority: Authority::Session, core: true, keyed: false, dry_run: false, about: "", params: &[Param { name: "dir", ty: Type::Handle, required: true, default: None }]"#
            ),
            "dir: DirHandle param must be required in method_table:\n{table}"
        );
        assert!(
            table.contains(
                r#"const HANDLES_DIR_BOX: &[Param] = &[Param { name: "dir", ty: Type::Handle, required: true, default: None }, Param { name: "workspace", ty: Type::Handle, required: true, default: None }];"#
            ),
            "record DirHandle fields must be required in method_table:\n{table}"
        );

        let bundle = generate_bundle(&iface, SRC);
        let mcp = parse_json(&bundle.files["mcp_tools.json"]).expect("parse mcp");
        let tools = mcp
            .get("tools")
            .and_then(JsonValue::as_array)
            .expect("tools");
        let required_of = |method: &str| -> Vec<String> {
            tools
                .iter()
                .find(|t| t.get("method").and_then(JsonValue::as_str) == Some(method))
                .and_then(|t| t.get("inputSchema"))
                .and_then(|s| s.get("required"))
                .and_then(JsonValue::as_array)
                .expect("required array")
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        };
        assert_eq!(required_of("with_ws"), Vec::<String>::new());
        assert_eq!(required_of("with_dir"), vec!["dir".to_string()]);
        assert_eq!(required_of("with_box"), vec!["item".to_string()]);
    }

    #[test]
    fn multi_service_interface_omits_bare_encode_status_ipc_frame() {
        const MULTI_SRC: &str = r#"interface fos.multi@1;

service Alpha {
  method ping() -> bool { effect R0; tier core; }
}

service Beta {
  method pong() -> bool { effect R0; tier core; }
}
"#;
        let multi = parse_and_validate(MULTI_SRC).expect("parse multi");
        let multi_bundle = generate_bundle(&multi, MULTI_SRC);
        assert!(
            !multi_bundle.files["ipc_binding.rs"].contains("encode_status_ipc_frame"),
            "multi-service interface must not emit bare encode_status_ipc_frame"
        );

        // Only `fos.lease@1`, which the sample serves, gets the helper, and never beside a method
        // of the same name.
        let helpers = |interface: &str, method: &str| {
            let src = format!(
                "interface {interface};\n\nservice Alpha {{\n  method {method}() -> bool {{ effect R0; tier core; }}\n}}\n"
            );
            let iface = parse_and_validate(&src).expect("parse single");
            let client = &generate_bundle(&iface, &src).files["ipc_binding.rs"];
            (
                client.matches("pub fn encode_status_ipc_frame(").count(),
                client.contains("operation: &str"),
            )
        };
        assert_eq!(helpers("fos.lease@1", "ping"), (1, true));
        assert_eq!(helpers("fos.lease@1", "status"), (1, false));
        assert_eq!(helpers("fos.lease@2", "ping"), (0, false));
        assert_eq!(helpers("fos.single@1", "ping"), (0, false));
        assert_eq!(helpers("fos.single@1", "status"), (1, false));
    }
}
