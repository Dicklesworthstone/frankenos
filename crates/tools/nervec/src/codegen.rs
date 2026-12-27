//! Deterministic 8-artifact generator (`fos-ixi`, §23.2, Appendix D.10) and
//! generated-binding wire verifier across IPC, MCP, and CLI surfaces.

use crate::ast::{EffectClass, InterfaceDef, MethodDef, TypeExpr};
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

fn method_schema_json(iface: &InterfaceDef, svc_name: &str, m: &MethodDef) -> JsonValue {
    let mut params = Vec::new();
    for p in &m.params {
        params.push(jobj(vec![
            ("name", jstr(&p.name)),
            ("type", jstr(&p.ty.canonical_name())),
            ("wire_encoding", jstr(p.ty.wire_encoding())),
            (
                "optional",
                JsonValue::Bool(p.ty.is_optional() || p.default_value.is_some()),
            ),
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
            // The JSON text of the value.
            "Scalar" | "WitnessPayload" => "String".to_string(),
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
         {records}\n\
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
        let required = !ty.is_optional() && default.is_none() && kind != "Type::Handle";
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

fn ipc_field_serializer(expr: &str, ty: &TypeExpr) -> String {
    match ty {
        TypeExpr::Named(n) => match n.as_str() {
            "u64" | "i64" | "u128" | "i128" => format!("format!(\"\\\"{{}}\\\"\", {expr})"),
            "u8" | "u16" | "u32" | "i32" => format!("format!(\"{{}}\", {expr})"),
            "bool" => {
                format!("if *{expr} {{ \"true\".to_string() }} else {{ \"false\".to_string() }}")
            }
            _ => format!("escape_json_str({expr}.as_str())"),
        },
        TypeExpr::Option(inner) => ipc_field_serializer(expr, inner),
        _ => format!("escape_json_str(&format!(\"{{:?}}\", {expr}))"),
    }
}

fn generate_ipc_client_module(iface: &InterfaceDef) -> String {
    let mut out = String::new();
    out.push_str("\n#[allow(dead_code)]\npub mod generated_ipc_client {\n");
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
    out.push_str("        pub drop_reply: bool,\n");
    out.push_str("        pub drop_reply_on_commit: bool,\n");
    out.push_str("        pub require_approval: bool,\n");
    out.push_str("    }\n\n");
    out.push_str("    #[derive(Clone, Debug, PartialEq, Eq)]\n");
    out.push_str("    pub enum IpcTransportOutcome {\n");
    out.push_str("        Reply(String),\n");
    out.push_str("        UnavailableBeforeAdmission(String),\n");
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
    out.push_str("    fn encode_frame(ctx: &IpcCallContext, method: &str, args_pairs: &[(String, String)]) -> String {\n");
    out.push_str("        let mut fields: Vec<(String, String)> = vec![\n");
    out.push_str("            (\"surface\".to_string(), escape_json_str(\"ipc\")),\n");
    out.push_str("            (\"wire_protocol\".to_string(), escape_json_str(WIRE_PROTOCOL)),\n");
    out.push_str("            (\"method\".to_string(), escape_json_str(method)),\n");
    out.push_str("            (\"principal\".to_string(), escape_json_str(&ctx.principal)),\n");
    out.push_str("        ];\n");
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
    out.push_str("        if ctx.drop_reply {\n");
    out.push_str("            fields.push((\"drop_reply\".to_string(), \"true\".to_string()));\n");
    out.push_str("        }\n");
    out.push_str("        if ctx.drop_reply_on_commit {\n");
    out.push_str(
        "            fields.push((\"drop_reply_on_commit\".to_string(), \"true\".to_string()));\n",
    );
    out.push_str("        }\n");
    out.push_str("        if ctx.require_approval {\n");
    out.push_str(
        "            fields.push((\"require_approval\".to_string(), \"true\".to_string()));\n",
    );
    out.push_str("        }\n");
    out.push_str("        let args_str: Vec<String> = args_pairs.iter().map(|(k, v)| format!(\"{}:{v}\", escape_json_str(k))).collect();\n");
    out.push_str(
        "        fields.push((\"args\".to_string(), format!(\"{{{}}}\", args_str.join(\",\"))));\n",
    );
    out.push_str("        let body: Vec<String> = fields.iter().map(|(k, v)| format!(\"{}:{v}\", escape_json_str(k))).collect();\n");
    out.push_str("        format!(\"{{{}}}\", body.join(\",\"))\n");
    out.push_str("    }\n\n");
    out.push_str("    pub fn encode_status_ipc_frame(\n");
    out.push_str("        ctx: &IpcCallContext,\n");
    out.push_str("        operation: &str,\n");
    out.push_str("        idempotency_key: &str,\n");
    out.push_str("        withhold_holder: Option<bool>,\n");
    out.push_str("        clearance: Option<bool>,\n");
    out.push_str("    ) -> String {\n");
    out.push_str("        let mut args = vec![\n");
    out.push_str("            (\"operation\".to_string(), escape_json_str(operation)),\n");
    out.push_str(
        "            (\"idempotency_key\".to_string(), escape_json_str(idempotency_key)),\n",
    );
    out.push_str("        ];\n");
    out.push_str("        if let Some(wh) = withhold_holder {\n");
    out.push_str("            args.push((\"withhold_holder\".to_string(), if wh { \"true\" } else { \"false\" }.to_string()));\n");
    out.push_str("        }\n");
    out.push_str("        if let Some(cl) = clearance {\n");
    out.push_str("            args.push((\"clearance\".to_string(), if cl { \"true\" } else { \"false\" }.to_string()));\n");
    out.push_str("        }\n");
    out.push_str("        encode_frame(ctx, \"status\", &args)\n");
    out.push_str("    }\n\n");
    out.push_str("    pub fn invoke_ipc_unix(sock_path: &Path, frame_json: &str, is_mutation: bool) -> IpcTransportOutcome {\n");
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
    out.push_str("                IpcTransportOutcome::UnavailableBeforeAdmission(format!(\"read write failed: {e}\"))\n");
    out.push_str("            };\n");
    out.push_str("        }\n");
    out.push_str("        let mut reader = BufReader::new(stream).take(1 << 20);\n");
    out.push_str("        let mut line = String::new();\n");
    out.push_str("        match reader.read_line(&mut line) {\n");
    out.push_str("            Ok(n) if n > 0 && line.ends_with('\\n') => IpcTransportOutcome::Reply(line.trim().to_string()),\n");
    out.push_str("            _ => {\n");
    out.push_str("                if is_mutation {\n");
    out.push_str("                    IpcTransportOutcome::ReplyLostUnknown(\"lost reply after possible mutation dispatch\".to_string())\n");
    out.push_str("                } else {\n");
    out.push_str("                    IpcTransportOutcome::UnavailableBeforeAdmission(\"lost reply on read-only query\".to_string())\n");
    out.push_str("                }\n");
    out.push_str("            }\n");
    out.push_str("        }\n");
    out.push_str("    }\n\n");

    for svc in &iface.services {
        for m in &svc.methods {
            let struct_name = format!("{}WireArgs", to_pascal_case(&m.name));
            out.push_str("    #[derive(Clone, Debug)]\n");
            out.push_str(&format!("    pub struct {struct_name} {{\n"));
            for p in &m.params {
                out.push_str(&format!(
                    "        pub {}: {},\n",
                    p.name,
                    rust_type_for(&p.ty)
                ));
            }
            if m.dry_run {
                out.push_str("        pub dry_run: Option<bool>,\n");
            }
            if m.idempotency_key {
                out.push_str("        pub idempotency_key: Option<String>,\n");
            }
            if matches!(m.effect, Some(EffectClass::R2 | EffectClass::R3)) {
                out.push_str("        pub approval_id: Option<String>,\n");
                out.push_str("        pub approval_token: Option<String>,\n");
            }
            out.push_str("        pub withhold_holder: Option<bool>,\n");
            out.push_str("        pub clearance: Option<bool>,\n");
            out.push_str("    }\n\n");

            out.push_str(&format!(
                "    pub fn encode_{}_ipc_frame(ctx: &IpcCallContext, args: &{struct_name}) -> String {{\n",
                m.name
            ));
            out.push_str("        let mut pairs: Vec<(String, String)> = Vec::new();\n");
            for p in &m.params {
                if let TypeExpr::Option(inner) = &p.ty {
                    let ser = ipc_field_serializer("v", inner);
                    out.push_str(&format!(
                        "        if let Some(ref v) = args.{} {{\n            pairs.push((\"{}\".to_string(), {ser}));\n        }}\n",
                        p.name, p.name
                    ));
                } else {
                    let ser = ipc_field_serializer(&format!("(&args.{})", p.name), &p.ty);
                    out.push_str(&format!(
                        "        pairs.push((\"{}\".to_string(), {ser}));\n",
                        p.name
                    ));
                }
            }
            if m.dry_run {
                out.push_str("        if let Some(dr) = args.dry_run {\n            pairs.push((\"dry_run\".to_string(), if dr { \"true\" } else { \"false\" }.to_string()));\n        }\n");
            }
            if m.idempotency_key {
                out.push_str("        if let Some(ref k) = args.idempotency_key {\n            pairs.push((\"idempotency_key\".to_string(), escape_json_str(k)));\n        }\n");
            }
            if matches!(m.effect, Some(EffectClass::R2 | EffectClass::R3)) {
                out.push_str("        if let Some(ref aid) = args.approval_id {\n            pairs.push((\"approval_id\".to_string(), escape_json_str(aid)));\n        }\n");
                out.push_str("        if let Some(ref atok) = args.approval_token {\n            pairs.push((\"approval_token\".to_string(), escape_json_str(atok)));\n        }\n");
            }
            out.push_str("        if let Some(wh) = args.withhold_holder {\n            pairs.push((\"withhold_holder\".to_string(), if wh { \"true\" } else { \"false\" }.to_string()));\n        }\n");
            out.push_str("        if let Some(cl) = args.clearance {\n            pairs.push((\"clearance\".to_string(), if cl { \"true\" } else { \"false\" }.to_string()));\n        }\n");
            out.push_str(&format!(
                "        encode_frame(ctx, \"{}\", &pairs)\n",
                m.name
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
    out.push_str("#![forbid(unsafe_code)]\n\n");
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
    ]);
    out.push_str("pub const IPC_WIRE_SCHEMA_JSON: &str = r#\"");
    out.push_str(&ipc_meta.to_canonical_string());
    out.push_str("\"#;\n\n");

    out.push_str("#[derive(Clone, Debug, PartialEq, Eq)]\n");
    out.push_str("pub enum Epistemic<T> {\n    Known(T),\n    Pending { how: String },\n    Unknown { reason: String },\n    Withheld { how: String },\n    Stale { value: T, as_of: String },\n    Absent,\n}\n\n");
    out.push_str("#[derive(Clone, Debug, PartialEq, Eq)]\n");
    out.push_str("pub struct Untrusted<T> {\n    pub value: T,\n    pub origin: String,\n}\n\n");

    for e in &iface.enums {
        out.push_str("#[derive(Clone, Debug, PartialEq, Eq)]\n");
        out.push_str(&format!("pub enum {} {{\n", e.name));
        for v in &e.variants {
            out.push_str(&format!("    {v},\n"));
        }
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

fn generate_mcp_tools(iface: &InterfaceDef) -> String {
    let prefix = iface.name.replace('.', "_");
    let mut tools = Vec::new();
    for svc in &iface.services {
        for m in &svc.methods {
            let mut props = BTreeMap::new();
            let mut required = Vec::new();
            for p in &m.params {
                let mut field_schema = BTreeMap::new();
                let wire = p.ty.wire_encoding();
                field_schema.insert("nerve_type".to_string(), jstr(&p.ty.canonical_name()));
                field_schema.insert("wire_encoding".to_string(), jstr(wire));
                let json_ty = match wire {
                    "u32-integer" | "i32-integer" => "integer",
                    "boolean" => "boolean",
                    "array" => "array",
                    _ => "string",
                };
                field_schema.insert("type".to_string(), jstr(json_ty));
                if p.ty.is_secret() {
                    field_schema.insert("writeOnly".to_string(), JsonValue::Bool(true));
                }
                if matches!(wire, "u64-decimal-string" | "u128-decimal-string") {
                    field_schema.insert("pattern".to_string(), jstr("^(0|[1-9][0-9]*)$"));
                } else if matches!(wire, "i64-decimal-string" | "i128-decimal-string") {
                    field_schema.insert("pattern".to_string(), jstr("^(0|-?[1-9][0-9]*)$"));
                }
                props.insert(p.name.clone(), JsonValue::Object(field_schema));
                if !p.ty.is_optional() && p.default_value.is_none() {
                    required.push(jstr(&p.name));
                }
            }
            if m.dry_run {
                props.insert(
                    "dry_run".to_string(),
                    jobj(vec![
                        ("type", jstr("boolean")),
                        ("nerve_type", jstr("bool")),
                        ("wire_encoding", jstr("boolean")),
                    ]),
                );
            }
            if m.idempotency_key {
                props.insert(
                    "idempotency_key".to_string(),
                    jobj(vec![
                        ("type", jstr("string")),
                        ("nerve_type", jstr("Text")),
                        ("wire_encoding", jstr("utf8-string")),
                    ]),
                );
            }
            tools.push(jobj(vec![
                ("name", jstr(&format!("{prefix}_{}", m.name))),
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
                    (
                        "optional",
                        JsonValue::Bool(p.ty.is_optional() || p.default_value.is_some()),
                    ),
                ]));
            }
            if m.dry_run {
                flags.push(jobj(vec![
                    ("name", jstr("dry_run")),
                    ("flag", jstr("--dry-run")),
                    ("nerve_type", jstr("bool")),
                    ("wire_encoding", jstr("boolean")),
                    ("optional", JsonValue::Bool(true)),
                ]));
            }
            if m.idempotency_key {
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
    if method.idempotency_key {
        parts.push("[--idempotency-key <Key>]".into());
    }
    if method.dry_run {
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
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits
        .parse::<u64>()
        .ok()?
        .checked_mul(scale)
        .filter(|ms| *ms > 0)
}

fn check_wire_value(
    name: &str,
    encoding: &str,
    optional: bool,
    val: &JsonValue,
) -> Result<(), String> {
    if optional && matches!(val, JsonValue::Null) {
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
        "utf8-string" | "untrusted-string" => match val {
            JsonValue::Str(_) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected string ({encoding}), got {val:?}"
            )),
        },
        "identifier-string" | "capability-handle" | "rfc3339-timestamp" => match val {
            JsonValue::Str(s) if !s.is_empty() => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected non-empty string ({encoding}), got {val:?}"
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
            JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::Str(_) => Ok(()),
            _ => Err(format!(
                "argument `{name}` expected boolean, integer or string, got {val:?}"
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

struct ExtractedMethodSchema {
    params: Vec<(String, String, bool)>,
    dry_run: bool,
    idempotency_key: bool,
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
    let extracted = match surface {
        "ipc" => {
            let src = artifact("ipc_binding.rs")?;
            let marker = "pub const IPC_WIRE_SCHEMA_JSON: &str = r#\"";
            let start = src
                .find(marker)
                .ok_or_else(|| "missing IPC_WIRE_SCHEMA_JSON in ipc_binding.rs".to_string())?
                + marker.len();
            let end = src[start..]
                .find("\"#;")
                .ok_or_else(|| "unterminated IPC_WIRE_SCHEMA_JSON".to_string())?;
            let schema = parse_json(&src[start..start + end])
                .map_err(|e| format!("invalid IPC schema JSON: {e}"))?;
            extract_method_schema(&schema, "methods", method)?
        }
        "mcp" => {
            let schema = parse_json(artifact("mcp_tools.json")?)
                .map_err(|e| format!("invalid mcp_tools.json: {e}"))?;
            let tools = schema
                .get("tools")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| "missing tools array".to_string())?;
            let tool = tools
                .iter()
                .find(|t| t.get("method").and_then(JsonValue::as_str) == Some(method))
                .ok_or_else(|| format!("MCP tool for method `{method}` not found"))?;
            let method_schema = tool
                .get("schema")
                .ok_or_else(|| "missing tool.schema".to_string())?;
            extract_from_method_schema(method_schema)?
        }
        "cli" => {
            let schema = parse_json(artifact("cli_surface.json")?)
                .map_err(|e| format!("invalid cli_surface.json: {e}"))?;
            let cmds = schema
                .get("commands")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| "missing commands array".to_string())?;
            let cmd = cmds
                .iter()
                .find(|c| c.get("method").and_then(JsonValue::as_str) == Some(method))
                .ok_or_else(|| format!("CLI command for method `{method}` not found"))?;
            let method_schema = cmd
                .get("schema")
                .ok_or_else(|| "missing command.schema".to_string())?;
            extract_from_method_schema(method_schema)?
        }
        other => {
            return Err(format!(
                "unknown surface `{other}` (expected ipc, mcp, or cli)"
            ));
        }
    };

    let mut allowed = BTreeMap::new();
    for (pname, encoding, optional) in extracted.params {
        allowed.insert(pname, (encoding, optional));
    }
    for (k, val) in args_map {
        if k == "dry_run" {
            if !extracted.dry_run {
                return Err(format!(
                    "surface `{surface}` method `{method}` does not declare `dry_run`"
                ));
            }
            check_wire_value("dry_run", "boolean", false, val).map_err(|e| {
                format!("surface `{surface}` method `{method}` wire type mismatch: {e}")
            })?;
            continue;
        }
        if k == "idempotency_key" {
            if !extracted.idempotency_key {
                return Err(format!(
                    "surface `{surface}` method `{method}` does not declare `idempotency key`"
                ));
            }
            check_wire_value("idempotency_key", "identifier-string", false, val).map_err(|e| {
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
    for (pname, (encoding, optional)) in &allowed {
        match args_map.get(pname) {
            Some(val) => check_wire_value(pname, encoding, *optional, val).map_err(|e| {
                format!("surface `{surface}` method `{method}` wire type mismatch: {e}")
            })?,
            None if !optional => {
                return Err(format!(
                    "surface `{surface}` method `{method}` missing required argument `{pname}`"
                ));
            }
            None => {}
        }
    }
    Ok(())
}

fn extract_method_schema(
    root: &JsonValue,
    list_key: &str,
    method: &str,
) -> Result<ExtractedMethodSchema, String> {
    let arr = root
        .get(list_key)
        .and_then(JsonValue::as_array)
        .ok_or_else(|| format!("missing `{list_key}` array"))?;
    let m = arr
        .iter()
        .find(|item| item.get("method").and_then(JsonValue::as_str) == Some(method))
        .ok_or_else(|| format!("method `{method}` not found in `{list_key}`"))?;
    extract_from_method_schema(m)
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
        let encoding = p
            .get("wire_encoding")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "param missing wire_encoding".to_string())?
            .to_string();
        let optional = p
            .get("optional")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        out.push((name, encoding, optional));
    }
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
        dry_run,
        idempotency_key,
    })
}
