//! The methods that the plane serves (`fos-zckc7.6`).
//!
//! `methods/table.rs` is made from the definitions in `nerve/`. The dispatcher
//! matches on its `Method`, so a method that is defined and not served, or
//! served and not defined, does not compile. A request reaches its handler only
//! with the arguments that its definition names.

use crate::json::JsonValue;
use crate::reply::is_name;
use std::collections::BTreeMap;

#[rustfmt::skip]
mod table;
pub(crate) use table::{CONTRACTS, Method};
use table::{PREVIEW_REPORT, REPLAY_FIELDS};

/// What a call can do to the world (plan §2.1, C11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Effect {
    R0,
    R1,
    R2,
    R3,
}

/// Who may make a call (plan §22.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Authority {
    /// Whoever has a session.
    Session,
    /// A person has to approve it, unless it is about something of the caller.
    Others,
    /// A person has to approve it.
    Always,
    /// It is the answer of a person, on the operator's socket.
    Vote,
    /// Nobody: the method is there to say why.
    Never,
}

impl Authority {
    /// Whether a call can name an approval.
    pub(crate) fn asks(self) -> bool {
        matches!(self, Self::Always | Self::Others)
    }
}

/// What others see of a secret. A reviewer reads only that there is one, so an
/// approval says nothing about its content.
const HIDDEN: &str = "not shown";
/// What a model reads about a tool that takes a secret (`fos-zckc7.21`).
const KEPT_BY_CLIENTS: &str =
    " Your client may keep the arguments of its calls, and so this secret.";

pub(crate) struct Contract {
    pub(crate) method: Method,
    /// The name in a request.
    pub(crate) name: &'static str,
    pub(crate) interface: &'static str,
    pub(crate) effect: Effect,
    pub(crate) authority: Authority,
    /// Whether a harness always shows it to its model (plan §23.5).
    pub(crate) core: bool,
    /// A repetition with the same key is the same operation.
    pub(crate) keyed: bool,
    pub(crate) dry_run: bool,
    pub(crate) about: &'static str,
    pub(crate) params: &'static [Param],
    /// What `data` is in a reply that says `ok`.
    data: Type,
}

#[derive(Debug)]
pub(crate) struct Param {
    pub(crate) name: &'static str,
    pub(crate) ty: Type,
    pub(crate) required: bool,
    pub(crate) default: Option<&'static str>,
}

#[derive(Debug)]
pub(crate) enum Type {
    Bool,
    U32,
    /// A number here, and decimal text for a client.
    U64,
    Text,
    /// A text that nobody but the caller sees.
    Secret,
    /// Agents read names that other agents chose, without a mark. So a name has
    /// no room for a sentence (FOS-INV-38).
    Name,
    Hash,
    RelPath,
    /// The workspace that the plane serves: `bound`, or its path.
    Handle,
    Scalar,
    List(&'static Type),
    Map(&'static Type),
    Record(&'static [Param]),
    /// Only in a reply: a value that may not be known.
    Epistemic(&'static Type),
    /// Only in a reply: what a record of the log says, as it is in the log.
    Payload,
}

impl Param {
    pub(crate) fn is_secret(&self) -> bool {
        matches!(self.ty, Type::Secret)
    }
}

const KEY: Param = Param {
    name: "idempotency_key",
    ty: Type::Text,
    required: false,
    default: None,
};
const DRY_RUN: Param = Param {
    name: "dry_run",
    ty: Type::Bool,
    required: false,
    default: None,
};

impl Method {
    pub(crate) fn named(name: &str) -> Option<Self> {
        let at = CONTRACTS.binary_search_by_key(&name, |contract| contract.name);
        at.ok().map(|at| CONTRACTS[at].method)
    }

    pub(crate) fn contract(self) -> &'static Contract {
        &CONTRACTS[self as usize]
    }

    /// The method behind a tool of the gateway.
    pub(crate) fn of_tool(name: &str) -> Option<Self> {
        let mut all = CONTRACTS.iter();
        all.find(|of| of.tool_name() == name).map(|of| of.method)
    }
}

/// The name of the form that a reply of `method` has. Its version is the one of
/// the interface that defines the method. A command that is no method has the
/// first.
pub fn schema_name(method: &str) -> String {
    let made_by = Method::named(method).map(|m| m.contract().interface);
    let major = made_by.and_then(|name| name.rsplit_once('@'));
    format!("fos.{method}.v{}", major.map_or("1", |(_, major)| major))
}

impl Contract {
    /// Whether the log answers a repetition. It then has a digest of the whole
    /// request, so none of these may take a secret (`fos-zckc7.18`). An edit and a
    /// swarm run compare their keys themselves.
    pub(crate) fn repeats(&self) -> bool {
        let compares = matches!(
            self.method,
            Method::WorkspaceEdit | Method::WorkspaceSwarmRun
        );
        self.keyed && !compares
    }

    /// Whether the handler itself shows what a call would do. For a change that a
    /// person approves, the dispatcher does that. No other method has a preview.
    pub(crate) fn previews_itself(&self) -> bool {
        matches!(self.method, Method::AtlasRebuild | Method::WorkspaceEdit)
    }

    /// Whether a read-only session may use it (`fos-j446s`). Whoever has the token of a
    /// service can act as that service.
    pub(crate) fn for_readers(&self) -> bool {
        match self.method {
            Method::ServiceToken => false,
            Method::SessionEnd | Method::SessionRenew => true,
            _ => self.effect == Effect::R0,
        }
    }

    fn is_secret(&self, name: &str) -> bool {
        let mut secrets = self.params.iter().filter(|param| param.is_secret());
        secrets.any(|param| param.name == name)
    }

    fn takes(&self) -> Vec<&'static Param> {
        let mut takes: Vec<_> = self.params.iter().collect();
        if self.keyed && takes.iter().all(|param| param.name != KEY.name) {
            takes.push(&KEY);
        }
        takes.extend(self.dry_run.then_some(&DRY_RUN));
        takes
    }

    /// The arguments for the handler: each is defined, is of its type and has
    /// its default if the request left it out. Or else what is wrong with them.
    pub(crate) fn arguments(&self, given: &JsonValue) -> Result<JsonValue, String> {
        fitted(&self.takes(), given, self.name)
    }

    /// What an approval of this call is about: the first name or number that the
    /// method needs.
    pub(crate) fn subject(&self, args: &JsonValue) -> String {
        let mut needed = self.params.iter().filter(|param| param.required);
        let named = needed.find(|param| !param.is_secret());
        let value = named.and_then(|param| args.get(param.name));
        value.map_or("this plane".into(), |value| match value {
            JsonValue::Str(name) => name.clone(),
            other => other.to_canonical_string(),
        })
    }

    /// The arguments for a request to approve this call: no secrets, and nothing
    /// that only says how to send it.
    pub(crate) fn to_ask(&self, args: &JsonValue) -> BTreeMap<String, JsonValue> {
        let given = args.as_object().into_iter().flatten();
        let asked = given.filter_map(|(name, value)| {
            let value = match name.as_str() {
                "approval_op_id" | "dry_run" | "idempotency_key" => return None,
                name if self.is_secret(name) => JsonValue::str_val(HIDDEN),
                _ => value.clone(),
            };
            Some((name.clone(), value))
        });
        asked.collect()
    }

    /// The same as a reviewer sees it, with one more field.
    pub(crate) fn shown(&self, args: &JsonValue, more: (&str, &str)) -> JsonValue {
        let mut shown = self.to_ask(args);
        shown.insert(more.0.to_string(), JsonValue::str_val(more.1));
        JsonValue::Object(shown)
    }

    /// The same arguments without their secrets. One that the method needs may be
    /// left out, because a request for an approval has no use for it.
    pub(crate) fn without_secrets(&self, args: JsonValue) -> JsonValue {
        let JsonValue::Object(mut args) = args else {
            return args;
        };
        for param in self.params.iter().filter(|p| p.is_secret()) {
            if param.required || args.contains_key(param.name) {
                args.insert(param.name.to_string(), JsonValue::str_val(HIDDEN));
            }
        }
        JsonValue::Object(args)
    }

    /// Those of these arguments that the method takes, for a test that asks
    /// several methods with the same ones.
    #[cfg(test)]
    pub(crate) fn of_these(&self, mut args: Vec<(&str, JsonValue)>) -> JsonValue {
        let takes = self.takes();
        args.retain(|(name, _)| takes.iter().any(|param| param.name == *name));
        JsonValue::obj(args)
    }

    /// These arguments with their wide integers as a client sends them. A number in
    /// the place of something else stays one, so that the plane refuses it.
    pub(crate) fn as_sent(&self, args: JsonValue) -> JsonValue {
        let JsonValue::Object(mut args) = args else {
            return args;
        };
        for param in self.takes() {
            let Some(value) = args.get_mut(param.name) else {
                continue;
            };
            *value = param.ty.as_sent(value.clone());
        }
        JsonValue::Object(args)
    }

    /// The result of this method on its way. A preview carries `PreviewReport`, and the
    /// answer to a repetition carries `ReplayFields` alongside the first receipt.
    fn data_carried(&self, data: JsonValue, way: Way) -> JsonValue {
        let JsonValue::Object(mut data) = data else {
            return way.untyped(data);
        };
        if data.get("dry_run") == Some(&JsonValue::Bool(true)) && data.contains_key("effect") {
            return Type::Record(PREVIEW_REPORT).carried(JsonValue::Object(data), way);
        }
        let of = match self.method {
            // Its receipt is that of the operation that it was asked about.
            Method::OpReconcile => data.get("method").and_then(JsonValue::as_str),
            _ => Some(self.name),
        };
        let of = of.and_then(Method::named).map(|of| &of.contract().data);
        let receipt = data.remove("receipt").map(|receipt| match of {
            Some(of) => of.carried(receipt, way),
            None => way.untyped(receipt),
        });
        let replay = (self.method != Method::OpReconcile && receipt.is_some()).then(|| {
            let mut extra = BTreeMap::new();
            for param in REPLAY_FIELDS {
                if param.name != "receipt"
                    && let Some(value) = data.remove(param.name)
                {
                    extra.insert(param.name.to_string(), param.ty.carried(value, way));
                }
            }
            extra
        });
        let mut carried = self.data.carried(JsonValue::Object(data), way);
        if let JsonValue::Object(carried) = &mut carried {
            if let Some(extra) = replay {
                for (key, value) in extra {
                    carried.insert(key, value);
                }
            }
            if let Some(receipt) = receipt {
                carried.insert("receipt".into(), receipt);
            }
        }
        carried
    }

    /// The same as a JSON schema, for a catalogue of tools.
    pub(crate) fn schema(&self) -> JsonValue {
        object_schema(&self.takes())
    }

    /// The name of the method as a tool. A client of MCP may refuse dots.
    pub(crate) fn tool_name(&self) -> String {
        format!("fos_{}", self.name.replace(['.', '-'], "_"))
    }

    /// The method as a tool of the gateway. Refusals and approvals name a method
    /// as a request on `nerve.sock` does, so the tool says that name too.
    pub(crate) fn tool(&self) -> JsonValue {
        let own_name = JsonValue::obj(vec![("fos/method", JsonValue::str_val(self.name))]);
        let mut about = self.about.to_string();
        if self.params.iter().any(Param::is_secret) {
            about.push_str(KEPT_BY_CLIENTS);
        }
        JsonValue::obj(vec![
            ("name", JsonValue::str_val(self.tool_name())),
            ("description", JsonValue::str_val(about)),
            ("inputSchema", self.schema()),
            ("annotations", self.hints()),
            ("_meta", own_name),
        ])
    }

    /// The effect class in the words of MCP, whose clients may ask a person
    /// before they call a tool that can destroy something.
    pub(crate) fn hints(&self) -> JsonValue {
        let destroys = self.effect > Effect::R1;
        JsonValue::obj(vec![
            ("readOnlyHint", JsonValue::Bool(self.effect == Effect::R0)),
            ("destructiveHint", JsonValue::Bool(destroys)),
        ])
    }
}

/// A client may read every JSON number as binary64, which is exact only up to 2^53.
/// So a wide integer goes as decimal text, whatever its value is (plan, Appendix D).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Way {
    /// Out of this process: from numbers to texts.
    Out,
    /// To a client of this crate, which works with numbers.
    Back,
}

impl Way {
    /// A value that the definition calls wide.
    fn wide(self, value: JsonValue) -> JsonValue {
        match &value {
            JsonValue::Str(text) if self == Self::Back => {
                canonical(text).map_or(value, JsonValue::from)
            }
            _ => self.untyped(value),
        }
    }

    /// A value without a defined type. All its integers count as wide. On the way
    /// back nothing tells them from other texts.
    fn untyped(self, value: JsonValue) -> JsonValue {
        match value {
            value if self == Self::Back => value,
            JsonValue::Int(n) => JsonValue::str_val(n.to_string()),
            JsonValue::Wide(n) => JsonValue::str_val(n.to_string()),
            JsonValue::Array(items) => {
                JsonValue::Array(items.into_iter().map(|item| self.untyped(item)).collect())
            }
            JsonValue::Object(fields) => fields_carried(&[], fields, self),
            other => other,
        }
    }

    /// The reply to a call of this method. An error has no other integers than
    /// quantities and its evidence, which no interface defines.
    pub(crate) fn reply(self, mut reply: JsonValue, method: Option<Method>) -> JsonValue {
        let JsonValue::Object(fields) = &mut reply else {
            return reply;
        };
        if let Some(data) = fields.get_mut("data") {
            let value = std::mem::replace(data, JsonValue::Null);
            *data = match method {
                Some(method) => method.contract().data_carried(value, self),
                None => self.untyped(value),
            };
        }
        if let Some(error) = fields.get_mut("error") {
            *error = self.untyped(std::mem::replace(error, JsonValue::Null));
        }
        reply
    }
}

fn fields_carried(types: &[&Param], fields: BTreeMap<String, JsonValue>, way: Way) -> JsonValue {
    let fields = fields.into_iter().map(|(name, value)| {
        let known = types.iter().find(|param| param.name == name);
        let value = match known {
            Some(param) => param.ty.carried(value, way),
            None => way.untyped(value),
        };
        (name, value)
    });
    JsonValue::Object(fields.collect())
}

/// The number that this text is, if it is the one way to write it.
fn canonical(text: &str) -> Option<u64> {
    let n: u64 = text.parse().ok()?;
    (n.to_string() == text).then_some(n)
}

fn fitted(takes: &[&Param], given: &JsonValue, of: &str) -> Result<JsonValue, String> {
    let Some(given) = given.as_object() else {
        return Err(format!("the arguments of `{of}` must be an object"));
    };
    if let Some(name) = given
        .keys()
        .find(|key| takes.iter().all(|p| p.name != *key))
    {
        let known: Vec<_> = takes.iter().map(|p| format!("`{}`", p.name)).collect();
        let known = match known.as_slice() {
            [] => "It takes none".into(),
            known => format!("It takes {}", known.join(", ")),
        };
        let name = Some(name).filter(|name| is_name(name));
        let name = name.map_or("that".into(), |name| format!("`{name}`"));
        return Err(format!("`{of}` has no argument {name}. {known}"));
    }
    let mut out = BTreeMap::new();
    for param in takes {
        let sent = given.get(param.name).filter(|v| **v != JsonValue::Null);
        let value = match (sent, param.default) {
            (Some(value), _) => {
                let value = param.ty.fit(value);
                value.map_err(|why| format!("`{}` {why}", param.name))?
            }
            (None, Some(default)) => param.ty.default(default),
            (None, None) if param.required => return Err(format!("missing `{}`", param.name)),
            (None, None) => continue,
        };
        out.insert(param.name.to_string(), value);
    }
    Ok(JsonValue::Object(out))
}

fn object_schema(takes: &[&Param]) -> JsonValue {
    let fields = takes.iter().map(|param| {
        let mut schema = param.ty.schema();
        if let (Some(default), JsonValue::Object(schema)) = (param.default, &mut schema) {
            let default = param.ty.carried(param.ty.default(default), Way::Out);
            schema.insert("default".into(), default);
        }
        (param.name.to_string(), schema)
    });
    let required = takes.iter().filter(|param| param.required);
    let required = required.map(|param| JsonValue::str_val(param.name));
    JsonValue::obj(vec![
        ("type", JsonValue::str_val("object")),
        ("properties", JsonValue::Object(fields.collect())),
        ("required", JsonValue::Array(required.collect())),
        ("additionalProperties", JsonValue::Bool(false)),
    ])
}

impl Type {
    fn fit(&self, value: &JsonValue) -> Result<JsonValue, String> {
        let no = |why: &str| Err(why.to_string());
        match (self, value) {
            (Self::Bool | Self::Scalar, JsonValue::Bool(_))
            | (Self::Text | Self::Scalar, JsonValue::Str(_)) => {}
            (Self::U32, JsonValue::Int(n)) if u32::try_from(*n).is_ok() => {}
            // Next to a text it can only be a number, so it must be exact as binary64.
            (Self::Scalar, JsonValue::Int(n)) if n.unsigned_abs() < 1 << 53 => {}
            (Self::U64, JsonValue::Str(text)) if let Some(n) = canonical(text) => {
                return Ok(JsonValue::from(n));
            }
            (Self::RelPath | Self::Handle | Self::Secret, JsonValue::Str(s)) if !s.is_empty() => {}
            (Self::Name | Self::Hash, JsonValue::Str(name))
                if !name.is_empty() && is_name(name) => {}
            (Self::List(of), JsonValue::Array(items)) => {
                let items = items.iter().map(|item| of.fit(item));
                let items = items.collect::<Result<_, _>>();
                return items
                    .map(JsonValue::Array)
                    .map_err(|why| format!("has an item that {why}"));
            }
            (Self::Map(of), JsonValue::Object(named)) => {
                let named = named.iter().map(|(name, item)| {
                    if name.is_empty() || !is_name(name) {
                        return Err("has a key that is no name".to_string());
                    }
                    let item = of.fit(item);
                    let item = item.map_err(|why| format!("has `{name}`, which {why}"))?;
                    Ok((name.clone(), item))
                });
                return named.collect::<Result<_, _>>().map(JsonValue::Object);
            }
            (Self::Record(params), JsonValue::Object(_)) => {
                let takes: Vec<_> = params.iter().collect();
                return fitted(&takes, value, "item").map_err(|why| format!("is wrong: {why}"));
            }
            (Self::Bool, _) => return no("must be true or false"),
            (Self::U32, _) => return no("must be an integer from 0 to 4294967295"),
            (Self::U64, _) => {
                let why = "must be an integer from 0 to 18446744073709551615, written as a text such as \"5\"";
                return no(why);
            }
            (Self::Text, _) => return no("must be a text"),
            (Self::Secret, _) => return no("must be a text that is not empty"),
            (Self::RelPath | Self::Handle, _) => return no("must be a path"),
            (Self::Name | Self::Hash, _) => {
                return no("is a name: at most 256 visible ASCII characters and no spaces");
            }
            (Self::Scalar, _) => {
                return no("must be true, false, a text or an integer between -2^53 and 2^53");
            }
            (Self::List(_), _) => return no("must be a list"),
            (Self::Map(_) | Self::Record(_), _) => return no("must be an object"),
            (Self::Epistemic(_) | Self::Payload, _) => return no("is only in replies"),
        }
        Ok(value.clone())
    }

    /// Wide integers in client arguments go as decimal text; a number in the place
    /// of any other type stays a number, including inside lists, maps and records.
    fn as_sent(&self, value: JsonValue) -> JsonValue {
        match (self, value) {
            (Self::U64, value @ (JsonValue::Int(_) | JsonValue::Wide(_))) => Way::Out.wide(value),
            (Self::List(of), JsonValue::Array(items)) => {
                let items = items.into_iter().map(|item| of.as_sent(item));
                JsonValue::Array(items.collect())
            }
            (Self::Map(of), JsonValue::Object(named)) => {
                let named = named
                    .into_iter()
                    .map(|(name, item)| (name, of.as_sent(item)));
                JsonValue::Object(named.collect())
            }
            (Self::Record(params), JsonValue::Object(fields)) => {
                let fields = fields.into_iter().map(|(name, value)| {
                    let known = params.iter().find(|param| param.name == name);
                    let value = match known {
                        Some(param) => param.ty.as_sent(value),
                        None => value,
                    };
                    (name, value)
                });
                JsonValue::Object(fields.collect())
            }
            (_, value) => value,
        }
    }

    /// A value of this type on its way.
    fn carried(&self, value: JsonValue, way: Way) -> JsonValue {
        match (self, value) {
            (Self::U32 | Self::Scalar | Self::Payload, value) => value,
            (Self::U64, value) => way.wide(value),
            (Self::List(of), JsonValue::Array(items)) => {
                let items = items.into_iter().map(|item| of.carried(item, way));
                JsonValue::Array(items.collect())
            }
            (Self::Map(of), JsonValue::Object(named)) => {
                let named = named.into_iter();
                let named = named.map(|(name, item)| (name, of.carried(item, way)));
                JsonValue::Object(named.collect())
            }
            (Self::Record(params), JsonValue::Object(fields)) => {
                fields_carried(&params.iter().collect::<Vec<_>>(), fields, way)
            }
            (Self::Epistemic(of), JsonValue::Object(mut state)) => {
                let value = state.remove("value").map(|value| of.carried(value, way));
                let mut state = way.untyped(JsonValue::Object(state));
                if let (Some(value), JsonValue::Object(state)) = (value, &mut state) {
                    state.insert("value".into(), value);
                }
                state
            }
            (_, value) => way.untyped(value),
        }
    }

    /// The compiler checked the text of a default against nothing but its form,
    /// so a test reads each one.
    fn default(&self, text: &str) -> JsonValue {
        match self {
            Self::Bool => JsonValue::Bool(text == "true"),
            Self::U32 | Self::U64 => text.parse().map_or(JsonValue::Null, u64::into),
            _ => JsonValue::str_val(text),
        }
    }

    fn schema(&self) -> JsonValue {
        let of = |name: &str| ("type", JsonValue::str_val(name));
        let least = ("minimum", JsonValue::Int(0));
        JsonValue::obj(match self {
            Self::Bool => vec![of("boolean")],
            Self::U32 => vec![
                of("integer"),
                least,
                ("maximum", JsonValue::Int(u32::MAX.into())),
            ],
            Self::U64 => vec![
                of("string"),
                ("pattern", JsonValue::str_val("^(0|[1-9][0-9]{0,19})$")),
            ],
            Self::Text => vec![of("string")],
            Self::Secret => vec![
                of("string"),
                ("minLength", JsonValue::Int(1)),
                ("writeOnly", JsonValue::Bool(true)),
            ],
            Self::RelPath | Self::Handle => {
                vec![of("string"), ("minLength", JsonValue::Int(1))]
            }
            Self::Name | Self::Hash => vec![
                of("string"),
                ("pattern", JsonValue::str_val("^[!-~]{1,256}$")),
            ],
            Self::Scalar => {
                let kinds = ["boolean", "integer", "string"].map(JsonValue::str_val);
                vec![("type", JsonValue::Array(kinds.to_vec()))]
            }
            Self::List(item) => vec![of("array"), ("items", item.schema())],
            Self::Map(item) => vec![of("object"), ("additionalProperties", item.schema())],
            Self::Record(params) => return object_schema(&params.iter().collect::<Vec<_>>()),
            Self::Epistemic(_) | Self::Payload => vec![of("object")],
        })
    }
}

#[cfg(test)]
impl Contract {
    /// Where the `data` of a reply is not what the definition says, as a client that checks
    /// it would see it.
    pub(crate) fn misfit(&self, data: &JsonValue) -> Option<String> {
        self.data
            .misfit(&self.data_carried(data.clone(), Way::Out), "data")
    }
}

#[cfg(test)]
impl Type {
    fn misfit(&self, value: &JsonValue, at: &str) -> Option<String> {
        let text = value.as_str();
        let fits = match self {
            Self::Bool => value.as_bool().is_some(),
            Self::U32 => value.as_u64().is_some_and(|n| u32::try_from(n).is_ok()),
            Self::U64 => text.is_some_and(|text| canonical(text).is_some()),
            Self::Text | Self::Secret => text.is_some(),
            Self::Name | Self::Hash => text.is_some_and(|text| !text.is_empty() && is_name(text)),
            Self::RelPath | Self::Handle => text.is_some_and(|text| !text.is_empty()),
            Self::Scalar => !matches!(value, JsonValue::Array(_) | JsonValue::Object(_)),
            Self::Payload => true,
            Self::List(item) => {
                let Some(items) = value.as_array() else {
                    return Some(format!("{at} is no list"));
                };
                let mut each = items.iter().enumerate();
                return each.find_map(|(n, value)| item.misfit(value, &format!("{at}[{n}]")));
            }
            Self::Map(item) => {
                let Some(named) = value.as_object() else {
                    return Some(format!("{at} is no map"));
                };
                let mut each = named.iter();
                return each.find_map(|(key, value)| item.misfit(value, &format!("{at}.{key}")));
            }
            Self::Record(params) => {
                let Some(fields) = value.as_object() else {
                    return Some(format!("{at} is no record"));
                };
                let more = |key: &&String| params.iter().all(|param| param.name != key.as_str());
                if let Some(key) = fields.keys().find(more) {
                    return Some(format!("{at}.{key} is not defined"));
                }
                return params.iter().find_map(|param| {
                    let at = format!("{at}.{}", param.name);
                    match fields.get(param.name) {
                        None | Some(JsonValue::Null) => {
                            param.required.then(|| format!("{at} is missing"))
                        }
                        Some(value) => param.ty.misfit(value, &at),
                    }
                });
            }
            // A text of somebody else is defined as such a value, and its mark is around it.
            Self::Epistemic(of) => {
                let Some(state) = value.get("state").and_then(JsonValue::as_str) else {
                    return Some(format!("{at} does not say what is known"));
                };
                let known = value.get("value");
                let inner = known.and_then(|v| v.get("untrusted")).or(known);
                return match (state, inner) {
                    ("Known", None) => Some(format!("{at} is known without a value")),
                    (_, None) => None,
                    (_, Some(inner)) => of.misfit(inner, at),
                };
            }
        };
        (!fits).then(|| format!("{at} is no {self:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;
    use crate::reply;

    fn arguments(method: &str, given: &str) -> Result<String, String> {
        let method = Method::named(method).expect(method);
        let given = parse_json(given).expect(given);
        let fitted = method.contract().arguments(&given);
        fitted.map(|args| args.to_canonical_string())
    }

    #[test]
    fn fos_zckc7_6_the_table_is_sorted_and_whole() {
        for (at, contract) in CONTRACTS.iter().enumerate() {
            assert_eq!(contract.method as usize, at, "{}", contract.name);
            assert_eq!(Method::named(contract.name), Some(contract.method));
            assert!(contract.name.split('.').count() >= 2, "{}", contract.name);
            assert!(contract.interface.starts_with("fos."), "{}", contract.name);
            // Only a method that actually previews offers `dry_run`.
            let changes = contract.effect != Effect::R0;
            let previews = contract.previews_itself() || (changes && contract.authority.asks());
            assert_eq!(contract.dry_run, previews, "{}", contract.name);
            assert!(changes || !contract.keyed, "{}", contract.name);
            // Anybody who can read the log could test guesses at a secret on a digest.
            let secret = contract.params.iter().any(Param::is_secret);
            assert!(!secret || !contract.keyed, "{}", contract.name);
        }
        assert!(CONTRACTS.is_sorted_by_key(|contract| contract.name));
        for none in ["", "workspace", "workspace.edit ", "workspace.edits", "z"] {
            assert_eq!(Method::named(none), None, "{none}");
        }
    }

    /// Arguments with contents, credentials or values that have a check of their own.
    /// No other agent gets them as they were sent.
    const CONTENTS: [&str; 8] = [
        "body",
        "changes",
        "content",
        "contents",
        "effect_args",
        "paths",
        "payload",
        "query",
    ];

    /// A reader gets a mark on these texts and none on a name. An argument that
    /// takes any text must be one that gets the mark.
    #[test]
    fn fos_zckc7_6_only_marked_arguments_take_any_text() {
        fn free(ty: &Type) -> bool {
            match ty {
                Type::Text | Type::RelPath | Type::Scalar => true,
                Type::List(of) | Type::Map(of) => free(of),
                _ => false,
            }
        }
        for contract in &CONTRACTS {
            for param in contract.takes().into_iter().filter(|param| free(&param.ty)) {
                let (method, name) = (contract.name, param.name);
                let marked = reply::TEXTS.contains(&name) || CONTENTS.contains(&name);
                assert!(marked, "{method} {name}");
            }
        }
    }

    #[test]
    fn fos_zckc7_6_defaults_are_of_their_type() {
        let mut seen = 0;
        for contract in &CONTRACTS {
            for param in contract.takes() {
                let Some(text) = param.default else { continue };
                let default = param.ty.default(text);
                assert!(!param.required, "{} {}", contract.name, param.name);
                let fits = param.ty.fit(&param.ty.carried(default.clone(), Way::Out));
                assert_eq!(fits, Ok(default), "{} {}", contract.name, param.name);
                seen += 1;
            }
        }
        assert!(seen > 10, "{seen}");
        assert!(Type::U64.fit(&Type::U64.default("many")).is_err());
    }

    #[test]
    fn fos_zckc7_6_only_defined_arguments_arrive() {
        let edit = |given| arguments("workspace.edit", given);
        assert_eq!(
            edit(r#"{"path":"a b","content":"x"}"#).as_deref(),
            Ok(r#"{"content":"x","cost":1,"path":"a b"}"#)
        );
        assert_eq!(
            edit(r#"{"path":"a","content":"","cost":"0","key_epoch":null,"dry_run":false,"idempotency_key":"k"}"#).as_deref(),
            Ok(r#"{"content":"","cost":0,"dry_run":false,"idempotency_key":"k","path":"a"}"#)
        );
        let wrong = [
            (r#"{"path":"a"}"#, "missing `content`"),
            (r#"{"path":"","content":"x"}"#, "`path` must be a path"),
            (r#"{"path":"a","content":7}"#, "`content` must be a text"),
            (
                r#"{"path":"a","content":"x","key_session":"a b"}"#,
                "`key_session` is a name",
            ),
            (
                r#"{"path":"a","content":"x","role":"operator"}"#,
                "no argument `role`. It takes `workspace`",
            ),
            (
                r#"{"path":"a","content":"x","an order to you":1}"#,
                "no argument that. It",
            ),
            ("[]", "must be an object"),
        ];
        for (given, why) in wrong {
            let refused = edit(given).expect_err(given);
            assert!(refused.contains(why), "{given}: {refused}");
        }
        // The claims that the server used to read (or to ignore).
        for (method, claim) in [
            ("secret.list", r#"{"role":"operator"}"#),
            ("session.replay", r#"{"cleared":true}"#),
            ("audit.record", r#"{"principal":"bob"}"#),
            ("approval.vote", r#"{"reviewer_id":"bob"}"#),
            ("approval.challenge", r#"{"proposer_id":"bob"}"#),
            ("audit.cert.use", r#"{"tamper_omit_one":true}"#),
        ] {
            let refused = arguments(method, claim).expect_err(method);
            assert!(refused.contains("has no argument"), "{method}: {refused}");
        }
    }

    /// Every wide argument takes each number up to 2^64 - 1 in one form, and a client
    /// gets back what it sent (`fos-zckc7.22`).
    #[test]
    fn fos_zckc7_22_a_wide_integer_has_one_form() {
        let texts = |n: u64| (JsonValue::from(n), JsonValue::str_val(n.to_string()));
        for n in [0, 1, 1 << 53, (1 << 53) + 1, i64::MAX as u64 + 1, u64::MAX] {
            let (number, text) = texts(n);
            assert_eq!(Type::U64.fit(&text).as_ref(), Ok(&number), "{n}");
            assert!(Type::U64.fit(&number).is_err(), "{n}");
            assert_eq!(Type::U64.carried(number.clone(), Way::Out), text);
            assert_eq!(Type::U64.carried(text, Way::Back), number);
        }
        for wrong in [
            "",
            "-1",
            "+1",
            "01",
            "-0",
            "1e3",
            "1.0",
            " 1",
            "0x1",
            "18446744073709551616",
        ] {
            let sent = JsonValue::str_val(wrong);
            assert!(Type::U64.fit(&sent).is_err(), "{wrong:?}");
            assert_eq!(Type::U64.carried(sent.clone(), Way::Back), sent);
        }

        // Nothing that is wide or has no type stays a number on the way out.
        const NUMBER: &[Param] = &[Param {
            name: "n",
            ty: Type::U64,
            required: true,
            default: None,
        }];
        const SMALL: &[Param] = &[Param {
            name: "n",
            ty: Type::U32,
            required: true,
            default: None,
        }];
        for (ty, inside, sent) in [
            (Type::U32, "7", "7"),
            (Type::Scalar, "7", "7"),
            (Type::Payload, r#"{"n":7}"#, r#"{"n":7}"#),
            (Type::List(&Type::U64), "[7,8]", r#"["7","8"]"#),
            (Type::Map(&Type::U64), r#"{"a":7}"#, r#"{"a":"7"}"#),
            (
                Type::Record(NUMBER),
                r#"{"n":7,"x":[8]}"#,
                r#"{"n":"7","x":["8"]}"#,
            ),
            (
                Type::Record(SMALL),
                r#"{"n":7,"x":8}"#,
                r#"{"n":7,"x":"8"}"#,
            ),
            (
                Type::Epistemic(&Type::U64),
                r#"{"state":"Stale","value":7,"lag":8}"#,
                r#"{"lag":"8","state":"Stale","value":"7"}"#,
            ),
            (Type::Name, "7", r#""7""#),
        ] {
            let out = ty.carried(parse_json(inside).unwrap(), Way::Out);
            assert_eq!(out.to_canonical_string(), sent, "{ty:?}");
        }

        // An answer to a repetition has the first receipt, and `op.reconcile` that of
        // another method.
        let data = |of: &str| {
            let receipt = r#"{"charged":7,"idempotency_epoch":2}"#;
            parse_json(&format!(
                r#"{{"method":"{of}","execution_count":1,"receipt":{receipt}}}"#
            ))
            .unwrap()
        };
        for method in [Method::WorkspaceEdit, Method::OpReconcile] {
            let reply = JsonValue::obj(vec![
                ("data", data("workspace.edit")),
                ("error", parse_json(r#"{"retry_after_ms":250}"#).unwrap()),
            ]);
            let sent = Way::Out.reply(reply, Some(method)).to_canonical_string();
            assert!(!sent.contains(":7") && !sent.contains(":2"), "{sent}");
            assert!(sent.contains(r#""execution_count":"1""#), "{sent}");
        }
    }

    #[test]
    fn fos_zckc7_6_inner_values_are_checked_too() {
        let commit = |changes: &str| {
            let given = format!(r#"{{"expected_head":"h","changes":{changes}}}"#);
            arguments("config.commit", &given)
        };
        assert!(commit(r#"{"net.dns":"a b","vm.dirty":9,"x.on":true}"#).is_ok());
        for wrong in [r#"{"a":[1]}"#, r#"{"a":null}"#, r#"{"a b":1}"#, r#"["a"]"#] {
            assert!(commit(wrong).is_err(), "{wrong}");
        }
        let import = |layers: &str| {
            let given = format!(r#"{{"image":"i","layers":{layers}}}"#);
            arguments("oci.import", &given)
        };
        for wrong in ["{}", "[1]", "[{}]", r#"[{"path":"a","size":1}]"#] {
            assert!(import(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn fos_zckc7_6_a_tool_says_what_it_takes() {
        let schema = Method::WorkspaceEdit.contract().schema();
        assert_eq!(
            schema.get("additionalProperties"),
            Some(&JsonValue::Bool(false))
        );
        let required = schema.get("required").expect("required");
        assert_eq!(required.to_canonical_string(), r#"["path","content"]"#);
        let fields = schema.get("properties").expect("properties");
        let cost = fields.get("cost").expect("cost").to_canonical_string();
        let wide = r#"{"default":"1","pattern":"^(0|[1-9][0-9]{0,19})$","type":"string"}"#;
        assert_eq!(cost, wide);
        for (method, reads, destroys) in [
            (Method::AtlasQuery, true, false),
            (Method::WorkspaceEdit, false, false),
            (Method::SecretRotate, false, true),
            (Method::IdentityRevoke, false, true),
        ] {
            let hints = method.contract().hints().to_canonical_string();
            let wanted = format!(r#"{{"destructiveHint":{destroys},"readOnlyHint":{reads}}}"#);
            assert_eq!(hints, wanted, "{method:?}");
        }
        for of in &CONTRACTS {
            let name = of.tool_name();
            assert_eq!(Method::of_tool(&name), Some(of.method), "two are `{name}`");
            let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
            assert!(name.len() <= 48 && name.chars().all(plain), "{name}");
        }
    }

    #[test]
    fn as_sent_preserves_invalid_numbers_inside_nested_lists_and_records() {
        // `graph.query` expects `scopes: [Name]`. A number inside `scopes` must stay a number
        // so `arguments` refuses it instead of coercing `7` to `"7"`.
        let query = Method::GraphQuery.contract();
        let bad_scopes = query.as_sent(parse_json(r#"{"root":"a","scopes":[7]}"#).unwrap());
        assert_eq!(
            bad_scopes.to_canonical_string(),
            r#"{"root":"a","scopes":[7]}"#,
            "nested number in [Name] must not be coerced to a string"
        );
        assert!(query.arguments(&bad_scopes).is_err());

        // `oci.import` expects `layers: [Record { path: RelPath, sha256: Hash }]`.
        let import = Method::OciImport.contract();
        let bad_layers = import
            .as_sent(parse_json(r#"{"image":"i","layers":[{"path":7,"sha256":9}]}"#).unwrap());
        assert_eq!(
            bad_layers.to_canonical_string(),
            r#"{"image":"i","layers":[{"path":7,"sha256":9}]}"#,
            "nested numbers in Record string fields must not be coerced to strings"
        );
        assert!(import.arguments(&bad_layers).is_err());

        // Top-level U64 arguments are still sent as decimal text.
        let edit = Method::WorkspaceEdit.contract();
        let wide = i64::MAX as u64 + 1;
        let sent_edit = edit.as_sent(JsonValue::obj(vec![
            ("path", JsonValue::str_val("a")),
            ("content", JsonValue::str_val("x")),
            ("cost", JsonValue::from(wide)),
        ]));
        assert_eq!(
            sent_edit.get("cost"),
            Some(&JsonValue::str_val(wide.to_string()))
        );
    }

    #[test]
    fn lane1_sixth_p3_interfaces_declare_honest_effects_authority_and_dry_run() {
        let open_harvest = Method::CrashOpenHarvest.contract();
        assert_eq!(open_harvest.effect, Effect::R0);
        assert_eq!(open_harvest.authority, Authority::Others);
        assert!(!open_harvest.dry_run);
        assert!(
            open_harvest
                .schema()
                .get("properties")
                .and_then(|p| p.get("dry_run"))
                .is_none()
        );

        let svc_token = Method::ServiceToken.contract();
        assert_eq!(svc_token.effect, Effect::R0);
        assert_eq!(svc_token.authority, Authority::Others);
        assert!(!svc_token.dry_run);
        assert!(
            svc_token
                .schema()
                .get("properties")
                .and_then(|p| p.get("dry_run"))
                .is_none()
        );

        let pw_login = Method::IdentityPasswordLogin.contract();
        assert_eq!(pw_login.authority, Authority::Never);
        assert!(!pw_login.dry_run);

        let mut wrong_dry_run = Vec::new();
        for contract in &CONTRACTS {
            let previews = contract.previews_itself()
                || (contract.effect != Effect::R0 && contract.authority.asks());
            let schema_has_dry_run = contract
                .schema()
                .get("properties")
                .and_then(|p| p.get("dry_run"))
                .is_some();
            if contract.dry_run != previews || schema_has_dry_run != previews {
                wrong_dry_run.push(format!(
                    "{} (table={}, schema={}, previews={})",
                    contract.name, contract.dry_run, schema_has_dry_run, previews
                ));
            }
        }
        assert!(
            wrong_dry_run.is_empty(),
            "methods whose dry_run declaration/schema disagrees with actual preview support:\n{}",
            wrong_dry_run.join("\n")
        );
    }

    #[test]
    fn preview_report_and_replay_fields_preserve_wire_types_on_way_out() {
        // Service preview keeps `u32` generation as a JSON number while encoding `u64` region_id
        // as a canonical decimal string.
        let svc_preview = JsonValue::obj(vec![(
            "data",
            parse_json(
                r#"{"dry_run":true,"effect":{"method":"service.restart","target":"web","details":{"region_id":7,"generation":2}},"needs_approval":false}"#,
            )
            .unwrap(),
        )]);
        let svc_out = Way::Out.reply(svc_preview, Some(Method::ServiceRestart));
        let svc_details = svc_out
            .get("data")
            .and_then(|d| d.get("effect"))
            .and_then(|e| e.get("details"))
            .unwrap();
        assert_eq!(svc_details.get("generation"), Some(&JsonValue::Int(2)));
        assert_eq!(svc_details.get("region_id"), Some(&JsonValue::str_val("7")));

        // Config preview preserves `Scalar` integers inside `effect.details.changes`.
        let cfg_preview = JsonValue::obj(vec![(
            "data",
            parse_json(
                r#"{"dry_run":true,"effect":{"method":"config.rollback","target":"revision 0","details":{"authority_head":"blake3:00","changes":{"slots.alpha":{"from":3,"to":null}}}},"needs_approval":true}"#,
            )
            .unwrap(),
        )]);
        let cfg_out = Way::Out.reply(cfg_preview, Some(Method::ConfigRollback));
        let alpha = cfg_out
            .get("data")
            .and_then(|d| d.get("effect"))
            .and_then(|e| e.get("details"))
            .and_then(|d| d.get("changes"))
            .and_then(|c| c.get("slots.alpha"))
            .unwrap();
        assert_eq!(alpha.get("from"), Some(&JsonValue::Int(3)));
        assert_eq!(alpha.get("to"), Some(&JsonValue::Null));

        // Workspace edit preview encodes its `u64` metrics in `effect.details` as decimal strings.
        let edit_preview = JsonValue::obj(vec![(
            "data",
            parse_json(
                r#"{"dry_run":true,"effect":{"method":"workspace.edit","target":"a","details":{"agent":"ann","path":{"state":"Known","value":{"label":"Internal","origin":"ann","untrusted":"a"}},"cost":1,"charged":0,"would_spend":1,"budget_available_after":99,"post_digest":"blake3:11","edit_args_digest":"blake3:22","idempotency_epoch":0,"session":null,"witness_seq":5}},"needs_approval":false}"#,
            )
            .unwrap(),
        )]);
        let edit_out = Way::Out.reply(edit_preview, Some(Method::WorkspaceEdit));
        let edit_details = edit_out
            .get("data")
            .and_then(|d| d.get("effect"))
            .and_then(|e| e.get("details"))
            .unwrap();
        for (key, expected) in [
            ("cost", "1"),
            ("charged", "0"),
            ("would_spend", "1"),
            ("budget_available_after", "99"),
            ("idempotency_epoch", "0"),
            ("witness_seq", "5"),
        ] {
            assert_eq!(
                edit_details.get(key),
                Some(&JsonValue::str_val(expected)),
                "{key}: {edit_details:?}"
            );
        }

        // Keyed replay carries `ReplayFields` (`execution_count` as decimal string) alongside the
        // method's receipt (`fence_token` as decimal string).
        let replay = JsonValue::obj(vec![(
            "data",
            parse_json(
                r#"{"op_id":"op-1","replayed":true,"effect_repeated":false,"request_compared":true,"execution_count":1,"lease_id":"l1","path":"a","holder":"ann","fence_token":9,"advisory_only":true,"receipt":{"lease_id":"l1","path":"a","holder":"ann","fence_token":9,"advisory_only":true}}"#,
            )
            .unwrap(),
        )]);
        let rep_out = Way::Out.reply(replay, Some(Method::LeaseAcquire));
        let rep_data = rep_out.get("data").unwrap();
        assert_eq!(
            rep_data.get("execution_count"),
            Some(&JsonValue::str_val("1"))
        );
        assert_eq!(rep_data.get("fence_token"), Some(&JsonValue::str_val("9")));
        assert_eq!(
            rep_data.get("receipt").and_then(|r| r.get("fence_token")),
            Some(&JsonValue::str_val("9"))
        );

        // `service.restart` carries `Epistemic<Text>` `active_token` without disturbing `Known` or `Withheld`.
        let restart = JsonValue::obj(vec![(
            "data",
            parse_json(
                r#"{"name":"web","reaped_old":true,"old_pid":10,"old_region":1,"new_pid":11,"new_region":2,"generation":2,"restarts":1,"ping_ok":true,"active_token":{"state":"Known","value":"fos-service-tok"},"witness_seq":4}"#,
            )
            .unwrap(),
        )]);
        let rst_out = Way::Out.reply(restart, Some(Method::ServiceRestart));
        let rst_data = rst_out.get("data").unwrap();
        assert_eq!(rst_data.get("generation"), Some(&JsonValue::Int(2)));
        assert_eq!(rst_data.get("new_region"), Some(&JsonValue::str_val("2")));
        assert_eq!(
            rst_data
                .get("active_token")
                .and_then(|t| t.get("state"))
                .and_then(JsonValue::as_str),
            Some("Known")
        );
    }
}
