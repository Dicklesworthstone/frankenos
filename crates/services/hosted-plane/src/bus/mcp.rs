//! The gateway for agents that speak the Model Context Protocol (plan §23.5).
//!
//! A channel that presents a session has the methods of `nerve/` as its tools,
//! and each call goes the way of a request on `nerve.sock`. A channel without
//! one reads the situation of the workspace and nothing else.
use super::{
    Arc, AtomicBool, AtomicU64, BTreeMap, BufRead, BufReader, Caller, DispatchOutcome, HostedState,
    JoinHandle, JsonValue as J, MAX_FRAME_BYTES, MAX_REPLY_FRAME_BYTES, MediationPosture, Mutex,
    Ordering, Peer, PlaneError, Read, UnixListener, UnixStream, WorkflowError, Write, now_ms,
    parse_json, thread, turn,
};
use crate::methods::{Contract, Method};
use fos_kernel_crypto::sha256::sha256;
use std::fs::File;
use std::io;
use std::net::Shutdown;
use std::path::Path;
use std::time::Duration;

const LEGACY: &str = "2024-11-05";
const MODERN: &str = "2026-07-28";
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const SITUATION: &str = "fos_workspace_situation";
/// In `_meta` of the handshake: the `principal` and the `secret` of a session.
const SESSION_KEY: &str = "fos/session";
/// In `_meta` of a call: the name of the operation, and in `_meta` of its result.
pub(super) const OP_ID_KEY: &str = "fos/op_id";
/// In `_meta` of a request: how long its client waits, in milliseconds.
const DEADLINE_KEY: &str = "fos/deadline_ms";
/// A harness shows every listed tool to its model. The other methods are behind
/// these two (plan §23.5).
const SEARCH: &str = "fos_catalogue_search";
const INVOKE: &str = "fos_catalogue_invoke";
/// The most methods that one search shows.
const SHOWN: usize = 20;

/// Who calls on a channel. The server looks at the secret again for each request,
/// so a channel ends with its session.
#[derive(Clone)]
struct Who {
    principal: String,
    secret: String,
    participating: bool,
}

impl Who {
    /// The session that a handshake presents, if it presents one.
    fn presented(meta: &J) -> Result<Option<Self>, String> {
        let Some(session) = meta.get(SESSION_KEY) else {
            return Ok(None);
        };
        let known = only(session, &["principal", "secret", "participating"]);
        match (string(session, "principal"), string(session, "secret")) {
            (Some(principal), Some(secret)) if known => Ok(Some(Self {
                principal: principal.into(),
                secret: secret.into(),
                participating: session.get("participating") != Some(&J::Bool(false)),
            })),
            _ => Err(format!(
                "INVALID_ARGUMENT: `{SESSION_KEY}` has a `principal` and a `secret`"
            )),
        }
    }

    fn check(&self, host: &HostedState, peer: Peer) -> Result<(), String> {
        let (secret, name) = (Some(self.secret.as_str()), self.principal.as_str());
        let caller = host.sessions.caller(secret, name, false, peer, now_ms());
        let refused = |e: super::WorkflowError| format!("{}: {}", e.code, e.message);
        caller.map(|_| ()).map_err(refused)
    }

    /// The name of an operation whose caller gave it none. The same call with the
    /// same key is the same operation, here and with `nervec fos` (`fos-zckc7.18`).
    fn operation(&self, method: &str, args: &J) -> io::Result<String> {
        let digits =
            |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        if let Some(key) = string(args, "idempotency_key") {
            let own = format!("fos-operation-v1\n{}\n{method}\n{key}", self.principal);
            let named = digits(&sha256(own.as_bytes()));
            return Ok(format!("nervec-fos-op-{}", &named[..32]));
        }
        let mut random = [0_u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        Ok(format!("mcp-op-{}", digits(&random)))
    }
}

#[derive(Default)]
enum Session {
    #[default]
    New,
    Initializing(Option<Who>),
    Ready(Option<Who>),
    Modern(Option<Who>),
}

fn string<'a>(value: &'a J, key: &str) -> Option<&'a str> {
    value.get(key)?.as_str()
}

fn only(value: &J, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|obj| obj.keys().all(|k| keys.contains(&k.as_str())))
}

/// The inputSchema from nervec generate nerve/workspace.nerve, narrowed to
/// the handle on this channel. test_fos_plane_e2e.py checks the complete
/// schema and authority against the compiler without linking tools here.
pub(super) fn situation_tool() -> Result<J, PlaneError> {
    let input = parse_json(
        r#"{
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "fields": {"nerve_type":"Option<FieldSet>","type":"string","wire_encoding":"utf8-string"},
                "workspace": {"nerve_type":"DirHandle","type":"string","wire_encoding":"capability-handle","enum":["bound"]}
            },
            "required": ["workspace"]
        }"#,
    )
    .map_err(PlaneError::InvalidInput)?;
    Ok(J::obj(vec![
        ("name", J::str_val(SITUATION)),
        (
            "description",
            J::str_val(
                "Read the bound workspace's situation. Optional fields are comma-separated report keys.",
            ),
        ),
        ("inputSchema", input),
    ]))
}

fn frame(reader: &mut impl BufRead, most: usize) -> io::Result<String> {
    let mut line = String::new();
    let n = reader.take((most + 1) as u64).read_line(&mut line)?;
    if n > most || !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete or oversized MCP frame",
        ));
    }
    Ok(line)
}

fn send(writer: &mut impl Write, message: &J, most: usize) -> io::Result<()> {
    let mut wire = super::reply::to_wire(message);
    wire.push('\n');
    if wire.len() > most {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized MCP frame",
        ));
    }
    writer.write_all(wire.as_bytes())?;
    writer.flush()
}

pub(super) fn listen(
    listener: UnixListener,
    state: Arc<Mutex<HostedState>>,
    lines: Arc<turn::Lines>,
    stop: Arc<AtomicBool>,
    handled: Arc<AtomicU64>,
    tool: J,
) -> JoinHandle<()> {
    thread::spawn(move || {
        thread::scope(|scope| {
            let mut live: Vec<(UnixStream, thread::ScopedJoinHandle<'_, ()>)> = Vec::new();
            for stream in listener.incoming() {
                turn::wait_for_room(&mut live, |(_, worker)| worker.is_finished(), &stop);
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let Ok(control) = stream.try_clone() else {
                    continue;
                };
                let (state, lines, handled) = (&state, &lines, &handled);
                let (tool, stop) = (&tool, &stop);
                let worker = thread::Builder::new().spawn_scoped(scope, move || {
                    serve(stream, state, lines, handled, tool, stop);
                });
                if let Ok(worker) = worker {
                    live.push((control, worker));
                }
            }
            for (stream, _) in live {
                // Close only the read side so any worker finishing an in-flight `send`
                // flushes its reply cleanly before exiting its `frame` loop.
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a connection that is closed already needs no end"
                )]
                let _ = stream.shutdown(Shutdown::Read);
            }
        });
    })
}

fn serve(
    stream: UnixStream,
    state: &Mutex<HostedState>,
    lines: &turn::Lines,
    handled: &AtomicU64,
    tool: &J,
    stop: &AtomicBool,
) {
    if stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .is_err()
        || stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .is_err()
    {
        return;
    }
    let from = Peer::of(&stream);
    let mut peer = BufReader::new(stream);
    let mut session = Session::New;
    while let Ok(line) = frame(&mut peer, MAX_FRAME_BYTES) {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let outcome = match parse_json(&line) {
            Ok(request) => {
                let meta = request.get("params").and_then(|params| params.get("_meta"));
                match turn::limit_of(meta.and_then(|meta| meta.get(DEADLINE_KEY))) {
                    Err(e) => refused_early(&session, &request, &e),
                    Ok(limit) => {
                        let gone = || turn::is_gone(peer.get_ref());
                        let limits = turn::Limits::new(limit, &gone, stop);
                        let answered = turn::attend(state, lines, &limits, |host| {
                            dispatch(host, &mut session, from, tool, &request)
                        });
                        match answered.map_err(turn::Ended::refusal) {
                            Ok(outcome) => outcome,
                            Err(Some(e)) => refused_early(&session, &request, &e),
                            Err(None) => break,
                        }
                    }
                }
            }
            Err(_) => Some(error(&J::Null, -32700, "invalid JSON")),
        };
        match outcome {
            None => continue, // Notifications never have a JSON-RPC reply.
            Some(DispatchOutcome::DropConnection | DispatchOutcome::Later(_)) => break,
            Some(DispatchOutcome::Reply(reply)) => {
                // Increment before writing the reply so clients observing the reply
                // are guaranteed to see the updated `handled_requests()` count.
                handled.fetch_add(1, Ordering::SeqCst);
                let sent = match send(peer.get_mut(), &reply, MAX_REPLY_FRAME_BYTES) {
                    // Nothing of it was sent. The call itself was carried out.
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                        let id = reply.get("id").unwrap_or(&J::Null);
                        let why = "the result is too large to send. Ask for less";
                        let DispatchOutcome::Reply(short) = error(id, -32603, why) else {
                            break;
                        };
                        send(peer.get_mut(), &short, MAX_REPLY_FRAME_BYTES)
                    }
                    sent => sent,
                };
                if sent.is_err() {
                    break;
                }
            }
        }
    }
}

fn error(id: &J, code: i64, message: &str) -> DispatchOutcome {
    DispatchOutcome::Reply(J::obj(vec![
        ("jsonrpc", J::str_val("2.0")),
        ("id", id.clone()),
        (
            "error",
            J::obj(vec![
                ("code", J::Int(code)),
                ("message", J::str_val(message)),
            ]),
        ),
    ]))
}

/// The answer to a request that never had its last turn. A notification gets none.
fn refused_early(session: &Session, request: &J, e: &WorkflowError) -> Option<DispatchOutcome> {
    let id = request.get("id")?;
    if !matches!(id, J::Int(_) | J::Str(_)) || string(request, "method") != Some("tools/call") {
        let code = match e.code {
            "INVALID_ARGUMENT" => -32602,
            _ => -32603,
        };
        return Some(error(id, code, &e.message));
    }
    let who = match session {
        Session::Ready(who) | Session::Modern(who) => who.as_ref(),
        Session::New | Session::Initializing(_) => None,
    };
    let frame = J::obj(vec![
        ("request_id", J::str_val(key_of(id))),
        (
            "tool_participating",
            J::Bool(who.is_some_and(|who| who.participating)),
        ),
    ]);
    let env = HostedState::refused_early("mcp", &frame, e);
    let modern = matches!(session, Session::Modern(_));
    Some(success(id, modern, result_of(env, None)))
}

/// The number or name of a request, as a name.
fn key_of(id: &J) -> String {
    match id {
        J::Str(name) => name.clone(),
        _ => id.to_canonical_string(),
    }
}

fn success(id: &J, modern: bool, fields: Vec<(&str, J)>) -> DispatchOutcome {
    let mut fields = fields;
    if modern {
        fields.push(("resultType", J::str_val("complete")));
    }
    DispatchOutcome::Reply(J::obj(vec![
        ("jsonrpc", J::str_val("2.0")),
        ("id", id.clone()),
        ("result", J::obj(fields)),
    ]))
}

fn dispatch(
    host: &mut HostedState,
    session: &mut Session,
    from: Peer,
    tool: &J,
    request: &J,
) -> Option<DispatchOutcome> {
    let method = string(request, "method");
    if string(request, "jsonrpc") != Some("2.0")
        || method.is_none()
        || !only(request, &["jsonrpc", "id", "method", "params"])
    {
        return Some(error(&J::Null, -32600, "invalid JSON-RPC request"));
    }
    let empty = J::obj(vec![]);
    let params = request.get("params").unwrap_or(&empty);
    let meta = params.get("_meta").unwrap_or(&empty);
    let valid_params = params.as_object().is_some()
        && meta.as_object().is_some()
        && meta.get(VERSION_KEY).is_none_or(|v| v.as_str().is_some());
    let Some(id) = request.get("id") else {
        if method == Some("notifications/initialized")
            && valid_params
            && meta.get(VERSION_KEY).is_none()
            && only(params, &["_meta"])
            && let Session::Initializing(who) = session
        {
            *session = Session::Ready(who.take());
        }
        return None;
    };
    if !matches!(id, J::Int(_) | J::Str(_)) {
        return Some(error(&J::Null, -32600, "expected string or integer id"));
    }
    let bad = || error(id, -32602, "invalid MCP parameters");
    let version = string(meta, VERSION_KEY);
    let modern = matches!(session, Session::Modern(_));
    if !valid_params {
        return Some(bad());
    }
    let invalid_state = || error(id, -32600, "wrong MCP session state or protocol version");
    let capabilities = || J::obj(vec![("tools", J::obj(vec![]))]);
    let introduced = |host: &HostedState| -> Result<Option<Who>, String> {
        let who = Who::presented(meta)?;
        who.as_ref().map_or(Ok(()), |who| who.check(host, from))?;
        Ok(who)
    };
    if method == Some("initialize") && matches!(session, Session::New) {
        if !only(
            params,
            &["protocolVersion", "capabilities", "clientInfo", "_meta"],
        ) || string(params, "protocolVersion") != Some(LEGACY)
            || params.get("capabilities").and_then(J::as_object).is_none()
            || !params.get("clientInfo").is_some_and(|info| {
                string(info, "name").is_some() && string(info, "version").is_some()
            })
            || version.is_some()
        {
            return Some(bad());
        }
        *session = match introduced(host) {
            Ok(who) => Session::Initializing(who),
            Err(why) => return Some(error(id, -32600, &why)),
        };
        return Some(success(
            id,
            false,
            vec![
                ("protocolVersion", J::str_val(LEGACY)),
                ("capabilities", capabilities()),
                (
                    "serverInfo",
                    J::obj(vec![
                        ("name", J::str_val("hosted-plane")),
                        ("version", J::str_val(env!("CARGO_PKG_VERSION"))),
                    ]),
                ),
            ],
        ));
    }
    if method == Some("server/discover") && matches!(session, Session::New | Session::Modern(_)) {
        if version != Some(MODERN) || !only(params, &["_meta"]) {
            return Some(bad());
        }
        *session = match introduced(host) {
            Ok(who) => Session::Modern(who),
            Err(why) => return Some(error(id, -32600, &why)),
        };
        return Some(success(
            id,
            true,
            vec![
                ("supportedVersions", J::Array(vec![J::str_val(MODERN)])),
                ("capabilities", capabilities()),
                ("ttlMs", J::Int(0)),
                ("cacheScope", J::str_val("private")),
            ],
        ));
    }
    let who = match session {
        Session::Ready(who) | Session::Modern(who) => who.clone(),
        Session::New | Session::Initializing(_) => return Some(invalid_state()),
    };
    if method == Some("initialize")
        || method == Some("server/discover")
        || version != modern.then_some(MODERN)
    {
        return Some(invalid_state());
    }
    if method == Some("ping") {
        if !only(params, &["_meta"]) {
            return Some(bad());
        }
        return Some(success(id, modern, vec![]));
    }
    let reply_id = host.faults.mismatch_next_mcp_req_id.take().map(J::str_val);
    let reply_id = reply_id.as_ref().unwrap_or(id);
    let key = key_of(id);
    let can_read = host.workspace_root.is_some();
    if method == Some("tools/list") {
        if !only(params, &["_meta"]) {
            return Some(bad());
        }
        let tools = match &who {
            Some(who) => {
                if let Err(why) = who.check(host, from) {
                    return Some(error(id, -32600, &why));
                }
                let listed = host.offered().filter(|method| method.core);
                listed.map(Contract::tool).chain(catalogue()).collect()
            }
            None if can_read => vec![tool.clone()],
            None => vec![],
        };
        let mut fields = vec![("tools", J::Array(tools))];
        if modern {
            fields.extend([("ttlMs", J::Int(0)), ("cacheScope", J::str_val("private"))]);
        }
        return Some(success(reply_id, modern, fields));
    }
    if method != Some("tools/call") {
        return Some(error(id, -32601, "unsupported method"));
    }
    let Some(name) = string(params, "name") else {
        return Some(bad());
    };
    let args = params.get("arguments").unwrap_or(&empty);
    if !only(params, &["name", "arguments", "_meta"]) || args.as_object().is_none() {
        return Some(bad());
    }
    let mut more = None;
    let outcome = if let Some(who) = &who {
        if name == SEARCH {
            let query = args.get("query").map_or(Some(""), J::as_str);
            let offset = args.get("offset").map_or(Some(0), J::as_u64);
            let (Some(query), Some(offset)) = (query, offset) else {
                return Some(bad());
            };
            if !only(args, &["query", "offset"]) {
                return Some(bad());
            }
            if let Err(why) = who.check(host, from) {
                return Some(error(id, -32600, &why));
            }
            let posture = MediationPosture::from_participating(who.participating);
            let found = found(host, query, offset);
            let env = HostedState::ok_envelope(&key, posture, "mcp", found);
            return Some(success(reply_id, modern, result_of(env, None)));
        }
        let Some((method, args)) = called(name, args, &empty) else {
            return Some(bad());
        };
        let op_id = match meta.get(OP_ID_KEY) {
            None => who.operation(method, args),
            Some(J::Str(named)) => Ok(named.clone()),
            Some(_) => return Some(bad()),
        };
        let Ok(op_id) = op_id else {
            let why = "this operation could not get a name. Nothing was done";
            return Some(error(id, -32603, why));
        };
        let request = J::obj(vec![
            ("request_id", J::str_val(&key)),
            ("principal", J::str_val(&who.principal)),
            ("session", J::str_val(&who.secret)),
            ("tool_participating", J::Bool(who.participating)),
            ("op_id", J::str_val(&op_id)),
            ("method", J::str_val(method)),
            ("args", args.clone()),
        ]);
        more = Some(J::obj(vec![(OP_ID_KEY, J::str_val(op_id))]));
        host.answer("mcp", &request, false, from)
    } else if can_read && name == SITUATION {
        if string(args, "workspace") != Some("bound")
            || !only(args, &["workspace", "fields"])
            || args.get("fields").is_some_and(|v| v.as_str().is_none())
        {
            return Some(bad());
        }
        situation(host, &key, string(args, "fields"))
    } else {
        let why = "this channel presents no session, so it has the tool `fos_workspace_situation` and no other. `fos mcp serve --actor NAME` gives a harness the tools of an agent";
        refused(&key, "PERMISSION_DENIED", why)
    };
    let DispatchOutcome::Reply(env) = outcome else {
        return Some(outcome);
    };
    Some(success(reply_id, modern, result_of(env, more)))
}

/// The method and the arguments of a call. The tool `INVOKE` has both in its own
/// arguments.
fn called<'a>(name: &'a str, args: &'a J, none: &'a J) -> Option<(&'a str, &'a J)> {
    let (name, args) = match name {
        INVOKE if only(args, &["name", "arguments"]) => {
            (string(args, "name")?, args.get("arguments").unwrap_or(none))
        }
        INVOKE => return None,
        name => (name, args),
    };
    let method = Method::of_tool(name).map(|method| method.contract().name);
    Some((method.unwrap_or(name), args))
}

/// An envelope as the result of a tool: for a program, and for a model that only
/// reads text.
fn result_of(env: J, meta: Option<J>) -> Vec<(&'static str, J)> {
    let failed = env.get("ok").and_then(J::as_bool) != Some(true);
    let text = J::obj(vec![
        ("type", J::str_val("text")),
        ("text", J::str_val(super::reply::to_wire(&env))),
    ]);
    let mut fields = vec![
        ("isError", J::Bool(failed)),
        ("content", J::Array(vec![text])),
        ("structuredContent", env),
    ];
    fields.extend(meta.map(|meta| ("_meta", meta)));
    fields
}

/// The two tools that lead to the methods that are not listed.
fn catalogue() -> [J; 2] {
    let tool = |name, about, fields: &[(&str, &str)], needed: &[&str], reads| {
        let fields = fields.iter().map(|(field, kind)| {
            let schema = J::obj(vec![("type", J::str_val(*kind))]);
            ((*field).to_string(), schema)
        });
        let needed = needed.iter().map(|field| J::str_val(*field));
        let input = J::obj(vec![
            ("type", J::str_val("object")),
            ("properties", J::Object(fields.collect())),
            ("required", J::Array(needed.collect())),
            ("additionalProperties", J::Bool(false)),
        ]);
        J::obj(vec![
            ("name", J::str_val(name)),
            ("description", J::str_val(about)),
            ("inputSchema", input),
            (
                "annotations",
                J::obj(vec![("readOnlyHint", J::Bool(reads))]),
            ),
        ])
    };
    let find = "Find methods that are not listed as tools. Each word of `query` has to be in the name or the description, and no words find all. A reply has 20 at most: send its `next_offset` as `offset` for the next ones.";
    let invoke = "Call a method that the search found, by its name and with its arguments.";
    [
        tool(
            SEARCH,
            find,
            &[("query", "string"), ("offset", "integer")],
            &[],
            true,
        ),
        tool(
            INVOKE,
            invoke,
            &[("name", "string"), ("arguments", "object")],
            &["name"],
            false,
        ),
    ]
}

/// The methods whose name or description has all these words, listed ones too,
/// after the first `offset` of them.
fn found(host: &HostedState, query: &str, offset: u64) -> J {
    let words: Vec<_> = query.split_whitespace().map(str::to_lowercase).collect();
    let fits = |method: &&'static Contract| {
        let text = format!("{} {} {}", method.name, method.tool_name(), method.about);
        let text = text.to_lowercase();
        words.iter().all(|word| text.contains(word))
    };
    let all: Vec<_> = host.offered().filter(fits).collect();
    let offset = usize::try_from(offset).unwrap_or(all.len());
    let shown = all.iter().skip(offset).take(SHOWN);
    let next = offset.saturating_add(SHOWN);
    let next = (next < all.len()).then_some(J::Int(next as i64));
    J::obj(vec![
        ("tools", J::Array(shown.map(|m| m.tool()).collect())),
        ("total", J::Int(all.len() as i64)),
        ("next_offset", next.unwrap_or(J::Null)),
    ])
}

fn observer_reply(key: &str, mut envelope: J) -> DispatchOutcome {
    super::reply::set_meta(&mut envelope, "request_id", J::str_val(key));
    if envelope.get("ok").and_then(J::as_bool) == Some(true) {
        let schema = J::str_val(crate::methods::schema_name("workspace.situation"));
        super::reply::set_meta(&mut envelope, "schema", schema);
    }
    let live_only = super::EpistemicValue::Unknown {
        reason: "live-only".into(),
    };
    super::reply::set_meta(&mut envelope, "anchor", live_only.to_json());
    DispatchOutcome::Reply(envelope)
}

fn refused(key: &str, code: &str, reason: &str) -> DispatchOutcome {
    observer_reply(
        key,
        HostedState::err_envelope(
            key,
            MediationPosture::ObserveOnly,
            "mcp",
            code,
            reason,
            J::Null,
        ),
    )
}

fn report(data: &J) -> Option<J> {
    let budget = data.get("root_budget")?;
    let decimal = |n: u64| J::str_val(n.to_string());
    Some(J::obj(vec![
        (
            "witness_head_seq",
            decimal(data.get("witness_head_seq")?.as_u64()?),
        ),
        (
            "atlas_applied_seq",
            decimal(data.get("atlas_applied_seq")?.as_u64()?),
        ),
        (
            "atlas_cut_digest",
            J::str_val(string(data, "atlas_cut_digest")?),
        ),
        (
            "workspace_tree_digest",
            J::str_val(string(data, "workspace_tree_digest")?),
        ),
        (
            "registered_agents",
            decimal(data.get("registered_agents")?.as_u64()?),
        ),
        (
            "active_lease_count",
            decimal(data.get("active_leases")?.as_array()?.len() as u64),
        ),
        (
            "branch_count",
            decimal(data.get("branches")?.as_array()?.len() as u64),
        ),
        (
            "budget_available",
            decimal(budget.get("available")?.as_u64()?),
        ),
        (
            "budget_total",
            decimal(budget.get("total_grant")?.as_u64()?),
        ),
    ]))
}

fn situation(host: &mut HostedState, key: &str, fields: Option<&str>) -> DispatchOutcome {
    let observer = Caller {
        principal: "hosted.observer".into(),
        ..Caller::default()
    };
    let outcome = host.dispatch_method(
        "mcp",
        key,
        &observer,
        false,
        key,
        "workspace.situation",
        &J::obj(vec![]),
    );
    let DispatchOutcome::Reply(mut env) = outcome else {
        return outcome;
    };
    // Only the nine declared report fields cross this boundary. The local
    // workflow also returns the workspace path and individual agent records.
    let Some(J::Object(mut data)) = env.get("data").and_then(report) else {
        // A profile in use says nothing about its workspace. Asking again helps.
        let code = env.get("error").and_then(|e| string(e, "code"));
        if code == Some("WORKSPACE_BUSY") {
            return refused(
                key,
                "WORKSPACE_BUSY",
                "another workspace operation is active. Ask again",
            );
        }
        return refused(
            key,
            "REPORT_UNAVAILABLE",
            "could not verify the bound workspace",
        );
    };
    if let Some(fields) = fields {
        let mut selected = BTreeMap::new();
        for key_name in fields.split(',') {
            let Some(value) = data.remove(key_name) else {
                return refused(
                    key,
                    "INVALID_FIELD",
                    "expected distinct situation report fields",
                );
            };
            selected.insert(key_name.to_owned(), value);
        }
        data = selected;
    }
    if let J::Object(object) = &mut env {
        object.insert("data".into(), J::Object(data));
    }
    observer_reply(key, env)
}

fn interrupted(reason: impl ToString) -> PlaneError {
    PlaneError::TransportInterrupted(reason.to_string())
}

fn is_valid_notification(request: &J) -> bool {
    string(request, "jsonrpc") == Some("2.0")
        && string(request, "method").is_some()
        && only(request, &["jsonrpc", "id", "method", "params"])
        && request.get("id").is_none()
}

fn expects_null_error_id(request: &J) -> bool {
    string(request, "jsonrpc") != Some("2.0")
        || string(request, "method").is_none()
        || !only(request, &["jsonrpc", "id", "method", "params"])
        || !matches!(request.get("id"), Some(J::Int(_) | J::Str(_)))
}

fn jsonrpc_error_code(response: &J) -> Option<i64> {
    response.get("error")?.get("code")?.as_i64()
}

/// The name and the secret of a session, as a handshake presents them.
fn session_of(principal: &str, secret: &str, participating: bool) -> J {
    J::obj(vec![
        ("principal", J::str_val(principal)),
        ("secret", J::str_val(secret)),
        ("participating", J::Bool(participating)),
    ])
}

/// Put a value into the `_meta` of a request.
fn in_meta(request: &mut J, key: &str, value: J) {
    let empty = || J::obj(vec![]);
    if let J::Object(fields) = request
        && let J::Object(params) = fields.entry("params".into()).or_insert_with(empty)
        && let J::Object(meta) = params.entry("_meta".into()).or_insert_with(empty)
    {
        meta.insert(key.into(), value);
    }
}

/// Connect a harness on standard input and output to the server of a profile. With
/// the name and the secret of a session, the harness has the tools of that agent.
/// It never sees the secret.
///
/// Each request has a channel of its own, which repeats how the harness opened its
/// session: a harness can be silent for hours, and the server has room for few
/// channels at once.
pub fn serve_stdio(profile: &Path, session: Option<(&str, &str)>) -> Result<(), PlaneError> {
    let who = session.map(|(principal, secret)| Who {
        principal: principal.into(),
        secret: secret.into(),
        participating: true,
    });
    let socket = super::ProfileJail::open_existing(profile)?.resolve_rel(super::MCP_SOCK)?;
    opened(&socket, &[])?;
    let mut opening: Vec<J> = Vec::new();
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    while !input.fill_buf().map_err(interrupted)?.is_empty() {
        let line = frame(&mut input, MAX_FRAME_BYTES).map_err(interrupted)?;
        let mut request = parse_json(&line).ok();
        if let Some(said) = request.as_ref().filter(|said| is_valid_notification(said)) {
            // The server listens to no other one, and answers none.
            if string(said, "method") == Some("notifications/initialized")
                && !opening.is_empty()
                && opening.last() != Some(said)
            {
                opening.push(said.clone());
            }
            continue;
        }
        let opens = request
            .as_ref()
            .and_then(|request| string(request, "method"))
            .is_some_and(|method| matches!(method, "initialize" | "server/discover"));
        let mut operation = None;
        if let (Some(who), Some(request)) = (&who, &mut request) {
            if opens {
                let session = session_of(&who.principal, &who.secret, who.participating);
                in_meta(request, SESSION_KEY, session);
            } else {
                operation = name_operation(who, request);
            }
        }
        let null = request.as_ref().is_none_or(expects_null_error_id);
        let id = request.as_ref().and_then(|request| request.get("id"));
        let id = id.filter(|_| !null).unwrap_or(&J::Null);
        let refused = match asked(&socket, &opening, &line, request.as_ref()) {
            Ok(response) => {
                let code = if request.is_some() { -32600 } else { -32700 };
                if response.get("id") != Some(id)
                    || (null && jsonrpc_error_code(&response) != Some(code))
                {
                    return Err(interrupted("MCP response id mismatch"));
                }
                send(&mut output, &response, MAX_REPLY_FRAME_BYTES).map_err(interrupted)?;
                if opens && opening.is_empty() && response.get("result").is_some() {
                    opening.extend(request);
                }
                continue;
            }
            Err(PlaneError::InvalidInput(why)) => format!("{why}. This request was not sent"),
            Err(e) => match operation {
                Some(named) => format!(
                    "the reply was lost ({e}), and operation `{named}` may have been carried out. Ask `fos_op_reconcile` with this `op_id` before you repeat it"
                ),
                None => format!("the reply was lost ({e})"),
            },
        };
        let DispatchOutcome::Reply(refused) = error(id, -32603, &refused) else {
            continue;
        };
        send(&mut output, &refused, MAX_REPLY_FRAME_BYTES).map_err(interrupted)?;
    }
    Ok(())
}

/// Name the operation of a call here, so that the harness can ask about it when the
/// reply is lost. A call that the server has to refuse anyway gets no name.
fn name_operation(who: &Who, request: &mut J) -> Option<String> {
    let empty = J::obj(vec![]);
    if string(request, "method") != Some("tools/call") {
        return None;
    }
    let params = request.get("params")?;
    if let Some(named) = params.get("_meta").and_then(|meta| meta.get(OP_ID_KEY)) {
        return named.as_str().map(str::to_owned);
    }
    let args = params.get("arguments").unwrap_or(&empty);
    let (method, args) = called(string(params, "name")?, args, &empty)?;
    let named = who.operation(method, args).ok()?;
    in_meta(request, OP_ID_KEY, J::str_val(&named));
    Some(named)
}

/// The reply to one message of a harness, on a channel of its own. `InvalidInput`
/// says why the message was not sent.
fn asked(socket: &Path, opening: &[J], line: &str, request: Option<&J>) -> Result<J, PlaneError> {
    let mut tries = 0;
    let mut peer = loop {
        match opened(socket, opening) {
            // The server closes a channel that it has no room for.
            Err(PlaneError::TransportInterrupted(_)) if tries < 50 => {
                tries += 1;
                thread::sleep(Duration::from_millis(100));
            }
            Err(PlaneError::TransportInterrupted(why)) => {
                let why = format!("no channel to the server of this profile: {why}");
                return Err(PlaneError::InvalidInput(why));
            }
            channel => break channel?,
        }
    };
    // What is no JSON goes there as it is: the server says so.
    let sent = match request {
        Some(request) => send(peer.get_mut(), request, MAX_FRAME_BYTES),
        None => peer.get_mut().write_all(line.as_bytes()),
    };
    match sent {
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            Err(PlaneError::InvalidInput("the request is too large".into()))
        }
        sent => {
            sent.map_err(interrupted)?;
            reply_from(&mut peer)
        }
    }
}

/// A new channel on which the server accepted these messages. `InvalidInput` has
/// the words with which it refused one.
fn opened(socket: &Path, opening: &[J]) -> Result<BufReader<UnixStream>, PlaneError> {
    let stream = UnixStream::connect(socket).map_err(interrupted)?;
    let limit = Some(Duration::from_secs(30));
    stream.set_read_timeout(limit).map_err(interrupted)?;
    stream.set_write_timeout(limit).map_err(interrupted)?;
    let mut peer = BufReader::new(stream);
    for message in opening {
        send(peer.get_mut(), message, MAX_FRAME_BYTES).map_err(interrupted)?;
        if message.get("id").is_none() {
            continue;
        }
        let reply = reply_from(&mut peer)?;
        if let Some(refused) = reply.get("error") {
            let why = string(refused, "message").unwrap_or("the handshake was refused");
            return Err(PlaneError::InvalidInput(why.into()));
        }
        if reply.get("id") != message.get("id") {
            return Err(interrupted("the reply to the MCP handshake is another one"));
        }
    }
    Ok(peer)
}

fn reply_from(peer: &mut BufReader<UnixStream>) -> Result<J, PlaneError> {
    let line = frame(peer, MAX_REPLY_FRAME_BYTES).map_err(interrupted)?;
    parse_json(&line).map_err(interrupted)
}

/// Send one request on a new channel that presents this session. `InvalidInput`
/// has the words with which the server refused the session.
pub(super) fn request_as(
    socket: &Path,
    (principal, secret, participating): (&str, &str, bool),
    request: &J,
) -> Result<J, PlaneError> {
    let mut init = J::obj(vec![
        ("jsonrpc", J::str_val("2.0")),
        ("id", J::Int(0)),
        ("method", J::str_val("initialize")),
        (
            "params",
            J::obj(vec![
                ("protocolVersion", J::str_val(LEGACY)),
                ("capabilities", J::obj(vec![])),
                (
                    "clientInfo",
                    J::obj(vec![
                        ("name", J::str_val("hosted-plane")),
                        ("version", J::str_val(env!("CARGO_PKG_VERSION"))),
                    ]),
                ),
            ]),
        ),
    ]);
    let session = session_of(principal, secret, participating);
    in_meta(&mut init, SESSION_KEY, session);
    let ready = J::obj(vec![
        ("jsonrpc", J::str_val("2.0")),
        ("method", J::str_val("notifications/initialized")),
    ]);
    let mut peer = opened(socket, &[init, ready])?;
    send(peer.get_mut(), request, MAX_FRAME_BYTES).map_err(interrupted)?;
    reply_from(&mut peer)
}
