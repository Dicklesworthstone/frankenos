//! UCR-16. Hosted profile transport. Session state belongs to the accepted
//! stream, never to a request id, client name, or path supplied by a peer.
use super::{
    Arc, AtomicBool, AtomicU64, BTreeMap, BufRead, BufReader, DispatchOutcome, HostedServer,
    HostedState, JoinHandle, JsonValue as J, MAX_FRAME_BYTES, MediationPosture, Mutex, Ordering,
    PlaneError, Read, UnixListener, UnixStream, Write, parse_json, thread,
};
use std::io;
use std::net::Shutdown;
use std::time::Duration;

const LEGACY: &str = "2024-11-05";
const MODERN: &str = "2026-07-28";
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const MAX_CONNECTIONS: usize = 16;
const SITUATION: &str = "fos_workspace_situation";

// Permission to use an operator workflow is installed through &HostedServer,
// for a single pending handshake and exact request. No wire method installs
// or selects a grant. Channel numbers are never reused within a server.
#[derive(Default)]
pub(super) struct Channels {
    next: u64,
    pending: BTreeMap<u64, Option<Grant>>,
}

struct Grant {
    request: J,
    principal: String,
    participating: bool,
    op_id: String,
}

#[derive(Default)]
enum Session {
    #[default]
    New,
    Initializing(u64),
    Ready(Option<Grant>),
    Modern,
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

fn frame(reader: &mut impl BufRead) -> io::Result<String> {
    let mut line = String::new();
    let n = reader
        .take((MAX_FRAME_BYTES + 1) as u64)
        .read_line(&mut line)?;
    if n > MAX_FRAME_BYTES || !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete or oversized MCP frame",
        ));
    }
    Ok(line)
}

fn send(writer: &mut impl Write, message: &J) -> io::Result<()> {
    let mut wire = message.to_canonical_string();
    wire.push('\n');
    if wire.len() > MAX_FRAME_BYTES {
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
    stop: Arc<AtomicBool>,
    handled: Arc<AtomicU64>,
    tool: J,
) -> JoinHandle<()> {
    thread::spawn(move || {
        thread::scope(|scope| {
            let mut live: Vec<(UnixStream, thread::ScopedJoinHandle<'_, ()>)> = Vec::new();
            for stream in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                live.retain(|(_, worker)| !worker.is_finished());
                if live.len() >= MAX_CONNECTIONS {
                    continue;
                }
                let Ok(control) = stream.try_clone() else {
                    continue;
                };
                let (state, handled, tool, stop) = (&state, &handled, &tool, &stop);
                let worker = thread::Builder::new().spawn_scoped(scope, move || {
                    serve(stream, state, handled, tool, stop);
                });
                if let Ok(worker) = worker {
                    live.push((control, worker));
                }
            }
            for (stream, _) in live {
                // Close only the read side so any worker finishing an in-flight `send`
                // flushes its reply cleanly before exiting its `frame` loop.
                let _ = stream.shutdown(Shutdown::Read);
            }
        });
    })
}

fn serve(
    stream: UnixStream,
    state: &Mutex<HostedState>,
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
    let mut peer = BufReader::new(stream);
    let mut session = Session::New;
    while let Ok(line) = frame(&mut peer) {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let outcome = match parse_json(&line) {
            Ok(request) => {
                let Ok(mut host) = state.lock() else { break };
                dispatch(&mut host, &mut session, tool, &request)
            }
            Err(_) => Some(error(&J::Null, -32700, "invalid JSON")),
        };
        match outcome {
            None => continue, // Notifications never have a JSON-RPC reply.
            Some(DispatchOutcome::DropConnection) => break,
            Some(DispatchOutcome::Reply(reply)) => {
                // Increment before writing the reply so clients observing the reply
                // are guaranteed to see the updated `handled_requests()` count.
                handled.fetch_add(1, Ordering::SeqCst);
                if send(peer.get_mut(), &reply).is_err() {
                    break;
                }
            }
        }
    }
    if let Session::Initializing(number) = session
        && let Ok(mut host) = state.lock()
    {
        host.mcp_channels.pending.remove(&number);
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
            && let Session::Initializing(number) = session
        {
            let grant = host.mcp_channels.pending.remove(number).flatten();
            *session = Session::Ready(grant);
        }
        return None;
    };
    if !matches!(id, J::Int(_) | J::Str(_)) {
        return Some(error(&J::Null, -32600, "expected string or integer id"));
    }
    let bad = || error(id, -32602, "invalid MCP parameters");
    let version = string(meta, VERSION_KEY);
    let modern = matches!(session, Session::Modern);
    if !valid_params {
        return Some(bad());
    }
    let invalid_state = || error(id, -32600, "wrong MCP session state or protocol version");
    let capabilities = || J::obj(vec![("tools", J::obj(vec![]))]);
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
        let channels = &mut host.mcp_channels;
        let Some(number) = channels.next.checked_add(1) else {
            return Some(error(id, -32603, "no channel numbers available"));
        };
        channels.next = number;
        channels.pending.insert(number, None);
        *session = Session::Initializing(number);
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
                (
                    "_meta",
                    J::obj(vec![("fos/channel", J::str_val(number.to_string()))]),
                ),
            ],
        ));
    }
    if method == Some("server/discover") && matches!(session, Session::New | Session::Modern) {
        if version != Some(MODERN) || !only(params, &["_meta"]) {
            return Some(bad());
        }
        *session = Session::Modern;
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
    if !matches!(session, Session::Ready(_) | Session::Modern)
        || method == Some("initialize")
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
    let grant = match session {
        Session::Ready(owner) => owner.take(),
        _ => None,
    };
    if grant.as_ref().is_some_and(|g| g.request != *request) {
        return Some(invalid_state());
    }
    let reply_id = host.faults.mismatch_next_mcp_req_id.take().map(J::str_val);
    let reply_id = reply_id.as_ref().unwrap_or(id);
    let key = match id {
        J::Str(s) => s.clone(),
        _ => id.to_canonical_string(),
    };
    let can_read = host.workspace_root.is_some();
    if method == Some("tools/list") {
        if !only(params, &["_meta"]) {
            return Some(bad());
        }
        let tools = if grant.is_some() {
            host.operator_tools()
        } else if can_read {
            vec![tool.clone()]
        } else {
            vec![]
        };
        let mut fields = vec![("tools", J::Array(tools))];
        if let Some(owner) = &grant {
            let posture = MediationPosture::from_participating(owner.participating);
            fields.push(("meta", HostedState::meta_json(&key, posture, "mcp")));
        }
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
    let outcome = if let Some(owner) = &grant {
        host.dispatch_method(
            "mcp",
            &key,
            &owner.principal,
            owner.participating,
            &owner.op_id,
            name,
            args,
        )
    } else if can_read && name == SITUATION {
        if string(args, "workspace") != Some("bound")
            || !only(args, &["workspace", "fields"])
            || args.get("fields").is_some_and(|v| v.as_str().is_none())
        {
            return Some(bad());
        }
        situation(host, &key, string(args, "fields"))
    } else {
        refused(
            &key,
            "PERMISSION_DENIED",
            "tool unavailable on this channel",
        )
    };
    let DispatchOutcome::Reply(env) = outcome else {
        return Some(outcome);
    };
    let mut fields = vec![(
        "isError",
        J::Bool(env.get("ok").and_then(J::as_bool) != Some(true)),
    )];
    if grant.is_some() {
        fields.push(("envelope", env));
    } else {
        let text = J::obj(vec![
            ("type", J::str_val("text")),
            ("text", J::str_val(env.to_canonical_string())),
        ]);
        fields.extend([
            ("content", J::Array(vec![text])),
            ("structuredContent", env),
        ]);
    }
    Some(success(reply_id, modern, fields))
}

fn observer_reply(key: &str, mut envelope: J) -> DispatchOutcome {
    if let J::Object(object) = &mut envelope {
        object.insert(
            "tool_version".into(),
            J::str_val(concat!("hosted-plane/", env!("CARGO_PKG_VERSION"))),
        );
        object.insert("warnings".into(), J::Array(vec![]));
        object.insert("commands".into(), J::Array(vec![]));
        object.entry("data".into()).or_insert(J::Null);
        let has_report = object.get("ok").and_then(J::as_bool) == Some(true);
        if let Some(J::Object(meta)) = object.get_mut("meta") {
            meta.insert("request_id".into(), J::str_val(key));
            if has_report {
                meta.insert("schema".into(), J::str_val("fos.workspace.situation.v2"));
            }
            meta.insert(
                "anchor".into(),
                J::obj(vec![
                    ("state", J::str_val("Unknown")),
                    ("reason", J::str_val("live-only")),
                ]),
            );
        }
    }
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
    let outcome = host.dispatch_method(
        "mcp",
        key,
        "hosted.observer",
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

/// One child, one existing profile stream. This adapter has no server
/// handle and cannot elevate a stdio client to the operator surface.
pub fn serve_stdio(profile: &std::path::Path) -> Result<(), PlaneError> {
    let jail = super::ProfileJail::open_existing(profile)?;
    let stream = UnixStream::connect(jail.resolve_rel(super::MCP_SOCK)?).map_err(interrupted)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(interrupted)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(interrupted)?;
    let mut peer = BufReader::new(stream);
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    while !input.fill_buf().map_err(interrupted)?.is_empty() {
        let line = frame(&mut input).map_err(interrupted)?;
        let response = match parse_json(&line) {
            Err(_) => {
                // Forward the bounded raw line so mcp.sock produces the
                // authoritative -32700 parse error without desynchronizing
                // or terminating the stdio session.
                peer.get_mut()
                    .write_all(line.as_bytes())
                    .and_then(|()| peer.get_mut().flush())
                    .map_err(interrupted)?;
                let response =
                    parse_json(&frame(&mut peer).map_err(interrupted)?).map_err(interrupted)?;
                if response.get("id") != Some(&J::Null)
                    || jsonrpc_error_code(&response) != Some(-32700)
                {
                    return Err(interrupted("MCP parse-error reply mismatch"));
                }
                response
            }
            Ok(request) => {
                send(peer.get_mut(), &request).map_err(interrupted)?;
                if is_valid_notification(&request) {
                    continue;
                }
                let response =
                    parse_json(&frame(&mut peer).map_err(interrupted)?).map_err(interrupted)?;
                if expects_null_error_id(&request) {
                    if response.get("id") != Some(&J::Null)
                        || jsonrpc_error_code(&response) != Some(-32600)
                    {
                        return Err(interrupted("MCP invalid-request reply mismatch"));
                    }
                } else if response.get("id") != request.get("id") {
                    return Err(interrupted("MCP response id mismatch"));
                }
                response
            }
        };
        send(&mut output, &response).map_err(interrupted)?;
    }
    Ok(())
}

pub(super) fn operator_request(
    server: &HostedServer,
    request: &J,
    principal: &str,
    participating: bool,
    op_id: &str,
) -> Result<J, PlaneError> {
    let stream = UnixStream::connect(server.mcp_socket()).map_err(interrupted)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(interrupted)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(interrupted)?;
    let mut peer = BufReader::new(stream);
    let init = J::obj(vec![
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
                        ("name", J::str_val("hst02")),
                        ("version", J::str_val(env!("CARGO_PKG_VERSION"))),
                    ]),
                ),
            ]),
        ),
    ]);
    send(peer.get_mut(), &init).map_err(interrupted)?;
    let reply = parse_json(&frame(&mut peer).map_err(interrupted)?).map_err(interrupted)?;
    let invalid = || interrupted("MCP handshake did not bind this channel");
    let result = reply.get("result").ok_or_else(invalid)?;
    if reply.get("id") != Some(&J::Int(0)) || string(result, "protocolVersion") != Some(LEGACY) {
        return Err(invalid());
    }
    let number = result
        .get("_meta")
        .and_then(|m| string(m, "fos/channel"))
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(invalid)?;
    {
        let mut host = server.state.lock().map_err(|_| invalid())?;
        let slot = host
            .mcp_channels
            .pending
            .get_mut(&number)
            .ok_or_else(invalid)?;
        if slot.is_some() {
            return Err(invalid());
        }
        *slot = Some(Grant {
            request: request.clone(),
            principal: principal.to_owned(),
            participating,
            op_id: op_id.to_owned(),
        });
    }
    send(
        peer.get_mut(),
        &J::obj(vec![
            ("jsonrpc", J::str_val("2.0")),
            ("method", J::str_val("notifications/initialized")),
        ]),
    )
    .map_err(interrupted)?;
    send(peer.get_mut(), request).map_err(interrupted)?;
    parse_json(&frame(&mut peer).map_err(interrupted)?).map_err(interrupted)
}
