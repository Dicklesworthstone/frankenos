//! `HST.02 G1` (`fos-zckc7`: `fos-b327`, `fos-m58s`, `fos-p7br`, `fos-go0s`, `fos-7gco`):
//! Isolated Hosted Service Plane MVP over real Unix-domain sockets (`plan §31.6`, `DEC-27`).
//!
//! Strictly `Hosted` embedding — never reports kernel enforcement (`kernel_fencing=false`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]
// Which process is at the other end of a socket (`fos-9is0m.1`).
#![feature(peer_credentials_unix_socket)]

pub mod agent_plane;
pub mod anchors;
pub mod approvals;
pub mod atlas;
pub mod audit;
pub mod bus;
pub mod config;
pub mod confinement;
pub mod contacts;
pub mod crash;
pub mod doctor;
mod durable;
pub mod graph;
pub mod identity;
pub mod json;
pub mod mail;
mod methods;
pub mod migration;
pub mod reply;
pub mod secrets;
pub mod session;
pub mod shadow;
pub mod slots;
pub mod witness;
pub mod workflow;

pub use methods::schema_name;

use crate::atlas::HostedAtlas;
use crate::bus::{FosUnixClient, HostedServer, McpUnixClient, host_os_name};
use crate::json::JsonValue;
use crate::witness::{
    HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord, check_profile_socket_paths,
};
use depotd::blake3_hex;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::PoisonError;

pub const PROTECTED_SENTINEL: &str = "HST02_SECRET_PROMPT_DO_NOT_LEAK_9481";

/// What two runs of the same requests have in common: every record, without the
/// chain, and without the secret, the end and the processes of a session. The receipt
/// of a rebuild has a digest of the chain.
fn repeatable_digest(records: &[WitnessRecord]) -> String {
    let mut lines = String::new();
    for rec in records {
        let mut payload = rec.payload.clone();
        if let (WitnessKind::SessionRegister, JsonValue::Object(fields)) = (rec.kind, &mut payload)
        {
            for key in ["secret_digest", "issued_at_ms", "expires_ms", "peer"] {
                fields.remove(key);
            }
        }
        if let JsonValue::Object(fields) = &mut payload
            && let Some(JsonValue::Object(receipt)) = fields.get_mut("receipt")
        {
            receipt.remove("cut_digest");
        }
        let (kind, payload) = (rec.kind.as_str(), payload.to_canonical_string());
        lines += &format!("{kind}\0{}\0{}\0{payload}\n", rec.op_id, rec.principal);
    }
    blake3_hex(lines.as_bytes())
}

/// Run the full `HST.02` G1 integrated scripted workflow over real Unix sockets inside an
/// isolated `profile_root` (`fos-b327`, `fos-m58s`, `fos-p7br`, `fos-go0s`, `fos-7gco`).
pub fn run_hst02_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    check_profile_socket_paths(profile_root)?;
    let jail = ProfileJail::open(profile_root)?;
    let server = HostedServer::start(jail.clone())?;
    // A lease stores its end. Each attempt has to give the same digests.
    let state = server.state().lock();
    let mut state = state.unwrap_or_else(std::sync::PoisonError::into_inner);
    state.faults_mut().lease_clock_ms = Some(1_000_000);
    drop(state);
    let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
    let mut mcp = McpUnixClient::new(&server);

    let mut steps: Vec<JsonValue> = Vec::new();
    let mut step_idx: i64 = 0;

    let push_step = |steps: &mut Vec<JsonValue>,
                     idx: &mut i64,
                     case_id: &str,
                     step_name: &str,
                     posture: &str,
                     interruption: &str,
                     expected: &str,
                     observed: &str,
                     passed: bool| {
        *idx += 1;
        steps.push(JsonValue::obj(vec![
            ("run", JsonValue::str_val(run_id)),
            ("attempt", JsonValue::from(attempt)),
            ("case", JsonValue::str_val(case_id)),
            ("step", JsonValue::Int(*idx)),
            ("step_name", JsonValue::str_val(step_name)),
            ("os", JsonValue::str_val(host_os_name())),
            ("embedding", JsonValue::str_val("Hosted")),
            ("adapter", JsonValue::str_val("unix-domain-socket")),
            ("posture", JsonValue::str_val(posture)),
            ("kernel_fencing", JsonValue::Bool(false)),
            ("interruption_point", JsonValue::str_val(interruption)),
            ("expected", JsonValue::str_val(expected)),
            ("observed", JsonValue::str_val(observed)),
            ("passed", JsonValue::Bool(passed)),
        ]));
    };

    // --- Case fos-m58s: MCP tools/list + mismatched request_id rejected on BOTH Unix clients ---
    let list = mcp.tools_list(true)?;
    let tool_count = list
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .map_or(0, |a| a.len());
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-m58s",
        "mcp_tools_list",
        "COOPERATIVE_GATE",
        "none",
        // No workspace belongs to this server. It lists the eleven core tools that
        // need none, and the two that search and call all others.
        "tools=13",
        &format!("tools={tool_count}"),
        tool_count == 13,
    );

    // Register a sibling pending call on BOTH clients, then spoof its ID on the active call!
    fos.introduce("alpha")?;
    fos.pending_mut().register("fos-sibling-pending", "atlas.query")?;
    {
        let mut st = server
            .state()
            .lock()
            .map_err(|_| PlaneError::Io("state lock poisoned".into()))?;
        st.faults_mut().mismatch_next_fos_req_id = Some("fos-sibling-pending".into());
    }
    let fos_mismatch = fos.call_with_id(
        "fos-active-call",
        "alpha",
        true,
        "op-m58s-fos",
        "atlas.query",
        JsonValue::obj(vec![]),
    );
    let fos_rejected_cleanly = matches!(
        fos_mismatch,
        Err(PlaneError::MismatchedRequestId { ref expected, ref observed })
            if expected == "fos-active-call" && observed == "fos-sibling-pending"
    ) && fos.pending().is_pending("fos-sibling-pending");
    fos.pending_mut().abort("fos-sibling-pending");
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-m58s",
        "fos_mismatched_request_id",
        "COOPERATIVE_GATE",
        "spoofed_fos_reply",
        "rejected_without_satisfying_sibling",
        if fos_rejected_cleanly {
            "rejected_without_satisfying_sibling"
        } else {
            "mismatch_leak"
        },
        fos_rejected_cleanly,
    );

    mcp.pending_mut().register("mcp-sibling-pending", "atlas.query")?;
    {
        let mut st = server
            .state()
            .lock()
            .map_err(|_| PlaneError::Io("state lock poisoned".into()))?;
        st.faults_mut().mismatch_next_mcp_req_id = Some("mcp-sibling-pending".into());
    }
    let mcp_mismatch = mcp.call_tool_with_id(
        "mcp-active-call",
        "alpha",
        true,
        "op-m58s-mcp",
        "atlas.query",
        JsonValue::obj(vec![]),
    );
    let mcp_rejected_cleanly = matches!(
        mcp_mismatch,
        Err(PlaneError::MismatchedRequestId { ref expected, ref observed })
            if expected == "mcp-active-call" && observed == "mcp-sibling-pending"
    ) && mcp.pending().is_pending("mcp-sibling-pending");
    mcp.pending_mut().abort("mcp-sibling-pending");
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-m58s",
        "mcp_mismatched_request_id",
        "COOPERATIVE_GATE",
        "spoofed_mcp_reply",
        "rejected_without_satisfying_sibling",
        if mcp_rejected_cleanly {
            "rejected_without_satisfying_sibling"
        } else {
            "mismatch_leak"
        },
        mcp_rejected_cleanly,
    );

    // --- Case fos-p7br: register, publish Depot root, lease contention, lost mail ack + retry, posture, query, replay ---
    let reg_a = fos.call(
        "agent-alpha",
        true,
        "op-reg-alpha",
        "session.register",
        JsonValue::obj(vec![("alias", JsonValue::str_val("alpha"))]),
    )?;
    let alpha_session_id = reg_a
        .get("data")
        .and_then(|d| d.get("session_id"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let reg_a_posture = reg_a
        .get("meta")
        .and_then(|m| m.get("posture"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let reg_a_kf = reg_a
        .get("meta")
        .and_then(|m| m.get("kernel_fencing"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-p7br",
        "register_participating_alpha",
        reg_a_posture,
        "none",
        "COOPERATIVE_GATE,kernel_fencing=false",
        &format!("{reg_a_posture},kernel_fencing={reg_a_kf}"),
        reg_a.get("ok").and_then(JsonValue::as_bool) == Some(true)
            && reg_a_posture == "COOPERATIVE_GATE"
            && !reg_a_kf,
    );

    // Non-participating tool reports OBSERVE_ONLY honestly!
    let reg_b_rpc = mcp.call_tool(
        "agent-beta",
        false,
        "op-reg-beta",
        "session.register",
        JsonValue::obj(vec![("alias", JsonValue::str_val("beta"))]),
    )?;
    let reg_b_env = reg_b_rpc
        .get("result")
        .and_then(|r| r.get("structuredContent"))
        .ok_or_else(|| PlaneError::InvalidInput("missing mcp envelope".into()))?;
    let reg_b_posture = reg_b_env
        .get("meta")
        .and_then(|m| m.get("posture"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-p7br",
        "register_observe_only_beta",
        reg_b_posture,
        "none",
        "OBSERVE_ONLY",
        reg_b_posture,
        reg_b_env.get("ok").and_then(JsonValue::as_bool) == Some(true)
            && reg_b_posture == "OBSERVE_ONLY",
    );

    // Publish real content-addressed artifact in isolated depotd (`STA.05` G1)!
    let dep = fos.call(
        "agent-alpha",
        true,
        "op-depot-1",
        "depot.publish",
        JsonValue::obj(vec![
            ("domain", JsonValue::str_val("hosted_mvp")),
            ("root_name", JsonValue::str_val("agent-bundle")),
            ("content", JsonValue::str_val("frankenos-hst02-payload-v1")),
        ]),
    )?;
    let dep_digest = dep
        .get("data")
        .and_then(|d| d.get("digest"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let exp_digest = blake3_hex(b"frankenos-hst02-payload-v1");
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-b327",
        "isolated_depot_publish",
        "COOPERATIVE_GATE",
        "none",
        &exp_digest,
        dep_digest,
        dep_digest == exp_digest,
    );

    // Acquire advisory lease for alpha via fos, contend from beta via MCP -> LEASE_CONFLICT!
    let lease_a = fos.call(
        "agent-alpha",
        true,
        "op-lease-alpha",
        "lease.acquire",
        JsonValue::obj(vec![("path", JsonValue::str_val("src/sched.rs"))]),
    )?;
    let lease_a_ok = lease_a.get("ok").and_then(JsonValue::as_bool) == Some(true);
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-p7br",
        "acquire_advisory_lease_alpha",
        "COOPERATIVE_GATE",
        "none",
        "ok=true",
        &format!("ok={lease_a_ok}"),
        lease_a_ok,
    );

    // Inject lost mail acknowledgement while beta contends for the same lease!
    {
        let mut st = server
            .state()
            .lock()
            .map_err(|_| PlaneError::Io("state lock poisoned".into()))?;
        st.faults_mut().drop_next_mail_ack = true;
    }
    let lost_mail = fos.call(
        "agent-alpha",
        true,
        "op-mail-lost-1",
        "mail.send",
        JsonValue::obj(vec![
            ("recipient", JsonValue::str_val("agent-beta")),
            ("idempotency_key", JsonValue::str_val("idem-handoff-1")),
            ("subject", JsonValue::str_val("handoff-ready")),
            ("body", JsonValue::str_val(PROTECTED_SENTINEL)),
        ]),
    );
    let ack_dropped = matches!(lost_mail, Err(PlaneError::TransportInterrupted(_)));
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-p7br",
        "inject_lost_mail_ack",
        "COOPERATIVE_GATE",
        "after_mail_deliver_before_ack",
        "TransportInterrupted",
        if ack_dropped {
            "TransportInterrupted"
        } else {
            "unexpected_reply"
        },
        ack_dropped,
    );

    // Contending session tries to grab the held advisory lease via MCP -> explicit LEASE_CONFLICT!
    let contend_rpc = mcp.call_tool(
        "agent-beta",
        false,
        "op-lease-beta-conflict",
        "lease.acquire",
        JsonValue::obj(vec![("path", JsonValue::str_val("src/sched.rs"))]),
    )?;
    let contend_env = contend_rpc
        .get("result")
        .and_then(|r| r.get("structuredContent"))
        .ok_or_else(|| PlaneError::InvalidInput("missing contend envelope".into()))?;
    let contend_code = contend_env
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-p7br",
        "lease_contention_conflict",
        "OBSERVE_ONLY",
        "none",
        "LEASE_CONFLICT",
        contend_code,
        contend_code == "LEASE_CONFLICT",
    );

    // Retry mail with SAME identity and idempotency_key -> EXACTLY ONE delivered message (`replayed=true`)!
    let retry_mail = fos.call(
        "agent-alpha",
        true,
        "op-mail-retry-1",
        "mail.send",
        JsonValue::obj(vec![
            ("recipient", JsonValue::str_val("agent-beta")),
            ("idempotency_key", JsonValue::str_val("idem-handoff-1")),
            ("subject", JsonValue::str_val("handoff-ready")),
            ("body", JsonValue::str_val(PROTECTED_SENTINEL)),
        ]),
    )?;
    let delivered_count = retry_mail
        .get("data")
        .and_then(|d| d.get("delivered_count"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let replayed = retry_mail
        .get("data")
        .and_then(|d| d.get("replayed"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-p7br",
        "mail_retry_dedup_single_delivery",
        "COOPERATIVE_GATE",
        "post_lost_ack_retry",
        "delivered_count=1,replayed=true",
        &format!("delivered_count={delivered_count},replayed={replayed}"),
        delivered_count == 1 && replayed,
    );

    // --- Case fos-go0s: interrupt AFTER durable Witness intent BEFORE commit/reply -> reconcile by op_id ---
    {
        let mut st = server
            .state()
            .lock()
            .map_err(|_| PlaneError::Io("state lock poisoned".into()))?;
        st.faults_mut().interrupt_after_intent_op = Some("op-go0s-intent-cut".into());
    }
    let cut_call = fos.call(
        "agent-alpha",
        true,
        "op-go0s-intent-cut",
        "mail.send",
        JsonValue::obj(vec![
            ("recipient", JsonValue::str_val("agent-beta")),
            ("idempotency_key", JsonValue::str_val("idem-go0s-cut")),
            ("subject", JsonValue::str_val("post-intent-cut")),
            ("body", JsonValue::str_val(PROTECTED_SENTINEL)),
        ]),
    );
    let cut_interrupted = matches!(cut_call, Err(PlaneError::TransportInterrupted(_)));
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-go0s",
        "interrupt_after_durable_intent",
        "COOPERATIVE_GATE",
        "after_durable_witness_intent_before_reply",
        "TransportInterrupted",
        if cut_interrupted {
            "TransportInterrupted"
        } else {
            "unexpected_reply"
        },
        cut_interrupted,
    );

    // Attempting to blindly re-execute the same unresolved op_id MUST fail closed without repeating!
    let blind_repeat = fos.call(
        "agent-alpha",
        true,
        "op-go0s-intent-cut",
        "mail.send",
        JsonValue::obj(vec![
            ("recipient", JsonValue::str_val("agent-beta")),
            ("idempotency_key", JsonValue::str_val("idem-go0s-cut")),
            ("subject", JsonValue::str_val("post-intent-cut")),
            ("body", JsonValue::str_val(PROTECTED_SENTINEL)),
        ]),
    )?;
    let blind_code = blind_repeat
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-go0s",
        "refuse_blind_repeat_of_unresolved_intent",
        "COOPERATIVE_GATE",
        "after_durable_witness_intent_before_reply",
        "UNRESOLVED_OP_REQUIRES_RECONCILE",
        blind_code,
        blind_code == "UNRESOLVED_OP_REQUIRES_RECONCILE",
    );

    // Reconcile strictly by operation_id via MCP -> surfaces UnresolvedAfterDurableIntent with execution_count=0!
    let reconcile_rpc = mcp.call_tool(
        "agent-alpha",
        true,
        "op-reconcile-query",
        "op.reconcile",
        JsonValue::obj(vec![("op_id", JsonValue::str_val("op-go0s-intent-cut"))]),
    )?;
    let reconcile_env = reconcile_rpc
        .get("result")
        .and_then(|r| r.get("structuredContent"))
        .ok_or_else(|| PlaneError::InvalidInput("missing reconcile envelope".into()))?;
    let rec_status = reconcile_env
        .get("data")
        .and_then(|d| d.get("status"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let rec_exec = reconcile_env
        .get("data")
        .and_then(|d| d.get("execution_count"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(99);
    let rec_rep = reconcile_env
        .get("data")
        .and_then(|d| d.get("effect_repeated"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-go0s",
        "reconcile_unresolved_intent_by_op_id",
        "COOPERATIVE_GATE",
        "after_durable_witness_intent_before_reply",
        "UnresolvedAfterDurableIntent,exec=0,repeated=false",
        &format!("{rec_status},exec={rec_exec},repeated={rec_rep}"),
        rec_status == "UnresolvedAfterDurableIntent" && rec_exec == 0 && !rec_rep,
    );

    // --- Case fos-p7br: query Atlas + replay own session (verifying redaction of PROTECTED_SENTINEL) ---
    // This process started the server, so it is its owner. On the socket for people, only a
    // person at a terminal gets the whole view.
    let as_owner = |op_id: &str, method: &str| {
        let state = server.state();
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        let reply = state.ask_as_owner("op-admin", op_id, method, JsonValue::obj(vec![]));
        reply.ok_or_else(|| PlaneError::InvalidInput(format!("no reply to `{method}`")))
    };
    let atlas_scoped = fos.call(
        "agent-alpha",
        true,
        "op-atlas-q1",
        "atlas.query",
        JsonValue::obj(vec![]),
    )?;
    let scoped_cut_before = atlas_scoped
        .get("data")
        .and_then(|d| d.get("cut_digest"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let scoped_seq_before = atlas_scoped
        .get("data")
        .and_then(|d| d.get("applied_seq"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let scoped_no_hash = atlas_scoped
        .get("data")
        .and_then(|d| d.get("witness_head_hash"))
        .is_none();

    let atlas_before = as_owner("op-oper-q1", "atlas.query")?;
    let cut_before = atlas_before
        .get("data")
        .and_then(|d| d.get("cut_digest"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let seq_before = atlas_before
        .get("data")
        .and_then(|d| d.get("applied_seq"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let whole_has_hash = atlas_before
        .get("data")
        .and_then(|d| d.get("witness_head_hash"))
        .and_then(JsonValue::as_str)
        .is_some_and(|h| h.starts_with("blake3:"));

    let replay_rpc = mcp.call_tool(
        "agent-alpha",
        true,
        "op-session-replay",
        "session.replay",
        JsonValue::obj(vec![("name", JsonValue::str_val("agent-alpha"))]),
    )?;
    let replay_raw = replay_rpc.to_canonical_string();
    let replay_env = replay_rpc
        .get("result")
        .and_then(|r| r.get("structuredContent"))
        .ok_or_else(|| PlaneError::InvalidInput("missing replay envelope".into()))?;
    let replay_events = replay_env
        .get("data")
        .and_then(|d| d.get("event_count"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let redacted_ok = !replay_raw.contains(PROTECTED_SENTINEL)
        && !atlas_scoped.to_canonical_string().contains(PROTECTED_SENTINEL)
        && !atlas_before.to_canonical_string().contains(PROTECTED_SENTINEL);
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-p7br",
        "session_replay_and_redaction",
        "COOPERATIVE_GATE",
        "none",
        "events>=4,redacted=true",
        &format!("events={replay_events},redacted={redacted_ok}"),
        replay_events >= 4 && redacted_ok,
    );

    // --- Case fos-b327: empty Atlas view + populated isolated Witness log -> exact visible cut rebuild ---
    durable::replace(&jail.resolve_rel("atlas.view")?, b"", Some(0o600))?;
    let emptied = HostedAtlas::saved_seq(&jail, "atlas.view").is_none();
    let scoped_rebuild_res = fos.call(
        "agent-alpha",
        true,
        "op-atlas-rebuild-scoped",
        "atlas.rebuild",
        JsonValue::obj(vec![("dry_run", JsonValue::Bool(true))]),
    )?;
    let scoped_rebuild_ok = scoped_rebuild_res
        .get("data")
        .and_then(|d| d.get("cut_digest"))
        .and_then(JsonValue::as_str)
        == Some(scoped_cut_before.as_str())
        && scoped_rebuild_res
            .get("data")
            .and_then(|d| d.get("applied_seq"))
            .and_then(JsonValue::as_u64)
            == Some(scoped_seq_before)
        && scoped_rebuild_res
            .get("data")
            .and_then(|d| d.get("matched_live_cut"))
            .and_then(JsonValue::as_bool)
            == Some(true);
    let rebuild_res = as_owner("op-atlas-rebuild", "atlas.rebuild")?;
    let cut_after = rebuild_res
        .get("data")
        .and_then(|d| d.get("cut_digest"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let seq_after = rebuild_res
        .get("data")
        .and_then(|d| d.get("applied_seq"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let matched_cut = rebuild_res
        .get("data")
        .and_then(|d| d.get("matched_live_cut"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-b327",
        "empty_atlas_rebuild_drill",
        "COOPERATIVE_GATE",
        "atlas_view_emptied",
        &format!("seq={seq_before},cut={cut_before}"),
        &format!("seq={seq_after},cut={cut_after},matched={matched_cut}"),
        emptied
            && scoped_no_hash
            && whole_has_hash
            && scoped_rebuild_ok
            && matched_cut
            && cut_after == cut_before
            && seq_after == seq_before
            && seq_before > 0
            && HostedAtlas::saved_seq(&jail, "atlas.view") == Some(seq_before),
    );

    // Clean teardown: stop threads & remove Unix sockets, then verify independent offline rebuild!
    // The log has one more record by now, the receipt of the rebuild.
    let sockets_clean = server.shutdown()?;
    let offline_atlas = HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view")?;
    let records = HostedWitness::verify_and_read_all(&jail, "witness.log")?;
    let same_cut = records.get(..seq_before as usize).map(HostedAtlas::rebuild_from_records);
    let alpha_caller = crate::session::Caller {
        principal: "agent-alpha".into(),
        session: Some(alpha_session_id),
        ..crate::session::Caller::default()
    };
    let same_cut = same_cut.transpose()?.is_some_and(|atlas| {
        let whole_ok = atlas.cut_digest() == cut_before;
        let scoped_view = atlas.query_for(&alpha_caller);
        let scoped_ok = scoped_view.get("cut_digest").and_then(JsonValue::as_str)
            == Some(scoped_cut_before.as_str())
            && scoped_view.get("applied_seq").and_then(JsonValue::as_u64)
                == Some(scoped_seq_before);
        whole_ok && scoped_ok
    });
    let offline_match = same_cut && offline_atlas.applied_seq == seq_before.saturating_add(1);
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-7gco",
        "clean_teardown_and_offline_rebuild",
        "COOPERATIVE_GATE",
        "server_shutdown",
        "sockets_clean=true,offline_cut_match=true",
        &format!("sockets_clean={sockets_clean},offline_cut_match={offline_match}"),
        sockets_clean && offline_match,
    );

    let all_passed = steps
        .iter()
        .all(|s| s.get("passed").and_then(JsonValue::as_bool) == Some(true));
    let records = HostedWitness::verify_and_read_all(&jail, "witness.log")?;
    let log_digest = repeatable_digest(&records);
    let fixture_digest = blake3_hex(format!("{log_digest}:{seq_before}:{exp_digest}").as_bytes());
    let report = JsonValue::obj(vec![
        ("log_digest", JsonValue::str_val(&log_digest)),
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::from(attempt)),
        ("os", JsonValue::str_val(host_os_name())),
        ("embedding", JsonValue::str_val("Hosted")),
        ("adapter", JsonValue::str_val("unix-domain-socket")),
        ("fixture_digest", JsonValue::str_val(&fixture_digest)),
        ("applied_seq", JsonValue::from(seq_before)),
        ("cut_digest", JsonValue::str_val(&cut_before)),
        ("cleanup_state", JsonValue::str_val(if sockets_clean { "clean" } else { "leaked_sockets" })),
        ("all_passed", JsonValue::Bool(all_passed)),
        ("steps", JsonValue::Array(steps)),
    ]);
    if report.to_canonical_string().contains(PROTECTED_SENTINEL) {
        return Err(PlaneError::InvalidInput(
            "redaction breach: protected sentinel appeared in diagnostics".into(),
        ));
    }
    Ok(report)
}

/// Run a named seeded negative control. Returns `Ok(report)` ONLY when the seeded fault
/// is caught and refused fail-closed (`detected == true`).
pub fn run_hst02_negative_control(
    profile_root: &Path,
    fault: &str,
) -> Result<JsonValue, PlaneError> {
    check_profile_socket_paths(profile_root)?;
    let jail = ProfileJail::open(profile_root)?;
    match fault {
        "live-path" => {
            let live_res = ProfileJail::open(Path::new("/var/run/frankenos-live-forbidden"));
            let escape_res = jail.resolve_rel("../../etc/passwd");
            let detected = matches!(live_res, Err(PlaneError::LivePathForbidden(_)))
                && matches!(escape_res, Err(PlaneError::LivePathForbidden(_)));
            Ok(JsonValue::obj(vec![
                ("fault", JsonValue::str_val(fault)),
                ("case", JsonValue::str_val("fos-b327")),
                ("embedding", JsonValue::str_val("Hosted")),
                ("os", JsonValue::str_val(host_os_name())),
                ("detected", JsonValue::Bool(detected)),
                ("reason", JsonValue::str_val("LivePathForbidden")),
            ]))
        }
        "tamper-witness" => {
            let mut w = HostedWitness::open(&jail, "witness.log")?;
            w.append(
                "op-seed-1",
                "alpha",
                crate::witness::WitnessKind::SessionRegister,
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val("sess_1")),
                    ("alias", JsonValue::str_val("alpha")),
                    ("zone_id", JsonValue::str_val("zone_1")),
                    ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                ]),
            )?;
            let raw = fs::read_to_string(w.log_path()).map_err(|e| PlaneError::Io(e.to_string()))?;
            let tampered = raw.replacen("sess_1", "sess_9", 1);
            let mut f = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(w.log_path())
                .map_err(|e| PlaneError::Io(e.to_string()))?;
            f.write_all(tampered.as_bytes())
                .map_err(|e| PlaneError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| PlaneError::Io(e.to_string()))?;
            let rebuild = HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view");
            let detected = matches!(rebuild, Err(PlaneError::ChainTampered(_)));
            Ok(JsonValue::obj(vec![
                ("fault", JsonValue::str_val(fault)),
                ("case", JsonValue::str_val("fos-b327")),
                ("embedding", JsonValue::str_val("Hosted")),
                ("os", JsonValue::str_val(host_os_name())),
                ("detected", JsonValue::Bool(detected)),
                ("reason", JsonValue::str_val("ChainTampered")),
            ]))
        }
        "posture-escalation" => {
            let server = HostedServer::start(jail)?;
            let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
            let reply = fos.call(
                "agent-alpha",
                true,
                "op-posture-bad",
                "session.register",
                JsonValue::obj(vec![("claim_posture", JsonValue::str_val("KERNEL_ENFORCED"))]),
            )?;
            let code = reply
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let clean = server.shutdown()?;
            Ok(JsonValue::obj(vec![
                ("fault", JsonValue::str_val(fault)),
                ("case", JsonValue::str_val("fos-p7br")),
                ("embedding", JsonValue::str_val("Hosted")),
                ("os", JsonValue::str_val(host_os_name())),
                ("detected", JsonValue::Bool(code == "UNSUPPORTED_POSTURE_CLAIM" && clean)),
                ("reason", JsonValue::str_val(code)),
            ]))
        }
        "mismatched-reqid" => {
            let server = HostedServer::start(jail)?;
            let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
            fos.introduce("alpha")?;
            fos.pending_mut().register("other-pending", "atlas.query")?;
            {
                let mut st = server
                    .state()
                    .lock()
                    .map_err(|_| PlaneError::Io("state lock poisoned".into()))?;
                st.faults_mut().mismatch_next_fos_req_id = Some("other-pending".into());
            }
            let res = fos.call_with_id(
                "my-call",
                "alpha",
                true,
                "op-mis",
                "atlas.query",
                JsonValue::obj(vec![]),
            );
            let detected = matches!(res, Err(PlaneError::MismatchedRequestId { .. }))
                && fos.pending().is_pending("other-pending");
            let clean = server.shutdown()?;
            Ok(JsonValue::obj(vec![
                ("fault", JsonValue::str_val(fault)),
                ("case", JsonValue::str_val("fos-m58s")),
                ("embedding", JsonValue::str_val("Hosted")),
                ("os", JsonValue::str_val(host_os_name())),
                ("detected", JsonValue::Bool(detected && clean)),
                ("reason", JsonValue::str_val("MismatchedRequestId")),
            ]))
        }
        "foreign-replay" => {
            let server = HostedServer::start(jail)?;
            let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
            let _ = fos.call(
                "agent-alpha",
                true,
                "op-reg-1",
                "session.register",
                JsonValue::obj(vec![("alias", JsonValue::str_val("alpha"))]),
            )?;
            let reply = fos.call(
                "agent-beta",
                false,
                "op-replay-denied",
                "session.replay",
                JsonValue::obj(vec![("name", JsonValue::str_val("agent-alpha"))]),
            )?;
            let code = reply
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let clean = server.shutdown()?;
            Ok(JsonValue::obj(vec![
                ("fault", JsonValue::str_val(fault)),
                ("case", JsonValue::str_val("fos-p7br")),
                ("embedding", JsonValue::str_val("Hosted")),
                ("os", JsonValue::str_val(host_os_name())),
                ("detected", JsonValue::Bool(code == "PERMISSION_DENIED" && clean)),
                ("reason", JsonValue::str_val(code)),
            ]))
        }
        other => Err(PlaneError::InvalidInput(format!(
            "unknown negative-control fault `{other}`"
        ))),
    }
}

#[cfg(test)]
#[path = "../tests/person/terminal.rs"]
mod terminal;

#[cfg(test)]
mod tests {
    use super::run_hst02_integrated;
    use crate::json::JsonValue;
    use std::fs;

    #[test]
    fn hst02_integrated_preserves_attempt_above_i64_max() {
        let dir = crate::witness::short_test_dir("hst02w");
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).expect("create temp dir");
        let wide_attempt = i64::MAX as u64 + 1;
        let report =
            run_hst02_integrated(&dir, "wide-attempt", wide_attempt).expect("hst02 integrated");
        assert_eq!(
            report.get("attempt"),
            Some(&JsonValue::Wide(wide_attempt)),
            "report attempt > i64::MAX must not wrap to negative i64"
        );
        let steps = report
            .get("steps")
            .and_then(JsonValue::as_array)
            .expect("steps array");
        assert!(!steps.is_empty());
        for step in steps {
            assert_eq!(
                step.get("attempt"),
                Some(&JsonValue::Wide(wide_attempt)),
                "step attempt > i64::MAX must not wrap to negative i64"
            );
        }
        drop(fs::remove_dir_all(&dir));
    }
}
