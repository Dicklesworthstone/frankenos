//! Real Unix-domain-socket Nerve bus (`nerve.sock` for `fos`, `mcp.sock` for MCP JSON-RPC 2.0),
//! shared `HostedState` backed by isolated Witness + real `depotd::Depot` + derived Atlas,
//! honest `COOPERATIVE_GATE`/`OBSERVE_ONLY` mediation posture, and strict `request_id` clients
//! (`HST.02` G1: `fos-b327`, `fos-m58s`, `fos-p7br`, `fos-go0s`).

use crate::atlas::{HostedAtlas, OpLifecycle};
use crate::json::{JsonValue, parse_json};
use crate::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind};
use crate::workflow::{
    WorkflowError, workspace_compare, workspace_discard, workspace_edit, workspace_fork,
    workspace_fork_edit, workspace_lease_acquire, workspace_lease_release, workspace_promote,
    workspace_situation, workspace_undo,
};
use depotd::{Depot, ObjectKind, blake3_hex};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_FRAME_BYTES: usize = 65_536;
const WITNESS_FILE: &str = "witness.log";
const ATLAS_FILE: &str = "atlas.view";
const NERVE_SOCK: &str = "nerve.sock";
const MCP_SOCK: &str = "mcp.sock";

pub fn host_os_name() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        std::env::consts::OS
    }
}

/// Honest hosted mediation posture (`plan §31.6`, `DEC-27`).
/// Never has a kernel-enforced variant on a host kernel FrankenOS does not control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediationPosture {
    CooperativeGate,
    ObserveOnly,
}

impl MediationPosture {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CooperativeGate => "COOPERATIVE_GATE",
            Self::ObserveOnly => "OBSERVE_ONLY",
        }
    }

    pub fn from_participating(participating: bool) -> Self {
        if participating {
            Self::CooperativeGate
        } else {
            Self::ObserveOnly
        }
    }
}

/// Deterministic one-shot fault hooks for `fos-m58s`, `fos-p7br`, `fos-go0s`, and negative controls.
#[derive(Clone, Debug, Default)]
pub struct FaultHooks {
    pub mismatch_next_fos_req_id: Option<String>,
    pub mismatch_next_mcp_req_id: Option<String>,
    pub drop_next_mail_ack: bool,
    pub interrupt_after_intent_op: Option<String>,
    pub interrupt_after_commit_op: Option<String>,
}

/// Shared state behind both `nerve.sock` (`fos`) and `mcp.sock` (MCP gateway).
pub struct HostedState {
    jail: ProfileJail,
    workspace_root: Option<PathBuf>,
    witness: HostedWitness,
    depot: Depot,
    atlas: HostedAtlas,
    next_session_seq: u64,
    next_lease_seq: u64,
    next_fence_token: u64,
    next_mail_seq: u64,
    /// Private bodies stored outside Witness/Atlas diagnostics so unprivileged replay
    /// never exposes protected prompt/body strings.
    protected_bodies: BTreeMap<String, String>,
    faults: FaultHooks,
}

enum DispatchOutcome {
    Reply(JsonValue),
    DropConnection,
}

impl HostedState {
    pub fn open(jail: ProfileJail) -> Result<Self, PlaneError> {
        Self::open_internal(jail, None)
    }

    pub fn open_with_workspace(jail: ProfileJail, workspace_root: PathBuf) -> Result<Self, PlaneError> {
        Self::open_internal(jail, Some(workspace_root))
    }

    fn open_internal(jail: ProfileJail, workspace_root: Option<PathBuf>) -> Result<Self, PlaneError> {
        let witness = HostedWitness::open(&jail, WITNESS_FILE)?;
        let depot_dir = jail.resolve_rel("depot")?;
        let depot = Depot::open_hosted(&depot_dir).map_err(|e| PlaneError::Depot(e.to_string()))?;
        let atlas = HostedAtlas::rebuild_from_witness(&jail, WITNESS_FILE, ATLAS_FILE)?;
        let next_session_seq = (atlas.sessions.len() as u64).saturating_add(1);
        let next_lease_seq = (atlas.leases.len() as u64).saturating_add(1);
        let next_fence_token = atlas
            .leases
            .values()
            .map(|l| l.fence_token)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let next_mail_seq = (atlas.mail.len() as u64).saturating_add(1);
        Ok(Self {
            jail,
            workspace_root,
            witness,
            depot,
            atlas,
            next_session_seq,
            next_lease_seq,
            next_fence_token,
            next_mail_seq,
            protected_bodies: BTreeMap::new(),
            faults: FaultHooks::default(),
        })
    }

    fn reload_from_disk(&mut self) -> Result<(), PlaneError> {
        self.witness = HostedWitness::open(&self.jail, WITNESS_FILE)?;
        let depot_dir = self.jail.resolve_rel("depot")?;
        self.depot = Depot::open_hosted(&depot_dir).map_err(|e| PlaneError::Depot(e.to_string()))?;
        self.atlas = HostedAtlas::rebuild_from_witness(&self.jail, WITNESS_FILE, ATLAS_FILE)?;
        Ok(())
    }

    pub fn jail(&self) -> &ProfileJail {
        &self.jail
    }

    pub fn atlas(&self) -> &HostedAtlas {
        &self.atlas
    }

    pub fn witness(&self) -> &HostedWitness {
        &self.witness
    }

    pub fn depot(&self) -> &Depot {
        &self.depot
    }

    pub fn faults_mut(&mut self) -> &mut FaultHooks {
        &mut self.faults
    }

    fn meta_json(request_id: &str, posture: MediationPosture, surface: &str) -> JsonValue {
        JsonValue::obj(vec![
            ("embedding", JsonValue::str_val("Hosted")),
            ("os", JsonValue::str_val(host_os_name())),
            ("adapter", JsonValue::str_val("unix-domain-socket")),
            ("surface", JsonValue::str_val(surface)),
            ("posture", JsonValue::str_val(posture.as_str())),
            ("kernel_fencing", JsonValue::Bool(false)),
            ("request_id", JsonValue::str_val(request_id)),
        ])
    }

    fn ok_envelope(
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        data: JsonValue,
    ) -> JsonValue {
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("data", data),
            ("meta", Self::meta_json(request_id, posture, surface)),
        ])
    }

    fn err_envelope(
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        code: &str,
        message: &str,
        details: JsonValue,
    ) -> JsonValue {
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(false)),
            (
                "error",
                JsonValue::obj(vec![
                    ("code", JsonValue::str_val(code)),
                    ("message", JsonValue::str_val(message)),
                    ("details", details),
                ]),
            ),
            ("meta", Self::meta_json(request_id, posture, surface)),
        ])
    }

    fn record_and_apply(
        &mut self,
        op_id: &str,
        principal: &str,
        kind: WitnessKind,
        payload: JsonValue,
    ) -> Result<u64, PlaneError> {
        let rec = self.witness.append(op_id, principal, kind, payload)?;
        self.atlas.apply(&rec)?;
        self.atlas.persist(&self.jail, ATLAS_FILE)?;
        Ok(rec.seq)
    }

    fn validate_posture_claim(args: &JsonValue) -> Result<(), PlaneError> {
        if let Some(claim) = args.get("claim_posture").and_then(JsonValue::as_str)
            && claim != "COOPERATIVE_GATE"
            && claim != "OBSERVE_ONLY"
        {
            return Err(PlaneError::UnsupportedPostureClaim(format!(
                "hosted profile cannot claim posture `{claim}` (only COOPERATIVE_GATE or OBSERVE_ONLY permitted)"
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_method(
        &mut self,
        surface: &str,
        request_id: &str,
        principal: &str,
        participating: bool,
        op_id: &str,
        method: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let posture = MediationPosture::from_participating(participating);
        if let Err(PlaneError::UnsupportedPostureClaim(msg)) = Self::validate_posture_claim(args) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "UNSUPPORTED_POSTURE_CLAIM",
                &msg,
                JsonValue::obj(vec![("kernel_fencing", JsonValue::Bool(false))]),
            ));
        }

        // Guard against blindly repeating an operation that already has an unresolved durable intent!
        if matches!(
            method,
            "session.register" | "depot.publish" | "lease.acquire" | "mail.send"
        ) && let Some(existing) = self.atlas.operations.get(op_id).cloned()
        {
            if existing.principal != principal || existing.method != method {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "OP_ID_CONFLICT",
                    "op_id already bound to a different principal or method",
                    JsonValue::obj(vec![
                        ("op_id", JsonValue::str_val(op_id)),
                        ("effect_repeated", JsonValue::Bool(false)),
                    ]),
                ));
            }
            match existing.state {
                OpLifecycle::IntentOnly => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "UNRESOLVED_OP_REQUIRES_RECONCILE",
                        "operation already has a durable Witness intent; reconcile by op_id before retrying",
                        JsonValue::obj(vec![
                            ("op_id", JsonValue::str_val(op_id)),
                            ("intent_seq", JsonValue::Int(existing.intent_seq as i64)),
                            ("effect_repeated", JsonValue::Bool(false)),
                        ]),
                    ));
                }
                OpLifecycle::Committed => {
                    let receipt = existing.receipt.unwrap_or(JsonValue::Null);
                    let mut out = match &receipt {
                        JsonValue::Object(m) => m.clone(),
                        _ => BTreeMap::new(),
                    };
                    out.insert("op_id".into(), JsonValue::str_val(op_id));
                    out.insert("replayed".into(), JsonValue::Bool(true));
                    out.insert("effect_repeated".into(), JsonValue::Bool(false));
                    out.insert(
                        "execution_count".into(),
                        JsonValue::Int(existing.execution_count as i64),
                    );
                    out.insert("receipt".into(), receipt);
                    return DispatchOutcome::Reply(Self::ok_envelope(
                        request_id,
                        posture,
                        surface,
                        JsonValue::Object(out),
                    ));
                }
            }
        }

        match method {
            "session.register" => {
                let alias = args
                    .get("alias")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(principal)
                    .to_string();
                let session_id = format!("sess_{}", self.next_session_seq);
                let zone_id = format!("hosted_zone_{}", self.next_session_seq);
                self.next_session_seq = self.next_session_seq.saturating_add(1);
                let payload = JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(&session_id)),
                    ("alias", JsonValue::str_val(&alias)),
                    ("zone_id", JsonValue::str_val(&zone_id)),
                    ("posture", JsonValue::str_val(posture.as_str())),
                ]);
                match self.record_and_apply(op_id, principal, WitnessKind::SessionRegister, payload)
                {
                    Ok(seq) => DispatchOutcome::Reply(Self::ok_envelope(
                        request_id,
                        posture,
                        surface,
                        JsonValue::obj(vec![
                            ("session_id", JsonValue::str_val(&session_id)),
                            ("principal", JsonValue::str_val(principal)),
                            ("alias", JsonValue::str_val(&alias)),
                            ("zone_id", JsonValue::str_val(&zone_id)),
                            ("witness_seq", JsonValue::Int(seq as i64)),
                        ]),
                    )),
                    Err(e) => DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "WITNESS_ERROR",
                        &e.to_string(),
                        JsonValue::Null,
                    )),
                }
            }
            "depot.publish" => {
                let domain = args
                    .get("domain")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("hosted_mvp");
                let root_name = args
                    .get("root_name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("bundle-v1");
                let content = args
                    .get("content")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("frankenos-hosted-artifact");
                let put_res = self.depot.put(
                    domain,
                    ObjectKind::Blob,
                    content.as_bytes(),
                    &[],
                    op_id,
                    principal,
                );
                let put = match put_res {
                    Ok(p) => p,
                    Err(e) => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "DEPOT_PUT_ERROR",
                            &e.to_string(),
                            JsonValue::Null,
                        ));
                    }
                };
                let root = match self.depot.publish_root(
                    root_name,
                    &put.pub_id,
                    &put.digest,
                    put.generation,
                    false,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "DEPOT_PUBLISH_ERROR",
                            &e.to_string(),
                            JsonValue::Null,
                        ));
                    }
                };
                let payload = JsonValue::obj(vec![
                    ("domain", JsonValue::str_val(&root.domain)),
                    ("root_name", JsonValue::str_val(&root.root_name)),
                    ("digest", JsonValue::str_val(&root.digest)),
                    ("generation", JsonValue::Int(root.generation as i64)),
                ]);
                match self.record_and_apply(op_id, principal, WitnessKind::DepotPublish, payload) {
                    Ok(seq) => DispatchOutcome::Reply(Self::ok_envelope(
                        request_id,
                        posture,
                        surface,
                        JsonValue::obj(vec![
                            ("domain", JsonValue::str_val(&root.domain)),
                            ("root_name", JsonValue::str_val(&root.root_name)),
                            ("digest", JsonValue::str_val(&root.digest)),
                            ("generation", JsonValue::Int(root.generation as i64)),
                            ("witness_seq", JsonValue::Int(seq as i64)),
                        ]),
                    )),
                    Err(e) => DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "WITNESS_ERROR",
                        &e.to_string(),
                        JsonValue::Null,
                    )),
                }
            }
            "lease.acquire" => {
                let path = match args.get("path").and_then(JsonValue::as_str) {
                    Some(p) if !p.is_empty() => p.to_string(),
                    _ => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "INVALID_ARGUMENT",
                            "missing lease path",
                            JsonValue::Null,
                        ));
                    }
                };
                // Check advisory contention first.
                if let Some(existing) = self.atlas.leases.get(&path).cloned()
                    && existing.holder != principal
                {
                    let conflict_payload = JsonValue::obj(vec![
                        ("path", JsonValue::str_val(&path)),
                        ("holder", JsonValue::str_val(&existing.holder)),
                        ("lease_id", JsonValue::str_val(&existing.lease_id)),
                        ("fence_token", JsonValue::Int(existing.fence_token as i64)),
                    ]);
                    let _ = self.record_and_apply(
                        op_id,
                        principal,
                        WitnessKind::LeaseConflict,
                        conflict_payload,
                    );
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "LEASE_CONFLICT",
                        "advisory path lease held by another hosted session",
                        JsonValue::obj(vec![
                            ("path", JsonValue::str_val(&path)),
                            ("holder", JsonValue::str_val(&existing.holder)),
                            ("lease_id", JsonValue::str_val(&existing.lease_id)),
                            ("fence_token", JsonValue::Int(existing.fence_token as i64)),
                            ("advisory_only", JsonValue::Bool(true)),
                        ]),
                    ));
                }
                // Record durable OpIntent before mutation (`FOS-INV-16`).
                if let Err(e) = self.record_and_apply(
                    op_id,
                    principal,
                    WitnessKind::OpIntent,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("lease.acquire")),
                        ("path", JsonValue::str_val(&path)),
                    ]),
                ) {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "WITNESS_ERROR",
                        &e.to_string(),
                        JsonValue::Null,
                    ));
                }
                if self.faults.interrupt_after_intent_op.as_deref() == Some(op_id) {
                    self.faults.interrupt_after_intent_op = None;
                    return DispatchOutcome::DropConnection;
                }
                let (lease_id, fence_token) = if let Some(existing) = self.atlas.leases.get(&path) {
                    (existing.lease_id.clone(), existing.fence_token)
                } else {
                    let lid = format!("lease_{}", self.next_lease_seq);
                    let tok = self.next_fence_token;
                    self.next_lease_seq = self.next_lease_seq.saturating_add(1);
                    self.next_fence_token = self.next_fence_token.saturating_add(1);
                    (lid, tok)
                };
                let lease_payload = JsonValue::obj(vec![
                    ("path", JsonValue::str_val(&path)),
                    ("lease_id", JsonValue::str_val(&lease_id)),
                    ("fence_token", JsonValue::Int(fence_token as i64)),
                ]);
                if let Err(e) =
                    self.record_and_apply(op_id, principal, WitnessKind::LeaseAcquire, lease_payload)
                {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "WITNESS_ERROR",
                        &e.to_string(),
                        JsonValue::Null,
                    ));
                }
                let receipt = JsonValue::obj(vec![
                    ("lease_id", JsonValue::str_val(&lease_id)),
                    ("path", JsonValue::str_val(&path)),
                    ("holder", JsonValue::str_val(principal)),
                    ("fence_token", JsonValue::Int(fence_token as i64)),
                    ("advisory_only", JsonValue::Bool(true)),
                ]);
                let _ = self.record_and_apply(
                    op_id,
                    principal,
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("lease.acquire")),
                        ("receipt", receipt.clone()),
                    ]),
                );
                if self.faults.interrupt_after_commit_op.as_deref() == Some(op_id) {
                    self.faults.interrupt_after_commit_op = None;
                    return DispatchOutcome::DropConnection;
                }
                DispatchOutcome::Reply(Self::ok_envelope(request_id, posture, surface, receipt))
            }
            "mail.send" => {
                let recipient = match args.get("recipient").and_then(JsonValue::as_str) {
                    Some(r) if !r.is_empty() => r.to_string(),
                    _ => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "INVALID_ARGUMENT",
                            "missing mail recipient",
                            JsonValue::Null,
                        ));
                    }
                };
                let idem = match args.get("idempotency_key").and_then(JsonValue::as_str) {
                    Some(k) if !k.is_empty() => k.to_string(),
                    _ => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "INVALID_ARGUMENT",
                            "missing idempotency_key",
                            JsonValue::Null,
                        ));
                    }
                };
                let subject = args
                    .get("subject")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("handoff")
                    .to_string();
                let body = args
                    .get("body")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let body_digest = blake3_hex(body.as_bytes());

                // Idempotent retry check keyed by `(principal, idempotency_key)` (`fos-p7br`)!
                let idem_key = (principal.to_string(), idem.clone());
                if let Some(existing_id) = self.atlas.mail_by_idem.get(&idem_key).cloned()
                    && let Some(msg) = self.atlas.mail.get(&existing_id).cloned()
                {
                    let _ = self.record_and_apply(
                        op_id,
                        principal,
                        WitnessKind::MailAck,
                        JsonValue::obj(vec![("message_id", JsonValue::str_val(&msg.message_id))]),
                    );
                    return DispatchOutcome::Reply(Self::ok_envelope(
                        request_id,
                        posture,
                        surface,
                        JsonValue::obj(vec![
                            ("message_id", JsonValue::str_val(&msg.message_id)),
                            ("sender", JsonValue::str_val(&msg.sender)),
                            ("recipient", JsonValue::str_val(&msg.recipient)),
                            ("idempotency_key", JsonValue::str_val(&msg.idempotency_key)),
                            ("body_digest", JsonValue::str_val(&msg.body_digest)),
                            ("delivered_count", JsonValue::Int(msg.delivered_count as i64)),
                            ("replayed", JsonValue::Bool(true)),
                            ("acked", JsonValue::Bool(true)),
                        ]),
                    ));
                }

                // Durable Witness OpIntent BEFORE side effects (`FOS-INV-16`, `fos-go0s`)!
                if let Err(e) = self.record_and_apply(
                    op_id,
                    principal,
                    WitnessKind::OpIntent,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("mail.send")),
                        ("recipient", JsonValue::str_val(&recipient)),
                        ("idempotency_key", JsonValue::str_val(&idem)),
                    ]),
                ) {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "WITNESS_ERROR",
                        &e.to_string(),
                        JsonValue::Null,
                    ));
                }
                if self.faults.interrupt_after_intent_op.as_deref() == Some(op_id) {
                    self.faults.interrupt_after_intent_op = None;
                    return DispatchOutcome::DropConnection;
                }

                let message_id = format!("msg_{}", self.next_mail_seq);
                self.next_mail_seq = self.next_mail_seq.saturating_add(1);
                let _ = self.record_and_apply(
                    op_id,
                    principal,
                    WitnessKind::MailIntent,
                    JsonValue::obj(vec![
                        ("message_id", JsonValue::str_val(&message_id)),
                        ("recipient", JsonValue::str_val(&recipient)),
                        ("idempotency_key", JsonValue::str_val(&idem)),
                    ]),
                );
                if let Err(e) = self.record_and_apply(
                    op_id,
                    principal,
                    WitnessKind::MailDeliver,
                    JsonValue::obj(vec![
                        ("message_id", JsonValue::str_val(&message_id)),
                        ("recipient", JsonValue::str_val(&recipient)),
                        ("idempotency_key", JsonValue::str_val(&idem)),
                        ("subject", JsonValue::str_val(&subject)),
                        ("body_digest", JsonValue::str_val(&body_digest)),
                    ]),
                ) {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "WITNESS_ERROR",
                        &e.to_string(),
                        JsonValue::Null,
                    ));
                }
                self.protected_bodies.insert(message_id.clone(), body);

                let receipt = JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val(&message_id)),
                    ("sender", JsonValue::str_val(principal)),
                    ("recipient", JsonValue::str_val(&recipient)),
                    ("idempotency_key", JsonValue::str_val(&idem)),
                    ("body_digest", JsonValue::str_val(&body_digest)),
                    ("delivered_count", JsonValue::Int(1)),
                    ("replayed", JsonValue::Bool(false)),
                ]);
                let _ = self.record_and_apply(
                    op_id,
                    principal,
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("mail.send")),
                        ("receipt", receipt.clone()),
                    ]),
                );

                // Injected lost mail acknowledgement (`fos-p7br`) or post-commit crash (`fos-go0s`)!
                if self.faults.drop_next_mail_ack {
                    self.faults.drop_next_mail_ack = false;
                    return DispatchOutcome::DropConnection;
                }
                if self.faults.interrupt_after_commit_op.as_deref() == Some(op_id) {
                    self.faults.interrupt_after_commit_op = None;
                    return DispatchOutcome::DropConnection;
                }
                let _ = self.record_and_apply(
                    op_id,
                    principal,
                    WitnessKind::MailAck,
                    JsonValue::obj(vec![("message_id", JsonValue::str_val(&message_id))]),
                );
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("message_id", JsonValue::str_val(&message_id)),
                        ("sender", JsonValue::str_val(principal)),
                        ("recipient", JsonValue::str_val(&recipient)),
                        ("idempotency_key", JsonValue::str_val(&idem)),
                        ("body_digest", JsonValue::str_val(&body_digest)),
                        ("delivered_count", JsonValue::Int(1)),
                        ("replayed", JsonValue::Bool(false)),
                        ("acked", JsonValue::Bool(true)),
                    ]),
                ))
            }
            "atlas.query" => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                self.atlas.to_query_json(),
            )),
            "atlas.rebuild" => {
                if let Err(e) = HostedAtlas::reset_view_file(&self.jail, ATLAS_FILE) {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "ATLAS_RESET_ERROR",
                        &e.to_string(),
                        JsonValue::Null,
                    ));
                }
                match HostedAtlas::rebuild_from_witness(&self.jail, WITNESS_FILE, ATLAS_FILE) {
                    Ok(rebuilt) => {
                        let matched = rebuilt.cut_digest == self.atlas.cut_digest
                            && rebuilt.applied_seq == self.atlas.applied_seq;
                        self.atlas = rebuilt;
                        DispatchOutcome::Reply(Self::ok_envelope(
                            request_id,
                            posture,
                            surface,
                            JsonValue::obj(vec![
                                ("applied_seq", JsonValue::Int(self.atlas.applied_seq as i64)),
                                ("cut_digest", JsonValue::str_val(&self.atlas.cut_digest)),
                                ("matched_live_cut", JsonValue::Bool(matched)),
                                ("isolated_only", JsonValue::Bool(true)),
                            ]),
                        ))
                    }
                    Err(e) => DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "CHAIN_TAMPERED",
                        &e.to_string(),
                        JsonValue::Null,
                    )),
                }
            }
            "session.replay" => {
                let target_principal = args
                    .get("principal")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(principal);
                let cleared = args
                    .get("cleared")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                // Only allow replaying own session unless explicitly cleared for audit.
                if target_principal != principal && !cleared {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "PERMISSION_DENIED",
                        "cannot replay foreign session without clearance",
                        JsonValue::obj(vec![("projection", JsonValue::str_val("Withheld"))]),
                    ));
                }
                let events: Vec<JsonValue> = self
                    .witness
                    .records()
                    .iter()
                    .filter(|r| r.principal == target_principal)
                    .map(|r| {
                        let protected_payload = if cleared
                            && r.kind == WitnessKind::MailDeliver
                            && let Some(mid) = r.payload.get("message_id").and_then(JsonValue::as_str)
                            && let Some(raw_body) = self.protected_bodies.get(mid)
                        {
                            JsonValue::obj(vec![
                                ("state", JsonValue::str_val("Cleared")),
                                ("digest", JsonValue::str_val(&r.record_hash)),
                                ("body_len", JsonValue::Int(raw_body.len() as i64)),
                            ])
                        } else {
                            JsonValue::obj(vec![
                                ("state", JsonValue::str_val("Withheld")),
                                ("digest", JsonValue::str_val(&r.record_hash)),
                            ])
                        };
                        JsonValue::obj(vec![
                            ("seq", JsonValue::Int(r.seq as i64)),
                            ("op_id", JsonValue::str_val(&r.op_id)),
                            ("kind", JsonValue::str_val(r.kind.as_str())),
                            ("record_hash", JsonValue::str_val(&r.record_hash)),
                            ("protected_payload", protected_payload),
                        ])
                    })
                    .collect();
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("principal", JsonValue::str_val(target_principal)),
                        ("event_count", JsonValue::Int(events.len() as i64)),
                        ("events", JsonValue::Array(events)),
                        ("redacted", JsonValue::Bool(true)),
                    ]),
                ))
            }
            "op.reconcile" => {
                let target_op = match args.get("op_id").and_then(JsonValue::as_str) {
                    Some(id) if !id.is_empty() => id,
                    _ => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "INVALID_ARGUMENT",
                            "missing op_id to reconcile",
                            JsonValue::Null,
                        ));
                    }
                };
                match self.atlas.operations.get(target_op) {
                    Some(op) => DispatchOutcome::Reply(Self::ok_envelope(
                        request_id,
                        posture,
                        surface,
                        JsonValue::obj(vec![
                            ("op_id", JsonValue::str_val(&op.op_id)),
                            ("principal", JsonValue::str_val(&op.principal)),
                            ("method", JsonValue::str_val(&op.method)),
                            ("status", JsonValue::str_val(op.state.as_str())),
                            ("intent_seq", JsonValue::Int(op.intent_seq as i64)),
                            (
                                "commit_seq",
                                op.commit_seq
                                    .map_or(JsonValue::Null, |n| JsonValue::Int(n as i64)),
                            ),
                            ("execution_count", JsonValue::Int(op.execution_count as i64)),
                            ("effect_repeated", JsonValue::Bool(false)),
                            (
                                "receipt",
                                op.receipt.clone().unwrap_or(JsonValue::Null),
                            ),
                        ]),
                    )),
                    None => DispatchOutcome::Reply(Self::ok_envelope(
                        request_id,
                        posture,
                        surface,
                        JsonValue::obj(vec![
                            ("op_id", JsonValue::str_val(target_op)),
                            ("status", JsonValue::str_val("NotFound")),
                            ("execution_count", JsonValue::Int(0)),
                            ("effect_repeated", JsonValue::Bool(false)),
                        ]),
                    )),
                }
            }
            "workspace.situation"
            | "workspace.lease.acquire"
            | "workspace.lease.release"
            | "workspace.edit"
            | "workspace.undo"
            | "workspace.fork"
            | "workspace.fork.edit"
            | "workspace.compare"
            | "workspace.promote"
            | "workspace.discard" => {
                let Some(ws_root) = self.workspace_root.clone() else {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "WORKSPACE_NOT_BOUND",
                        "hosted server has no bound workspace_root",
                        JsonValue::Null,
                    ));
                };
                let prof_root = self.jail.root().to_path_buf();
                let res: Result<JsonValue, WorkflowError> = match method {
                    "workspace.situation" => workspace_situation(&prof_root, &ws_root),
                    "workspace.lease.acquire" => {
                        let path = args.get("path").and_then(JsonValue::as_str).unwrap_or("");
                        let reason = args.get("reason").and_then(JsonValue::as_str).unwrap_or("");
                        workspace_lease_acquire(&prof_root, &ws_root, principal, path, reason)
                    }
                    "workspace.lease.release" => {
                        let path = args.get("path").and_then(JsonValue::as_str).unwrap_or("");
                        workspace_lease_release(&prof_root, &ws_root, principal, path)
                    }
                    "workspace.edit" => {
                        let path = args.get("path").and_then(JsonValue::as_str).unwrap_or("");
                        let content = args.get("content").and_then(JsonValue::as_str).unwrap_or("");
                        let cost = args.get("cost").and_then(JsonValue::as_u64).unwrap_or(1);
                        let idem = args.get("idempotency_key").and_then(JsonValue::as_str);
                        workspace_edit(
                            &prof_root,
                            &ws_root,
                            principal,
                            path,
                            content.as_bytes(),
                            cost,
                            idem,
                        )
                    }
                    "workspace.undo" => {
                        let filter_agent = args.get("agent").and_then(JsonValue::as_str);
                        let to_seq = args.get("to_seq").and_then(JsonValue::as_u64);
                        let force = args.get("force").and_then(JsonValue::as_bool).unwrap_or(false);
                        workspace_undo(&prof_root, &ws_root, principal, filter_agent, to_seq, force)
                    }
                    "workspace.fork" => {
                        let branch = args.get("branch").and_then(JsonValue::as_str).unwrap_or("");
                        workspace_fork(&prof_root, &ws_root, branch, principal)
                    }
                    "workspace.fork.edit" => {
                        let branch = args.get("branch").and_then(JsonValue::as_str).unwrap_or("");
                        let path = args.get("path").and_then(JsonValue::as_str).unwrap_or("");
                        let content = args.get("content").and_then(JsonValue::as_str).unwrap_or("");
                        let cost = args.get("cost").and_then(JsonValue::as_u64).unwrap_or(1);
                        workspace_fork_edit(
                            &prof_root,
                            &ws_root,
                            branch,
                            principal,
                            path,
                            content.as_bytes(),
                            cost,
                        )
                    }
                    "workspace.compare" => {
                        let branches: Option<Vec<String>> = args
                            .get("branches")
                            .and_then(JsonValue::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(String::from))
                                    .collect()
                            });
                        workspace_compare(&prof_root, &ws_root, branches.as_deref())
                    }
                    "workspace.promote" => {
                        let branch = args.get("branch").and_then(JsonValue::as_str).unwrap_or("");
                        let force = args.get("force").and_then(JsonValue::as_bool).unwrap_or(false);
                        workspace_promote(&prof_root, &ws_root, branch, principal, force)
                    }
                    "workspace.discard" => {
                        let branch = args.get("branch").and_then(JsonValue::as_str).unwrap_or("");
                        workspace_discard(&prof_root, &ws_root, branch, principal)
                    }
                    _ => unreachable!(),
                };
                if let Err(e) = self.reload_from_disk() {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "WITNESS_RELOAD_ERROR",
                        &e.to_string(),
                        JsonValue::Null,
                    ));
                }
                match res {
                    Ok(env) => {
                        let data = env.get("data").cloned().unwrap_or(JsonValue::Null);
                        DispatchOutcome::Reply(Self::ok_envelope(request_id, posture, surface, data))
                    }
                    Err(err) => DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        err.code,
                        &err.message,
                        err.details,
                    )),
                }
            }
            other => DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "UNKNOWN_METHOD",
                &format!("unknown hosted method `{other}`"),
                JsonValue::Null,
            )),
        }
    }

    fn handle_fos_frame(&mut self, line: &str) -> DispatchOutcome {
        let req = match parse_json(line) {
            Ok(v) => v,
            Err(e) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    "invalid",
                    MediationPosture::ObserveOnly,
                    "fos",
                    "PARSE_ERROR",
                    &e,
                    JsonValue::Null,
                ));
            }
        };
        let req_id = req
            .get("request_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("missing")
            .to_string();
        let principal = req
            .get("principal")
            .and_then(JsonValue::as_str)
            .unwrap_or("anonymous")
            .to_string();
        let participating = req
            .get("tool_participating")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let method = req
            .get("method")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let op_id = req
            .get("op_id")
            .and_then(JsonValue::as_str)
            .unwrap_or(&req_id)
            .to_string();
        let args = req
            .get("args")
            .cloned()
            .unwrap_or_else(|| JsonValue::obj(vec![]));

        let reply_id = if let Some(spoofed) = self.faults.mismatch_next_fos_req_id.take() {
            spoofed
        } else {
            req_id
        };
        self.dispatch_method("fos", &reply_id, &principal, participating, &op_id, &method, &args)
    }

    fn handle_mcp_frame(&mut self, line: &str) -> DispatchOutcome {
        let req = match parse_json(line) {
            Ok(v) => v,
            Err(e) => {
                return DispatchOutcome::Reply(JsonValue::obj(vec![
                    ("jsonrpc", JsonValue::str_val("2.0")),
                    ("id", JsonValue::Null),
                    (
                        "error",
                        JsonValue::obj(vec![
                            ("code", JsonValue::Int(-32700)),
                            ("message", JsonValue::str_val(&e)),
                        ]),
                    ),
                ]));
            }
        };
        let req_id = req
            .get("id")
            .and_then(JsonValue::as_str)
            .unwrap_or("missing")
            .to_string();
        let rpc_method = req
            .get("method")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let params = req
            .get("params")
            .cloned()
            .unwrap_or_else(|| JsonValue::obj(vec![]));
        let orig_op_id = params
            .get("op_id")
            .and_then(JsonValue::as_str)
            .unwrap_or(&req_id)
            .to_string();
        let reply_id = if let Some(spoofed) = self.faults.mismatch_next_mcp_req_id.take() {
            spoofed
        } else {
            req_id
        };

        if rpc_method == "tools/list" {
            let mut tool_names: Vec<&str> = vec![
                "session.register",
                "depot.publish",
                "lease.acquire",
                "mail.send",
                "atlas.query",
                "atlas.rebuild",
                "session.replay",
                "op.reconcile",
            ];
            if self.workspace_root.is_some() {
                tool_names.extend_from_slice(&[
                    "workspace.situation",
                    "workspace.lease.acquire",
                    "workspace.lease.release",
                    "workspace.edit",
                    "workspace.undo",
                    "workspace.fork",
                    "workspace.fork.edit",
                    "workspace.compare",
                    "workspace.promote",
                    "workspace.discard",
                ]);
            }
            let tools: Vec<JsonValue> = tool_names
                .iter()
                .map(|name| {
                    JsonValue::obj(vec![
                        ("name", JsonValue::str_val(*name)),
                        ("surface", JsonValue::str_val("mcp")),
                    ])
                })
                .collect();
            let participating = params
                .get("tool_participating")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            let posture = MediationPosture::from_participating(participating);
            return DispatchOutcome::Reply(JsonValue::obj(vec![
                ("jsonrpc", JsonValue::str_val("2.0")),
                ("id", JsonValue::str_val(&reply_id)),
                (
                    "result",
                    JsonValue::obj(vec![
                        ("tools", JsonValue::Array(tools)),
                        ("meta", Self::meta_json(&reply_id, posture, "mcp")),
                    ]),
                ),
            ]));
        }

        if rpc_method != "tools/call" {
            return DispatchOutcome::Reply(JsonValue::obj(vec![
                ("jsonrpc", JsonValue::str_val("2.0")),
                ("id", JsonValue::str_val(&reply_id)),
                (
                    "error",
                    JsonValue::obj(vec![
                        ("code", JsonValue::Int(-32601)),
                        ("message", JsonValue::str_val("unsupported mcp rpc method")),
                    ]),
                ),
            ]));
        }

        let tool_name = params
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let principal = params
            .get("principal")
            .and_then(JsonValue::as_str)
            .unwrap_or("anonymous")
            .to_string();
        let participating = params
            .get("tool_participating")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let op_id = orig_op_id;
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| JsonValue::obj(vec![]));

        match self.dispatch_method(
            "mcp",
            &reply_id,
            &principal,
            participating,
            &op_id,
            &tool_name,
            &args,
        ) {
            DispatchOutcome::DropConnection => DispatchOutcome::DropConnection,
            DispatchOutcome::Reply(env) => {
                let is_err = env.get("ok").and_then(JsonValue::as_bool) == Some(false);
                DispatchOutcome::Reply(JsonValue::obj(vec![
                    ("jsonrpc", JsonValue::str_val("2.0")),
                    ("id", JsonValue::str_val(&reply_id)),
                    (
                        "result",
                        JsonValue::obj(vec![
                            ("isError", JsonValue::Bool(is_err)),
                            ("envelope", env),
                        ]),
                    ),
                ]))
            }
        }
    }
}

/// Real multi-surface Unix-domain-socket server (`nerve.sock` + `mcp.sock`)
/// confined strictly inside `ProfileJail`.
pub struct HostedServer {
    state: Arc<Mutex<HostedState>>,
    stop: Arc<AtomicBool>,
    handled: Arc<AtomicU64>,
    nerve_sock: PathBuf,
    mcp_sock: PathBuf,
    nerve_thread: Option<JoinHandle<()>>,
    mcp_thread: Option<JoinHandle<()>>,
}

impl HostedServer {
    pub fn start(jail: ProfileJail) -> Result<Self, PlaneError> {
        Self::start_internal(jail, None)
    }

    pub fn start_with_workspace(
        jail: ProfileJail,
        workspace_root: PathBuf,
    ) -> Result<Self, PlaneError> {
        Self::start_internal(jail, Some(workspace_root))
    }

    fn start_internal(
        jail: ProfileJail,
        workspace_root: Option<PathBuf>,
    ) -> Result<Self, PlaneError> {
        let nerve_sock = jail.resolve_rel(NERVE_SOCK)?;
        let mcp_sock = jail.resolve_rel(MCP_SOCK)?;
        if nerve_sock.exists() {
            let _ = fs::remove_file(&nerve_sock);
        }
        if mcp_sock.exists() {
            let _ = fs::remove_file(&mcp_sock);
        }

        let state = Arc::new(Mutex::new(match workspace_root {
            Some(ws) => HostedState::open_with_workspace(jail, ws)?,
            None => HostedState::open(jail)?,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let handled = Arc::new(AtomicU64::new(0));

        let nerve_listener = UnixListener::bind(&nerve_sock).map_err(|e| {
            PlaneError::Io(format!("bind {} failed: {e}", nerve_sock.display()))
        })?;
        fs::set_permissions(&nerve_sock, fs::Permissions::from_mode(0o600))
            .map_err(|e| PlaneError::Io(e.to_string()))?;

        let mcp_listener = UnixListener::bind(&mcp_sock)
            .map_err(|e| PlaneError::Io(format!("bind {} failed: {e}", mcp_sock.display())))?;
        fs::set_permissions(&mcp_sock, fs::Permissions::from_mode(0o600))
            .map_err(|e| PlaneError::Io(e.to_string()))?;

        let nerve_thread = spawn_listener(
            nerve_listener,
            Arc::clone(&state),
            Arc::clone(&stop),
            Arc::clone(&handled),
            false,
        );
        let mcp_thread = spawn_listener(
            mcp_listener,
            Arc::clone(&state),
            Arc::clone(&stop),
            Arc::clone(&handled),
            true,
        );

        Ok(Self {
            state,
            stop,
            handled,
            nerve_sock,
            mcp_sock,
            nerve_thread: Some(nerve_thread),
            mcp_thread: Some(mcp_thread),
        })
    }

    pub fn handled_requests(&self) -> u64 {
        self.handled.load(Ordering::SeqCst)
    }

    pub fn nerve_socket(&self) -> &Path {
        &self.nerve_sock
    }

    pub fn mcp_socket(&self) -> &Path {
        &self.mcp_sock
    }

    pub fn state(&self) -> &Arc<Mutex<HostedState>> {
        &self.state
    }

    /// Cleanly stop both Unix listeners, join threads, unlink sockets, and verify teardown.
    pub fn shutdown(mut self) -> Result<bool, PlaneError> {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.nerve_sock);
        let _ = UnixStream::connect(&self.mcp_sock);
        if let Some(h) = self.nerve_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.mcp_thread.take() {
            let _ = h.join();
        }
        if self.nerve_sock.exists() {
            fs::remove_file(&self.nerve_sock).map_err(|e| PlaneError::Io(e.to_string()))?;
        }
        if self.mcp_sock.exists() {
            fs::remove_file(&self.mcp_sock).map_err(|e| PlaneError::Io(e.to_string()))?;
        }
        Ok(!self.nerve_sock.exists() && !self.mcp_sock.exists())
    }
}

fn spawn_listener(
    listener: UnixListener,
    state: Arc<Mutex<HostedState>>,
    stop: Arc<AtomicBool>,
    handled: Arc<AtomicU64>,
    is_mcp: bool,
) -> JoinHandle<()> {
    thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = incoming else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let mut reader = BufReader::new(match stream.try_clone() {
                Ok(s) => s,
                Err(_) => continue,
            });
            let mut line = String::new();
            let Ok(n) = reader
                .by_ref()
                .take((MAX_FRAME_BYTES + 1) as u64)
                .read_line(&mut line)
            else {
                continue;
            };
            if n == 0 || n > MAX_FRAME_BYTES {
                continue;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let outcome = {
                let Ok(mut guard) = state.lock() else {
                    continue;
                };
                if is_mcp {
                    guard.handle_mcp_frame(trimmed)
                } else {
                    guard.handle_fos_frame(trimmed)
                }
            };
            if let DispatchOutcome::Reply(reply) = outcome {
                let mut wire = reply.to_canonical_string();
                wire.push('\n');
                let _ = stream.write_all(wire.as_bytes());
                let _ = stream.flush();
            }
            handled.fetch_add(1, Ordering::SeqCst);
            // DropConnection simply closes `stream` without writing a reply!
        }
    })
}

/// Client-side pending call registry proving a mismatched reply NEVER satisfies
/// another pending call (`fos-m58s`).
#[derive(Clone, Debug, Default)]
pub struct PendingCallTable {
    pending: BTreeMap<String, String>,
}

impl PendingCallTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, request_id: &str, method: &str) -> Result<(), PlaneError> {
        if self.pending.contains_key(request_id) {
            return Err(PlaneError::InvalidInput(format!(
                "duplicate pending request_id `{request_id}`"
            )));
        }
        self.pending
            .insert(request_id.to_string(), method.to_string());
        Ok(())
    }

    pub fn is_pending(&self, request_id: &str) -> bool {
        self.pending.contains_key(request_id)
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Validate that `observed_id` matches `expected_id`.
    /// On mismatch, removes `expected_id` (as failed) and NEVER removes or satisfies `observed_id`!
    pub fn resolve(&mut self, expected_id: &str, observed_id: &str) -> Result<(), PlaneError> {
        if observed_id != expected_id {
            self.pending.remove(expected_id);
            return Err(PlaneError::MismatchedRequestId {
                expected: expected_id.to_string(),
                observed: observed_id.to_string(),
            });
        }
        self.pending.remove(expected_id);
        Ok(())
    }

    pub fn abort(&mut self, expected_id: &str) {
        self.pending.remove(expected_id);
    }
}

fn roundtrip_unix(sock_path: &Path, payload: &JsonValue) -> Result<JsonValue, PlaneError> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| PlaneError::TransportInterrupted(format!("connect failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut wire = payload.to_canonical_string();
    wire.push('\n');
    stream
        .write_all(wire.as_bytes())
        .map_err(|e| PlaneError::TransportInterrupted(format!("write failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| PlaneError::TransportInterrupted(format!("flush failed: {e}")))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader
        .by_ref()
        .take((MAX_FRAME_BYTES + 1) as u64)
        .read_line(&mut line)
        .map_err(|e| PlaneError::TransportInterrupted(format!("read failed: {e}")))?;
    if n == 0 {
        return Err(PlaneError::TransportInterrupted(
            "peer closed Unix socket before sending reply".into(),
        ));
    }
    if n > MAX_FRAME_BYTES {
        return Err(PlaneError::TransportInterrupted(
            "Unix socket reply exceeded MAX_FRAME_BYTES".into(),
        ));
    }
    parse_json(line.trim()).map_err(|e| PlaneError::TransportInterrupted(format!("bad json: {e}")))
}

/// Real `fos` CLI Unix-socket client speaking Nerve envelopes over `nerve.sock`.
pub struct FosUnixClient {
    sock_path: PathBuf,
    next_id: u64,
    pending: PendingCallTable,
}

impl FosUnixClient {
    pub fn new(sock_path: PathBuf) -> Self {
        Self {
            sock_path,
            next_id: 1,
            pending: PendingCallTable::new(),
        }
    }

    pub fn pending(&self) -> &PendingCallTable {
        &self.pending
    }

    pub fn pending_mut(&mut self) -> &mut PendingCallTable {
        &mut self.pending
    }

    pub fn call_with_id(
        &mut self,
        request_id: &str,
        principal: &str,
        participating: bool,
        op_id: &str,
        method: &str,
        args: JsonValue,
    ) -> Result<JsonValue, PlaneError> {
        self.pending.register(request_id, method)?;
        let req = JsonValue::obj(vec![
            ("request_id", JsonValue::str_val(request_id)),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val(principal)),
            ("tool_participating", JsonValue::Bool(participating)),
            ("op_id", JsonValue::str_val(op_id)),
            ("method", JsonValue::str_val(method)),
            ("args", args),
        ]);
        let reply = match roundtrip_unix(&self.sock_path, &req) {
            Ok(r) => r,
            Err(e) => {
                self.pending.abort(request_id);
                return Err(e);
            }
        };
        let observed = reply
            .get("meta")
            .and_then(|m| m.get("request_id"))
            .and_then(JsonValue::as_str)
            .unwrap_or("<missing>");
        self.pending.resolve(request_id, observed)?;
        Ok(reply)
    }

    pub fn call(
        &mut self,
        principal: &str,
        participating: bool,
        op_id: &str,
        method: &str,
        args: JsonValue,
    ) -> Result<JsonValue, PlaneError> {
        let req_id = format!("fos-req-{}", self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.call_with_id(&req_id, principal, participating, op_id, method, args)
    }
}

/// Real MCP JSON-RPC 2.0 Unix-socket client speaking over `mcp.sock`.
pub struct McpUnixClient {
    sock_path: PathBuf,
    next_id: u64,
    pending: PendingCallTable,
}

impl McpUnixClient {
    pub fn new(sock_path: PathBuf) -> Self {
        Self {
            sock_path,
            next_id: 1,
            pending: PendingCallTable::new(),
        }
    }

    pub fn pending(&self) -> &PendingCallTable {
        &self.pending
    }

    pub fn pending_mut(&mut self) -> &mut PendingCallTable {
        &mut self.pending
    }

    pub fn tools_list(&mut self, participating: bool) -> Result<JsonValue, PlaneError> {
        let req_id = format!("mcp-req-{}", self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.pending.register(&req_id, "tools/list")?;
        let req = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::str_val("2.0")),
            ("id", JsonValue::str_val(&req_id)),
            ("method", JsonValue::str_val("tools/list")),
            (
                "params",
                JsonValue::obj(vec![("tool_participating", JsonValue::Bool(participating))]),
            ),
        ]);
        let reply = match roundtrip_unix(&self.sock_path, &req) {
            Ok(r) => r,
            Err(e) => {
                self.pending.abort(&req_id);
                return Err(e);
            }
        };
        let observed = reply
            .get("id")
            .and_then(JsonValue::as_str)
            .unwrap_or("<missing>");
        self.pending.resolve(&req_id, observed)?;
        Ok(reply)
    }

    pub fn call_tool_with_id(
        &mut self,
        request_id: &str,
        principal: &str,
        participating: bool,
        op_id: &str,
        tool_name: &str,
        arguments: JsonValue,
    ) -> Result<JsonValue, PlaneError> {
        self.pending.register(request_id, tool_name)?;
        let req = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::str_val("2.0")),
            ("id", JsonValue::str_val(request_id)),
            ("method", JsonValue::str_val("tools/call")),
            (
                "params",
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val(tool_name)),
                    ("principal", JsonValue::str_val(principal)),
                    ("tool_participating", JsonValue::Bool(participating)),
                    ("op_id", JsonValue::str_val(op_id)),
                    ("arguments", arguments),
                ]),
            ),
        ]);
        let reply = match roundtrip_unix(&self.sock_path, &req) {
            Ok(r) => r,
            Err(e) => {
                self.pending.abort(request_id);
                return Err(e);
            }
        };
        let observed = reply
            .get("id")
            .and_then(JsonValue::as_str)
            .unwrap_or("<missing>");
        self.pending.resolve(request_id, observed)?;
        Ok(reply)
    }

    pub fn call_tool(
        &mut self,
        principal: &str,
        participating: bool,
        op_id: &str,
        tool_name: &str,
        arguments: JsonValue,
    ) -> Result<JsonValue, PlaneError> {
        let req_id = format!("mcp-req-{}", self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.call_tool_with_id(
            &req_id,
            principal,
            participating,
            op_id,
            tool_name,
            arguments,
        )
    }
}
