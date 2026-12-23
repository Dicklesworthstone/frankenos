//! Real Unix-domain-socket Nerve bus (`nerve.sock` for `fos`, `mcp.sock` for MCP JSON-RPC 2.0),
//! shared `HostedState` backed by isolated Witness + real `depotd::Depot` + derived Atlas,
//! honest `COOPERATIVE_GATE`/`OBSERVE_ONLY` mediation posture, and strict `request_id` clients
//! (`HST.02` G1: `fos-b327`, `fos-m58s`, `fos-p7br`, `fos-go0s`).

use crate::agent_plane::{
    BudgetError, BudgetLedger, CapsuleFieldSpec, Clearance, EpistemicValue, LiveBudgetCapture,
    assemble_situation_capsule, verify_capsule_receipt,
};
use crate::anchors::{
    AsOfOutcome, EvidenceAnchor, UnknownReason, capture_anchor, export_checkpoint_closure,
    query_as_of, restore_into_fresh_profile, verify_anchor, verify_export_closure,
};
use crate::approvals::{
    ApprovalBroker, ApprovalChallenge, ApprovalError, ApprovalVote, Effect, ReviewerIdentity, Spend,
};
use crate::atlas::{HostedAtlas, OpLifecycle, OpProjection, lease_end, workspace_path};
use crate::audit::{
    AuditCheckpoint, AuditEffectKind, AuditVerifier, AuditWitness, CertificateVerdict,
    WitnessAuditVerifier, normalize_absolute_subtree,
};
use crate::config::{ConfigError, ConfigTransactor, ConfigValue, TrialOutcome, trial_op_id};
use crate::confinement::{ProbeOverrides, probe_host_confinement};
use crate::crash::{
    BootSlot, ClearanceLevel, CrashError, CrashKind, CrashOrigin, CrashRecord, LocalCrashStore,
    SealedCrashBlob,
};
use crate::doctor::diagnose_profile_readonly;
use crate::durable;
use crate::graph::{EdgeKind, SystemGraph};
use crate::identity::{
    FirstAuthorityManifest, IdentityAuthority, IdentityError, LoginTransport, ModelIdentity,
    StaleAtlasIdentityCache, assert_no_untagged_declared_model,
};
use crate::json::{JsonValue, parse_json};
use crate::reply;
use crate::secrets::{
    BrokerSignRequest, CredentialRef, CustodyOp, ObservedBootProfile, SecretError, SecretsVault,
    SimulatedSealPolicy, VaultRole,
};
use crate::witness::{
    CutLine, HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord, keep_cut, now_ms,
};
use crate::workflow::{
    EditKeyScope, LiveStores, WorkflowError, WorkspaceJail, WorkspaceLock, WorkspaceProfile,
    WorkspaceProjection, depot_not_writable, is_protected, is_server_operation, lease_conflict,
    live_swarm, lock_server, lock_stores, open_depot, promotion_effect, query_workspace_records,
    record_cut, swarm_receipt, wait_for_stores, workspace_budget_carve, workspace_compare,
    workspace_discard, workspace_edit_scoped, workspace_edit_status_scoped,
    workspace_epoch_advance, workspace_fork, workspace_fork_edit, workspace_idem_compact,
    workspace_lease_acquire, workspace_lease_list, workspace_lease_release, workspace_lease_renew,
    workspace_promote, workspace_situation, workspace_undo,
};
use depotd::oci::{Content as OciContent, Layer as OciLayer, MAX_ARCHIVE_BYTES};
use depotd::{Depot, DepotError, ObjectKind, blake3_hex};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod mcp;
pub use mcp::serve_stdio;

const MAX_FRAME_BYTES: usize = 65_536;
const MAX_REPLY_FRAME_BYTES: usize = 1_048_576;
const MAX_OCI_LAYERS: usize = 64;
const MAX_APPROVAL_TTL_MS: u64 = 86_400_000;
const MAX_NERVE_CONNECTIONS: usize = 16;
const SERVICE_WORKER_READY_TIMEOUT: Duration = Duration::from_secs(10);
// How long start-up waits for a one-shot command to finish with the stores.
const STORES_WAIT: Duration = Duration::from_secs(10);
const DEFAULT_OCI_DOMAIN: &str = "oci";
const WITNESS_FILE: &str = "witness.log";
const ATLAS_FILE: &str = "atlas.view";

static NEXT_BUS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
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
    /// The time for every lease, in place of the clock. Two runs then write the
    /// same records, and `shadow` replays calls at the time they were made.
    pub lease_clock_ms: Option<u64>,
}

/// Live supervised OS service process tracked by `HostedState` (`RTM.07` hosted slice,
/// `FOS-INV-04` non-overlapping kill/reap/revoke/restart).
struct LiveService {
    name: String,
    state: String,
    region_id: u64,
    generation: u32,
    restarts: u32,
    pid: Option<u32>,
    svc_sock: Option<PathBuf>,
    active_token: Option<String>,
    child: Option<Child>,
}

/// An approval that a request used up, and where the log says so.
struct SpentApproval {
    id: String,
    seq: u64,
    effect: Effect,
}

struct RetiredService {
    pid: Option<u32>,
    region: u64,
    token: Option<String>,
}

/// The budget for calls to providers and the named anchors, as the log gives
/// them. Only its records change them (`fos-zckc7.15`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Recorded {
    budget: BudgetLedger,
    // One more for each change of the budget.
    capture_seq: u64,
    anchors: BTreeMap<String, EvidenceAnchor>,
    applied_seq: u64,
}

impl Recorded {
    fn from_records(records: &[WitnessRecord]) -> Result<Self, PlaneError> {
        let budget = BudgetLedger::new(1000, 100, 50);
        let mut recorded = Self {
            budget: budget.map_err(|e| PlaneError::InvalidInput(e.to_string()))?,
            capture_seq: 1,
            anchors: BTreeMap::new(),
            applied_seq: 0,
        };
        for rec in records {
            recorded.apply(rec)?;
        }
        Ok(recorded)
    }

    fn apply(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let damaged = |why: &str| {
            PlaneError::ChainTampered(format!("record at seq {} cannot be used: {why}", rec.seq))
        };
        let field = |key: &str| rec.payload.get(key);
        let text = |key: &str| {
            let value = field(key).and_then(JsonValue::as_str);
            value.map(str::to_owned).ok_or_else(|| damaged(key))
        };
        let number = |key: &str| {
            let value = field(key).and_then(JsonValue::as_u64);
            value.ok_or_else(|| damaged(key))
        };
        let method = field("method").and_then(JsonValue::as_str);
        let changed = match method.filter(|_| rec.kind == WitnessKind::OpCommit) {
            Some("exposure.reserve") => {
                let (id, most) = (text("res_id")?, number("max_exposure")?);
                self.budget.reserve_max_exposure(&id, most).map(|_| true)
            }
            Some("exposure.cancel") => {
                let id = text("res_id")?;
                self.budget.cancel_reservation(&id).map(|()| true)
            }
            Some("exposure.reconcile") => {
                let used = match field("actual_usage") {
                    None | Some(JsonValue::Null) => None,
                    Some(_) => Some(number("actual_usage")?),
                };
                let id = text("res_id")?;
                self.budget.reconcile_exposure(&id, used).map(|_| true)
            }
            Some("anchor.capture") => {
                let anchor = EvidenceAnchor {
                    cut_seq: number("cut_seq")?,
                    cut_hash: text("cut_hash")?,
                    table: text("table")?,
                    result_hash: text("result_hash")?,
                    anchor_digest: text("anchor_digest")?,
                };
                self.anchors.insert(text("anchor_id")?, anchor);
                Ok(false)
            }
            _ => Ok(false),
        };
        let changed = changed.map_err(|e| damaged(&e.to_string()))?;
        self.capture_seq += u64::from(changed);
        self.applied_seq = rec.seq;
        Ok(())
    }
}

/// Shared state behind both `nerve.sock` (`fos`) and `mcp.sock` (MCP gateway).
pub struct HostedState {
    jail: ProfileJail,
    workspace_root: Option<PathBuf>,
    witness: HostedWitness,
    depot: Depot,
    atlas: HostedAtlas,
    workspace: Option<WorkspaceProjection>,
    next_session_seq: u64,
    next_mail_seq: u64,
    /// Private bodies stored outside Witness/Atlas diagnostics so unprivileged replay
    /// never exposes protected prompt/body strings.
    protected_bodies: BTreeMap<String, String>,
    faults: FaultHooks,
    services: BTreeMap<String, LiveService>,
    revoked_service_tokens: BTreeSet<String>,
    next_service_region_id: u64,
    /// What the log says about approvals. Only its records change it.
    approvals: ApprovalBroker,
    vault: SecretsVault,
    /// Also only what the log says.
    config: ConfigTransactor,
    recorded: Recorded,
    audit: AuditWitness,
    crashes: LocalCrashStore,
    last_sealed_blob: Option<SealedCrashBlob>,
    next_crash_seq: u64,
    graph: SystemGraph,
    identity: IdentityAuthority,
    stale_identity_cache: StaleAtlasIdentityCache,
    retention_floor_seq: u64,
    mcp_channels: mcp::Channels,
    // Held while a server uses this state, so that no second one starts.
    serving: Option<WorkspaceLock>,
    // Why Depot is open for reading only, until a change can open it again.
    depot_refused: Option<String>,
    // Why the last try to save the view failed. The next request tries again.
    view_unsaved: Option<String>,
    // The unfinished lines that were cut from the logs.
    cuts: Vec<CutLine>,
    // Canonical (method, args) digest for the in-flight operation (`fos-zckc7.18`),
    // omitted for `secret.*` and `session.*` so no secret material enters the log.
    pending_request_digest: Option<(String, String)>,
}

impl Drop for HostedState {
    fn drop(&mut self) {
        self.reap_all_services();
    }
}

enum DispatchOutcome {
    Reply(JsonValue),
    DropConnection,
}

fn config_from(records: &[WitnessRecord]) -> Result<ConfigTransactor, PlaneError> {
    ConfigTransactor::from_records(ConfigTransactor::default_system_schema(), records)
}

impl HostedState {
    pub fn open(jail: ProfileJail) -> Result<Self, PlaneError> {
        Self::open_internal(jail, None)
    }

    pub fn open_with_workspace(
        jail: ProfileJail,
        workspace_root: PathBuf,
    ) -> Result<Self, PlaneError> {
        Self::open_internal(jail, Some(workspace_root))
    }

    fn open_internal(
        jail: ProfileJail,
        workspace_root: Option<PathBuf>,
    ) -> Result<Self, PlaneError> {
        let mut cuts = Vec::new();
        let mut open_log = |name: &str| -> Result<HostedWitness, PlaneError> {
            let mut log = HostedWitness::open(&jail, name)?;
            cuts.extend(log.take_cut());
            Ok(log)
        };
        let mut witness = open_log(WITNESS_FILE)?;
        let vault_witness = open_log("secrets-witness.log")?;
        let id_witness = open_log("identity-witness.log")?;
        let (depot, depot_refused) = open_depot(&jail, &mut cuts)?;
        // Before the view and the counters are read from the log.
        for cut in &mut cuts {
            cut.recorded = record_cut(&mut witness, cut).is_ok();
        }
        let atlas = HostedAtlas::rebuild_from_records(witness.records())?;
        let workspace = WorkspaceProjection::replay(witness.records()).ok();
        let approvals = ApprovalBroker::from_records(witness.records())?;
        let passphrase = std::env::var("FOS_VAULT_PASSPHRASE")
            .unwrap_or_else(|_| "frankenos-operator-unlock".to_string());
        let seal_policy = SimulatedSealPolicy {
            expected_release_profile: "frankenos-hosted-v1".to_string(),
            min_rollback_floor: 1,
            host_config_digest: blake3_hex(b"frankenos-hosted-config-v1"),
        };
        let boot_profile = ObservedBootProfile {
            release_profile: seal_policy.expected_release_profile.clone(),
            rollback_counter: 1,
            host_config_digest: seal_policy.host_config_digest.clone(),
            release_signed: true,
        };
        let vault = SecretsVault::open(vault_witness, &passphrase, seal_policy, boot_profile);
        let config = config_from(witness.records())?;
        let recorded = Recorded::from_records(witness.records())?;
        let audit = AuditWitness::from_records(witness.records());
        let mut graph = SystemGraph::new();
        graph.add_node("init.supervisor", "public", "hosted-plane-supervisor");
        let identity = IdentityAuthority::open("frankenos-hosted", "host-chal-v1", id_witness);
        // A region number is recorded before its worker starts, so a new worker
        // never gets the number and the socket of an old one.
        let regions = witness.records().iter().filter_map(|rec| {
            let receipt = rec.payload.get("receipt");
            let restarted = receipt.and_then(|receipt| receipt.get("new_region"));
            rec.payload.get("region_id").or(restarted)?.as_u64()
        });
        let next_service_region_id = regions.fold(10, |next, used| next.max(used + 1));
        let mut state = Self {
            jail,
            workspace_root,
            witness,
            depot,
            atlas,
            workspace,
            next_session_seq: 1,
            next_mail_seq: 1,
            protected_bodies: BTreeMap::new(),
            faults: FaultHooks::default(),
            services: BTreeMap::new(),
            revoked_service_tokens: BTreeSet::new(),
            next_service_region_id,
            approvals,
            vault,
            config,
            recorded,
            audit,
            crashes: LocalCrashStore::new(),
            last_sealed_blob: None,
            next_crash_seq: 1,
            graph,
            identity,
            stale_identity_cache: StaleAtlasIdentityCache::default(),
            retention_floor_seq: 1,
            mcp_channels: mcp::Channels::default(),
            serving: None,
            depot_refused,
            view_unsaved: None,
            cuts,
            pending_request_digest: None,
        };
        state.advance_counters();
        // A full disk can refuse the save. The view in memory is complete.
        match state.save_view() {
            Ok(()) | Err(PlaneError::Io(_)) => Ok(state),
            Err(e) => Err(e),
        }
    }

    /// Write the whole view to its file. No request waits for this, because the
    /// view holds everything that was ever recorded (`fos-zckc7.13`). The file is
    /// written when the plane starts and stops, and for `atlas.rebuild`. In
    /// between it is behind the log, which is the only source of state.
    fn save_view(&mut self) -> Result<(), PlaneError> {
        let saved = self.atlas.persist(&self.jail, ATLAS_FILE);
        self.view_unsaved = saved.as_ref().err().map(ToString::to_string);
        saved
    }

    /// The next numbers follow everything in the log, also what others wrote.
    fn advance_counters(&mut self) {
        let after = |count: usize| (count as u64).saturating_add(1);
        let atlas = &self.atlas;
        self.next_session_seq = self.next_session_seq.max(after(atlas.sessions.len()));
        self.next_mail_seq = self.next_mail_seq.max(after(atlas.mail.len()));
    }

    /// Catch up with other processes. The caller holds the profile lock, so the
    /// answer stays true until the request is finished.
    fn refresh(&mut self) -> Result<(), PlaneError> {
        // Records that were appended here are only taken in. When one does not fit,
        // reading everything again says what is wrong.
        if self.witness.must_reload()? || self.catch_up().is_err() {
            self.reload_log()?;
        } else if self.view_unsaved.is_some() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "`view_unsaved` keeps the failure, and the next request tries again"
            )]
            let _ = self.save_view();
        }
        // A workspace call can have registered sessions.
        self.advance_counters();
        // Only this server writes to these two, and it told nobody that a line
        // is recorded whose end it could not settle. So that line can go.
        for log in [self.vault.witness_mut(), self.identity.witness_mut()] {
            log.settle();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the counts stay in the log object, and it refuses every change until it can record them"
            )]
            let _ = log.admit_lost();
        }
        let behind = self.depot.behind_journals();
        if behind.map_err(|e| PlaneError::Depot(e.to_string()))? {
            self.reload_depot()?;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a cut that the disk refuses to record now is kept for the next request"
        )]
        let _ = self.record_cuts();
        Ok(())
    }

    /// Take in the records that the view and the approvals have not seen yet.
    fn catch_up(&mut self) -> Result<(), PlaneError> {
        let new = |seen: u64| self.witness.records().iter().skip(seen as usize);
        for rec in new(self.audit.applied_seq()) {
            self.audit.apply(rec);
        }
        for rec in new(self.atlas.applied_seq) {
            self.atlas.apply(rec)?;
        }
        for rec in new(self.approvals.applied_seq()) {
            self.approvals.apply(rec)?;
        }
        for rec in new(self.config.applied_seq()) {
            self.config.apply(rec)?;
        }
        for rec in new(self.recorded.applied_seq) {
            self.recorded.apply(rec)?;
        }
        if let Some(ws) = &mut self.workspace
            && ws.catch_up(self.witness.records()).is_err()
        {
            self.workspace = None;
        }
        Ok(())
    }

    fn reload_log(&mut self) -> Result<(), PlaneError> {
        let mut witness = HostedWitness::open(&self.jail, WITNESS_FILE)?;
        if let Some(cut) = witness.take_cut() {
            keep_cut(&mut self.cuts, cut);
        }
        let approvals = ApprovalBroker::from_records(witness.records())?;
        let config = config_from(witness.records())?;
        let recorded = Recorded::from_records(witness.records())?;
        self.atlas = HostedAtlas::rebuild_from_records(witness.records())?;
        self.workspace = WorkspaceProjection::replay(witness.records()).ok();
        (self.approvals, self.config, self.recorded) = (approvals, config, recorded);
        self.audit = AuditWitness::from_records(witness.records());
        self.witness = witness;
        self.advance_counters();
        Ok(())
    }

    fn reload_depot(&mut self) -> Result<(), PlaneError> {
        (self.depot, self.depot_refused) = open_depot(&self.jail, &mut self.cuts)?;
        Ok(())
    }

    /// Depot has to be open for changes, and the log has to take the record
    /// about them, before anything is stored.
    fn prepare_depot_change(&mut self) -> Result<(), PlaneError> {
        self.witness.require_settled()?;
        if self.depot_refused.is_some() {
            self.reload_depot()?;
        }
        self.depot_refused
            .as_ref()
            .map_or(Ok(()), |reason| Err(depot_not_writable(reason)))
    }

    /// Say in the log which lines were cut.
    fn record_cuts(&mut self) -> Result<(), PlaneError> {
        while let Some(at) = self.cuts.iter().position(|cut| !cut.recorded) {
            // An earlier try whose outcome was unknown can be in the log.
            let op_id = self.cuts[at].op_id();
            if !self.witness.records().iter().any(|r| r.op_id == op_id) {
                record_cut(&mut self.witness, &self.cuts[at])?;
                self.catch_up()?;
            }
            self.cuts[at].recorded = true;
        }
        Ok(())
    }

    /// What the logs of this profile refuse now, and what was cut from them.
    pub fn logs_json(&self) -> JsonValue {
        let refusals = [
            (WITNESS_FILE, self.witness.unsettled()),
            ("secrets-witness.log", self.vault.witness().unsettled()),
            ("identity-witness.log", self.identity.witness().unsettled()),
            ("depot", self.depot_refused.as_deref()),
            (ATLAS_FILE, self.view_unsaved.as_deref()),
        ];
        let refusals = refusals.into_iter().filter_map(|(store, reason)| {
            Some(JsonValue::obj(vec![
                ("store", JsonValue::str_val(store)),
                ("reason", JsonValue::str_val(reason?)),
            ]))
        });
        let kept_by_server = [
            ("secrets-witness.log", self.vault.witness().lost()),
            ("identity-witness.log", self.identity.witness().lost()),
        ];
        let lost = kept_by_server.into_iter().filter(|(_, by)| !by.is_empty());
        let lost = lost.map(|(store, by_method)| {
            let counts = by_method.iter();
            let counts = counts.map(|(method, n)| (method.clone(), JsonValue::Int(*n as i64)));
            JsonValue::obj(vec![
                ("store", JsonValue::str_val(store)),
                ("by_method", JsonValue::Object(counts.collect())),
            ])
        });
        JsonValue::obj(vec![
            ("lost_refusals", JsonValue::Array(lost.collect())),
            ("not_writable", JsonValue::Array(refusals.collect())),
            (
                "cut_lines",
                JsonValue::Array(self.cuts.iter().map(CutLine::to_json).collect()),
            ),
        ])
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

    /// One request of this process, with the time that leases see.
    pub(crate) fn answer_at(
        &mut self,
        at_ms: u64,
        principal: &str,
        op_id: &str,
        method: &str,
        args: &JsonValue,
    ) -> JsonValue {
        self.faults.lease_clock_ms = Some(at_ms);
        match self.dispatch_method("fos", op_id, principal, true, op_id, method, args) {
            DispatchOutcome::Reply(reply) => reply,
            DispatchOutcome::DropConnection => Self::err_envelope(
                op_id,
                MediationPosture::from_participating(true),
                "fos",
                "NO_REPLY",
                "the connection was dropped",
                JsonValue::Null,
            ),
        }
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
            ("schema", JsonValue::str_val(reply::ERROR_SCHEMA)),
            (
                "anchor",
                EpistemicValue::Unknown {
                    reason: "the log was not read".into(),
                }
                .to_json(),
            ),
        ])
    }

    fn ok_envelope(
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        data: JsonValue,
    ) -> JsonValue {
        reply::success(Self::meta_json(request_id, posture, surface), data)
    }

    fn err_envelope(
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        code: &str,
        message: &str,
        evidence: JsonValue,
    ) -> JsonValue {
        let meta = Self::meta_json(request_id, posture, surface);
        reply::refusal(meta, code, message, evidence)
    }

    /// The refusals of this server that no log has.
    fn lost_refusals(&self) -> u64 {
        let logs = [self.vault.witness(), self.identity.witness()];
        logs.iter().flat_map(|log| log.lost().values()).sum()
    }

    /// The first change after this place in the log that has a beginning and no
    /// end. The request for an approval has no other end than its use.
    fn unfinished_since(&self, seq: u64) -> Option<&str> {
        let new = self.witness.records().get(seq as usize..)?;
        let ended = |op_id: &str| {
            let mut ends = new.iter().filter(|r| r.kind == WitnessKind::OpCommit);
            ends.any(|r| r.op_id == op_id)
        };
        let open = new.iter().find(|r| {
            r.kind == WitnessKind::OpIntent
                && r.payload.get("method").and_then(JsonValue::as_str) != Some("approval.challenge")
                && !ended(&r.op_id)
        });
        open.map(|r| r.op_id.as_str())
    }

    /// What only the end of a request can say: which method answered, from which
    /// cut of the log, and how to ask about the operation later.
    fn sign_off(&self, reply: &mut JsonValue, principal: &str, op_id: &str, method: &str) {
        let ok = reply.get("ok").and_then(JsonValue::as_bool) == Some(true);
        if ok {
            let schema = JsonValue::str_val(format!("fos.{method}.v1"));
            reply::set_meta(reply, "schema", schema);
        }
        let head = self.witness.head_hash();
        let hash = head.get(..32).unwrap_or(head);
        let anchor = format!("w1_{}_{hash}", self.witness.head_seq());
        reply::set_meta(reply, "anchor", JsonValue::str_val(anchor));
        // Workspace changes have operations of their own. Their refusals name them.
        let own = reply.get("error").and_then(|e| e.get("evidence"));
        let own = own.and_then(|e| e.get("op_id")).and_then(JsonValue::as_str);
        let op_id = own.unwrap_or(op_id).to_string();
        let operation = reply::operation_ref(principal, &op_id);
        let known = self.atlas.operations.get(&op_id);
        if known.is_some_and(|op| op.principal == principal) {
            let replayed = reply.get("data").and_then(|d| d.get("replayed"));
            let replayed = replayed.and_then(JsonValue::as_bool) == Some(true);
            let key = JsonValue::obj(vec![
                ("key", JsonValue::str_val(&operation)),
                ("replayed", JsonValue::Bool(replayed)),
            ]);
            reply::set_meta(reply, "idempotency", key);
        }
        reply::name_status_query(reply, principal, &operation);
    }

    /// The operation of this principal that a caller names by its key or by the
    /// reference that a reply gave.
    fn operation_named(&self, principal: &str, name: &str) -> Option<&OpProjection> {
        let own = |op: &&OpProjection| op.principal == principal;
        let by_key = self.atlas.operations.get(name).filter(own);
        by_key.or_else(|| {
            let mut all = self.atlas.operations.values().filter(own);
            all.find(|op| {
                name.starts_with("op_") && reply::operation_ref(principal, &op.op_id) == name
            })
        })
    }

    fn request_digest_for(method: &str, args: &JsonValue) -> Option<String> {
        // Never stamp a request digest for secret/session calls (may contain secrets)
        // or approval records (which enforce an exact frozen field schema and carry
        // single-use presence nonces).
        if method.starts_with("secret.")
            || method.starts_with("session.")
            || method.starts_with("approval.")
        {
            return None;
        }
        let canonical = JsonValue::obj(vec![
            ("method", JsonValue::str_val(method)),
            ("args", args.clone()),
        ])
        .to_canonical_string();
        Some(blake3_hex(canonical.as_bytes()))
    }

    fn record_and_apply(
        &mut self,
        op_id: &str,
        principal: &str,
        kind: WitnessKind,
        mut payload: JsonValue,
    ) -> Result<u64, PlaneError> {
        self.record_cuts()?;
        if matches!(kind, WitnessKind::OpIntent | WitnessKind::OpCommit)
            && let Some((cur_op, digest)) = &self.pending_request_digest
            && cur_op == op_id
            && let JsonValue::Object(map) = &mut payload
            && !map.contains_key("request_digest")
        {
            map.insert("request_digest".into(), JsonValue::str_val(digest));
        }
        self.witness.append(op_id, principal, kind, payload)?;
        self.show_recorded()
    }

    /// Take in what was just recorded.
    fn show_recorded(&mut self) -> Result<u64, PlaneError> {
        let seq = self.witness.head_seq();
        self.catch_up().map_err(|e| PlaneError::RecordedOnly {
            seq,
            reason: e.to_string(),
        })?;
        Ok(seq)
    }

    /// Record a change that is no more than its record. Names that clients chose
    /// go into the log with it, so none of them may hold a credential.
    fn record_change(
        &mut self,
        op_id: &str,
        principal: &str,
        method: &str,
        mut fields: Vec<(&str, JsonValue)>,
    ) -> Result<u64, WorkflowError> {
        let texts = fields.iter().filter_map(|(_, value)| value.as_str());
        self.refuse_protected(texts)?;
        fields.push(("method", JsonValue::str_val(method)));
        let payload = JsonValue::obj(fields);
        let done = self.record_and_apply(op_id, principal, WitnessKind::OpCommit, payload);
        done.map_err(|e| {
            let (code, message, details) = Self::map_record_err(&e);
            WorkflowError::new(code, message, details)
        })
    }

    fn refuse_protected<'a>(
        &self,
        texts: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), WorkflowError> {
        let mut texts = texts.into_iter();
        if texts.any(|text| is_protected(Some(&self.vault), text.as_bytes())) {
            return Err(WorkflowError::new(
                "EXFIL_REFUSED",
                "refused recording protected material",
                JsonValue::obj(vec![("recorded", JsonValue::Bool(false))]),
            ));
        }
        Ok(())
    }

    fn refusal(
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        e: &WorkflowError,
    ) -> DispatchOutcome {
        DispatchOutcome::Reply(Self::err_envelope(
            request_id,
            posture,
            surface,
            e.code,
            &e.message,
            e.details.clone(),
        ))
    }

    /// The reply to a change whose record failed. It tells the caller whether
    /// the record is in the log.
    fn record_error(
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        e: &PlaneError,
    ) -> JsonValue {
        let (code, message, details) = Self::map_record_err(e);
        Self::err_envelope(request_id, posture, surface, code, &message, details)
    }

    fn map_record_err(e: &PlaneError) -> (&'static str, String, JsonValue) {
        let failure = WorkflowError::from_plane(e.clone());
        let code = match e {
            PlaneError::ChangesRefused(_)
            | PlaneError::OperationTaken(_)
            | PlaneError::OutcomeUnknown(_)
            | PlaneError::RecordedOnly { .. } => failure.code,
            _ => "WITNESS_ERROR",
        };
        (code, failure.message, failure.details)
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

    /// One request at a time for the whole profile, also against one-shot
    /// commands in other processes (`fos-zckc7.10`).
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
        let frame = [("principal", principal), ("op_id", op_id)];
        let frame = frame.into_iter().find(|(_, name)| !reply::is_name(name));
        if let Some(key) = frame.map(|(key, _)| key).or(reply::misnamed(args)) {
            let key = Some(key).filter(|key| reply::is_name(key));
            let why = format!(
                "{} is a name: at most 256 visible ASCII characters and no spaces",
                key.map_or("an argument".into(), |key| format!("`{key}`"))
            );
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                &why,
                JsonValue::Null,
            ));
        }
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

        // Refuse `dry_run: true` before acquiring locks, refreshing stores, or touching
        // any log/workspace state unless the method genuinely previews (`fos-1hy83`).
        match args.get("dry_run") {
            None | Some(JsonValue::Bool(false)) => {}
            Some(JsonValue::Bool(true)) => {
                if Self::is_served_method(method) && !Self::supports_dry_run(method) {
                    let mut reply = Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "DRY_RUN_UNSUPPORTED",
                        &format!("method `{method}` does not support dry_run preview"),
                        JsonValue::obj(vec![
                            ("method", JsonValue::str_val(method)),
                            ("dry_run_supported", JsonValue::Bool(false)),
                        ]),
                    );
                    self.sign_off(&mut reply, principal, op_id, method);
                    return DispatchOutcome::Reply(reply);
                }
            }
            Some(_) => {
                let mut reply = Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    "`dry_run` must be a boolean",
                    JsonValue::Null,
                );
                self.sign_off(&mut reply, principal, op_id, method);
                return DispatchOutcome::Reply(reply);
            }
        }

        let ready = lock_stores(&self.jail).and_then(|lock| self.refresh().map(|()| lock));
        match ready {
            Ok(lock) => {
                let before = self.witness.head_seq();
                let lost = self.lost_refusals();
                self.pending_request_digest =
                    Self::request_digest_for(method, args).map(|d| (op_id.to_string(), d));
                let mut outcome = self.dispatch_locked(
                    &lock,
                    surface,
                    request_id,
                    principal,
                    participating,
                    op_id,
                    method,
                    args,
                );
                self.pending_request_digest = None;
                if let DispatchOutcome::Reply(reply) = &mut outcome {
                    let refused = reply.get("ok") != Some(&JsonValue::Bool(true));
                    let open = self.unfinished_since(before).filter(|_| refused);
                    if open.is_some()
                        && reply::class_in(reply) != Some(reply::Class::UnknownOutcome)
                    {
                        reply::began(reply);
                    }
                    if self.lost_refusals() > lost {
                        reply::unrecorded(reply);
                    }
                    let op_id = open.unwrap_or(op_id);
                    self.sign_off(reply, principal, op_id, method);
                }
                outcome
            }
            Err(e) => {
                let refusal = WorkflowError::from_plane(e);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    refusal.code,
                    &refusal.message,
                    refusal.details,
                ))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_locked(
        &mut self,
        lock: &WorkspaceLock,
        surface: &str,
        request_id: &str,
        principal: &str,
        participating: bool,
        op_id: &str,
        method: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let posture = MediationPosture::from_participating(participating);
        if is_server_operation(op_id) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "names of this form belong to operations of the server. Choose another `op_id`",
                JsonValue::obj(vec![("op_id", JsonValue::str_val(op_id))]),
            ));
        }

        // Guard against blindly repeating or conflicting an operation that already has
        // an existing Witness intent/commit record (`FOS-INV-16`, `fos-zckc7.18`).
        let incoming_digest = Self::request_digest_for(method, args);
        if matches!(
            method,
            "session.register"
                | "depot.publish"
                | "lease.acquire"
                | "mail.send"
                | "oci.import"
                | "oci.materialize"
                | "service.start"
                | "service.stop"
                | "service.fault"
                | "service.restart"
                | "approval.challenge"
                | "approval.vote"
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
            if let (Some(saved), Some(incoming)) = (
                existing.request_digest.as_deref(),
                incoming_digest.as_deref(),
            ) && saved != incoming
            {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "IDEMPOTENCY_CONFLICT",
                    "op_id already bound to different request arguments",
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
                    let compared = existing.request_digest.is_some() && incoming_digest.is_some();
                    let receipt = existing.receipt.unwrap_or(JsonValue::Null);
                    let mut out = match &receipt {
                        JsonValue::Object(m) => m.clone(),
                        _ => BTreeMap::new(),
                    };
                    out.insert("op_id".into(), JsonValue::str_val(op_id));
                    out.insert("replayed".into(), JsonValue::Bool(true));
                    out.insert("effect_repeated".into(), JsonValue::Bool(false));
                    out.insert("arguments_compared".into(), JsonValue::Bool(compared));
                    out.insert(
                        "execution_count".into(),
                        JsonValue::Int(existing.execution_count as i64),
                    );
                    out.insert("receipt".into(), receipt);
                    let mut reply =
                        Self::ok_envelope(request_id, posture, surface, JsonValue::Object(out));
                    if !compared
                        && let JsonValue::Object(env) = &mut reply
                        && let Some(JsonValue::Array(warns)) = env.get_mut("warnings")
                    {
                        warns.push(JsonValue::str_val(
                            "earlier operation record has no request digest; arguments were not compared",
                        ));
                    }
                    return DispatchOutcome::Reply(reply);
                }
            }
        }
        if matches!(
            method,
            "config.commit" | "config.rollback" | "config.trial.eval"
        ) && self.atlas.operations.contains_key(op_id)
        {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "OP_ID_CONFLICT",
                "op_id already exists in Witness operation ledger",
                JsonValue::obj(vec![
                    ("op_id", JsonValue::str_val(op_id)),
                    ("effect_repeated", JsonValue::Bool(false)),
                ]),
            ));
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
                    Err(e) => {
                        DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e))
                    }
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
                if let Err(e) = self.prepare_depot_change() {
                    return DispatchOutcome::Reply(Self::record_error(
                        request_id, posture, surface, &e,
                    ));
                }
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
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "the reply gives the first failure, and an open publication only keeps its objects"
                        )]
                        let _ = self.depot.cancel_publish(&put.pub_id);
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
                    Err(e) => {
                        DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e))
                    }
                }
            }
            "lease.acquire" => {
                let path = args.get("path").and_then(JsonValue::as_str);
                let path = match path.ok_or("missing lease path").and_then(workspace_path) {
                    Ok(path) => path,
                    Err(why) => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "INVALID_ARGUMENT",
                            &format!("{why}. Name a path below the workspace root, such as src/a"),
                            JsonValue::Null,
                        ));
                    }
                };
                let now = self.faults.lease_clock_ms.unwrap_or_else(now_ms);
                let end = Self::parse_opt_u64(args, "ttl_ms")
                    .and_then(|ttl| lease_end(now, ttl).map_err(String::from));
                let end = match end {
                    Ok(end) => end,
                    Err(why) => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "INVALID_ARGUMENT",
                            &why,
                            JsonValue::Null,
                        ));
                    }
                };
                // Check advisory contention first.
                let other = self.atlas.leases.in_the_way(principal, &path, now);
                if let Some(existing) = other.cloned() {
                    let conflict_payload = JsonValue::obj(vec![
                        ("path", JsonValue::str_val(&path)),
                        ("leased_path", JsonValue::str_val(&existing.path)),
                        ("holder", JsonValue::str_val(&existing.holder)),
                        ("lease_id", JsonValue::str_val(&existing.lease_id)),
                        ("fence_token", JsonValue::Int(existing.fence_token as i64)),
                    ]);
                    if let Err(e) = self.record_and_apply(
                        op_id,
                        principal,
                        WitnessKind::LeaseConflict,
                        conflict_payload,
                    ) {
                        return DispatchOutcome::Reply(Self::record_error(
                            request_id, posture, surface, &e,
                        ));
                    }
                    let refusal = lease_conflict(&path, principal, &existing);
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        refusal.code,
                        &refusal.message,
                        refusal.details,
                    ));
                }
                for ended in self.atlas.leases.expirations(&path, now) {
                    let end_op = format!("op-lease-end-{}", self.witness.head_seq() + 1);
                    let kind = WitnessKind::SessionEvent;
                    if let Err(e) = self.record_and_apply(&end_op, "hosted-plane", kind, ended) {
                        return DispatchOutcome::Reply(Self::record_error(
                            request_id, posture, surface, &e,
                        ));
                    }
                }
                // Nobody else holds the path, so a lease on it is the caller's.
                let leases = &self.atlas.leases;
                let numbers = match leases.on(&path) {
                    Some(l) => Ok((l.lease_id.clone(), l.fence_token, l.end_json())),
                    None => leases
                        .next_numbers()
                        .map(|(id, token)| (id, token, JsonValue::Int(end as i64))),
                };
                let (lease_id, fence_token, expires_at_ms) = match numbers {
                    Ok(numbers) => numbers,
                    Err(e) => {
                        return DispatchOutcome::Reply(Self::record_error(
                            request_id, posture, surface, &e,
                        ));
                    }
                };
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
                    return DispatchOutcome::Reply(Self::record_error(
                        request_id, posture, surface, &e,
                    ));
                }
                if self.faults.interrupt_after_intent_op.as_deref() == Some(op_id) {
                    self.faults.interrupt_after_intent_op = None;
                    return DispatchOutcome::DropConnection;
                }
                let lease_payload = JsonValue::obj(vec![
                    ("path", JsonValue::str_val(&path)),
                    ("lease_id", JsonValue::str_val(&lease_id)),
                    ("fence_token", JsonValue::Int(fence_token as i64)),
                    ("expires_at_ms", expires_at_ms.clone()),
                ]);
                if let Err(e) = self.record_and_apply(
                    op_id,
                    principal,
                    WitnessKind::LeaseAcquire,
                    lease_payload,
                ) {
                    return DispatchOutcome::Reply(Self::record_error(
                        request_id, posture, surface, &e,
                    ));
                }
                let receipt = JsonValue::obj(vec![
                    ("lease_id", JsonValue::str_val(&lease_id)),
                    ("path", JsonValue::str_val(&path)),
                    ("holder", JsonValue::str_val(principal)),
                    ("fence_token", JsonValue::Int(fence_token as i64)),
                    ("expires_at_ms", expires_at_ms),
                    ("advisory_only", JsonValue::Bool(true)),
                ]);
                if let Err(e) = self.record_and_apply(
                    op_id,
                    principal,
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("lease.acquire")),
                        ("receipt", receipt.clone()),
                    ]),
                ) {
                    return DispatchOutcome::Reply(Self::record_error(
                        request_id, posture, surface, &e,
                    ));
                }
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
                    if msg.recipient != recipient
                        || msg.subject != subject
                        || msg.body_digest != body_digest
                    {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "IDEM_CONFLICT",
                            "idempotency_key already bound to a different recipient, subject, or body",
                            JsonValue::obj(vec![
                                ("idempotency_key", JsonValue::str_val(&idem)),
                                ("message_id", JsonValue::str_val(&msg.message_id)),
                            ]),
                        ));
                    }
                    if let Err(e) = self.record_and_apply(
                        op_id,
                        principal,
                        WitnessKind::MailAck,
                        JsonValue::obj(vec![("message_id", JsonValue::str_val(&msg.message_id))]),
                    ) {
                        return DispatchOutcome::Reply(Self::record_error(
                            request_id, posture, surface, &e,
                        ));
                    }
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
                            (
                                "delivered_count",
                                JsonValue::Int(msg.delivered_count as i64),
                            ),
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
                    return DispatchOutcome::Reply(Self::record_error(
                        request_id, posture, surface, &e,
                    ));
                }
                if self.faults.interrupt_after_intent_op.as_deref() == Some(op_id) {
                    self.faults.interrupt_after_intent_op = None;
                    return DispatchOutcome::DropConnection;
                }

                let message_id = format!("msg_{}", self.next_mail_seq);
                self.next_mail_seq = self.next_mail_seq.saturating_add(1);
                if let Err(e) = self.record_and_apply(
                    op_id,
                    principal,
                    WitnessKind::MailIntent,
                    JsonValue::obj(vec![
                        ("message_id", JsonValue::str_val(&message_id)),
                        ("recipient", JsonValue::str_val(&recipient)),
                        ("idempotency_key", JsonValue::str_val(&idem)),
                    ]),
                ) {
                    return DispatchOutcome::Reply(Self::record_error(
                        request_id, posture, surface, &e,
                    ));
                }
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
                    return DispatchOutcome::Reply(Self::record_error(
                        request_id, posture, surface, &e,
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
                if let Err(e) = self.record_and_apply(
                    op_id,
                    principal,
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("mail.send")),
                        ("receipt", receipt.clone()),
                    ]),
                ) {
                    return DispatchOutcome::Reply(Self::record_error(
                        request_id, posture, surface, &e,
                    ));
                }

                // Injected lost mail acknowledgement (`fos-p7br`) or post-commit crash (`fos-go0s`)!
                if self.faults.drop_next_mail_ack {
                    self.faults.drop_next_mail_ack = false;
                    return DispatchOutcome::DropConnection;
                }
                if self.faults.interrupt_after_commit_op.as_deref() == Some(op_id) {
                    self.faults.interrupt_after_commit_op = None;
                    return DispatchOutcome::DropConnection;
                }
                // The message is delivered and committed. So the reply is a success
                // even without this last record, and a retry with the same key adds it.
                let ack = JsonValue::obj(vec![("message_id", JsonValue::str_val(&message_id))]);
                let acked = self.record_and_apply(op_id, principal, WitnessKind::MailAck, ack);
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
                        ("acked", JsonValue::Bool(acked.is_ok())),
                    ]),
                ))
            }
            "atlas.query" => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                reply::mark_texts(self.atlas.to_query_json(), "hosted-plane"),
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
                let records = HostedWitness::verify_and_read_all(&self.jail, WITNESS_FILE);
                match records.and_then(|records| HostedAtlas::rebuild_from_records(&records)) {
                    Ok(rebuilt) => {
                        let digest = rebuilt.cut_digest();
                        let matched = digest == self.atlas.cut_digest()
                            && rebuilt.applied_seq == self.atlas.applied_seq;
                        self.atlas = rebuilt;
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "a full disk is no damage, and the next request saves the view"
                        )]
                        let _ = self.save_view();
                        DispatchOutcome::Reply(Self::ok_envelope(
                            request_id,
                            posture,
                            surface,
                            JsonValue::obj(vec![
                                ("applied_seq", JsonValue::Int(self.atlas.applied_seq as i64)),
                                ("cut_digest", JsonValue::str_val(digest)),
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
                let cleared = match Self::parse_opt_bool(args, "cleared") {
                    Ok(opt) => opt.unwrap_or(false),
                    Err(msg) => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "INVALID_ARGUMENT",
                            &msg,
                            JsonValue::Null,
                        ));
                    }
                };
                // Audit clearance can NEVER be self-asserted via wire arguments.
                if cleared {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "PERMISSION_DENIED",
                        "audit clearance cannot be self-asserted on the wire",
                        JsonValue::obj(vec![("projection", JsonValue::str_val("Withheld"))]),
                    ));
                }
                if target_principal != principal {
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
                        let protected_payload = JsonValue::obj(vec![
                            ("state", JsonValue::str_val("Withheld")),
                            ("digest", JsonValue::str_val(&r.record_hash)),
                        ]);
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
                match self.operation_named(principal, target_op) {
                    Some(op) => {
                        if op.method == "workspace.edit" {
                            let target_path = op
                                .receipt
                                .as_ref()
                                .and_then(|r| r.get("path"))
                                .and_then(JsonValue::as_str)
                                .or_else(|| {
                                    self.witness.records().iter().find_map(|r| {
                                        (r.op_id == op.op_id && r.kind == WitnessKind::OpIntent)
                                            .then(|| {
                                                r.payload.get("path").and_then(JsonValue::as_str)
                                            })
                                            .flatten()
                                    })
                                });
                            let now = self.faults.lease_clock_ms.unwrap_or_else(now_ms);
                            let lease_ok = target_path.is_some_and(|path| {
                                if let Some(proj) = self.workspace.as_ref()
                                    && proj.matches_prefix(self.witness.records())
                                {
                                    proj.active_leases.is_holder(principal, path, now)
                                } else {
                                    WorkspaceProjection::replay(self.witness.records()).is_ok_and(
                                        |proj| proj.active_leases.is_holder(principal, path, now),
                                    )
                                }
                            });
                            if !lease_ok {
                                return DispatchOutcome::Reply(Self::err_envelope(
                                    request_id,
                                    posture,
                                    surface,
                                    "LEASE_REQUIRED",
                                    "a current lease is required to disclose this edit",
                                    JsonValue::Null,
                                ));
                            }
                        }
                        let receipt = if op.method == "workspace.swarm.run"
                            && op.state == OpLifecycle::Committed
                        {
                            let saved = op
                                .receipt
                                .as_ref()
                                .and_then(|r| r.get("swarm_run_id"))
                                .and_then(JsonValue::as_str)
                                .and_then(|id| {
                                    swarm_receipt(self.witness.records(), principal, id, None)
                                        .ok()
                                        .flatten()
                                })
                                .filter(|r| {
                                    r.get("op_id").and_then(JsonValue::as_str)
                                        == Some(op.op_id.as_str())
                                });
                            let Some(receipt) = saved else {
                                return DispatchOutcome::Reply(Self::err_envelope(
                                    request_id,
                                    posture,
                                    surface,
                                    "OUTCOME_UNKNOWN",
                                    "could not confirm swarm receipt against Witness",
                                    JsonValue::Null,
                                ));
                            };
                            receipt
                        } else {
                            op.receipt.clone().unwrap_or(JsonValue::Null)
                        };
                        let data = JsonValue::obj(vec![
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
                            ("receipt", receipt),
                        ]);
                        DispatchOutcome::Reply(Self::ok_envelope(
                            request_id, posture, surface, data,
                        ))
                    }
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
            "oci.import" => {
                self.handle_oci_import(request_id, posture, surface, op_id, principal, args)
            }
            "oci.list" => self.handle_oci_list(request_id, posture, surface, args),
            "oci.materialize" => {
                self.handle_oci_materialize(request_id, posture, surface, op_id, principal, args)
            }
            "service.list" => self.handle_service_list(request_id, posture, surface),
            "service.status" => self.handle_service_status(request_id, posture, surface, args),
            "service.token" => self.handle_service_token(request_id, posture, surface, args),
            "service.start" => {
                self.handle_service_start(request_id, posture, surface, op_id, principal, args)
            }
            "service.stop" | "service.fault" => self.handle_service_retire(
                request_id,
                posture,
                surface,
                op_id,
                principal,
                method == "service.fault",
                args,
            ),
            "service.restart" => {
                self.handle_service_restart(request_id, posture, surface, op_id, principal, args)
            }
            "service.ping" => self.handle_service_ping(request_id, posture, surface, args),
            "service.check-auth" => {
                self.handle_service_check_auth(request_id, posture, surface, args)
            }
            "approval.challenge" => {
                self.handle_approval_challenge(request_id, posture, surface, op_id, principal, args)
            }
            "approval.vote" => {
                self.handle_approval_vote(request_id, posture, surface, op_id, principal, args)
            }
            "approval.status" => self.handle_approval_status(request_id, posture, surface, args),
            "secret.unlock" => {
                self.handle_secret_unlock(request_id, posture, surface, principal, args)
            }
            "secret.add" => self.handle_secret_add(request_id, posture, surface, principal, args),
            "secret.list" => self.handle_secret_list(request_id, posture, surface, principal, args),
            "secret.issue-ref" => {
                self.handle_secret_issue_ref(request_id, posture, surface, principal, args)
            }
            "secret.sign" => self.handle_secret_sign(request_id, posture, surface, principal, args),
            "secret.rotate" => {
                self.handle_secret_rotate(request_id, posture, surface, principal, args)
            }
            "secret.revoke" => {
                self.handle_secret_revoke(request_id, posture, surface, principal, args)
            }
            "secret.export-raw" => {
                self.handle_secret_export_raw(request_id, posture, surface, principal, args)
            }
            "plane.doctor" => self.handle_plane_doctor(request_id, posture, surface),
            "plane.confinement" => {
                self.handle_plane_confinement(request_id, posture, surface, args)
            }
            "config.get" => self.handle_config_get(request_id, posture, surface, args),
            "config.commit" => {
                self.handle_config_commit(request_id, posture, surface, op_id, principal, args)
            }
            "config.rollback" => {
                self.handle_config_rollback(request_id, posture, surface, op_id, principal, args)
            }
            "config.trial.start" => {
                self.handle_config_trial_start(request_id, posture, surface, principal, args)
            }
            "config.trial.eval" => {
                self.handle_config_trial_eval(request_id, posture, surface, op_id, principal, args)
            }
            "config.views" => {
                self.handle_config_views(request_id, posture, surface, op_id, principal, args)
            }
            "config.import-view" => {
                self.handle_config_import_view(request_id, posture, surface, args)
            }
            "audit.record" => {
                self.handle_audit_record(request_id, posture, surface, op_id, principal, args)
            }
            "audit.checkpoint" => self.handle_audit_checkpoint(request_id, posture, surface),
            "audit.cert.use" => self.handle_audit_cert_use(request_id, posture, surface, args),
            "audit.cert.non-use" => {
                self.handle_audit_cert_non_use(request_id, posture, surface, args)
            }
            "crash.list" => self.handle_crash_list(request_id, posture, surface),
            "crash.view" => self.handle_crash_view(request_id, posture, surface, principal, args),
            "crash.seal-core" => self.handle_crash_seal_core(request_id, posture, surface, args),
            "crash.harvest" => self.handle_crash_harvest(request_id, posture, surface, args),
            "crash.unlock-vault" => {
                self.handle_crash_unlock_vault(request_id, posture, surface, args)
            }
            "crash.open-harvest" => {
                self.handle_crash_open_harvest(request_id, posture, surface, args)
            }
            "graph.add-node" => self.handle_graph_add_node(request_id, posture, surface, args),
            "graph.add-edge" => self.handle_graph_add_edge(request_id, posture, surface, args),
            "graph.query" => self.handle_graph_query(request_id, posture, surface, args),
            "identity.enroll" => self.handle_identity_enroll(request_id, posture, surface, args),
            "identity.password-login" => {
                self.handle_identity_password_login(request_id, posture, surface, args)
            }
            "identity.grant-approval" => {
                self.handle_identity_grant_approval(request_id, posture, surface, args)
            }
            "identity.delegate" => {
                self.handle_identity_delegate(request_id, posture, surface, args)
            }
            "identity.revoke" => {
                self.handle_identity_revoke(request_id, posture, surface, principal, args)
            }
            "identity.auth" => self.handle_identity_auth(request_id, posture, surface, args),
            "identity.bind-agent" => {
                self.handle_identity_bind_agent(request_id, posture, surface, args)
            }
            "anchor.as-of" => self.handle_anchor_as_of(request_id, posture, surface, args),
            "anchor.capture" => {
                self.handle_anchor_capture(request_id, posture, surface, op_id, principal, args)
            }
            "anchor.verify" => self.handle_anchor_verify(request_id, posture, surface, args),
            "anchor.export-verify" => {
                self.handle_anchor_export_verify(request_id, posture, surface, args)
            }
            "exposure.status" => self.handle_exposure_status(request_id, posture, surface),
            "exposure.reserve" => {
                self.handle_exposure_reserve(request_id, posture, surface, op_id, principal, args)
            }
            "exposure.cancel" => {
                self.handle_exposure_cancel(request_id, posture, surface, op_id, principal, args)
            }
            "exposure.reconcile" => {
                self.handle_exposure_reconcile(request_id, posture, surface, op_id, principal, args)
            }
            "capsule.assemble" => self.handle_capsule_assemble(request_id, posture, surface, args),
            "workspace.situation"
            | "workspace.atlas"
            | "workspace.budget.carve"
            | "workspace.lease.acquire"
            | "workspace.lease.renew"
            | "workspace.lease.release"
            | "workspace.lease.list"
            | "workspace.edit"
            | "workspace.edit.status"
            | "workspace.epoch.advance"
            | "workspace.idem.compact"
            | "workspace.undo"
            | "workspace.swarm.run"
            | "workspace.swarm.status"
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
                let ready = self.prepare_depot_change();
                let refused = ready.and_then(|()| self.record_cuts()).err();
                let (log, depot, view, ws_proj) = (
                    &mut self.witness,
                    &mut self.depot,
                    &mut self.atlas,
                    &mut self.workspace,
                );
                let live = LiveStores::lend(log, depot, view, ws_proj, refused.clone());
                let profile = WorkspaceProfile {
                    root: &prof_root,
                    vault: Some(&self.vault),
                    held: Some(lock),
                    live: Some(&live),
                    now_ms: self.faults.lease_clock_ms,
                };
                let res: Result<JsonValue, WorkflowError> = match method {
                    "workspace.situation" => workspace_situation(profile, &ws_root),
                    "workspace.atlas" => {
                        let kind = args.get("kind").and_then(JsonValue::as_str);
                        let agent = args.get("agent").and_then(JsonValue::as_str);
                        let path = args.get("path").and_then(JsonValue::as_str);
                        match Self::parse_opt_bool(args, "reset_view") {
                            Ok(opt) => query_workspace_records(
                                profile,
                                Some(principal),
                                kind,
                                agent,
                                path,
                                opt.unwrap_or(false),
                            ),
                            Err(msg) => {
                                Err(WorkflowError::new("INVALID_ARGUMENT", msg, JsonValue::Null))
                            }
                        }
                    }
                    "workspace.budget.carve" => {
                        let agent = args
                            .get("agent")
                            .and_then(JsonValue::as_str)
                            .unwrap_or(principal);
                        let opt_u64 = |key: &str, default: u64| -> Result<u64, WorkflowError> {
                            match args.get(key) {
                                None | Some(JsonValue::Null) => Ok(default),
                                Some(v) => v.as_u64().ok_or_else(|| {
                                    WorkflowError::new(
                                        "INVALID_ARGUMENT",
                                        format!("`{key}` must be a nonnegative integer"),
                                        JsonValue::Null,
                                    )
                                }),
                            }
                        };
                        match (
                            opt_u64("amount", 0),
                            opt_u64("cleanup_reserve", 2),
                            opt_u64("final_turn_reserve", 1),
                        ) {
                            (Ok(amount), Ok(cleanup), Ok(final_turn)) => workspace_budget_carve(
                                profile, &ws_root, agent, amount, cleanup, final_turn,
                            ),
                            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => Err(e),
                        }
                    }
                    "workspace.lease.acquire" | "workspace.lease.renew" => {
                        let path = args.get("path").and_then(JsonValue::as_str).unwrap_or("");
                        let reason = args.get("reason").and_then(JsonValue::as_str).unwrap_or("");
                        match Self::parse_opt_u64(args, "ttl_ms") {
                            Err(why) => {
                                Err(WorkflowError::new("INVALID_ARGUMENT", why, JsonValue::Null))
                            }
                            Ok(ttl) if method == "workspace.lease.renew" => {
                                workspace_lease_renew(profile, &ws_root, principal, path, ttl)
                            }
                            Ok(ttl) => workspace_lease_acquire(
                                profile, &ws_root, principal, path, reason, ttl,
                            ),
                        }
                    }
                    "workspace.lease.release" => {
                        let path = args.get("path").and_then(JsonValue::as_str).unwrap_or("");
                        workspace_lease_release(profile, &ws_root, principal, path)
                    }
                    "workspace.lease.list" => workspace_lease_list(profile),
                    "workspace.edit" | "workspace.edit.status" => {
                        let invalid = || {
                            DispatchOutcome::Reply(Self::err_envelope(
                                request_id,
                                posture,
                                surface,
                                "INVALID_ARGUMENT",
                                "edit requires a path and text, optional nonnegative cost, nonempty key, session, epoch, and dry_run. Status accepts only the saved key plus optional session and epoch",
                                JsonValue::Null,
                            ))
                        };
                        let Some(fields) = args.as_object() else {
                            return invalid();
                        };
                        let key = match fields.get("idempotency_key") {
                            None => None,
                            Some(JsonValue::Str(k)) if !k.is_empty() => Some(k.as_str()),
                            _ => return invalid(),
                        };
                        let session = match fields.get("session") {
                            None | Some(JsonValue::Null) => None,
                            Some(JsonValue::Str(s)) if !s.is_empty() => Some(s.as_str()),
                            _ => return invalid(),
                        };
                        let epoch = match fields.get("epoch") {
                            None => 0,
                            Some(JsonValue::Int(n)) if *n >= 0 => *n as u64,
                            _ => return invalid(),
                        };
                        if method == "workspace.edit.status" {
                            if fields.keys().any(|k| {
                                !matches!(k.as_str(), "idempotency_key" | "session" | "epoch")
                            }) {
                                return invalid();
                            }
                            let Some(key) = key else {
                                return invalid();
                            };
                            workspace_edit_status_scoped(
                                profile, &ws_root, principal, key, session, epoch,
                            )
                        } else {
                            if fields.keys().any(|k| {
                                !matches!(
                                    k.as_str(),
                                    "path"
                                        | "content"
                                        | "cost"
                                        | "idempotency_key"
                                        | "session"
                                        | "epoch"
                                        | "dry_run"
                                        | "claim_posture"
                                )
                            }) {
                                return invalid();
                            }
                            let (Some(JsonValue::Str(path)), Some(JsonValue::Str(content))) =
                                (fields.get("path"), fields.get("content"))
                            else {
                                return invalid();
                            };
                            let cost = match fields.get("cost") {
                                None => 1,
                                Some(JsonValue::Int(n)) if *n >= 0 => *n as u64,
                                _ => return invalid(),
                            };
                            let dry_run = match fields.get("dry_run") {
                                None => false,
                                Some(JsonValue::Bool(b)) => *b,
                                _ => return invalid(),
                            };
                            workspace_edit_scoped(
                                profile,
                                &ws_root,
                                principal,
                                path,
                                content.as_bytes(),
                                cost,
                                key,
                                EditKeyScope {
                                    session,
                                    epoch,
                                    dry_run,
                                },
                            )
                        }
                    }
                    "workspace.epoch.advance" => {
                        let Some(new_epoch) = args.get("epoch").and_then(JsonValue::as_u64) else {
                            return DispatchOutcome::Reply(Self::err_envelope(
                                request_id,
                                posture,
                                surface,
                                "INVALID_ARGUMENT",
                                "workspace.epoch.advance requires nonnegative integer `epoch`",
                                JsonValue::Null,
                            ));
                        };
                        workspace_epoch_advance(profile, &ws_root, principal, new_epoch)
                    }
                    "workspace.idem.compact" => {
                        let Some(through_seq) =
                            args.get("compact_through_seq").and_then(JsonValue::as_u64)
                        else {
                            return DispatchOutcome::Reply(Self::err_envelope(
                                request_id,
                                posture,
                                surface,
                                "INVALID_ARGUMENT",
                                "workspace.idem.compact requires nonnegative integer `compact_through_seq`",
                                JsonValue::Null,
                            ));
                        };
                        workspace_idem_compact(profile, &ws_root, principal, through_seq)
                    }
                    "workspace.undo" => {
                        let filter_agent = args.get("agent").and_then(JsonValue::as_str);
                        let to_seq = match args.get("to_seq") {
                            None | Some(JsonValue::Null) => Ok(None),
                            Some(v) => v.as_u64().map(Some).ok_or_else(|| {
                                WorkflowError::new(
                                    "INVALID_ARGUMENT",
                                    "`to_seq` must be a nonnegative integer",
                                    JsonValue::Null,
                                )
                            }),
                        };
                        let force = Self::parse_opt_bool(args, "force").map_err(|msg| {
                            WorkflowError::new("INVALID_ARGUMENT", msg, JsonValue::Null)
                        });
                        match (to_seq, force) {
                            (Ok(seq), Ok(force)) => workspace_undo(
                                profile,
                                &ws_root,
                                principal,
                                filter_agent,
                                seq,
                                force.unwrap_or(false),
                            ),
                            (Err(e), _) | (_, Err(e)) => Err(e),
                        }
                    }
                    "workspace.swarm.run" | "workspace.swarm.status" => live_swarm(
                        profile,
                        &ws_root,
                        principal,
                        args,
                        method == "workspace.swarm.status",
                    ),
                    "workspace.fork" => {
                        let branch = args.get("branch").and_then(JsonValue::as_str).unwrap_or("");
                        workspace_fork(profile, &ws_root, branch, principal)
                    }
                    "workspace.fork.edit" => {
                        let branch = args.get("branch").and_then(JsonValue::as_str).unwrap_or("");
                        let path = args.get("path").and_then(JsonValue::as_str).unwrap_or("");
                        let content = args
                            .get("content")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("");
                        let cost = match args.get("cost") {
                            None | Some(JsonValue::Null) => Ok(1),
                            Some(v) => v.as_u64().ok_or_else(|| {
                                WorkflowError::new(
                                    "INVALID_ARGUMENT",
                                    "`cost` must be a nonnegative integer",
                                    JsonValue::Null,
                                )
                            }),
                        };
                        match cost {
                            Ok(cost) => workspace_fork_edit(
                                profile,
                                &ws_root,
                                branch,
                                principal,
                                path,
                                content.as_bytes(),
                                cost,
                            ),
                            Err(e) => Err(e),
                        }
                    }
                    "workspace.compare" => {
                        match Self::parse_opt_string_vec(args, "branches", true) {
                            Ok(branches) => {
                                workspace_compare(profile, &ws_root, branches.as_deref())
                            }
                            Err(msg) => {
                                Err(WorkflowError::new("INVALID_ARGUMENT", msg, JsonValue::Null))
                            }
                        }
                    }
                    "workspace.promote" => {
                        let branch = args.get("branch").and_then(JsonValue::as_str).unwrap_or("");
                        let force = match Self::parse_opt_bool(args, "force") {
                            Ok(opt) => opt.unwrap_or(false),
                            Err(msg) => {
                                return DispatchOutcome::Reply(Self::err_envelope(
                                    request_id,
                                    posture,
                                    surface,
                                    "INVALID_ARGUMENT",
                                    &msg,
                                    JsonValue::Null,
                                ));
                            }
                        };
                        let spent = match self.spend_approval(
                            request_id, posture, surface, op_id, principal, args, method,
                        ) {
                            Ok(spent) => spent,
                            Err(refusal) => return refusal,
                        };
                        let (log, depot, view, ws_proj) = (
                            &mut self.witness,
                            &mut self.depot,
                            &mut self.atlas,
                            &mut self.workspace,
                        );
                        let live = LiveStores::lend(log, depot, view, ws_proj, refused);
                        let profile = WorkspaceProfile {
                            root: &prof_root,
                            vault: Some(&self.vault),
                            held: Some(lock),
                            live: Some(&live),
                            now_ms: self.faults.lease_clock_ms,
                        };
                        let approved = spent.as_ref().map(|spent| &spent.effect);
                        let promo = workspace_promote(
                            profile, &ws_root, branch, principal, force, approved,
                        );
                        promo.map_err(|mut e| {
                            e.message += &self.return_approval(op_id, principal, spent);
                            e
                        })
                    }
                    "workspace.discard" => {
                        let branch = args.get("branch").and_then(JsonValue::as_str).unwrap_or("");
                        workspace_discard(profile, &ws_root, branch, principal)
                    }
                    _ => unreachable!(),
                };
                // The call wrote to the log, but not to everything derived from it.
                if let Err(e) = self.refresh() {
                    let (code, why) = match method {
                        "workspace.situation"
                        | "workspace.atlas"
                        | "workspace.lease.list"
                        | "workspace.compare"
                        | "workspace.edit.status"
                        | "workspace.swarm.status" => ("WITNESS_RELOAD_ERROR", e.to_string()),
                        "workspace.swarm.run" => (
                            "OUTCOME_UNKNOWN",
                            "could not refresh swarm state. Query workspace.swarm.status with the saved run ID".into(),
                        ),
                        "workspace.edit" => (
                            "OUTCOME_UNKNOWN",
                            "could not refresh the edit result. Query workspace.edit.status with the saved key".into(),
                        ),
                        _ => (
                            "OUTCOME_UNKNOWN",
                            format!("the log could not be read again after this change: {e}"),
                        ),
                    };
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        code,
                        &why,
                        JsonValue::Null,
                    ));
                }
                match res {
                    Ok(env) => {
                        let data = env.get("data").cloned().unwrap_or(JsonValue::Null);
                        DispatchOutcome::Reply(Self::ok_envelope(
                            request_id, posture, surface, data,
                        ))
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

    fn handle_oci_import(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(image) = args
            .get("image")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `image` name for oci.import",
                JsonValue::Null,
            ));
        };
        let domain = args
            .get("domain")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_OCI_DOMAIN);
        let Some(layer_specs) = args
            .get("layers")
            .and_then(JsonValue::as_array)
            .filter(|a| !a.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `layers` array for oci.import",
                JsonValue::Null,
            ));
        };

        if layer_specs.len() > MAX_OCI_LAYERS {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_LAYER",
                "OCI image exceeds maximum 64 layers",
                JsonValue::Null,
            ));
        }

        let Some(ref ws_root) = self.workspace_root else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "WORKSPACE_NOT_BOUND",
                "OCI layer paths require a bound workspace_root",
                JsonValue::Null,
            ));
        };
        let ws_jail = match WorkspaceJail::open(ws_root) {
            Ok(j) => j,
            Err(err) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    err.code,
                    &err.message,
                    err.details,
                ));
            }
        };
        let ws_canon = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.clone());
        let profile_canon =
            fs::canonicalize(self.jail.root()).unwrap_or_else(|_| self.jail.root().to_path_buf());
        let mut owned_layers: Vec<([u8; 32], Vec<u8>)> = Vec::with_capacity(layer_specs.len());
        let mut remaining_archive_bytes = MAX_ARCHIVE_BYTES;
        for spec in layer_specs {
            let Some(raw_path) = spec
                .get("path")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
            else {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    "each OCI layer requires a non-empty `path`",
                    JsonValue::Null,
                ));
            };
            let Some(raw_sha) = spec.get("sha256").and_then(JsonValue::as_str) else {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    "each OCI layer requires a pinned 64-hex `sha256` digest",
                    JsonValue::Null,
                ));
            };
            let sha = match parse_sha256_hex(raw_sha) {
                Ok(h) => h,
                Err(msg) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        &msg,
                        JsonValue::Null,
                    ));
                }
            };
            let phys_path = if Path::new(raw_path).is_absolute() {
                // Never canonicalize/stat arbitrary host or ProfileJail paths (closes both
                // host-file read and ProfileJail existence oracle). Only absolute paths
                // lexically under the bound workspace_root are permitted and re-jailed.
                let raw = Path::new(raw_path);
                if raw.starts_with(self.jail.root()) || raw.starts_with(&profile_canon) {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "PERMISSION_DENIED",
                        "OCI layer path cannot read inside hosted profile jail",
                        JsonValue::Null,
                    ));
                }
                let stripped = raw
                    .strip_prefix(&ws_canon)
                    .or_else(|_| raw.strip_prefix(ws_root))
                    .ok()
                    .and_then(|p| p.to_str());
                let Some(rel_in_ws) = stripped.filter(|s| !s.is_empty()) else {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "PERMISSION_DENIED",
                        "OCI layer path must lie inside bound workspace_root",
                        JsonValue::Null,
                    ));
                };
                match ws_jail.resolve_rel(rel_in_ws) {
                    Ok((_, p)) => p,
                    Err(err) => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            err.code,
                            &err.message,
                            err.details,
                        ));
                    }
                }
            } else {
                match ws_jail.resolve_rel(raw_path) {
                    Ok((_, p)) => p,
                    Err(err) => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            err.code,
                            &err.message,
                            err.details,
                        ));
                    }
                }
            };
            // Refuse symlinks, FIFOs, sockets, and directories BEFORE calling `File::open`
            // so opening a FIFO can never deadlock `HostedState` while holding `state.lock()`.
            let pre_meta = match fs::symlink_metadata(&phys_path) {
                Ok(m) => m,
                Err(e) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "IO_ERROR",
                        &format!("stat layer `{}`: {e}", phys_path.display()),
                        JsonValue::Null,
                    ));
                }
            };
            if pre_meta.file_type().is_symlink() {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "PERMISSION_DENIED",
                    "OCI layer path cannot be a symlink",
                    JsonValue::Null,
                ));
            }
            if !pre_meta.is_file() {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_LAYER",
                    "OCI layer path must be a regular file",
                    JsonValue::Null,
                ));
            }
            if pre_meta.len() > remaining_archive_bytes as u64 {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_LAYER",
                    "OCI layer exceeds MAX_ARCHIVE_BYTES",
                    JsonValue::Null,
                ));
            }
            let file = match fs::File::open(&phys_path) {
                Ok(f) => f,
                Err(e) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "IO_ERROR",
                        &format!("open layer `{}`: {e}", phys_path.display()),
                        JsonValue::Null,
                    ));
                }
            };
            let post_meta = match file.metadata() {
                Ok(m) => m,
                Err(e) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "IO_ERROR",
                        &format!("fstat layer `{}`: {e}", phys_path.display()),
                        JsonValue::Null,
                    ));
                }
            };
            if !post_meta.is_file() {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_LAYER",
                    "OCI layer path must be a regular file",
                    JsonValue::Null,
                ));
            }
            let mut bytes = Vec::new();
            if let Err(e) = file
                .take((remaining_archive_bytes + 1) as u64)
                .read_to_end(&mut bytes)
            {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "IO_ERROR",
                    &format!("read layer `{}`: {e}", phys_path.display()),
                    JsonValue::Null,
                ));
            }
            if bytes.len() > remaining_archive_bytes {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_LAYER",
                    "OCI layer exceeds MAX_ARCHIVE_BYTES",
                    JsonValue::Null,
                ));
            }
            remaining_archive_bytes -= bytes.len();
            owned_layers.push((sha, bytes));
        }

        let layer_refs: Vec<OciLayer<'_>> = owned_layers
            .iter()
            .map(|(sha, data)| OciLayer {
                sha256: *sha,
                archive: data.as_slice(),
            })
            .collect();

        if let Err(e) = self.prepare_depot_change() {
            return DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e));
        }
        let offer = match self
            .depot
            .import_oci_layers(domain, &layer_refs, op_id, principal)
        {
            Ok(o) => o,
            Err(DepotError::InvalidLayer(reason)) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_LAYER",
                    &format!("OCI layer validation refused: {reason}"),
                    JsonValue::Null,
                ));
            }
            Err(e) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "DEPOT_IMPORT_ERROR",
                    &e.to_string(),
                    JsonValue::Null,
                ));
            }
        };

        let root = match self.depot.publish_root(
            image,
            &offer.pub_id,
            &offer.digest,
            offer.generation,
            false,
        ) {
            Ok(r) => r,
            Err(e) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the reply gives the first failure, and an open publication only keeps its objects"
                )]
                let _ = self.depot.cancel_publish(&offer.pub_id);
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

        let verified = match self.depot.open_oci(domain, image) {
            Ok(img) => img,
            Err(e) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "OCI_VERIFY_ERROR",
                    &e.to_string(),
                    JsonValue::Null,
                ));
            }
        };

        let mut file_count = 0usize;
        let mut dir_count = 0usize;
        let mut elf_entries: Vec<JsonValue> = Vec::new();
        for (path, entry) in &verified.entries {
            match &entry.content {
                OciContent::Directory => dir_count += 1,
                OciContent::File(data) => {
                    file_count += 1;
                    if data.len() >= 64 && &data[0..4] == b"\x7fELF" {
                        elf_entries.push(JsonValue::str_val(format!("/{path}")));
                    }
                }
                OciContent::Symlink(_) => {}
            }
        }

        let payload = JsonValue::obj(vec![
            ("domain", JsonValue::str_val(&root.domain)),
            ("root_name", JsonValue::str_val(&root.root_name)),
            ("kind", JsonValue::str_val("oci_image")),
            ("digest", JsonValue::str_val(&root.digest)),
            ("generation", JsonValue::Int(root.generation as i64)),
            ("layer_count", JsonValue::Int(layer_refs.len() as i64)),
            ("entry_count", JsonValue::Int(verified.entries.len() as i64)),
        ]);
        match self.record_and_apply(op_id, principal, WitnessKind::DepotPublish, payload) {
            Ok(seq) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("image", JsonValue::str_val(&root.root_name)),
                    ("domain", JsonValue::str_val(&root.domain)),
                    ("digest", JsonValue::str_val(&root.digest)),
                    ("generation", JsonValue::Int(root.generation as i64)),
                    ("layer_count", JsonValue::Int(layer_refs.len() as i64)),
                    ("entry_count", JsonValue::Int(verified.entries.len() as i64)),
                    ("file_count", JsonValue::Int(file_count as i64)),
                    ("dir_count", JsonValue::Int(dir_count as i64)),
                    ("elf_entries", JsonValue::Array(elf_entries)),
                    ("witness_seq", JsonValue::Int(seq as i64)),
                ]),
            )),
            Err(e) => DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e)),
        }
    }

    fn handle_oci_list(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let domain = args
            .get("domain")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_OCI_DOMAIN);
        let mut images = Vec::new();
        for root in self.depot.list_roots(domain) {
            if let Some(meta) = self.depot.object_meta(domain, &root.digest)
                && meta.kind == ObjectKind::OciImage
            {
                images.push(JsonValue::obj(vec![
                    ("image", JsonValue::str_val(&root.root_name)),
                    ("domain", JsonValue::str_val(&root.domain)),
                    ("digest", JsonValue::str_val(&root.digest)),
                    ("generation", JsonValue::Int(root.generation as i64)),
                    ("layer_count", JsonValue::Int(meta.children.len() as i64)),
                    ("owner", JsonValue::str_val(&root.owner)),
                ]));
            }
        }
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("domain", JsonValue::str_val(domain)),
                ("count", JsonValue::Int(images.len() as i64)),
                ("images", JsonValue::Array(images)),
            ]),
        ))
    }

    fn handle_oci_materialize(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(ws_root) = self.workspace_root.clone() else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "WORKSPACE_NOT_BOUND",
                "oci.materialize requires a bound workspace_root",
                JsonValue::Null,
            ));
        };
        let Some(image_name) = args
            .get("image")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `image` name for oci.materialize",
                JsonValue::Null,
            ));
        };
        let Some(zone_name) = args.get("zone").and_then(JsonValue::as_str).filter(|z| {
            !z.is_empty()
                && z.len() <= 32
                && z.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        }) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "invalid or missing `zone` name for oci.materialize",
                JsonValue::Null,
            ));
        };
        let domain = args
            .get("domain")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_OCI_DOMAIN);
        let overwrite = match Self::parse_opt_bool(args, "overwrite") {
            Ok(opt) => opt.unwrap_or(false),
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };

        let image = match self.depot.open_oci(domain, image_name) {
            Ok(img) => img,
            Err(DepotError::NotFound(_)) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "OCI_IMAGE_NOT_FOUND",
                    &format!(
                        "OCI image `{image_name}` is not published in depot domain `{domain}`"
                    ),
                    JsonValue::Null,
                ));
            }
            Err(e) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "OCI_INTEGRITY_ERROR",
                    &e.to_string(),
                    JsonValue::Null,
                ));
            }
        };

        let zone_rel = format!("zones/{zone_name}");
        let zone_dir = match WorkspaceJail::open(&ws_root).and_then(|j| j.resolve_rel(&zone_rel)) {
            Ok((_, p)) => p,
            Err(err) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    err.code,
                    &err.message,
                    err.details,
                ));
            }
        };
        // Pre-validate every entry, case-insensitive collision, and symlink ancestor
        // BEFORE touching disk or recording `OpIntent` so invalid layers (including
        // case-insensitive APFS symlink traversal like `C -> B` + `c/pwn`) never
        // leave half-materialized state or clobber a prior zone on failure.
        let mut symlink_paths_folded: BTreeSet<String> = BTreeSet::new();
        let mut seen_paths_folded: BTreeSet<String> = BTreeSet::new();
        for (rel, entry) in &image.entries {
            if rel.is_empty()
                || rel.starts_with('/')
                || rel.contains('\\')
                || rel.contains('\0')
                || rel.split('/').any(|seg| matches!(seg, "" | "." | ".."))
            {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_LAYER",
                    &format!("unsafe materialized path `{rel}`"),
                    JsonValue::Null,
                ));
            }
            let folded = rel.to_lowercase();
            if !seen_paths_folded.insert(folded.clone()) {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_LAYER",
                    &format!("case-insensitive path collision for `{rel}`"),
                    JsonValue::Null,
                ));
            }
            if let OciContent::Symlink(link_target) = &entry.content {
                if link_target.starts_with('/')
                    || link_target.contains('\\')
                    || link_target.contains('\0')
                    || link_target
                        .split('/')
                        .any(|seg| matches!(seg, "" | "." | ".."))
                {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_LAYER",
                        &format!("unsafe symlink target `{link_target}` for `{rel}`"),
                        JsonValue::Null,
                    ));
                }
                symlink_paths_folded.insert(folded);
            }
        }
        for rel in image.entries.keys() {
            let folded = rel.to_lowercase();
            let mut cursor = folded.as_str();
            while let Some((parent, _)) = cursor.rsplit_once('/') {
                if symlink_paths_folded.contains(parent) {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_LAYER",
                        &format!("materialized path `{rel}` traverses symlink `{parent}`"),
                        JsonValue::Null,
                    ));
                }
                cursor = parent;
            }
        }

        match fs::symlink_metadata(&zone_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "IO_ERROR",
                    &format!("stat existing zone dir: {e}"),
                    JsonValue::Null,
                ));
            }
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "WORKSPACE_ESCAPE_REFUSED",
                    &format!("zone target `{zone_rel}` is not a real directory"),
                    JsonValue::Null,
                ));
            }
            Ok(_) => {
                let non_empty = fs::read_dir(&zone_dir)
                    .map(|mut rd| rd.next().is_some())
                    .unwrap_or(true);
                if non_empty && !overwrite {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "ZONE_DIR_EXISTS",
                        &format!("zone directory `{zone_rel}` already exists and is non-empty"),
                        JsonValue::Null,
                    ));
                }
            }
        }

        if let Err(e) = self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("oci.materialize")),
                ("image", JsonValue::str_val(image_name)),
                ("zone", JsonValue::str_val(zone_name)),
                ("zone_rel", JsonValue::str_val(&zone_rel)),
            ]),
        ) {
            return DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e));
        }

        // Stage into a fresh sibling directory first and atomically swap into `zone_dir`
        // so failures never leave half-materialized state or clobber a prior zone.
        let Some(zones_parent) = zone_dir.parent() else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "IO_ERROR",
                "zone_dir missing parent directory",
                JsonValue::Null,
            ));
        };
        if let Err(e) = durable::create_dirs(zones_parent) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                e.code(),
                &format!("create zones parent dir: {e}"),
                JsonValue::Null,
            ));
        }
        let stage_seq = NEXT_BUS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = zones_parent.join(format!(
            ".stage-{zone_name}-{}-{stage_seq}",
            std::process::id()
        ));
        if let Err(e) = DirBuilder::new().mode(0o755).create(&stage_dir) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "IO_ERROR",
                &format!("create zone staging dir: {e}"),
                JsonValue::Null,
            ));
        }

        let mut dir_count = 0usize;
        let mut file_count = 0usize;
        let mut elf_paths: Vec<JsonValue> = Vec::new();
        let mut digest_transcript = String::new();
        for (rel, entry) in &image.entries {
            let target = stage_dir.join(rel);
            match &entry.content {
                OciContent::Directory => {
                    if let Err(e) = durable::create_dirs(&target) {
                        durable::discard(&stage_dir);
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "IO_ERROR",
                            &format!("mkdir `{rel}`: {e}"),
                            JsonValue::Null,
                        ));
                    }
                    dir_count += 1;
                    digest_transcript.push_str(&format!("D\t{rel}\t{:o}\n", entry.mode));
                }
                OciContent::File(bytes) => {
                    if let Some(parent) = target.parent()
                        && let Err(e) = durable::create_dirs(parent)
                    {
                        durable::discard(&stage_dir);
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "IO_ERROR",
                            &format!("mkdir parent for `{rel}`: {e}"),
                            JsonValue::Null,
                        ));
                    }
                    let mode = if (entry.mode & 0o111) != 0 {
                        0o755
                    } else {
                        0o644
                    };
                    let write_res = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(mode)
                        .open(&target)
                        .and_then(|mut f| f.write_all(bytes));
                    if let Err(e) = write_res {
                        durable::discard(&stage_dir);
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "IO_ERROR",
                            &format!("write `{rel}`: {e}"),
                            JsonValue::Null,
                        ));
                    }
                    if let Err(e) = fs::set_permissions(&target, fs::Permissions::from_mode(mode)) {
                        durable::discard(&stage_dir);
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "IO_ERROR",
                            &format!("chmod `{rel}`: {e}"),
                            JsonValue::Null,
                        ));
                    }
                    file_count += 1;
                    if bytes.len() >= 64 && &bytes[0..4] == b"\x7fELF" {
                        elf_paths.push(JsonValue::str_val(format!("/{rel}")));
                    }
                    digest_transcript.push_str(&format!(
                        "F\t{rel}\t{:o}\t{}\n",
                        mode,
                        blake3_hex(bytes)
                    ));
                }
                OciContent::Symlink(link_target) => {
                    if let Some(parent) = target.parent()
                        && let Err(e) = durable::create_dirs(parent)
                    {
                        durable::discard(&stage_dir);
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "IO_ERROR",
                            &format!("mkdir symlink parent for `{rel}`: {e}"),
                            JsonValue::Null,
                        ));
                    }
                    if let Err(e) = std::os::unix::fs::symlink(link_target, &target) {
                        durable::discard(&stage_dir);
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "IO_ERROR",
                            &format!("symlink `{rel}` -> `{link_target}`: {e}"),
                            JsonValue::Null,
                        ));
                    }
                    digest_transcript.push_str(&format!("L\t{rel}\t{link_target}\n"));
                }
            }
        }

        let old_dir = zones_parent.join(format!(
            ".old-{zone_name}-{}-{stage_seq}",
            std::process::id()
        ));
        if let Err(e) = durable::replace_dir(&stage_dir, &zone_dir, &old_dir) {
            durable::discard(&stage_dir);
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                e.code(),
                &format!("publish materialized zone dir: {e}"),
                JsonValue::Null,
            ));
        }

        let tree_digest = blake3_hex(digest_transcript.as_bytes());
        let zone_root_str = zone_dir.to_string_lossy().to_string();
        let receipt = JsonValue::obj(vec![
            ("image", JsonValue::str_val(image_name)),
            ("domain", JsonValue::str_val(domain)),
            ("zone", JsonValue::str_val(zone_name)),
            ("zone_rel", JsonValue::str_val(&zone_rel)),
            ("zone_root", JsonValue::str_val(&zone_root_str)),
            ("entry_count", JsonValue::Int(image.entries.len() as i64)),
            ("file_count", JsonValue::Int(file_count as i64)),
            ("dir_count", JsonValue::Int(dir_count as i64)),
            ("elf_paths", JsonValue::Array(elf_paths)),
            ("tree_digest", JsonValue::str_val(&tree_digest)),
        ]);
        match self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("oci.materialize")),
                ("receipt", receipt.clone()),
            ]),
        ) {
            Ok(seq) => {
                let zone_node = format!("zone:{zone_name}");
                self.graph
                    .add_node(&zone_node, "public", &format!("oci-zone:{image_name}"));
                self.graph.add_edge(
                    "init.supervisor",
                    &zone_node,
                    EdgeKind::MemberOfZone,
                    "public",
                );
                let mut fields = match receipt {
                    JsonValue::Object(f) => f,
                    _ => BTreeMap::new(),
                };
                fields.insert("witness_seq".to_string(), JsonValue::Int(seq as i64));
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::Object(fields),
                ))
            }
            Err(e) => DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e)),
        }
    }

    fn validate_service_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 32
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }

    fn reap_all_services(&mut self) {
        for svc in self.services.values_mut() {
            if let Some(mut child) = svc.child.take() {
                end_child(&mut child);
            }
            if let Some(sock) = svc.svc_sock.take() {
                durable::discard(&sock);
            }
            if let Some(tok) = svc.active_token.take() {
                self.revoked_service_tokens.insert(tok);
            }
            svc.pid = None;
            if svc.state == "ready" {
                svc.state = "stopped".into();
            }
        }
    }

    fn record_worker_exit(&mut self, name: &str, kind: CrashKind, pid: u32, status: ExitStatus) {
        let svc = &self.services[name];
        let prefix = if kind == CrashKind::ServiceCrash {
            "svc"
        } else {
            "fault"
        };
        let id = format!("crash-{prefix}-{:04}", self.next_crash_seq);
        self.next_crash_seq = self.next_crash_seq.saturating_add(1);
        let diagnostic = format!("worker_pid={pid} generation={}", svc.generation);
        self.crashes.store_local_crash(CrashRecord::worker(
            &id,
            kind,
            &format!("service.{name}"),
            status,
            svc.region_id,
            self.witness.head_seq(),
            &diagnostic,
        ));
    }

    // A wait error revokes authority, but is not evidence of a terminal status.
    // Retain the child handle so no replacement can overlap it.
    fn wait_unconfirmed(&mut self, name: &str) {
        if let Some(svc) = self.services.get_mut(name) {
            svc.state = "wait_unconfirmed".into();
            if let Some(tok) = svc.active_token.take() {
                self.revoked_service_tokens.insert(tok);
            }
        }
    }

    fn reap_if_exited(&mut self, name: &str) {
        let Some(svc) = self.services.get_mut(name) else {
            return;
        };
        let Some(child) = svc.child.as_mut() else {
            return;
        };
        let pid = child.id();
        let status = match child.try_wait() {
            Ok(None) => return,
            Ok(Some(status)) => status,
            Err(_) => return self.wait_unconfirmed(name),
        };
        let old_region = svc.region_id;
        svc.child = None;
        svc.pid = None;
        svc.state = "crashed".into();
        if let Some(sock) = svc.svc_sock.take() {
            durable::discard(&sock);
        }
        let svc_node = format!("svc:{name}");
        if let Some(tok) = svc.active_token.take() {
            self.revoked_service_tokens.insert(tok);
        }
        self.record_worker_exit(name, CrashKind::ServiceCrash, pid, status);
        self.graph.remove_edge(
            &svc_node,
            &format!("region:{old_region}"),
            EdgeKind::OwnsRegion,
            "public",
        );
    }

    fn reap_all_exited(&mut self) {
        let names: Vec<String> = self.services.keys().cloned().collect();
        for n in names {
            self.reap_if_exited(&n);
        }
    }

    /// Kill & reap an active service child process (zero zombies) and permanently revoke
    /// its authority token BEFORE any replacement can start (`FOS-INV-04`).
    fn retire_service_process(
        &mut self,
        name: &str,
        next_state: &str,
        fault: bool,
    ) -> std::io::Result<RetiredService> {
        self.reap_if_exited(name);
        if let Some(child) = self
            .services
            .get_mut(name)
            .and_then(|svc| svc.child.as_mut())
        {
            let pid = child.id();
            let status = match child.kill().and_then(|()| child.wait()) {
                Ok(status) => status,
                Err(err) => {
                    self.wait_unconfirmed(name);
                    return Err(err);
                }
            };
            if fault {
                self.record_worker_exit(name, CrashKind::ComponentFault, pid, status);
            }
        }
        let Some(svc) = self.services.get_mut(name) else {
            return Ok(RetiredService {
                pid: None,
                region: 0,
                token: None,
            });
        };
        svc.child = None;
        let old_region = svc.region_id;
        let old_pid = svc.pid.take();
        if let Some(sock) = svc.svc_sock.take() {
            durable::discard(&sock);
        }
        let retired_tok = svc.active_token.take();
        if let Some(ref tok) = retired_tok {
            self.revoked_service_tokens.insert(tok.clone());
        }
        svc.region_id = 0;
        svc.state = next_state.to_string();
        Ok(RetiredService {
            pid: old_pid,
            region: old_region,
            token: retired_tok,
        })
    }

    fn ping_service_sock(sock: &Path, expected_pid: u32) -> Result<String, String> {
        let mut stream =
            UnixStream::connect(sock).map_err(|e| format!("connect {}: {e}", sock.display()))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(30))))
            .map_err(|e| format!("time limits of ping: {e}"))?;
        stream
            .write_all(b"{\"op\":\"ping\"}\n")
            .map_err(|e| format!("write ping: {e}"))?;
        stream.flush().map_err(|e| format!("flush ping: {e}"))?;
        let mut line = String::new();
        let n = BufReader::new(stream)
            .take((MAX_FRAME_BYTES + 1) as u64)
            .read_line(&mut line)
            .map_err(|e| format!("read pong: {e}"))?;
        if n > MAX_FRAME_BYTES {
            return Err("pong exceeded MAX_FRAME_BYTES".into());
        }
        if n == 0 || !line.ends_with('\n') {
            return Err("service worker closed socket without complete pong".into());
        }
        let reply = parse_json(line.trim()).map_err(|e| format!("parse pong: {e}"))?;
        if reply.get("ok").and_then(JsonValue::as_bool) != Some(true) {
            return Err(format!("unhealthy pong: {line}"));
        }
        let observed_pid = reply
            .get("pid")
            .and_then(JsonValue::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        if observed_pid != Some(expected_pid) {
            return Err(format!(
                "pong pid mismatch: expected {expected_pid}, got {observed_pid:?}"
            ));
        }
        let digest = reply
            .get("token_digest")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        Ok(digest)
    }

    fn spawn_service_worker(
        &self,
        name: &str,
        region_id: u64,
        generation: u32,
        token: &str,
    ) -> Result<(Child, u32, PathBuf, String), String> {
        let exe = std::env::var_os("FOS_HOSTED_PLANE_BIN")
            .map(PathBuf::from)
            .or_else(|| std::env::current_exe().ok())
            .ok_or_else(|| "cannot resolve hosted-plane binary path".to_string())?;
        // Keep socket filename shorter than `nerve.sock` (10 bytes) so if the
        // profile bus bound cleanly, per-service sockets never exceed `SUN_LEN`.
        let svc_sock = self
            .jail
            .resolve_rel(&format!("s{region_id}.sock"))
            .map_err(|e| e.to_string())?;
        if svc_sock.exists() {
            durable::discard(&svc_sock);
        }
        let mut child = Command::new(&exe)
            .args(["service-worker", "--name", name, "--sock"])
            .arg(&svc_sock)
            .args([
                "--region",
                &region_id.to_string(),
                "--gen",
                &generation.to_string(),
            ])
            .env("FOS_SERVICE_TOKEN", token)
            // Kept in `Child`. The kernel closes it when this process ends.
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn service-worker `{name}`: {e}"))?;
        let child_pid = child.id();
        let Some(stdout) = child.stdout.take() else {
            end_child(&mut child);
            return Err("service-worker missing stdout pipe".into());
        };
        let mut child_stderr = child.stderr.take();
        let (tx, rx) = mpsc::channel();
        let reader_handle = thread::spawn(move || {
            let mut buf = String::new();
            let res = BufReader::new(stdout)
                .take((MAX_FRAME_BYTES + 1) as u64)
                .read_line(&mut buf)
                .map(|n| (n, buf));
            #[expect(
                clippy::let_underscore_must_use,
                reason = "after the time limit nobody waits for this line"
            )]
            let _ = tx.send(res);
        });
        let ready_line = match rx.recv_timeout(SERVICE_WORKER_READY_TIMEOUT) {
            Ok(Ok((n, line))) if n > 0 && n <= MAX_FRAME_BYTES && line.ends_with('\n') => Ok(line),
            Ok(Ok((n, _))) if n > MAX_FRAME_BYTES => {
                Err("service-worker ready line exceeded MAX_FRAME_BYTES".to_string())
            }
            Ok(Ok(_)) => Err("service-worker exited without complete ready line".into()),
            Ok(Err(e)) => Err(format!("read service-worker ready line: {e}")),
            Err(_) => Err("service-worker timed out waiting for ready line".into()),
        };
        if ready_line.is_err() {
            end_child(&mut child);
            durable::discard(&svc_sock);
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a reader that panicked sent nothing, which is refused above"
        )]
        let _ = reader_handle.join();
        let ready_line = ready_line?;
        let ready = match parse_json(ready_line.trim()) {
            Ok(v) if v.get("ready").and_then(JsonValue::as_bool) == Some(true) => v,
            other => {
                let status = end_child(&mut child);
                let mut err_buf = String::new();
                if let Some(ref mut se) = child_stderr {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the text has what was read until the failure"
                    )]
                    let _ = se.read_to_string(&mut err_buf);
                }
                durable::discard(&svc_sock);
                return Err(format!(
                    "invalid service-worker ready payload: {other:?} (status={status:?}, stderr={})",
                    err_buf.trim()
                ));
            }
        };
        let reported_pid = ready
            .get("pid")
            .and_then(JsonValue::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        if reported_pid != Some(child_pid) {
            end_child(&mut child);
            durable::discard(&svc_sock);
            return Err(format!(
                "service-worker ready pid mismatch ({reported_pid:?} != {child_pid})"
            ));
        }
        let token_digest = match Self::ping_service_sock(&svc_sock, child_pid) {
            Ok(d) => d,
            Err(e) => {
                end_child(&mut child);
                durable::discard(&svc_sock);
                return Err(format!("service-worker initial ping failed: {e}"));
            }
        };
        Ok((child, child_pid, svc_sock, token_digest))
    }

    fn handle_service_list(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
    ) -> DispatchOutcome {
        self.reap_all_exited();
        let mut items = Vec::with_capacity(self.services.len());
        for svc in self.services.values() {
            items.push(JsonValue::obj(vec![
                ("name", JsonValue::str_val(&svc.name)),
                ("state", JsonValue::str_val(&svc.state)),
                ("region_id", JsonValue::Int(svc.region_id as i64)),
                ("generation", JsonValue::Int(i64::from(svc.generation))),
                ("restarts", JsonValue::Int(i64::from(svc.restarts))),
                (
                    "pid",
                    svc.pid
                        .map_or(JsonValue::Null, |p| JsonValue::Int(i64::from(p))),
                ),
                ("alive", JsonValue::Bool(svc.pid.is_some())),
                ("token_active", JsonValue::Bool(svc.active_token.is_some())),
            ]));
        }
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("count", JsonValue::Int(items.len() as i64)),
                (
                    "revoked_total",
                    JsonValue::Int(self.revoked_service_tokens.len() as i64),
                ),
                ("services", JsonValue::Array(items)),
            ]),
        ))
    }

    fn handle_service_status(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(name) = args
            .get("name")
            .and_then(JsonValue::as_str)
            .filter(|n| Self::validate_service_name(n))
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing or invalid service `name`",
                JsonValue::Null,
            ));
        };
        self.reap_if_exited(name);
        let Some(svc) = self.services.get(name) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "SERVICE_NOT_FOUND",
                &format!("unknown supervised service `{name}`"),
                JsonValue::Null,
            ));
        };
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("name", JsonValue::str_val(&svc.name)),
                ("state", JsonValue::str_val(&svc.state)),
                ("region_id", JsonValue::Int(svc.region_id as i64)),
                ("generation", JsonValue::Int(i64::from(svc.generation))),
                ("restarts", JsonValue::Int(i64::from(svc.restarts))),
                (
                    "pid",
                    svc.pid
                        .map_or(JsonValue::Null, |p| JsonValue::Int(i64::from(p))),
                ),
                ("alive", JsonValue::Bool(svc.pid.is_some())),
                (
                    "revoked_total",
                    JsonValue::Int(self.revoked_service_tokens.len() as i64),
                ),
            ]),
        ))
    }

    fn handle_service_token(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(name) = args
            .get("name")
            .and_then(JsonValue::as_str)
            .filter(|n| Self::validate_service_name(n))
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing or invalid service `name`",
                JsonValue::Null,
            ));
        };
        self.reap_if_exited(name);
        let Some(svc) = self.services.get(name) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "SERVICE_NOT_FOUND",
                &format!("unknown supervised service `{name}`"),
                JsonValue::Null,
            ));
        };
        let Some(ref tok) = svc.active_token else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "NO_ACTIVE_TOKEN",
                &format!(
                    "service `{name}` has no live authority token (state={})",
                    svc.state
                ),
                JsonValue::Null,
            ));
        };
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("name", JsonValue::str_val(&svc.name)),
                (
                    "pid",
                    svc.pid
                        .map_or(JsonValue::Null, |p| JsonValue::Int(i64::from(p))),
                ),
                ("token", JsonValue::str_val(tok)),
            ]),
        ))
    }

    fn handle_service_start(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(name) = args
            .get("name")
            .and_then(JsonValue::as_str)
            .filter(|n| Self::validate_service_name(n))
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing or invalid service `name`",
                JsonValue::Null,
            ));
        };
        self.reap_if_exited(name);
        if self.services.get(name).is_some_and(|s| s.child.is_some()) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "SERVICE_ALREADY_RUNNING",
                &format!("service `{name}` is already running"),
                JsonValue::Null,
            ));
        }
        let prev_gen = self.services.get(name).map_or(0, |s| s.generation);
        let prev_restarts = self.services.get(name).map_or(0, |s| s.restarts);
        let region_id = self.next_service_region_id;
        self.next_service_region_id = self.next_service_region_id.saturating_add(1);
        let generation = prev_gen.saturating_add(1);
        let token = format!(
            "svc:{name}:r{region_id}:g{generation}:{}",
            Self::random_service_token_hex(name, region_id, generation)
        );

        if let Err(e) = self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("service.start")),
                ("service", JsonValue::str_val(name)),
                ("region_id", JsonValue::Int(region_id as i64)),
                ("generation", JsonValue::Int(i64::from(generation))),
            ]),
        ) {
            return DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e));
        }

        let (child, pid, svc_sock, token_digest) =
            match self.spawn_service_worker(name, region_id, generation, &token) {
                Ok(v) => v,
                Err(msg) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "SERVICE_SPAWN_ERROR",
                        &msg,
                        JsonValue::Null,
                    ));
                }
            };
        let sock_str = svc_sock.to_string_lossy().to_string();
        self.services.insert(
            name.to_string(),
            LiveService {
                name: name.to_string(),
                state: "ready".into(),
                region_id,
                generation,
                restarts: prev_restarts,
                pid: Some(pid),
                svc_sock: Some(svc_sock),
                active_token: Some(token.clone()),
                child: Some(child),
            },
        );
        let svc_node = format!("svc:{name}");
        let reg_node = format!("region:{region_id}");
        self.graph.add_node(
            &svc_node,
            "public",
            &format!("service:{name}:g{generation}"),
        );
        self.graph
            .add_node(&reg_node, "public", &format!("region:{region_id}"));
        self.graph
            .add_edge("init.supervisor", &svc_node, EdgeKind::Delegates, "public");
        self.graph
            .add_edge(&svc_node, &reg_node, EdgeKind::OwnsRegion, "public");
        let receipt = JsonValue::obj(vec![
            ("name", JsonValue::str_val(name)),
            ("state", JsonValue::str_val("ready")),
            ("region_id", JsonValue::Int(region_id as i64)),
            ("generation", JsonValue::Int(i64::from(generation))),
            ("restarts", JsonValue::Int(i64::from(prev_restarts))),
            ("pid", JsonValue::Int(i64::from(pid))),
            ("svc_sock", JsonValue::str_val(&sock_str)),
            ("token_digest", JsonValue::str_val(&token_digest)),
            ("ping_ok", JsonValue::Bool(true)),
        ]);
        match self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("service.start")),
                ("receipt", receipt),
            ]),
        ) {
            Ok(seq) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val(name)),
                    ("state", JsonValue::str_val("ready")),
                    ("region_id", JsonValue::Int(region_id as i64)),
                    ("generation", JsonValue::Int(i64::from(generation))),
                    ("restarts", JsonValue::Int(i64::from(prev_restarts))),
                    ("pid", JsonValue::Int(i64::from(pid))),
                    ("active_token", JsonValue::str_val(&token)),
                    ("ping_ok", JsonValue::Bool(true)),
                    ("witness_seq", JsonValue::Int(seq as i64)),
                ]),
            )),
            Err(e) => DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_service_retire(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        is_fault: bool,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(name) = args
            .get("name")
            .and_then(JsonValue::as_str)
            .filter(|n| Self::validate_service_name(n))
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing or invalid service `name`",
                JsonValue::Null,
            ));
        };
        if !self.services.contains_key(name) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "SERVICE_NOT_FOUND",
                &format!("unknown supervised service `{name}`"),
                JsonValue::Null,
            ));
        }
        let action = if is_fault { "fault" } else { "stop" };
        // It stays used up if the service does not stop, because the attempt has
        // already changed the service.
        let method = format!("service.{action}");
        if let Err(refusal) = self.spend_approval(
            request_id, posture, surface, op_id, principal, args, &method,
        ) {
            return refusal;
        }
        let next_state = if is_fault { "closed" } else { "stopped" };
        let RetiredService {
            pid: old_pid,
            region: old_region,
            token: retired_tok,
        } = match self.retire_service_process(name, next_state, is_fault) {
            Ok(retired) => retired,
            Err(err) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "WAIT_UNCONFIRMED",
                    &err.to_string(),
                    JsonValue::Null,
                ));
            }
        };
        let svc_node = format!("svc:{name}");
        if old_region > 0 {
            self.graph.remove_edge(
                &svc_node,
                &format!("region:{old_region}"),
                EdgeKind::OwnsRegion,
                "public",
            );
        }
        let receipt = JsonValue::obj(vec![
            ("name", JsonValue::str_val(name)),
            ("action", JsonValue::str_val(action)),
            ("state", JsonValue::str_val(next_state)),
            (
                "old_pid",
                old_pid.map_or(JsonValue::Null, |p| JsonValue::Int(i64::from(p))),
            ),
            ("reaped", JsonValue::Bool(true)),
            ("retired_region", JsonValue::Int(old_region as i64)),
            (
                "retired_token_revoked",
                JsonValue::Bool(retired_tok.is_some()),
            ),
        ]);
        match self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(format!("service.{action}"))),
                ("receipt", receipt),
            ]),
        ) {
            Ok(seq) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val(name)),
                    ("action", JsonValue::str_val(action)),
                    (
                        "old_pid",
                        old_pid.map_or(JsonValue::Null, |p| JsonValue::Int(i64::from(p))),
                    ),
                    ("reaped", JsonValue::Bool(true)),
                    ("retired_region", JsonValue::Int(old_region as i64)),
                    (
                        "retired_token",
                        retired_tok
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::str_val),
                    ),
                    ("witness_seq", JsonValue::Int(seq as i64)),
                ]),
            )),
            Err(e) => DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e)),
        }
    }

    fn handle_service_restart(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(name) = args
            .get("name")
            .and_then(JsonValue::as_str)
            .filter(|n| Self::validate_service_name(n))
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing or invalid service `name`",
                JsonValue::Null,
            ));
        };
        let new_region = self.next_service_region_id;
        self.next_service_region_id = self.next_service_region_id.saturating_add(1);
        if let Err(e) = self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("service.restart")),
                ("service", JsonValue::str_val(name)),
                ("region_id", JsonValue::Int(new_region as i64)),
            ]),
        ) {
            return DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e));
        }

        // Non-overlapping restart (`FOS-INV-04`): kill & reap old OS process AND revoke
        // old authority token completely BEFORE spawning replacement!
        let RetiredService {
            pid: old_pid,
            region: old_region,
            token: retired_tok,
        } = match self.retire_service_process(name, "restarting", false) {
            Ok(retired) => retired,
            Err(err) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "WAIT_UNCONFIRMED",
                    &err.to_string(),
                    JsonValue::Null,
                ));
            }
        };
        let svc_node = format!("svc:{name}");
        if old_region > 0 {
            self.graph.remove_edge(
                &svc_node,
                &format!("region:{old_region}"),
                EdgeKind::OwnsRegion,
                "public",
            );
        }
        let prev_gen = self.services.get(name).map_or(0, |s| s.generation);
        let prev_restarts = self.services.get(name).map_or(0, |s| s.restarts);
        let generation = prev_gen.saturating_add(1);
        let restarts = prev_restarts.saturating_add(1);
        let new_token = format!(
            "svc:{name}:r{new_region}:g{generation}:{}",
            Self::random_service_token_hex(name, new_region, generation)
        );

        let (child, new_pid, svc_sock, token_digest) =
            match self.spawn_service_worker(name, new_region, generation, &new_token) {
                Ok(v) => v,
                Err(msg) => {
                    if let Some(svc) = self.services.get_mut(name) {
                        svc.state = "stopped".into();
                    }
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "SERVICE_SPAWN_ERROR",
                        &msg,
                        JsonValue::Null,
                    ));
                }
            };
        self.services.insert(
            name.to_string(),
            LiveService {
                name: name.to_string(),
                state: "ready".into(),
                region_id: new_region,
                generation,
                restarts,
                pid: Some(new_pid),
                svc_sock: Some(svc_sock),
                active_token: Some(new_token.clone()),
                child: Some(child),
            },
        );
        let new_reg_node = format!("region:{new_region}");
        self.graph.add_node(
            &svc_node,
            "public",
            &format!("service:{name}:g{generation}"),
        );
        self.graph
            .add_node(&new_reg_node, "public", &format!("region:{new_region}"));
        self.graph
            .add_edge("init.supervisor", &svc_node, EdgeKind::Delegates, "public");
        self.graph
            .add_edge(&svc_node, &new_reg_node, EdgeKind::OwnsRegion, "public");
        let receipt = JsonValue::obj(vec![
            ("name", JsonValue::str_val(name)),
            (
                "old_pid",
                old_pid.map_or(JsonValue::Null, |p| JsonValue::Int(i64::from(p))),
            ),
            ("new_pid", JsonValue::Int(i64::from(new_pid))),
            ("reaped_old", JsonValue::Bool(true)),
            ("old_region", JsonValue::Int(old_region as i64)),
            ("new_region", JsonValue::Int(new_region as i64)),
            ("generation", JsonValue::Int(i64::from(generation))),
            ("restarts", JsonValue::Int(i64::from(restarts))),
            ("token_digest", JsonValue::str_val(&token_digest)),
            ("ping_ok", JsonValue::Bool(true)),
        ]);
        match self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("service.restart")),
                ("receipt", receipt),
            ]),
        ) {
            Ok(seq) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val(name)),
                    (
                        "old_pid",
                        old_pid.map_or(JsonValue::Null, |p| JsonValue::Int(i64::from(p))),
                    ),
                    ("new_pid", JsonValue::Int(i64::from(new_pid))),
                    ("reaped_old", JsonValue::Bool(true)),
                    ("old_region", JsonValue::Int(old_region as i64)),
                    ("new_region", JsonValue::Int(new_region as i64)),
                    ("generation", JsonValue::Int(i64::from(generation))),
                    ("restarts", JsonValue::Int(i64::from(restarts))),
                    (
                        "retired_token",
                        retired_tok
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::str_val),
                    ),
                    ("active_token", JsonValue::str_val(&new_token)),
                    ("ping_ok", JsonValue::Bool(true)),
                    ("witness_seq", JsonValue::Int(seq as i64)),
                ]),
            )),
            Err(e) => DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e)),
        }
    }

    fn handle_service_ping(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(name) = args
            .get("name")
            .and_then(JsonValue::as_str)
            .filter(|n| Self::validate_service_name(n))
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing or invalid service `name`",
                JsonValue::Null,
            ));
        };
        self.reap_if_exited(name);
        let Some(svc) = self.services.get(name) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "SERVICE_NOT_FOUND",
                &format!("unknown supervised service `{name}`"),
                JsonValue::Null,
            ));
        };
        let (Some(pid), Some(sock)) = (svc.pid, svc.svc_sock.as_deref()) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "SERVICE_NOT_RUNNING",
                &format!("service `{name}` is not running (state={})", svc.state),
                JsonValue::Null,
            ));
        };
        match Self::ping_service_sock(sock, pid) {
            Ok(token_digest) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val(&svc.name)),
                    ("pid", JsonValue::Int(i64::from(pid))),
                    ("region_id", JsonValue::Int(svc.region_id as i64)),
                    ("generation", JsonValue::Int(i64::from(svc.generation))),
                    ("token_digest", JsonValue::str_val(&token_digest)),
                    ("pong", JsonValue::Bool(true)),
                ]),
            )),
            Err(msg) => {
                self.reap_if_exited(name);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "SERVICE_DEAD",
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_service_check_auth(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(name) = args
            .get("name")
            .and_then(JsonValue::as_str)
            .filter(|n| Self::validate_service_name(n))
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing or invalid service `name`",
                JsonValue::Null,
            ));
        };
        let Some(token) = args
            .get("token")
            .and_then(JsonValue::as_str)
            .filter(|t| !t.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `token`",
                JsonValue::Null,
            ));
        };
        // Check real OS process liveness BEFORE authorizing! If externally killed, auto-revoke!
        self.reap_if_exited(name);
        if self.revoked_service_tokens.contains(token) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "REVOKED_AUTHORITY",
                &format!("authority token for `{name}` was revoked"),
                JsonValue::obj(vec![("name", JsonValue::str_val(name))]),
            ));
        }
        match self.services.get(name) {
            Some(svc)
                if svc.state == "ready"
                    && svc.pid.is_some()
                    && svc.active_token.as_deref() == Some(token) =>
            {
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("authorized", JsonValue::Bool(true)),
                        ("name", JsonValue::str_val(&svc.name)),
                        (
                            "pid",
                            svc.pid
                                .map_or(JsonValue::Null, |p| JsonValue::Int(i64::from(p))),
                        ),
                        ("region_id", JsonValue::Int(svc.region_id as i64)),
                        ("generation", JsonValue::Int(i64::from(svc.generation))),
                    ]),
                ))
            }
            _ => DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "DENIED",
                &format!("token not authorized for live service `{name}`"),
                JsonValue::obj(vec![("name", JsonValue::str_val(name))]),
            )),
        }
    }

    /// What this request would do now, worked out without doing any of it. What
    /// would be refused now is refused here (`fos-9is0m.2`).
    fn effect_of(
        &self,
        method: &str,
        principal: &str,
        args: &JsonValue,
    ) -> Result<Effect, WorkflowError> {
        let refused = |code, why: String| WorkflowError::new(code, why, JsonValue::Null);
        let invalid = |why: &str| refused("INVALID_ARGUMENT", why.into());
        let config_refused = |e| {
            let (code, message, details) = Self::map_config_err(e);
            WorkflowError::new(code, message, details)
        };
        let text = |key| args.get(key).and_then(JsonValue::as_str);
        let (target, details) = match method {
            "workspace.promote" => {
                let force = Self::parse_opt_bool(args, "force").map_err(|why| invalid(&why))?;
                let Some(root) = &self.workspace_root else {
                    let why = "hosted server has no bound workspace_root";
                    return Err(refused("WORKSPACE_NOT_BOUND", why.into()));
                };
                let profile = WorkspaceProfile {
                    vault: Some(&self.vault),
                    now_ms: self.faults.lease_clock_ms,
                    ..WorkspaceProfile::offline(self.jail.root())
                };
                let records = self.witness.records();
                let branch = text("branch").unwrap_or("");
                let force = force.unwrap_or(false);
                return promotion_effect(
                    profile, &self.jail, records, root, branch, principal, force,
                );
            }
            "service.stop" | "service.fault" => {
                let name = text("name").filter(|name| Self::validate_service_name(name));
                let name = name.ok_or_else(|| invalid("missing or invalid service `name`"))?;
                let Some(service) = self.services.get(name) else {
                    let why = format!("unknown supervised service `{name}`");
                    return Err(refused("SERVICE_NOT_FOUND", why));
                };
                // The process that runs now. A later one has another region.
                let region = JsonValue::Int(service.region_id as i64);
                let generation = JsonValue::Int(i64::from(service.generation));
                let instance = vec![("region_id", region), ("generation", generation)];
                (name.to_string(), JsonValue::obj(instance))
            }
            "config.commit" => {
                let head = text("expected_head").filter(|head| !head.is_empty());
                let head = head.ok_or_else(|| invalid("missing non-empty `expected_head`"))?;
                let changes = self.parse_config_changes(args);
                let changes = changes.map_err(|(code, why)| refused(code, why))?;
                let allowed = self.config.check_commit(principal, head, &changes);
                allowed.map_err(config_refused)?;
                let changes = vec![("changes", self.config_changes_json(&changes))];
                (head.to_string(), JsonValue::obj(changes))
            }
            "config.rollback" => {
                let revision = args.get("target_revision").and_then(JsonValue::as_u64);
                let revision = revision
                    .ok_or_else(|| invalid("missing unsigned integer `target_revision`"))?;
                let state = self.config.check_rollback(principal, revision);
                let mut changes = state.map_err(config_refused)?;
                changes.retain(|key, value| self.config.effective(key) != Some(value));
                let head = JsonValue::str_val(self.config.authority_head());
                let changes = self.config_changes_json(&changes);
                let details = vec![("authority_head", head), ("changes", changes)];
                (format!("revision {revision}"), JsonValue::obj(details))
            }
            _ => {
                return Err(refused(
                    "INVALID_ARGUMENT",
                    format!(
                        "`{method}` takes no approval. workspace.promote, service.stop, service.fault, config.commit and config.rollback do"
                    ),
                ));
            }
        };
        Ok(Effect {
            method: method.into(),
            target,
            details,
        })
    }

    /// Settings with the value that each has now.
    fn config_changes_json(&self, changes: &BTreeMap<String, ConfigValue>) -> JsonValue {
        let row = |(key, to): (&String, &ConfigValue)| {
            let from = self.config.effective(key).map(ConfigValue::to_json);
            let from = ("from", from.unwrap_or(JsonValue::Null));
            (
                key.clone(),
                JsonValue::obj(vec![from, ("to", to.to_json())]),
            )
        };
        JsonValue::Object(changes.iter().map(row).collect())
    }

    /// Use up the approval that this request names, if it names one. It has to be
    /// an approval of what the request would do now. The log says so before the
    /// effect begins, so no cut can lead to a second effect.
    #[allow(clippy::too_many_arguments)]
    fn spend_approval(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
        method: &str,
    ) -> Result<Option<SpentApproval>, DispatchOutcome> {
        let approval_op = args.get("approval_op_id").and_then(JsonValue::as_str);
        let Some(aid) = approval_op.filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let refuse = |code, why: &str, details| {
            let refusal = Self::err_envelope(request_id, posture, surface, code, why, details);
            Err(DispatchOutcome::Reply(refusal))
        };
        let approved = match self.check_approval_ready(aid) {
            Ok(approved) => approved,
            Err((code, msg)) => {
                let details = JsonValue::obj(vec![
                    ("approval_op_id", JsonValue::str_val(aid)),
                    ("spent", self.spend_json(aid)),
                ]);
                return refuse(code, &msg, details);
            }
        };
        let effect = match self.effect_of(method, principal, args) {
            Ok(effect) => effect,
            Err(e) => return refuse(e.code, &e.message, e.details),
        };
        if effect != *approved {
            let details = JsonValue::obj(vec![
                ("approval_op_id", JsonValue::str_val(aid)),
                ("approved", approved.name()),
                ("requested", effect.name()),
            ]);
            let why = format!(
                "approval `{aid}` is for another effect, or for another state of its target. It was not used. Ask for an approval of this request with approval.challenge"
            );
            return refuse("APPROVAL_EFFECT_MISMATCH", &why, details);
        }
        let record = Spend::to_record(aid, method, &effect.target);
        match self.record_and_apply(op_id, principal, WitnessKind::SessionEvent, record) {
            // The log has the record. Only the view of it is behind.
            Ok(seq) | Err(PlaneError::RecordedOnly { seq, .. }) => Ok(Some(SpentApproval {
                id: aid.to_string(),
                seq,
                effect,
            })),
            Err(e) => Err(DispatchOutcome::Reply(Self::record_error(
                request_id, posture, surface, &e,
            ))),
        }
    }

    /// The effect was refused. If the log shows that it never began, the approval
    /// can be used again. Otherwise the answer is what to tell the caller.
    fn return_approval(
        &mut self,
        op_id: &str,
        principal: &str,
        spent: Option<SpentApproval>,
    ) -> String {
        let Some(SpentApproval { id: aid, seq, .. }) = spent else {
            return String::new();
        };
        if self.refresh().is_ok() && self.witness.head_seq() == seq {
            let record = Spend::return_record(&aid);
            let kind = WitnessKind::SessionEvent;
            if let Ok(_) | Err(PlaneError::RecordedOnly { .. }) =
                self.record_and_apply(op_id, principal, kind, record)
            {
                return String::new();
            }
        }
        format!(". Approval `{aid}` stays used up. Look at it with approval.status")
    }

    /// Who used an approval up, and what the log says about the effect.
    fn spend_json(&self, approval_op_id: &str) -> JsonValue {
        let Some(spend) = self.approvals.spend(approval_op_id) else {
            return JsonValue::Null;
        };
        // The request held the profile lock, so its own records come next. After a
        // cut something else does, or nothing.
        let mut later = self.witness.records().iter();
        let next = later.find(|r| r.seq > spend.seq).filter(|r| {
            // A promotion records its effect under a name of its own.
            let promotion = format!("op-promote-{}-{}", spend.target, r.seq);
            let promotion = spend.method == "workspace.promote" && r.op_id == promotion;
            r.principal == spend.principal && (r.op_id == spend.op_id || promotion)
        });
        let effect = next.and_then(|r| self.atlas.operations.get(&r.op_id));
        let done = effect.is_some_and(|op| op.state == OpLifecycle::Committed);
        let outcome = if done { "COMMITTED" } else { "UNKNOWN" };
        JsonValue::obj(vec![
            ("op_id", JsonValue::str_val(&spend.op_id)),
            ("principal", JsonValue::str_val(&spend.principal)),
            ("method", JsonValue::str_val(&spend.method)),
            ("target", JsonValue::str_val(&spend.target)),
            ("witness_seq", JsonValue::Int(spend.seq as i64)),
            ("outcome", JsonValue::str_val(outcome)),
        ])
    }

    /// What this approval is for, if it can be used now.
    fn check_approval_ready(
        &self,
        approval_op_id: &str,
    ) -> Result<&Effect, (&'static str, String)> {
        // An effect that needs an approval waits until every log is whole again.
        let logs = [self.vault.witness(), self.identity.witness()];
        if logs
            .iter()
            .any(|log| log.unsettled().is_some() || !log.lost().is_empty())
        {
            return Err((
                "CHANGES_REFUSED",
                "a log of this profile cannot take records now, so no approval can be used".into(),
            ));
        }
        if self.approvals.spend(approval_op_id).is_some() {
            return Err((
                "APPROVAL_ALREADY_CONSUMED",
                format!("approval operation `{approval_op_id}` was already consumed"),
            ));
        }
        if self.approvals.admitted_count_at(approval_op_id, now_ms()) == 0 {
            return Err((
                "APPROVAL_REQUIRED",
                format!(
                    "R2/R3 operation requires an admitted independent approval vote for `{approval_op_id}`"
                ),
            ));
        }
        let challenge = self.approvals.challenge(approval_op_id);
        challenge.and_then(|ch| ch.effect.as_ref()).ok_or_else(|| {
            (
                "APPROVAL_REQUIRED",
                format!(
                    "approval `{approval_op_id}` is from before approvals were bound to an effect. Ask for it again"
                ),
            )
        })
    }

    fn map_approval_err(err: ApprovalError) -> (&'static str, String) {
        let code = match &err {
            ApprovalError::UnknownChallenge(_) => "UNKNOWN_CHALLENGE",
            ApprovalError::ChallengeExpired { .. } => "CHALLENGE_EXPIRED",
            ApprovalError::ChallengeSummaryMismatch { .. } => "CHALLENGE_SUMMARY_MISMATCH",
            ApprovalError::StalePresenceReplay { .. } => "STALE_PRESENCE_REPLAY",
            ApprovalError::DependentReviewerRefused { .. } => "DEPENDENT_REVIEWER_REFUSED",
        };
        (code, err.to_string())
    }

    fn map_secret_err(err: SecretError) -> (&'static str, String) {
        let code = match &err {
            SecretError::VaultLocked => "VAULT_LOCKED",
            SecretError::OperatorRoleRequired => "OPERATOR_ROLE_REQUIRED",
            SecretError::BrokerRoleRequired => "BROKER_ROLE_REQUIRED",
            SecretError::InvalidOperatorPassphrase => "INVALID_OPERATOR_PASSPHRASE",
            SecretError::ReleaseProfileMismatch { .. } => "RELEASE_PROFILE_MISMATCH",
            SecretError::HostConfigDigestMismatch { .. } => "HOST_CONFIG_DIGEST_MISMATCH",
            SecretError::UnsignedReleaseRefused => "UNSIGNED_RELEASE_REFUSED",
            SecretError::RollbackBelowFloor { .. } => "ROLLBACK_BELOW_FLOOR",
            SecretError::RawBytesForbiddenOutsideCustody => "RAW_BYTES_FORBIDDEN_OUTSIDE_CUSTODY",
            SecretError::UnknownSecret(_) => "UNKNOWN_SECRET",
            SecretError::SecretRevoked(_) => "SECRET_REVOKED",
            SecretError::UnknownCredentialRef(_) => "UNKNOWN_CREDENTIAL_REF",
            SecretError::ClientIdentityMismatch => "CLIENT_IDENTITY_MISMATCH",
            SecretError::OperationNotAuthorized(_) => "OPERATION_NOT_AUTHORIZED",
            SecretError::DestinationNotAuthorized { .. } => "DESTINATION_NOT_AUTHORIZED",
            SecretError::SessionBindingMismatch { .. } => "SESSION_BINDING_MISMATCH",
            SecretError::CredentialRefExhausted(_) => "CREDENTIAL_REF_EXHAUSTED",
            SecretError::UpstreamRedirectOrEchoForbidden => "UPSTREAM_REDIRECT_OR_ECHO_FORBIDDEN",
            SecretError::Witness(_) => "WITNESS_ERROR",
        };
        (code, err.to_string())
    }

    fn parse_opt_u64(args: &JsonValue, key: &str) -> Result<Option<u64>, String> {
        match args.get(key) {
            None | Some(JsonValue::Null) => Ok(None),
            Some(v) => v
                .as_u64()
                .map(Some)
                .ok_or_else(|| format!("`{key}` must be a nonnegative integer")),
        }
    }

    fn parse_opt_bool(args: &JsonValue, key: &str) -> Result<Option<bool>, String> {
        match args.get(key) {
            None | Some(JsonValue::Null) => Ok(None),
            Some(JsonValue::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(format!("`{key}` must be a boolean")),
        }
    }

    fn parse_opt_string_vec(
        args: &JsonValue,
        key: &str,
        reject_empty: bool,
    ) -> Result<Option<Vec<String>>, String> {
        match args.get(key) {
            None | Some(JsonValue::Null) => Ok(None),
            Some(JsonValue::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return Err(format!("each entry in `{key}` must be a string"));
                    };
                    if reject_empty && s.is_empty() {
                        return Err(format!("each entry in `{key}` must be a non-empty string"));
                    }
                    out.push(s.to_string());
                }
                Ok(Some(out))
            }
            Some(_) => Err(format!("`{key}` must be an array of strings")),
        }
    }

    fn random_service_token_hex(name: &str, region_id: u64, generation: u32) -> String {
        let mut entropy = [0u8; 32];
        let mut got_urandom = false;
        if let Ok(mut f) = fs::File::open("/dev/urandom")
            && f.read_exact(&mut entropy).is_ok()
        {
            got_urandom = true;
        }
        let seq = NEXT_BUS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut seed = Vec::with_capacity(96);
        seed.extend_from_slice(&entropy);
        seed.extend_from_slice(&(got_urandom as u8).to_le_bytes());
        seed.extend_from_slice(&std::process::id().to_le_bytes());
        seed.extend_from_slice(&seq.to_le_bytes());
        seed.extend_from_slice(&now_ns.to_le_bytes());
        seed.extend_from_slice(&region_id.to_le_bytes());
        seed.extend_from_slice(&generation.to_le_bytes());
        seed.extend_from_slice(name.as_bytes());
        blake3_hex(&seed)[..32].to_string()
    }

    fn parse_vault_role(
        args: &JsonValue,
        principal: &str,
        default_operator: bool,
    ) -> Result<VaultRole, String> {
        let role = match args.get("role") {
            None | Some(JsonValue::Null) => {
                if default_operator {
                    "operator"
                } else {
                    "broker"
                }
            }
            Some(JsonValue::Str(s)) => s.as_str(),
            Some(_) => return Err("`role` must be `operator` or `broker`".to_string()),
        };
        match role {
            "broker" => Ok(VaultRole::BrokerClient {
                client_id: principal.to_string(),
            }),
            "operator" => Ok(VaultRole::OperatorUnlock {
                operator_id: principal.to_string(),
            }),
            other => Err(format!("invalid `role` `{other}` (operator|broker)")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_approval_challenge(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(operation_id) = args
            .get("operation_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `operation_id`",
                JsonValue::Null,
            ));
        };
        for key in ["effect_identity", "target_summary"] {
            if args.get(key).is_some_and(|value| *value != JsonValue::Null) {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &format!(
                        "`{key}` is worked out by the server. Give the request to approve as `effect_method` and `effect_args`"
                    ),
                    JsonValue::Null,
                ));
            }
        }
        let Some(effect_method) = args
            .get("effect_method")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `effect_method`",
                JsonValue::Null,
            ));
        };
        let effect_args = args.get("effect_args").and_then(JsonValue::as_str);
        let Some(Ok(effect_args @ JsonValue::Object(_))) = effect_args.map(parse_json) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "`effect_args` must be the text of a JSON object with the arguments of `effect_method`",
                JsonValue::Null,
            ));
        };
        let Some(compensation_summary) = args
            .get("compensation_summary")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `compensation_summary`",
                JsonValue::Null,
            ));
        };
        let Some(presence_nonce) = args
            .get("presence_nonce")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `presence_nonce`",
                JsonValue::Null,
            ));
        };
        if self.approvals.spend(operation_id).is_some() {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "APPROVAL_ALREADY_CONSUMED",
                &format!("approval operation `{operation_id}` was already consumed"),
                JsonValue::obj(vec![
                    ("operation_id", JsonValue::str_val(operation_id)),
                    ("spent", self.spend_json(operation_id)),
                ]),
            ));
        }
        if let Some(claimed) = args.get("proposer_id") {
            match claimed.as_str().filter(|s| !s.is_empty()) {
                Some(p) if p == principal => {}
                Some(_) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "PERMISSION_DENIED",
                        "`proposer_id` must match authenticated caller `principal`",
                        JsonValue::Null,
                    ));
                }
                None if matches!(claimed, JsonValue::Null) => {}
                None => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        "invalid `proposer_id`",
                        JsonValue::Null,
                    ));
                }
            }
        }
        let proposer_id = principal;
        let ttl_ms = match Self::parse_opt_u64(args, "ttl_ms") {
            Ok(Some(v)) if (1..=MAX_APPROVAL_TTL_MS).contains(&v) => v,
            Ok(Some(_)) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    "`ttl_ms` must be in 1..=86400000",
                    JsonValue::Null,
                ));
            }
            Ok(None) => 60_000,
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        if matches!(args.get("issued_at_ms"), Some(v) if !matches!(v, JsonValue::Null)) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "`issued_at_ms` is server-assigned and cannot be supplied by caller",
                JsonValue::Null,
            ));
        }
        let effect = match self.effect_of(effect_method, proposer_id, &effect_args) {
            Ok(effect) => effect,
            Err(e) => return Self::refusal(request_id, posture, surface, &e),
        };
        let effect_json = effect.to_json();
        let mut texts = vec![operation_id, compensation_summary, presence_nonce];
        texts.extend(effect_json.texts());
        if let Err(e) = self.refuse_protected(texts) {
            return Self::refusal(request_id, posture, surface, &e);
        }
        let issued_at_ms = now_ms();
        // Drafted on a copy. It counts once the log has it.
        let ch = self.approvals.clone().issue_challenge(
            operation_id,
            proposer_id,
            &effect,
            compensation_summary,
            presence_nonce,
            issued_at_ms,
            ttl_ms,
        );
        match self.record_and_apply(op_id, proposer_id, WitnessKind::OpIntent, ch.to_record()) {
            Ok(seq) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("operation_id", JsonValue::str_val(&ch.operation_id)),
                    ("proposer_id", JsonValue::str_val(&ch.proposer_id)),
                    ("effect", reply::mark_texts(effect_json, &ch.proposer_id)),
                    ("effect_identity", JsonValue::str_val(&ch.effect_identity)),
                    ("target_summary", JsonValue::str_val(&ch.target_summary)),
                    (
                        "compensation_summary",
                        JsonValue::str_val(&ch.compensation_summary),
                    ),
                    ("presence_nonce", JsonValue::str_val(&ch.presence_nonce)),
                    ("issued_at_ms", JsonValue::Int(ch.issued_at_ms as i64)),
                    ("expires_at_ms", JsonValue::Int(ch.expires_at_ms as i64)),
                    ("canonical_digest", JsonValue::str_val(&ch.canonical_digest)),
                    ("witness_seq", JsonValue::Int(seq as i64)),
                ]),
            )),
            Err(e) => DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_approval_vote(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(operation_id) = args
            .get("operation_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `operation_id`",
                JsonValue::Null,
            ));
        };
        let Some(signed_challenge_digest) = args
            .get("signed_challenge_digest")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `signed_challenge_digest`",
                JsonValue::Null,
            ));
        };
        let Some(presented_compensation_summary) = args
            .get("presented_compensation_summary")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `presented_compensation_summary`",
                JsonValue::Null,
            ));
        };
        let Some(presence_nonce) = args
            .get("presence_nonce")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `presence_nonce`",
                JsonValue::Null,
            ));
        };
        if let Some(claimed) = args.get("reviewer_id") {
            match claimed.as_str().filter(|s| !s.is_empty()) {
                Some(r) if r == principal => {}
                Some(_) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "PERMISSION_DENIED",
                        "`reviewer_id` must match authenticated caller `principal`",
                        JsonValue::Null,
                    ));
                }
                None if matches!(claimed, JsonValue::Null) => {}
                None => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        "invalid `reviewer_id`",
                        JsonValue::Null,
                    ));
                }
            }
        }
        let reviewer_id = principal;
        let controller_chain = match Self::parse_opt_string_vec(args, "controller_chain", true) {
            Ok(opt) => opt.unwrap_or_default(),
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let spawner_id = args
            .get("spawner_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("init.supervisor");
        let approved = match Self::parse_opt_bool(args, "approved") {
            Ok(opt) => opt.unwrap_or(true),
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        if matches!(args.get("cast_at_ms"), Some(v) if !matches!(v, JsonValue::Null)) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "`cast_at_ms` is server-assigned and cannot be supplied by caller",
                JsonValue::Null,
            ));
        }
        let cast_at_ms = now_ms();
        let vote = ApprovalVote {
            operation_id: operation_id.to_string(),
            presented_compensation_summary: presented_compensation_summary.to_string(),
            signed_challenge_digest: signed_challenge_digest.to_string(),
            presence_nonce: presence_nonce.to_string(),
            reviewer: ReviewerIdentity {
                principal_id: reviewer_id.to_string(),
                controller_chain,
                spawner_id: spawner_id.to_string(),
            },
            approved,
            cast_at_ms,
        };
        // Judged on a copy. It counts once the log has it.
        let admitted_count = match self.approvals.clone().submit_vote(&vote) {
            Ok(n) => n,
            Err(err) => {
                let (code, msg) = Self::map_approval_err(err);
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::obj(vec![
                        ("operation_id", JsonValue::str_val(operation_id)),
                        ("reviewer_id", JsonValue::str_val(reviewer_id)),
                    ]),
                ));
            }
        };
        let consumed = self.approvals.spend(operation_id).is_some();
        let record = vote.to_record(admitted_count);
        match self.record_and_apply(op_id, reviewer_id, WitnessKind::OpCommit, record) {
            Ok(seq) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("operation_id", JsonValue::str_val(operation_id)),
                    ("reviewer_id", JsonValue::str_val(reviewer_id)),
                    ("approved", JsonValue::Bool(approved)),
                    ("admitted_count", JsonValue::Int(admitted_count as i64)),
                    ("consumed", JsonValue::Bool(consumed)),
                    (
                        "ready_for_execution",
                        JsonValue::Bool(self.check_approval_ready(operation_id).is_ok()),
                    ),
                    ("witness_seq", JsonValue::Int(seq as i64)),
                ]),
            )),
            Err(e) => DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e)),
        }
    }

    fn handle_approval_status(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(operation_id) = args
            .get("operation_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `operation_id`",
                JsonValue::Null,
            ));
        };
        let admitted_count = self.approvals.admitted_count_at(operation_id, now_ms());
        let consumed = self.approvals.spend(operation_id).is_some();
        // Null means that the log holds no such request. The nonce is not told.
        let expires_at_ms = self.approvals.expires_at_ms(operation_id);
        let challenge = self.approvals.challenge(operation_id);
        let term = |of: fn(&ApprovalChallenge) -> &String| {
            challenge.map_or(JsonValue::Null, |ch| JsonValue::str_val(of(ch)))
        };
        let effect = challenge.and_then(|ch| ch.effect.as_ref());
        let proposer = challenge.map_or("hosted-plane", |ch| &ch.proposer_id);
        let status = JsonValue::obj(vec![
            ("operation_id", JsonValue::str_val(operation_id)),
            (
                "expires_at_ms",
                expires_at_ms.map_or(JsonValue::Null, |ms| JsonValue::Int(ms as i64)),
            ),
            ("admitted_count", JsonValue::Int(admitted_count as i64)),
            ("consumed", JsonValue::Bool(consumed)),
            ("spent", self.spend_json(operation_id)),
            (
                "ready_for_execution",
                JsonValue::Bool(self.check_approval_ready(operation_id).is_ok()),
            ),
            ("proposer_id", term(|ch| &ch.proposer_id)),
            ("effect", effect.map_or(JsonValue::Null, Effect::to_json)),
            ("effect_identity", term(|ch| &ch.effect_identity)),
            ("compensation_summary", term(|ch| &ch.compensation_summary)),
            ("canonical_digest", term(|ch| &ch.canonical_digest)),
        ]);
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            reply::mark_texts(status, proposer),
        ))
    }

    fn handle_secret_unlock(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(passphrase) = args
            .get("passphrase")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `passphrase`",
                JsonValue::Null,
            ));
        };
        let role = match Self::parse_vault_role(args, principal, true) {
            Ok(r) => r,
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        match self.vault.unlock_vault(&role, passphrase) {
            Ok(()) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("unlocked", JsonValue::Bool(true)),
                    ("operator_id", JsonValue::str_val(principal)),
                    ("seal_status", JsonValue::str_val("verified")),
                ]),
            )),
            Err(err) => {
                let (code, msg) = Self::map_secret_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_secret_add(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(secret_id) = args
            .get("secret_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `secret_id`",
                JsonValue::Null,
            ));
        };
        let Some(value) = args
            .get("value")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `value`",
                JsonValue::Null,
            ));
        };
        let role = match Self::parse_vault_role(args, principal, true) {
            Ok(r) => r,
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        match self
            .vault
            .add_secret(&role, secret_id, value.as_bytes().to_vec())
        {
            Ok(version) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("secret_id", JsonValue::str_val(secret_id)),
                    ("version", JsonValue::Int(version as i64)),
                    ("revoked", JsonValue::Bool(false)),
                ]),
            )),
            Err(err) => {
                let (code, msg) = Self::map_secret_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_secret_list(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let role = match Self::parse_vault_role(args, principal, true) {
            Ok(r) => r,
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        match self.vault.list_metadata(&role) {
            Ok(items) => {
                let rows: Vec<JsonValue> = items
                    .into_iter()
                    .map(|m| {
                        JsonValue::obj(vec![
                            ("secret_id", JsonValue::str_val(&m.secret_id)),
                            ("version", JsonValue::Int(m.version as i64)),
                            ("revoked", JsonValue::Bool(m.revoked)),
                            (
                                "fingerprint_prefix",
                                JsonValue::str_val(&m.fingerprint_prefix),
                            ),
                        ])
                    })
                    .collect();
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("count", JsonValue::Int(rows.len() as i64)),
                        ("secrets", JsonValue::Array(rows)),
                    ]),
                ))
            }
            Err(err) => {
                let (code, msg) = Self::map_secret_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_secret_issue_ref(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(ref_id) = args
            .get("ref_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `ref_id`",
                JsonValue::Null,
            ));
        };
        let Some(client_id) = args
            .get("client_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `client_id`",
                JsonValue::Null,
            ));
        };
        let Some(secret_id) = args
            .get("secret_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `secret_id`",
                JsonValue::Null,
            ));
        };
        let Some(allowed_destination) = args
            .get("allowed_destination")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `allowed_destination`",
                JsonValue::Null,
            ));
        };
        let Some(bound_session_id) = args
            .get("bound_session_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `bound_session_id`",
                JsonValue::Null,
            ));
        };
        let adapter = args
            .get("adapter")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("https");
        let remaining_uses = match Self::parse_opt_u64(args, "remaining_uses") {
            Ok(None) => 8,
            Ok(Some(n)) => match u32::try_from(n) {
                Ok(v) => v,
                Err(_) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        "`remaining_uses` exceeds u32 range",
                        JsonValue::Null,
                    ));
                }
            },
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let mut allowed_ops = BTreeSet::new();
        match args.get("ops") {
            None | Some(JsonValue::Null) => {
                allowed_ops.insert(CustodyOp::SignRequest);
                allowed_ops.insert(CustodyOp::InjectUpstreamHeader);
            }
            Some(JsonValue::Array(ops)) => {
                for op in ops {
                    let Some(op) = op.as_str() else {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "INVALID_ARGUMENT",
                            "each entry in `ops` must be a string",
                            JsonValue::Null,
                        ));
                    };
                    match op {
                        "sign_request" => {
                            allowed_ops.insert(CustodyOp::SignRequest);
                        }
                        "mint_token" => {
                            allowed_ops.insert(CustodyOp::MintShortLivedToken);
                        }
                        "inject_upstream_header" => {
                            allowed_ops.insert(CustodyOp::InjectUpstreamHeader);
                        }
                        other => {
                            return DispatchOutcome::Reply(Self::err_envelope(
                                request_id,
                                posture,
                                surface,
                                "INVALID_ARGUMENT",
                                &format!("unknown custody op `{other}`"),
                                JsonValue::Null,
                            ));
                        }
                    }
                }
            }
            Some(_) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    "`ops` must be an array of strings",
                    JsonValue::Null,
                ));
            }
        }
        let role = match Self::parse_vault_role(args, principal, true) {
            Ok(r) => r,
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let cred = CredentialRef {
            ref_id: ref_id.to_string(),
            client_id: client_id.to_string(),
            secret_id: secret_id.to_string(),
            adapter: adapter.to_string(),
            allowed_destination: allowed_destination.to_string(),
            allowed_ops,
            bound_session_id: bound_session_id.to_string(),
            remaining_uses,
        };
        match self.vault.issue_credential_ref(&role, cred) {
            Ok(()) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("ref_id", JsonValue::str_val(ref_id)),
                    ("client_id", JsonValue::str_val(client_id)),
                    ("secret_id", JsonValue::str_val(secret_id)),
                    (
                        "allowed_destination",
                        JsonValue::str_val(allowed_destination),
                    ),
                    ("bound_session_id", JsonValue::str_val(bound_session_id)),
                    ("remaining_uses", JsonValue::Int(i64::from(remaining_uses))),
                ]),
            )),
            Err(err) => {
                let (code, msg) = Self::map_secret_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_secret_sign(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(ref_id) = args
            .get("ref_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `ref_id`",
                JsonValue::Null,
            ));
        };
        let Some(destination) = args
            .get("destination")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `destination`",
                JsonValue::Null,
            ));
        };
        let Some(session_binding) = args
            .get("session_binding")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `session_binding`",
                JsonValue::Null,
            ));
        };
        let Some(payload_digest) = args
            .get("payload_digest")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `payload_digest`",
                JsonValue::Null,
            ));
        };
        let client_id = args
            .get("client_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(principal);
        let role = match Self::parse_vault_role(args, principal, false) {
            Ok(r) => r,
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let req = BrokerSignRequest {
            ref_id: ref_id.to_string(),
            client_id: client_id.to_string(),
            session_binding: session_binding.to_string(),
            destination: destination.to_string(),
            payload_digest: payload_digest.to_string(),
        };
        match self.vault.broker_sign(&role, &req) {
            Ok(rcpt) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("secret_id", JsonValue::str_val(&rcpt.secret_id)),
                    ("secret_version", JsonValue::Int(rcpt.secret_version as i64)),
                    ("destination", JsonValue::str_val(&rcpt.destination)),
                    ("session_binding", JsonValue::str_val(&rcpt.session_binding)),
                    ("signature_hex", JsonValue::str_val(&rcpt.signature_hex)),
                    ("posture", JsonValue::str_val(&rcpt.posture)),
                ]),
            )),
            Err(err) => {
                let (code, msg) = Self::map_secret_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_secret_rotate(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(secret_id) = args
            .get("secret_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `secret_id`",
                JsonValue::Null,
            ));
        };
        let Some(value) = args
            .get("value")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `value`",
                JsonValue::Null,
            ));
        };
        let role = match Self::parse_vault_role(args, principal, true) {
            Ok(r) => r,
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        match self
            .vault
            .rotate_secret(&role, secret_id, value.as_bytes().to_vec())
        {
            Ok(version) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("secret_id", JsonValue::str_val(secret_id)),
                    ("version", JsonValue::Int(version as i64)),
                    ("rotated", JsonValue::Bool(true)),
                ]),
            )),
            Err(err) => {
                let (code, msg) = Self::map_secret_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_secret_revoke(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(secret_id) = args
            .get("secret_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `secret_id`",
                JsonValue::Null,
            ));
        };
        let role = match Self::parse_vault_role(args, principal, true) {
            Ok(r) => r,
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        match self.vault.revoke_secret(&role, secret_id) {
            Ok(()) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("secret_id", JsonValue::str_val(secret_id)),
                    ("revoked", JsonValue::Bool(true)),
                ]),
            )),
            Err(err) => {
                let (code, msg) = Self::map_secret_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_secret_export_raw(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let secret_id = args
            .get("secret_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let role = match Self::parse_vault_role(args, principal, false) {
            Ok(r) => r,
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        match self.vault.request_raw_bytes(&role, secret_id) {
            Ok(_) => unreachable!("SecretsVault::request_raw_bytes always fails closed"),
            Err(err) => {
                let (code, msg) = Self::map_secret_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::obj(vec![("secret_id", JsonValue::str_val(secret_id))]),
                ))
            }
        }
    }

    /// Pure-R0 demonstrably read-only health check (`REL.05` / `fos-v8ia7`).
    /// Never writes to Witness, Atlas, Depot, or any service socket!
    fn handle_plane_doctor(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
    ) -> DispatchOutcome {
        let report = match diagnose_profile_readonly(self.jail.root(), false) {
            Ok(r) => r,
            Err(e) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "DOCTOR_ERROR",
                    &e.to_string(),
                    JsonValue::Null,
                ));
            }
        };
        let services_total = self.services.len();
        let services_ready = self
            .services
            .values()
            .filter(|s| s.state == "ready" && s.pid.is_some())
            .count();
        let findings: Vec<JsonValue> = report
            .findings
            .into_iter()
            .map(|f| {
                JsonValue::obj(vec![
                    ("check_id", JsonValue::str_val(&f.check_id)),
                    ("invariant", JsonValue::str_val(&f.invariant)),
                    ("status", JsonValue::str_val(f.status.as_str())),
                    ("severity", JsonValue::str_val(&f.severity)),
                    ("detail", JsonValue::str_val(&f.detail)),
                    (
                        "repair_action",
                        f.repair_action
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::str_val),
                    ),
                    (
                        "missing_prerequisites",
                        JsonValue::Array(
                            f.missing_prerequisites
                                .into_iter()
                                .map(|s| JsonValue::str_val(&s))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                (
                    "overall_status",
                    JsonValue::str_val(report.overall_status.as_str()),
                ),
                (
                    "observed_reads",
                    JsonValue::Int(report.observed_reads as i64),
                ),
                (
                    "observed_writes",
                    JsonValue::Int(report.observed_writes as i64),
                ),
                (
                    "pre_tree_digest",
                    JsonValue::str_val(&report.pre_tree_digest),
                ),
                (
                    "post_tree_digest",
                    JsonValue::str_val(&report.post_tree_digest),
                ),
                ("tree_unchanged", JsonValue::Bool(report.tree_unchanged)),
                ("services_total", JsonValue::Int(services_total as i64)),
                ("services_ready", JsonValue::Int(services_ready as i64)),
                (
                    "revoked_service_tokens",
                    JsonValue::Int(self.revoked_service_tokens.len() as i64),
                ),
                ("logs", self.logs_json()),
                ("findings", JsonValue::Array(findings)),
            ]),
        ))
    }

    fn map_config_err(err: ConfigError) -> (&'static str, String, JsonValue) {
        match err {
            ConfigError::UnknownKey(k) => (
                "UNKNOWN_KEY",
                format!("unknown config key `{k}`"),
                JsonValue::obj(vec![("key", JsonValue::str_val(&k))]),
            ),
            ConfigError::SchemaViolation(msg) => ("SCHEMA_VIOLATION", msg, JsonValue::Null),
            ConfigError::OwnerPermissionDenied { key, caller, owner } => (
                "OWNER_PERMISSION_DENIED",
                format!("key `{key}` owned by `{owner}`, caller `{caller}` refused"),
                JsonValue::obj(vec![
                    ("key", JsonValue::str_val(&key)),
                    ("caller", JsonValue::str_val(&caller)),
                    ("owner", JsonValue::str_val(&owner)),
                ]),
            ),
            ConfigError::AuthorityHeadMismatch {
                expected,
                current,
                intervening,
            } => (
                "AUTHORITY_HEAD_MISMATCH",
                format!("expected authority_head `{expected}` does not match current `{current}`"),
                JsonValue::obj(vec![
                    ("expected_head", JsonValue::str_val(&expected)),
                    ("current_head", JsonValue::str_val(&current)),
                    (
                        "intervening_revisions",
                        JsonValue::Int(intervening.len() as i64),
                    ),
                ]),
            ),
            ConfigError::SharedEarlyConfigFrozenDuringImageTrial(k) => (
                "EARLY_BOOT_CONFIG_FROZEN",
                format!("early-boot key `{k}` frozen during image trial"),
                JsonValue::obj(vec![("key", JsonValue::str_val(&k))]),
            ),
            ConfigError::TrialAlreadyActive(tid) => (
                "TRIAL_ALREADY_ACTIVE",
                format!("guarded config trial `{tid}` is already active"),
                JsonValue::obj(vec![("trial_id", JsonValue::str_val(&tid))]),
            ),
            ConfigError::NoActiveTrial => (
                "NO_ACTIVE_TRIAL",
                "no active guarded config trial".into(),
                JsonValue::Null,
            ),
            ConfigError::GeneratedViewReadOnly(msg) => {
                ("GENERATED_VIEW_READ_ONLY", msg, JsonValue::Null)
            }
            ConfigError::UnknownRevision(r) => (
                "UNKNOWN_REVISION",
                format!("unknown config revision {r}"),
                JsonValue::obj(vec![("revision", JsonValue::Int(r as i64))]),
            ),
            ConfigError::ValuesNotRecorded(keys) => {
                let keys = keys.iter().map(JsonValue::str_val).collect();
                (
                    "CONFIG_VALUES_NOT_RECORDED",
                    "this log is from before the values of a change were recorded. Set the keys again, or roll back to revision 0".into(),
                    JsonValue::obj(vec![("keys", JsonValue::Array(keys))]),
                )
            }
            ConfigError::Plane(e) => Self::map_record_err(&e),
        }
    }

    fn parse_config_changes(
        &self,
        args: &JsonValue,
    ) -> Result<BTreeMap<String, ConfigValue>, (&'static str, String)> {
        let Some(JsonValue::Object(map)) = args.get("changes") else {
            return Err(("INVALID_ARGUMENT", "missing `changes` object".into()));
        };
        let coerce = Self::parse_opt_bool(args, "coerce_strings")
            .map_err(|msg| ("INVALID_ARGUMENT", msg))?
            .unwrap_or(false);
        let mut out = BTreeMap::new();
        for (k, v) in map {
            let parsed = match v {
                JsonValue::Int(n) if *n >= 0 => ConfigValue::Uint(*n as u64),
                JsonValue::Int(n) => {
                    return Err((
                        "SCHEMA_VIOLATION",
                        format!("key `{k}` negative integer {n} not allowed"),
                    ));
                }
                JsonValue::Bool(b) => ConfigValue::Bool(*b),
                JsonValue::Str(s) => {
                    if coerce && let Some(spec) = self.config.schema().get(k) {
                        match spec.default {
                            ConfigValue::Uint(_) => match s.parse::<u64>() {
                                Ok(n) => ConfigValue::Uint(n),
                                Err(_) => ConfigValue::Text(s.clone()),
                            },
                            ConfigValue::Bool(_) => match s.as_str() {
                                "true" => ConfigValue::Bool(true),
                                "false" => ConfigValue::Bool(false),
                                _ => ConfigValue::Text(s.clone()),
                            },
                            ConfigValue::Text(_) => ConfigValue::Text(s.clone()),
                        }
                    } else {
                        ConfigValue::Text(s.clone())
                    }
                }
                _ => {
                    return Err((
                        "SCHEMA_VIOLATION",
                        format!("key `{k}` unsupported JSON value type"),
                    ));
                }
            };
            out.insert(k.clone(), parsed);
        }
        self.refuse_protected(out.values().filter_map(ConfigValue::as_str))
            .map_err(|e| (e.code, e.message))?;
        Ok(out)
    }

    fn handle_config_get(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let filter_key = args
            .get("key")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty());
        if let Some(k) = filter_key
            && !self.config.schema().contains_key(k)
        {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "UNKNOWN_KEY",
                &format!("unknown config key `{k}`"),
                JsonValue::obj(vec![("key", JsonValue::str_val(k))]),
            ));
        }
        let mut entries = Vec::new();
        for (k, spec) in self.config.schema() {
            if let Some(fk) = filter_key
                && fk != k
            {
                continue;
            }
            let value = self.config.effective(k);
            entries.push(JsonValue::obj(vec![
                ("key", JsonValue::str_val(k)),
                ("kind", JsonValue::str_val(spec.default.kind_name())),
                ("value", value.map_or(JsonValue::Null, ConfigValue::to_json)),
                ("owner", JsonValue::str_val(&spec.owner_principal)),
                ("guarded", JsonValue::Bool(spec.guarded)),
                ("requires_restart", JsonValue::Bool(spec.requires_restart)),
                ("early_boot_shared", JsonValue::Bool(spec.early_boot_shared)),
            ]));
        }
        let active_trial = self.config.active_trial().map_or(JsonValue::Null, |t| {
            let outcome = match t.outcome {
                TrialOutcome::Pending => "pending",
                TrialOutcome::Confirmed => "confirmed",
                TrialOutcome::Reverted => "reverted",
            };
            JsonValue::obj(vec![
                ("trial_id", JsonValue::str_val(&t.trial_id)),
                ("trial_revision", JsonValue::Int(t.trial_revision as i64)),
                ("lkg_revision", JsonValue::Int(t.lkg_revision as i64)),
                ("deadline_tick", JsonValue::Int(t.deadline_tick as i64)),
                ("outcome", JsonValue::str_val(outcome)),
            ])
        });
        let lost = self.config.values_not_recorded();
        let lost = lost.iter().map(JsonValue::str_val).collect();
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("values_not_recorded", JsonValue::Array(lost)),
                ("revision", JsonValue::Int(self.config.revision() as i64)),
                (
                    "authority_head",
                    JsonValue::str_val(self.config.authority_head()),
                ),
                (
                    "history_len",
                    JsonValue::Int(self.config.history().len() as i64),
                ),
                (
                    "spent_authority_units",
                    JsonValue::Int(self.config.spent_authority_units() as i64),
                ),
                (
                    "views_digest",
                    JsonValue::str_val(&self.config.generated_views().views_digest),
                ),
                ("active_trial", active_trial),
                ("entries", JsonValue::Array(entries)),
            ]),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_config_commit(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(expected_head) = args
            .get("expected_head")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `expected_head`",
                JsonValue::Null,
            ));
        };
        let changes = match self.parse_config_changes(args) {
            Ok(c) => c,
            Err((code, msg)) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let spent = match self.spend_approval(
            request_id,
            posture,
            surface,
            op_id,
            principal,
            args,
            "config.commit",
        ) {
            Ok(spent) => spent,
            Err(refusal) => return refusal,
        };
        let rev = match self.config.commit_batch(
            &mut self.witness,
            op_id,
            principal,
            expected_head,
            changes,
        ) {
            Ok(r) => r,
            Err(err) => {
                let (code, mut msg, det) = Self::map_config_err(err);
                msg += &self.return_approval(op_id, principal, spent);
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id, posture, surface, code, &msg, det,
                ));
            }
        };
        if let Err(e) = self.show_recorded() {
            return DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e));
        }
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("revision", JsonValue::Int(rev.revision as i64)),
                ("prev_head", JsonValue::str_val(&rev.prev_head)),
                ("new_head", JsonValue::str_val(&rev.new_head)),
                ("principal", JsonValue::str_val(&rev.principal)),
                ("kind", JsonValue::str_val(rev.kind.as_str())),
                (
                    "views_digest",
                    JsonValue::str_val(&self.config.generated_views().views_digest),
                ),
            ]),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_config_rollback(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(target_rev) = args.get("target_revision").and_then(JsonValue::as_u64) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing unsigned integer `target_revision`",
                JsonValue::Null,
            ));
        };
        let method = "config.rollback";
        let spent = match self
            .spend_approval(request_id, posture, surface, op_id, principal, args, method)
        {
            Ok(spent) => spent,
            Err(refusal) => return refusal,
        };
        let rev =
            match self
                .config
                .rollback_to_revision(&mut self.witness, op_id, principal, target_rev)
            {
                Ok(r) => r,
                Err(err) => {
                    let (code, mut msg, det) = Self::map_config_err(err);
                    msg += &self.return_approval(op_id, principal, spent);
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id, posture, surface, code, &msg, det,
                    ));
                }
            };
        if let Err(e) = self.show_recorded() {
            return DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e));
        }
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("revision", JsonValue::Int(rev.revision as i64)),
                ("restored_from", JsonValue::Int(target_rev as i64)),
                ("prev_head", JsonValue::str_val(&rev.prev_head)),
                ("new_head", JsonValue::str_val(&rev.new_head)),
                (
                    "history_len",
                    JsonValue::Int(self.config.history().len() as i64),
                ),
                (
                    "views_digest",
                    JsonValue::str_val(&self.config.generated_views().views_digest),
                ),
            ]),
        ))
    }

    fn handle_config_trial_start(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(trial_id) = args
            .get("trial_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `trial_id`",
                JsonValue::Null,
            ));
        };
        let Some(expected_head) = args
            .get("expected_head")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing non-empty `expected_head`",
                JsonValue::Null,
            ));
        };
        let deadline_tick = match Self::parse_opt_u64(args, "deadline_tick") {
            Ok(opt) => opt.unwrap_or(100),
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let changes = match self.parse_config_changes(args) {
            Ok(c) => c,
            Err((code, msg)) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        if let Err(e) = self.refuse_protected([trial_id]) {
            return Self::refusal(request_id, posture, surface, &e);
        }
        let trial_op_id = trial_op_id(trial_id);
        if self.atlas.operations.contains_key(&trial_op_id) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "OP_ID_CONFLICT",
                "trial_id already exists in Witness operation ledger",
                JsonValue::obj(vec![("op_id", JsonValue::str_val(&trial_op_id))]),
            ));
        }
        let trial = match self.config.start_config_trial(
            &mut self.witness,
            trial_id,
            principal,
            expected_head,
            changes,
            deadline_tick,
        ) {
            Ok(t) => t,
            Err(err) => {
                let (code, msg, det) = Self::map_config_err(err);
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id, posture, surface, code, &msg, det,
                ));
            }
        };
        if let Err(e) = self.show_recorded() {
            return DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e));
        }
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("trial_id", JsonValue::str_val(&trial.trial_id)),
                (
                    "trial_revision",
                    JsonValue::Int(trial.trial_revision as i64),
                ),
                ("trial_head", JsonValue::str_val(&trial.trial_head)),
                ("lkg_revision", JsonValue::Int(trial.lkg_revision as i64)),
                ("lkg_head", JsonValue::str_val(&trial.lkg_head)),
                ("deadline_tick", JsonValue::Int(trial.deadline_tick as i64)),
                ("outcome", JsonValue::str_val("pending")),
            ]),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_config_trial_eval(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(now_tick) = args.get("now_tick").and_then(JsonValue::as_u64) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing unsigned integer `now_tick`",
                JsonValue::Null,
            ));
        };
        let health_credited = match Self::parse_opt_bool(args, "health_credited") {
            Ok(opt) => opt.unwrap_or(false),
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let outcome = match self.config.evaluate_trial_cut(
            &mut self.witness,
            op_id,
            principal,
            now_tick,
            health_credited,
        ) {
            Ok(o) => o,
            Err(err) => {
                let (code, msg, det) = Self::map_config_err(err);
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id, posture, surface, code, &msg, det,
                ));
            }
        };
        if let Err(e) = self.show_recorded() {
            return DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e));
        }
        let outcome_str = match outcome {
            TrialOutcome::Pending => "pending",
            TrialOutcome::Confirmed => "confirmed",
            TrialOutcome::Reverted => "reverted",
        };
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("outcome", JsonValue::str_val(outcome_str)),
                ("revision", JsonValue::Int(self.config.revision() as i64)),
                (
                    "authority_head",
                    JsonValue::str_val(self.config.authority_head()),
                ),
                (
                    "history_len",
                    JsonValue::Int(self.config.history().len() as i64),
                ),
                (
                    "views_digest",
                    JsonValue::str_val(&self.config.generated_views().views_digest),
                ),
            ]),
        ))
    }

    fn write_readonly_view_file(
        ws_jail: &WorkspaceJail,
        etc_rel: &str,
        name: &str,
        contents: &str,
    ) -> Result<(), WorkflowError> {
        let dest_rel = format!("{etc_rel}/{name}");
        let (_, dest) = ws_jail.resolve_rel(&dest_rel)?;
        if let Ok(meta) = fs::symlink_metadata(&dest)
            && !meta.is_file()
        {
            return Err(WorkflowError::new(
                "WORKSPACE_ESCAPE_REFUSED",
                format!("refusing to overwrite non-regular view path `{dest_rel}`"),
                JsonValue::Null,
            ));
        }
        durable::replace(&dest, contents.as_bytes(), Some(0o444)).map_err(|e| {
            WorkflowError::new(e.code(), format!("write {name}: {e}"), JsonValue::Null)
        })
    }

    fn handle_config_views(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let lost = self.config.values_not_recorded();
        if !lost.is_empty() {
            let (code, msg, det) = Self::map_config_err(ConfigError::ValuesNotRecorded(lost));
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id, posture, surface, code, &msg, det,
            ));
        }
        let views = self.config.generated_views().clone();
        let mut synced_zone: Option<String> = None;
        if let Some(zone) = args
            .get("zone")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        {
            if !zone
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &format!("invalid zone name `{zone}`"),
                    JsonValue::Null,
                ));
            }
            let Some(ws_root) = self.workspace_root.as_deref() else {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "WORKSPACE_NOT_BOUND",
                    "hosted server has no bound workspace_root",
                    JsonValue::Null,
                ));
            };
            let zone_rel = format!("zones/{zone}");
            let ws_jail = match WorkspaceJail::open(ws_root) {
                Ok(j) => j,
                Err(err) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        err.code,
                        &err.message,
                        err.details,
                    ));
                }
            };
            let zone_dir = match ws_jail.resolve_rel(&zone_rel) {
                Ok((_, p)) => p,
                Err(err) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        err.code,
                        &err.message,
                        err.details,
                    ));
                }
            };
            match fs::symlink_metadata(&zone_dir) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "WORKSPACE_ESCAPE_REFUSED",
                        &format!("zone directory `{zone_rel}` must be a real directory"),
                        JsonValue::Null,
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "ZONE_NOT_FOUND",
                        &format!("materialized zone directory `{zone_rel}` does not exist"),
                        JsonValue::Null,
                    ));
                }
                Err(e) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "IO_ERROR",
                        &format!("stat zone dir: {e}"),
                        JsonValue::Null,
                    ));
                }
            }
            let etc_rel = format!("{zone_rel}/etc");
            let etc_dir = match ws_jail.resolve_rel(&etc_rel) {
                Ok((_, p)) => p,
                Err(err) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        err.code,
                        &err.message,
                        err.details,
                    ));
                }
            };
            let missing = match fs::symlink_metadata(&etc_dir) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "WORKSPACE_ESCAPE_REFUSED",
                        &format!("zone `{etc_rel}` must be a real directory"),
                        JsonValue::Null,
                    ));
                }
                Ok(_) => false,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(e) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "IO_ERROR",
                        &format!("stat zone etc dir: {e}"),
                        JsonValue::Null,
                    ));
                }
            };
            // The files change in the workspace, so the log says so before and after.
            let fields = JsonValue::obj(vec![
                ("method", JsonValue::str_val("config.views")),
                ("zone", JsonValue::str_val(zone)),
                ("views_digest", JsonValue::str_val(&views.views_digest)),
            ]);
            let begun = fields.clone();
            if let Err(e) = self.record_and_apply(op_id, principal, WitnessKind::OpIntent, begun) {
                return DispatchOutcome::Reply(Self::record_error(
                    request_id, posture, surface, &e,
                ));
            }
            if missing && let Err(e) = durable::create_dirs(&etc_dir) {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    e.code(),
                    &format!("create zone etc dir: {e}"),
                    JsonValue::Null,
                ));
            }
            for (fname, body) in [
                ("resolv.conf", views.resolv_conf.as_str()),
                ("hosts", views.hosts.as_str()),
                ("passwd", views.passwd.as_str()),
            ] {
                if let Err(err) = Self::write_readonly_view_file(&ws_jail, &etc_rel, fname, body) {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        err.code,
                        &err.message,
                        err.details,
                    ));
                }
            }
            let done = self.record_and_apply(op_id, principal, WitnessKind::OpCommit, fields);
            if let Err(e) = done {
                return DispatchOutcome::Reply(Self::record_error(
                    request_id, posture, surface, &e,
                ));
            }
            synced_zone = Some(zone.to_string());
        }
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("revision", JsonValue::Int(self.config.revision() as i64)),
                ("authority_head", JsonValue::str_val(&views.authority_head)),
                ("views_digest", JsonValue::str_val(&views.views_digest)),
                ("resolv_conf", JsonValue::str_val(&views.resolv_conf)),
                ("hosts", JsonValue::str_val(&views.hosts)),
                ("passwd", JsonValue::str_val(&views.passwd)),
                (
                    "synced_zone",
                    synced_zone
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::str_val),
                ),
            ]),
        ))
    }

    fn handle_config_import_view(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let view_name = args
            .get("view")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("resolv.conf");
        let contents = args
            .get("contents")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        match self
            .config
            .attempt_reverse_import_generated_view(view_name, contents)
        {
            Ok(()) => unreachable!("generated views are strictly one-way read-only"),
            Err(err) => {
                let (code, msg, det) = Self::map_config_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id, posture, surface, code, &msg, det,
                ))
            }
        }
    }

    /// Pure-R0 truthful host confinement probe (`HST.03` / `fos-9is0m`).
    fn handle_plane_confinement(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let mut overrides = ProbeOverrides::active_broker();
        match Self::parse_opt_string_vec(args, "hidden_features", true) {
            Ok(Some(feats)) => {
                for feat in feats {
                    overrides.hidden_features.insert(feat);
                }
            }
            Ok(None) => {}
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        }
        let report = probe_host_confinement(&overrides);
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            report.to_json(),
        ))
    }

    /// A path as the audit records name it. A file of the workspace has one name
    /// there, also when a caller gives its place on this machine.
    fn audited_place(&self, path: &str) -> String {
        let Some(place) = normalize_absolute_subtree(path) else {
            return path.to_owned();
        };
        let root = self.workspace_root.as_deref().and_then(Path::to_str);
        let inside = root.and_then(|root| place.strip_prefix(root));
        match inside.filter(|rest| rest.is_empty() || rest.starts_with('/')) {
            Some(rest) => format!("/workspace{rest}"),
            None => place,
        }
    }

    /// What a certificate speaks about, and what it says nothing about.
    fn audit_coverage(checkpoint: &AuditCheckpoint) -> JsonValue {
        let places = checkpoint.coverage.places.iter();
        JsonValue::obj(vec![
            (
                "changes_through_this_server_under",
                JsonValue::Array(places.map(JsonValue::str_val).collect()),
            ),
            ("changes_past_this_server", JsonValue::Bool(false)),
            ("reads", JsonValue::Bool(false)),
            ("network_sends", JsonValue::Bool(checkpoint.coverage.sends)),
        ])
    }

    fn handle_audit_record(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        caller: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        if let Some(claimed) = args.get("principal") {
            match claimed.as_str().filter(|s| !s.is_empty()) {
                Some(p) if p == caller => {}
                Some(_) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "PERMISSION_DENIED",
                        "cannot record audit events for a different principal",
                        JsonValue::Null,
                    ));
                }
                None if matches!(claimed, JsonValue::Null) => {}
                None => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        "invalid `principal`",
                        JsonValue::Null,
                    ));
                }
            }
        }
        let delegated_from = args
            .get("delegated_from")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty());
        let Some(handle_id) = args
            .get("handle_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `handle_id`",
                JsonValue::Null,
            ));
        };
        let Some(subtree) = args
            .get("subtree")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `subtree`",
                JsonValue::Null,
            ));
        };
        let Some(kind) = args
            .get("kind")
            .and_then(JsonValue::as_str)
            .and_then(AuditEffectKind::parse)
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "invalid or missing `kind` (read_subtree|write_subtree|send_network|delegate_handle|retire_handle)",
                JsonValue::Null,
            ));
        };
        let sink = args
            .get("sink")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty());
        let place = self.audited_place(subtree);
        let mut fields = vec![
            ("handle_id", JsonValue::str_val(handle_id)),
            ("subtree", JsonValue::str_val(&place)),
            ("kind", JsonValue::str_val(kind.as_str())),
        ];
        let optional = [("delegated_from", delegated_from), ("sink", sink)];
        for (key, value) in optional {
            fields.extend(value.map(|value| (key, JsonValue::str_val(value))));
        }
        if let Err(e) = self.record_change(op_id, caller, "audit.record", fields) {
            return Self::refusal(request_id, posture, surface, &e);
        }
        let Some(rec) = self.audit.last() else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "WITNESS_ERROR",
                "the report is recorded, and the audit records do not show it",
                JsonValue::Null,
            ));
        };
        let leaf_digest = rec.leaf_digest();
        let merkle_root = self.audit.merkle_root();
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("seq", JsonValue::Int(rec.seq as i64)),
                ("principal", JsonValue::str_val(&rec.principal)),
                (
                    "delegated_from",
                    rec.delegated_from
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::str_val),
                ),
                ("handle_id", JsonValue::str_val(&rec.handle_id)),
                ("subtree", JsonValue::str_val(&rec.subtree)),
                (
                    "sink",
                    rec.sink
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::str_val),
                ),
                ("kind", JsonValue::str_val(rec.kind.as_str())),
                ("leaf_digest", JsonValue::str_val(&leaf_digest)),
                ("merkle_root", JsonValue::str_val(&merkle_root)),
            ]),
        ))
    }

    fn handle_audit_checkpoint(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
    ) -> DispatchOutcome {
        let ckpt = self.audit.create_checkpoint();
        let scope_counts: BTreeMap<String, JsonValue> = ckpt
            .scope_counts
            .iter()
            .map(|(k, &v)| (k.clone(), JsonValue::Int(v as i64)))
            .collect();
        let retired: Vec<JsonValue> = ckpt
            .known_retired_handles
            .iter()
            .map(JsonValue::str_val)
            .collect();
        let gaps = ckpt.gaps.iter().map(|gap| {
            let who = gap.principal.as_ref();
            let origin = who.map_or("hosted-plane", String::as_str);
            JsonValue::obj(vec![
                ("principal", who.map_or(JsonValue::Null, JsonValue::str_val)),
                ("subtree", reply::untrusted(&gap.subtree, origin)),
                ("why", JsonValue::str_val(&gap.why)),
            ])
        });
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("start_seq", JsonValue::Int(ckpt.start_seq as i64)),
                ("end_seq", JsonValue::Int(ckpt.end_seq as i64)),
                ("merkle_root", JsonValue::str_val(&ckpt.merkle_root)),
                (
                    "checkpoint_digest",
                    JsonValue::str_val(&ckpt.checkpoint_digest),
                ),
                ("scope_counts", JsonValue::Object(scope_counts)),
                ("retired_handles", JsonValue::Array(retired)),
                ("covers", Self::audit_coverage(&ckpt)),
                ("gaps", JsonValue::Array(gaps.collect())),
            ]),
        ))
    }

    fn handle_audit_cert_use(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(root_principal) = args
            .get("root_principal")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `root_principal`",
                JsonValue::Null,
            ));
        };
        let allowed_sinks: BTreeSet<String> =
            match Self::parse_opt_string_vec(args, "allowed_sinks", true) {
                Ok(Some(items)) => items.into_iter().collect(),
                Ok(None) => BTreeSet::new(),
                Err(msg) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        &msg,
                        JsonValue::Null,
                    ));
                }
            };
        let tamper_omit_one = match Self::parse_opt_bool(args, "tamper_omit_one") {
            Ok(opt) => opt.unwrap_or(false),
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let ckpt = self.audit.create_checkpoint();
        let mut cert = self
            .audit
            .build_use_certificate(root_principal, allowed_sinks);
        if tamper_omit_one && !cert.receipts.is_empty() {
            cert.receipts.pop();
        }
        let verdict = WitnessAuditVerifier.verify_use(&cert, &ckpt);
        let (v_str, reason) = match verdict {
            CertificateVerdict::Verified => ("Verified", JsonValue::Null),
            CertificateVerdict::Refuted(r) => ("Refuted", JsonValue::str_val(&r)),
            CertificateVerdict::Withheld(r) => ("Withheld", JsonValue::str_val(&r)),
        };
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("root_principal", JsonValue::str_val(root_principal)),
                ("start_seq", JsonValue::Int(cert.start_seq as i64)),
                ("end_seq", JsonValue::Int(cert.end_seq as i64)),
                ("merkle_root", JsonValue::str_val(&cert.merkle_root)),
                ("receipt_count", JsonValue::Int(cert.receipts.len() as i64)),
                ("covers", Self::audit_coverage(&ckpt)),
                ("verdict", JsonValue::str_val(v_str)),
                ("reason", reason),
            ]),
        ))
    }

    fn handle_audit_cert_non_use(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(root_principal) = args
            .get("root_principal")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `root_principal`",
                JsonValue::Null,
            ));
        };
        let Some(protected_subtree) = args
            .get("protected_subtree")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `protected_subtree`",
                JsonValue::Null,
            ));
        };
        let tamper_truncate_start = match Self::parse_opt_u64(args, "tamper_truncate_start") {
            Ok(opt) => opt,
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let tamper_omit_retired = match Self::parse_opt_bool(args, "tamper_omit_retired") {
            Ok(opt) => opt.unwrap_or(false),
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let ckpt = self.audit.create_checkpoint();
        let place = self.audited_place(protected_subtree);
        let mut cert = self.audit.build_non_use_certificate(root_principal, &place);
        if let Some(t) = tamper_truncate_start {
            cert.observed_history_start = t;
        }
        if tamper_omit_retired {
            cert.retired_handles_included.clear();
        }
        let verdict = WitnessAuditVerifier.verify_non_use(&cert, &ckpt);
        let (v_str, reason) = match verdict {
            CertificateVerdict::Verified => ("Verified", JsonValue::Null),
            CertificateVerdict::Refuted(r) => ("Refuted", JsonValue::str_val(&r)),
            CertificateVerdict::Withheld(r) => ("Withheld", JsonValue::str_val(&r)),
        };
        let retired: Vec<JsonValue> = cert
            .retired_handles_included
            .iter()
            .map(JsonValue::str_val)
            .collect();
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("root_principal", JsonValue::str_val(root_principal)),
                ("protected_subtree", JsonValue::str_val(protected_subtree)),
                ("start_seq", JsonValue::Int(cert.start_seq as i64)),
                ("end_seq", JsonValue::Int(cert.end_seq as i64)),
                ("merkle_root", JsonValue::str_val(&cert.merkle_root)),
                (
                    "receipt_count",
                    JsonValue::Int(cert.receipts_in_scope.len() as i64),
                ),
                ("retired_handles_included", JsonValue::Array(retired)),
                ("covers", Self::audit_coverage(&ckpt)),
                ("verdict", JsonValue::str_val(v_str)),
                ("reason", reason),
            ]),
        ))
    }

    fn parse_clearance(s: &str) -> Option<ClearanceLevel> {
        match s {
            "public" => Some(ClearanceLevel::Public),
            "operator" => Some(ClearanceLevel::Operator),
            "private_secret" => Some(ClearanceLevel::PrivateSecret),
            _ => None,
        }
    }

    fn parse_boot_slot(s: &str) -> Option<BootSlot> {
        match s {
            "slot-a" => Some(BootSlot::SlotA),
            "slot-b" => Some(BootSlot::SlotB),
            _ => None,
        }
    }

    fn map_crash_err(err: CrashError) -> (&'static str, String) {
        let code = match &err {
            CrashError::UnauthorizedReader { .. } => "UNAUTHORIZED_READER",
            CrashError::VaultLocked => "VAULT_LOCKED",
            CrashError::WrongVaultKey => "WRONG_VAULT_KEY",
            CrashError::TamperedRecord => "TAMPERED_RECORD",
            CrashError::AlreadyHarvested(_) => "ALREADY_HARVESTED",
            CrashError::NotFound(_) => "CRASH_NOT_FOUND",
            CrashError::Io(_) => "IO_ERROR",
        };
        (code, err.to_string())
    }

    fn handle_crash_list(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
    ) -> DispatchOutcome {
        self.reap_all_exited();
        let items: Vec<JsonValue> = self
            .crashes
            .local_records()
            .values()
            .map(|r| CrashRecord::view_to_json(&r.view_for(ClearanceLevel::Public)))
            .collect();
        let harvested: Vec<JsonValue> = self
            .crashes
            .harvested_ids()
            .iter()
            .map(JsonValue::str_val)
            .collect();
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("count", JsonValue::Int(items.len() as i64)),
                (
                    "harvested_count",
                    JsonValue::Int(self.crashes.harvested_count() as i64),
                ),
                (
                    "pending_partition",
                    JsonValue::Bool(self.crashes.has_pending_partition()),
                ),
                (
                    "vault_unlocked",
                    JsonValue::Bool(self.crashes.vault_is_unlocked()),
                ),
                (
                    "external_egress_bytes",
                    JsonValue::Int(self.crashes.external_egress_bytes as i64),
                ),
                ("crashes", JsonValue::Array(items)),
                ("harvested_ids", JsonValue::Array(harvested)),
            ]),
        ))
    }

    fn handle_crash_view(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        self.reap_all_exited();
        let Some(crash_id) = args
            .get("crash_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `crash_id`",
                JsonValue::Null,
            ));
        };
        let clearance_s = match args.get("clearance") {
            None | Some(JsonValue::Null) => "public",
            Some(v) => match v.as_str() {
                Some(s) => s,
                None => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        "invalid `clearance` (public|operator|private_secret)",
                        JsonValue::Null,
                    ));
                }
            },
        };
        let Some(clearance) = Self::parse_clearance(clearance_s) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "invalid `clearance` (public|operator|private_secret)",
                JsonValue::Null,
            ));
        };
        let view_res = if clearance == ClearanceLevel::PrivateSecret {
            if !self.crashes.vault_is_unlocked() {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "VAULT_LOCKED",
                    "vault must be unlocked before reading private_secret crash clearance",
                    JsonValue::Null,
                ));
            }
            if self.crashes.harvested_ids().contains(crash_id) {
                // Cryptographically verify the unlocked crash vault key against the sealed
                // blob's AEAD/MAC instead of trusting `vault_is_unlocked()` alone.
                self.crashes.read_harvested_core_fault(
                    crash_id,
                    ClearanceLevel::PrivateSecret,
                    None,
                )
            } else {
                // Unharvested local crash payloads require authenticated operator unlock on
                // the primary SecretsVault (cannot be unlocked with an arbitrary crash key).
                let op_role = VaultRole::OperatorUnlock {
                    operator_id: principal.to_string(),
                };
                if self.vault.list_metadata(&op_role).is_err() {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "VAULT_LOCKED",
                        "operator secrets vault must be unlocked before reading unsealed private_secret crash payloads",
                        JsonValue::Null,
                    ));
                }
                self.crashes.view_local_crash(crash_id, clearance)
            }
        } else {
            self.crashes.view_local_crash(crash_id, clearance)
        };
        match view_res {
            Ok(view) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                CrashRecord::view_to_json(&view),
            )),
            Err(err) => {
                let (code, msg) = Self::map_crash_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_crash_seal_core(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(crash_id) = args
            .get("crash_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `crash_id`",
                JsonValue::Null,
            ));
        };
        let Some(vault_key) = args
            .get("vault_key")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `vault_key`",
                JsonValue::Null,
            ));
        };
        if !matches!(args, JsonValue::Object(fields) if fields.len() == 2) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "only crash_id and vault_key are accepted. Select a captured record from crash.list",
                JsonValue::Null,
            ));
        }
        let Some(record) = self
            .crashes
            .local_records()
            .get(crash_id)
            .filter(|r| matches!(r.origin, CrashOrigin::Worker(_)))
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "CRASH_NOT_FOUND",
                "no observed worker exit for that ID. Use crash.list",
                JsonValue::Null,
            ));
        };
        if self.crashes.harvested_ids().contains(crash_id) || self.crashes.partition_pending() {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "CRASH_CONFLICT",
                "record already harvested or partition awaiting harvest",
                JsonValue::Null,
            ));
        }
        // The hosted store uses a single partition. Zero is a sealing context
        // index, not an observed guest CPU.
        let blob = match SealedCrashBlob::try_seal(record, 0, vault_key, &record.record_digest) {
            Ok(blob) => blob,
            Err(err) => {
                let (code, msg) = Self::map_crash_err(err);
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let part_path = match self.jail.resolve_rel("crash_partition.sealed") {
            Ok(p) => p,
            Err(e) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "IO_ERROR",
                    &e.to_string(),
                    JsonValue::Null,
                ));
            }
        };
        let sealed = blob.ciphertext_hex.as_bytes();
        if let Err(e) = durable::replace(&part_path, sealed, Some(0o600)) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                e.code(),
                &format!("write sealed crash partition: {e}"),
                JsonValue::Null,
            ));
        }
        let plaintext_absent = record.private_payload.is_empty()
            || !blob.ciphertext_hex.contains(&record.private_payload);
        let digest = record.record_digest.clone();
        let mac_hex = blob.mac_hex.clone();
        let ct_bytes = blob.ciphertext_hex.len() / 2;
        let meta_only = blob.nested_fault_metadata_only;
        self.last_sealed_blob = Some(blob.clone());
        self.crashes.write_partition_blob(blob);
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("crash_id", JsonValue::str_val(crash_id)),
                ("record_digest", JsonValue::str_val(digest)),
                ("nested_fault_metadata_only", JsonValue::Bool(meta_only)),
                ("mac_hex", JsonValue::str_val(&mac_hex)),
                ("ciphertext_bytes", JsonValue::Int(ct_bytes as i64)),
                (
                    "plaintext_absent_in_blob",
                    JsonValue::Bool(plaintext_absent),
                ),
                (
                    "partition_path",
                    JsonValue::str_val(part_path.to_string_lossy().as_ref()),
                ),
                (
                    "external_egress_bytes",
                    JsonValue::Int(self.crashes.external_egress_bytes as i64),
                ),
            ]),
        ))
    }

    fn handle_crash_harvest(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let slot_s = match args.get("active_slot") {
            None | Some(JsonValue::Null) => "slot-a",
            Some(v) => match v.as_str() {
                Some(s) => s,
                None => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        "invalid `active_slot` (slot-a|slot-b)",
                        JsonValue::Null,
                    ));
                }
            },
        };
        let Some(active_slot) = Self::parse_boot_slot(slot_s) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "invalid `active_slot` (slot-a|slot-b)",
                JsonValue::Null,
            ));
        };
        let replay_last = match args.get("replay_last") {
            None | Some(JsonValue::Null) => false,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        "invalid `replay_last` (expected boolean)",
                        JsonValue::Null,
                    ));
                }
            },
        };
        let res = if replay_last {
            match self.last_sealed_blob.clone() {
                Some(blob) => self.crashes.harvest_explicit_blob(active_slot, blob),
                None => Err(CrashError::NotFound("no previous sealed blob".into())),
            }
        } else {
            self.crashes.harvest_on_fallback_boot(active_slot)
        };
        match res {
            Ok(harvested_id) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("crash_id", JsonValue::str_val(&harvested_id)),
                    ("active_slot", JsonValue::str_val(active_slot.as_str())),
                    (
                        "harvested_count",
                        JsonValue::Int(self.crashes.harvested_count() as i64),
                    ),
                    (
                        "external_egress_bytes",
                        JsonValue::Int(self.crashes.external_egress_bytes as i64),
                    ),
                ]),
            )),
            Err(err) => {
                let (code, msg) = Self::map_crash_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_crash_unlock_vault(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let lock_req = match args.get("lock") {
            None | Some(JsonValue::Null) => false,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        "invalid `lock` (expected boolean)",
                        JsonValue::Null,
                    ));
                }
            },
        };
        if lock_req {
            self.crashes.lock_vault();
            return DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("vault_unlocked", JsonValue::Bool(false)),
                    (
                        "external_egress_bytes",
                        JsonValue::Int(self.crashes.external_egress_bytes as i64),
                    ),
                ]),
            ));
        }
        let Some(key) = args
            .get("vault_key")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `vault_key`",
                JsonValue::Null,
            ));
        };
        self.crashes.unlock_vault(key);
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("vault_unlocked", JsonValue::Bool(true)),
                (
                    "external_egress_bytes",
                    JsonValue::Int(self.crashes.external_egress_bytes as i64),
                ),
            ]),
        ))
    }

    fn handle_crash_open_harvest(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(crash_id) = args
            .get("crash_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `crash_id`",
                JsonValue::Null,
            ));
        };
        let clearance_s = match args.get("clearance") {
            None | Some(JsonValue::Null) => "operator",
            Some(v) => match v.as_str() {
                Some(s) => s,
                None => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        "invalid `clearance` (public|operator|private_secret)",
                        JsonValue::Null,
                    ));
                }
            },
        };
        let Some(clearance) = Self::parse_clearance(clearance_s) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "invalid `clearance` (public|operator|private_secret)",
                JsonValue::Null,
            ));
        };
        let provided_key = match args.get("key") {
            None | Some(JsonValue::Null) => None,
            Some(v) => match v.as_str().filter(|s| !s.is_empty()) {
                Some(s) => Some(s),
                None => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        "invalid `key` (expected non-empty string)",
                        JsonValue::Null,
                    ));
                }
            },
        };
        match self
            .crashes
            .read_harvested_core_fault(crash_id, clearance, provided_key)
        {
            Ok(view) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                CrashRecord::view_to_json(&view),
            )),
            Err(err) => {
                let (code, msg) = Self::map_crash_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn parse_edge_kind(s: &str) -> Option<EdgeKind> {
        match s {
            "delegates" => Some(EdgeKind::Delegates),
            "owns_region" => Some(EdgeKind::OwnsRegion),
            "holds_capability" => Some(EdgeKind::HoldsCapability),
            "member_of_zone" => Some(EdgeKind::MemberOfZone),
            _ => None,
        }
    }

    fn handle_graph_add_node(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(id) = args
            .get("id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing node `id`",
                JsonValue::Null,
            ));
        };
        let Some(scope) = args
            .get("scope")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing node `scope`",
                JsonValue::Null,
            ));
        };
        let label = args.get("label").and_then(JsonValue::as_str).unwrap_or("");
        self.graph.add_node(id, scope, label);
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("id", JsonValue::str_val(id)),
                ("scope", JsonValue::str_val(scope)),
                ("label", JsonValue::str_val(label)),
                (
                    "cut_generation",
                    JsonValue::Int(self.graph.cut_generation as i64),
                ),
            ]),
        ))
    }

    fn handle_graph_add_edge(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(from) = args
            .get("from")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing edge `from`",
                JsonValue::Null,
            ));
        };
        let Some(to) = args
            .get("to")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing edge `to`",
                JsonValue::Null,
            ));
        };
        let Some(kind) = args
            .get("kind")
            .and_then(JsonValue::as_str)
            .and_then(Self::parse_edge_kind)
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "invalid edge `kind` (delegates|owns_region|holds_capability|member_of_zone)",
                JsonValue::Null,
            ));
        };
        let Some(scope) = args
            .get("scope")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing edge `scope`",
                JsonValue::Null,
            ));
        };
        self.graph.add_edge(from, to, kind, scope);
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("from", JsonValue::str_val(from)),
                ("to", JsonValue::str_val(to)),
                ("kind", JsonValue::str_val(kind.as_str())),
                ("scope", JsonValue::str_val(scope)),
                (
                    "cut_generation",
                    JsonValue::Int(self.graph.cut_generation as i64),
                ),
            ]),
        ))
    }

    fn handle_graph_query(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(root) = args
            .get("root")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `root`",
                JsonValue::Null,
            ));
        };
        let scopes: BTreeSet<String> = match Self::parse_opt_string_vec(args, "scopes", true) {
            Ok(Some(items)) if !items.is_empty() => items.into_iter().collect(),
            Ok(_) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    "at least one authorized scope is required in `scopes`",
                    JsonValue::Null,
                ));
            }
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let view = self.graph.query_reachable(&scopes, root);
        let (ref_nodes, ref_edges) = self.graph.reference_authorized_traversal(&scopes, root);
        let reference_equivalent =
            view.reachable_nodes == ref_nodes && view.reachable_edges == ref_edges;
        let nodes_json: Vec<JsonValue> = view
            .reachable_nodes
            .iter()
            .map(JsonValue::str_val)
            .collect();
        let edges_json: Vec<JsonValue> = view
            .reachable_edges
            .iter()
            .map(|(f, t, k)| {
                JsonValue::obj(vec![
                    ("from", JsonValue::str_val(f)),
                    ("to", JsonValue::str_val(t)),
                    ("kind", JsonValue::str_val(k.as_str())),
                ])
            })
            .collect();
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("root", JsonValue::str_val(root)),
                ("cut_generation", JsonValue::Int(view.cut_generation as i64)),
                ("reachable_nodes", JsonValue::Array(nodes_json)),
                ("reachable_edges", JsonValue::Array(edges_json)),
                (
                    "visible_nodes_scanned",
                    JsonValue::Int(view.charge.visible_nodes_scanned as i64),
                ),
                (
                    "visible_edges_scanned",
                    JsonValue::Int(view.charge.visible_edges_scanned as i64),
                ),
                ("fuel_units", JsonValue::Int(view.charge.fuel_units as i64)),
                ("digest", JsonValue::str_val(&view.digest)),
                (
                    "reference_equivalent",
                    JsonValue::Bool(reference_equivalent),
                ),
            ]),
        ))
    }

    fn map_identity_err(err: IdentityError) -> (&'static str, String) {
        let code = match &err {
            IdentityError::EnrollmentAlreadyConsumed(_) => "ENROLLMENT_ALREADY_CONSUMED",
            IdentityError::EnrollmentHostMismatch => "ENROLLMENT_HOST_MISMATCH",
            IdentityError::DistinctKeysRequired => "DISTINCT_KEYS_REQUIRED",
            IdentityError::RemotePasswordAuthForbidden => "REMOTE_PASSWORD_AUTH_FORBIDDEN",
            IdentityError::UnknownKey(_) => "UNKNOWN_KEY",
            IdentityError::KeyRevokedAuthoritatively(_) => "KEY_REVOKED_AUTHORITATIVELY",
            IdentityError::DelegatedKeyRevokedBeforeBind(_) => "DELEGATED_KEY_REVOKED_BEFORE_BIND",
            IdentityError::ConsoleRecoveryKeyForbiddenRemotely => {
                "CONSOLE_RECOVERY_KEY_FORBIDDEN_REMOTELY"
            }
            IdentityError::RecoveryEpochMismatch { .. } => "RECOVERY_EPOCH_MISMATCH",
            IdentityError::SelfApprovalForbidden => "SELF_APPROVAL_FORBIDDEN",
            IdentityError::KeyRoleForbidden(_) => "KEY_ROLE_FORBIDDEN",
            IdentityError::AuthorityUnavailable(_) => "AUTHORITY_UNAVAILABLE",
            IdentityError::MissingModelIdentityField => "MISSING_MODEL_IDENTITY_FIELD",
            IdentityError::UntaggedDeclaredModel(_) => "UNTAGGED_DECLARED_MODEL",
            IdentityError::IncompleteAttribution(_) => "INCOMPLETE_ATTRIBUTION",
            IdentityError::Witness(_) => "WITNESS_ERROR",
        };
        (code, err.to_string())
    }

    fn handle_identity_enroll(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let req_str = |k: &str| {
            args.get(k)
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let (
            Some(enrollment_id),
            Some(login_key_id),
            Some(login_pubkey_fp),
            Some(approval_key_id),
            Some(approval_pubkey_fp),
            Some(recovery_key_id),
            Some(recovery_pubkey_fp),
        ) = (
            req_str("enrollment_id"),
            req_str("login_key_id"),
            req_str("login_fp"),
            req_str("approval_key_id"),
            req_str("approval_fp"),
            req_str("recovery_key_id"),
            req_str("recovery_fp"),
        )
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing enrollment_id or distinct login/approval/recovery key IDs and fingerprints",
                JsonValue::Null,
            ));
        };
        let host_id = req_str("host_id").unwrap_or_else(|| "frankenos-hosted".to_string());
        let host_challenge =
            req_str("host_challenge").unwrap_or_else(|| "host-chal-v1".to_string());
        let measured_image_digest =
            req_str("measured_image_digest").unwrap_or_else(|| blake3_hex(b"hosted-image-v1"));
        let manifest = FirstAuthorityManifest {
            enrollment_id: enrollment_id.clone(),
            host_id,
            host_challenge,
            measured_image_digest,
            login_key_id: login_key_id.clone(),
            login_pubkey_fp,
            approval_key_id: approval_key_id.clone(),
            approval_pubkey_fp,
            recovery_key_id: recovery_key_id.clone(),
            recovery_pubkey_fp,
        };
        match self.identity.enroll_first_authority(&manifest) {
            Ok(anchor) => {
                self.stale_identity_cache.mark_active(&login_key_id);
                self.stale_identity_cache.mark_active(&approval_key_id);
                self.stale_identity_cache.mark_active(&recovery_key_id);
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("enrollment_id", JsonValue::str_val(&enrollment_id)),
                        (
                            "auth_epoch",
                            JsonValue::Int(self.identity.auth_epoch() as i64),
                        ),
                        ("witness_anchor", JsonValue::str_val(&anchor)),
                    ]),
                ))
            }
            Err(err) => {
                let (code, msg) = Self::map_identity_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_identity_password_login(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let username = args
            .get("username")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("admin");
        match self.identity.authenticate_password_remote(username) {
            Ok(()) => unreachable!("remote password auth is categorically forbidden"),
            Err(err) => {
                let (code, msg) = Self::map_identity_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_identity_grant_approval(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(key_id) = args
            .get("key_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `key_id`",
                JsonValue::Null,
            ));
        };
        match self.identity.attempt_grant_approval_with_key(key_id) {
            Ok(()) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("key_id", JsonValue::str_val(key_id)),
                    ("approval_permitted", JsonValue::Bool(true)),
                    (
                        "auth_epoch",
                        JsonValue::Int(self.identity.auth_epoch() as i64),
                    ),
                ]),
            )),
            Err(err) => {
                let (code, msg) = Self::map_identity_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_identity_delegate(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let (Some(delegator_key_id), Some(new_key_id), Some(agent_principal), Some(pubkey_fp)) = (
            args.get("delegator_key_id")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty()),
            args.get("new_key_id")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty()),
            args.get("agent_principal")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty()),
            args.get("pubkey_fp")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty()),
        ) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing delegator_key_id, new_key_id, agent_principal, or pubkey_fp",
                JsonValue::Null,
            ));
        };
        match self.identity.register_delegated_key(
            delegator_key_id,
            new_key_id,
            agent_principal,
            pubkey_fp,
        ) {
            Ok(anchor) => {
                self.stale_identity_cache.mark_active(new_key_id);
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("key_id", JsonValue::str_val(new_key_id)),
                        ("agent_principal", JsonValue::str_val(agent_principal)),
                        (
                            "auth_epoch",
                            JsonValue::Int(self.identity.auth_epoch() as i64),
                        ),
                        ("witness_anchor", JsonValue::str_val(&anchor)),
                    ]),
                ))
            }
            Err(err) => {
                let (code, msg) = Self::map_identity_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_identity_revoke(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(key_id) = args
            .get("key_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `key_id`",
                JsonValue::Null,
            ));
        };
        match self.identity.revoke_key(principal, key_id) {
            Ok(anchor) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("key_id", JsonValue::str_val(key_id)),
                    ("revoked", JsonValue::Bool(true)),
                    (
                        "auth_epoch",
                        JsonValue::Int(self.identity.auth_epoch() as i64),
                    ),
                    (
                        "stale_atlas_still_active",
                        JsonValue::Bool(self.stale_identity_cache.appears_active(key_id)),
                    ),
                    ("witness_anchor", JsonValue::str_val(&anchor)),
                ]),
            )),
            Err(err) => {
                let (code, msg) = Self::map_identity_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_identity_auth(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(key_id) = args
            .get("key_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `key_id`",
                JsonValue::Null,
            ));
        };
        let transport = match args
            .get("transport")
            .and_then(JsonValue::as_str)
            .unwrap_or("remote")
        {
            "remote" => LoginTransport::RemoteNetwork,
            "local-console" => LoginTransport::LocalConsole,
            other => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &format!("invalid transport `{other}` (remote|local-console)"),
                    JsonValue::Null,
                ));
            }
        };
        let presented_epoch = match Self::parse_opt_u64(args, "epoch") {
            Ok(opt) => opt,
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        match self.identity.authenticate_key(
            key_id,
            transport,
            presented_epoch,
            &self.stale_identity_cache,
        ) {
            Ok(rec) => match self.identity.describe_session_json(&rec.session_id) {
                Ok(doc) => {
                    DispatchOutcome::Reply(Self::ok_envelope(request_id, posture, surface, doc))
                }
                Err(err) => {
                    let (code, msg) = Self::map_identity_err(err);
                    DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        code,
                        &msg,
                        JsonValue::Null,
                    ))
                }
            },
            Err(err) => {
                let (code, msg) = Self::map_identity_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_identity_bind_agent(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(delegated_key_id) = args
            .get("delegated_key_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `delegated_key_id`",
                JsonValue::Null,
            ));
        };
        let manifest_digest = args
            .get("manifest_digest")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let declared_model = args
            .get("declared_model")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let model_identity = ModelIdentity {
            declared_model: declared_model.to_string(),
            requested_at_broker: args
                .get("broker_model")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            local_verified_artifact_digest: args
                .get("local_sha256")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        };
        match self.identity.bind_delegated_session(
            delegated_key_id,
            manifest_digest,
            model_identity,
        ) {
            Ok(rec) => match self.identity.describe_session_json(&rec.session_id) {
                Ok(doc) => {
                    if let Err(err) = assert_no_untagged_declared_model(&doc) {
                        let (code, msg) = Self::map_identity_err(err);
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            code,
                            &msg,
                            JsonValue::Null,
                        ));
                    }
                    DispatchOutcome::Reply(Self::ok_envelope(request_id, posture, surface, doc))
                }
                Err(err) => {
                    let (code, msg) = Self::map_identity_err(err);
                    DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        code,
                        &msg,
                        JsonValue::Null,
                    ))
                }
            },
            Err(err) => {
                let (code, msg) = Self::map_identity_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_anchor_as_of(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(cut_seq) = args.get("cut_seq").and_then(JsonValue::as_u64) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing integer `cut_seq`",
                JsonValue::Null,
            ));
        };
        let table = args
            .get("table")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("atlas");
        match query_as_of(&self.witness, self.retention_floor_seq, cut_seq, table) {
            Ok(AsOfOutcome::Verified {
                cut_seq,
                cut_hash,
                result_hash,
                ..
            }) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("outcome", JsonValue::str_val("Verified")),
                    ("cut_seq", JsonValue::Int(cut_seq as i64)),
                    ("head_seq", JsonValue::Int(self.witness.head_seq() as i64)),
                    ("table", JsonValue::str_val(table)),
                    ("cut_hash", JsonValue::str_val(&cut_hash)),
                    ("result_hash", JsonValue::str_val(&result_hash)),
                ]),
            )),
            Ok(AsOfOutcome::Unknown { reason }) => {
                let (rkind, detail) = match reason {
                    UnknownReason::HistoryTruncated {
                        requested_seq,
                        retention_floor_seq,
                    } => (
                        "HistoryTruncated",
                        format!(
                            "requested_seq={requested_seq} < retention_floor={retention_floor_seq}"
                        ),
                    ),
                    UnknownReason::UncapturedLiveTable { table } => (
                        "UncapturedLiveTable",
                        format!("live table `{table}` uncaptured"),
                    ),
                    UnknownReason::FutureCut {
                        requested_seq,
                        head_seq,
                    } => (
                        "FutureCut",
                        format!("requested_seq={requested_seq} > head_seq={head_seq}"),
                    ),
                };
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("outcome", JsonValue::str_val("Unknown")),
                        ("reason_kind", JsonValue::str_val(rkind)),
                        ("detail", JsonValue::str_val(&detail)),
                        ("head_seq", JsonValue::Int(self.witness.head_seq() as i64)),
                    ]),
                ))
            }
            Err(e) => DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "ANCHOR_ERROR",
                &e.to_string(),
                JsonValue::Null,
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_anchor_capture(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(anchor_id) = args
            .get("anchor_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `anchor_id`",
                JsonValue::Null,
            ));
        };
        let cut_seq = match Self::parse_opt_u64(args, "cut_seq") {
            Ok(opt) => opt.unwrap_or_else(|| self.witness.head_seq()),
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let table = args
            .get("table")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("atlas");
        match capture_anchor(&self.witness, self.retention_floor_seq, cut_seq, table) {
            Ok(anchor) => {
                let fields = vec![
                    ("anchor_id", JsonValue::str_val(anchor_id)),
                    ("cut_seq", JsonValue::Int(anchor.cut_seq as i64)),
                    ("table", JsonValue::str_val(&anchor.table)),
                    ("cut_hash", JsonValue::str_val(&anchor.cut_hash)),
                    ("result_hash", JsonValue::str_val(&anchor.result_hash)),
                    ("anchor_digest", JsonValue::str_val(&anchor.anchor_digest)),
                ];
                let reply = JsonValue::obj(fields.clone());
                match self.record_change(op_id, principal, "anchor.capture", fields) {
                    Ok(_) => DispatchOutcome::Reply(Self::ok_envelope(
                        request_id, posture, surface, reply,
                    )),
                    Err(e) => Self::refusal(request_id, posture, surface, &e),
                }
            }
            Err(e) => DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "ANCHOR_REFUSED",
                &e.to_string(),
                JsonValue::Null,
            )),
        }
    }

    fn handle_anchor_verify(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(anchor_id) = args
            .get("anchor_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `anchor_id`",
                JsonValue::Null,
            ));
        };
        let Some(mut anchor) = self.recorded.anchors.get(anchor_id).cloned() else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "ANCHOR_NOT_FOUND",
                &format!("unknown anchor `{anchor_id}`"),
                JsonValue::Null,
            ));
        };
        if let Some(bad_hash) = args
            .get("tamper_cut_hash")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        {
            anchor.cut_hash = bad_hash.to_string();
            anchor.anchor_digest = blake3_hex(
                format!(
                    "FOS-ANCHOR-V1\0{}\0{}\0{}\0{}",
                    anchor.cut_seq, anchor.cut_hash, anchor.table, anchor.result_hash
                )
                .as_bytes(),
            );
        }
        match verify_anchor(&self.witness, self.retention_floor_seq, &anchor) {
            Ok(AsOfOutcome::Verified {
                cut_seq,
                cut_hash,
                result_hash,
                ..
            }) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("anchor_id", JsonValue::str_val(anchor_id)),
                    ("verified", JsonValue::Bool(true)),
                    ("cut_seq", JsonValue::Int(cut_seq as i64)),
                    ("cut_hash", JsonValue::str_val(&cut_hash)),
                    ("result_hash", JsonValue::str_val(&result_hash)),
                ]),
            )),
            Ok(AsOfOutcome::Unknown { reason }) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("anchor_id", JsonValue::str_val(anchor_id)),
                    ("verified", JsonValue::Bool(false)),
                    ("outcome", JsonValue::str_val("Unknown")),
                    ("detail", JsonValue::str_val(format!("{reason:?}"))),
                ]),
            )),
            Err(PlaneError::ChainTampered(msg)) => DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "CHAIN_TAMPERED",
                &msg,
                JsonValue::Null,
            )),
            Err(e) => DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "ANCHOR_ERROR",
                &e.to_string(),
                JsonValue::Null,
            )),
        }
    }

    fn handle_anchor_export_verify(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let prefix_seq = match Self::parse_opt_u64(args, "prefix_seq") {
            Ok(opt) => opt.unwrap_or_else(|| self.witness.head_seq()),
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let granted_units = match Self::parse_opt_u64(args, "granted_units") {
            Ok(opt) => opt.unwrap_or(500),
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let tamper_bundle = match Self::parse_opt_bool(args, "tamper_bundle") {
            Ok(opt) => opt.unwrap_or(false),
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let exp1 = match export_checkpoint_closure(&self.witness, prefix_seq, granted_units) {
            Ok(e) => e,
            Err(e) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "EXPORT_ERROR",
                    &e.to_string(),
                    JsonValue::Null,
                ));
            }
        };
        let exp2 = match export_checkpoint_closure(&self.witness, prefix_seq, granted_units) {
            Ok(e) => e,
            Err(e) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "EXPORT_ERROR",
                    &e.to_string(),
                    JsonValue::Null,
                ));
            }
        };
        let deterministic_bytes = exp1.canonical_bytes == exp2.canonical_bytes;
        let mut raw = exp1.canonical_bytes.clone();
        if tamper_bundle {
            if let Some(pos) = raw.windows(8).position(|w| w == b"\"schema\"") {
                raw[pos + 1] = b'X';
            } else if let Some(first) = raw.first_mut() {
                *first ^= 0xFF;
            }
        }
        let verified = match verify_export_closure(&raw) {
            Ok(v) => v,
            Err(PlaneError::ChainTampered(msg)) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "CHAIN_TAMPERED",
                    &msg,
                    JsonValue::Null,
                ));
            }
            Err(e) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "EXPORT_TAMPERED",
                    &e.to_string(),
                    JsonValue::Null,
                ));
            }
        };
        let restore_dir = match self.jail.resolve_rel("restore-drill-tmp") {
            Ok(p) => p,
            Err(e) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "IO_ERROR",
                    &e.to_string(),
                    JsonValue::Null,
                ));
            }
        };
        if restore_dir.exists() {
            durable::discard(&restore_dir);
        }
        let restore_res = restore_into_fresh_profile(&raw, &restore_dir);
        durable::discard(&restore_dir);
        let restored = match restore_res {
            Ok(r) => r,
            Err(e) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "RESTORE_ERROR",
                    &e.to_string(),
                    JsonValue::Null,
                ));
            }
        };
        let fresh_restore_matches = restored.atlas_digest == verified.atlas_digest
            && restored.witness.head_seq() == prefix_seq;
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("prefix_seq", JsonValue::Int(prefix_seq as i64)),
                ("head_hash", JsonValue::str_val(&verified.head_hash)),
                ("atlas_digest", JsonValue::str_val(&verified.atlas_digest)),
                (
                    "closure_digest",
                    JsonValue::str_val(&verified.closure_digest),
                ),
                ("bundle_bytes", JsonValue::Int(raw.len() as i64)),
                ("deterministic_bytes", JsonValue::Bool(deterministic_bytes)),
                ("offline_verified", JsonValue::Bool(true)),
                (
                    "fresh_restore_matches",
                    JsonValue::Bool(fresh_restore_matches),
                ),
            ]),
        ))
    }

    fn map_budget_err(err: BudgetError) -> (&'static str, String) {
        let code = match &err {
            BudgetError::InsufficientAvailableBudget { .. } => "INSUFFICIENT_AVAILABLE_BUDGET",
            BudgetError::InvalidReserveConfiguration => "INVALID_RESERVE_CONFIGURATION",
            BudgetError::DuplicateChildId(_) => "DUPLICATE_CHILD_ID",
            BudgetError::DuplicateReservationId(_) => "DUPLICATE_RESERVATION_ID",
            BudgetError::ReservationNotFound(_) => "RESERVATION_NOT_FOUND",
            BudgetError::ReservationAlreadySettled(_) => "RESERVATION_ALREADY_SETTLED",
            BudgetError::UsageExceedsMaxExposure { .. } => "USAGE_EXCEEDS_MAX_EXPOSURE",
            BudgetError::ConservationViolation(_) => "CONSERVATION_VIOLATION",
        };
        (code, err.to_string())
    }

    fn handle_exposure_status(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
    ) -> DispatchOutcome {
        let conserved = self.recorded.budget.verify_conservation().is_ok();
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                (
                    "total_grant",
                    JsonValue::Int(self.recorded.budget.total_grant() as i64),
                ),
                (
                    "cleanup_reserve",
                    JsonValue::Int(self.recorded.budget.cleanup_reserve() as i64),
                ),
                (
                    "final_turn_reserve",
                    JsonValue::Int(self.recorded.budget.final_turn_reserve() as i64),
                ),
                ("spent", JsonValue::Int(self.recorded.budget.spent() as i64)),
                (
                    "carved_total",
                    JsonValue::Int(self.recorded.budget.carved_total() as i64),
                ),
                (
                    "unsettled_exposure_total",
                    JsonValue::Int(self.recorded.budget.unsettled_exposure_total() as i64),
                ),
                (
                    "available",
                    JsonValue::Int(self.recorded.budget.available() as i64),
                ),
                ("conserved", JsonValue::Bool(conserved)),
                (
                    "live_capture_seq",
                    JsonValue::Int(self.recorded.capture_seq as i64),
                ),
            ]),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_exposure_reserve(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(res_id) = args
            .get("res_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `res_id`",
                JsonValue::Null,
            ));
        };
        let Some(max_exposure) = args.get("max_exposure").and_then(JsonValue::as_u64) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing integer `max_exposure`",
                JsonValue::Null,
            ));
        };
        // Tried on a copy. Its record then changes the budget itself.
        let mut after = self.recorded.budget.clone();
        match after.reserve_max_exposure(res_id, max_exposure) {
            Ok(available) => {
                let change = vec![
                    ("res_id", JsonValue::str_val(res_id)),
                    ("max_exposure", JsonValue::Int(max_exposure as i64)),
                ];
                if let Err(e) = self.record_change(op_id, principal, "exposure.reserve", change) {
                    return Self::refusal(request_id, posture, surface, &e);
                }
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("res_id", JsonValue::str_val(res_id)),
                        ("max_exposure", JsonValue::Int(max_exposure as i64)),
                        ("available", JsonValue::Int(available as i64)),
                        (
                            "unsettled_exposure_total",
                            JsonValue::Int(self.recorded.budget.unsettled_exposure_total() as i64),
                        ),
                        (
                            "live_capture_seq",
                            JsonValue::Int(self.recorded.capture_seq as i64),
                        ),
                    ]),
                ))
            }
            Err(err) => {
                let (code, msg) = Self::map_budget_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_exposure_cancel(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(res_id) = args
            .get("res_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `res_id`",
                JsonValue::Null,
            ));
        };
        let mut after = self.recorded.budget.clone();
        match after.cancel_reservation(res_id) {
            Ok(()) => {
                // Cancelled again, it stays as it is.
                if after != self.recorded.budget {
                    let change = vec![("res_id", JsonValue::str_val(res_id))];
                    let done = self.record_change(op_id, principal, "exposure.cancel", change);
                    if let Err(e) = done {
                        return Self::refusal(request_id, posture, surface, &e);
                    }
                }
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("res_id", JsonValue::str_val(res_id)),
                        ("state", JsonValue::str_val("CancelledPendingReconcile")),
                        (
                            "available",
                            JsonValue::Int(self.recorded.budget.available() as i64),
                        ),
                        (
                            "unsettled_exposure_total",
                            JsonValue::Int(self.recorded.budget.unsettled_exposure_total() as i64),
                        ),
                        (
                            "live_capture_seq",
                            JsonValue::Int(self.recorded.capture_seq as i64),
                        ),
                    ]),
                ))
            }
            Err(err) => {
                let (code, msg) = Self::map_budget_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_exposure_reconcile(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(res_id) = args
            .get("res_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `res_id`",
                JsonValue::Null,
            ));
        };
        let actual_usage = match Self::parse_opt_u64(args, "actual_usage") {
            Ok(opt) => opt,
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let mut after = self.recorded.budget.clone();
        match after.reconcile_exposure(res_id, actual_usage) {
            Ok((actual_spent, refunded)) => {
                let used = actual_usage.map_or(JsonValue::Null, |n| JsonValue::Int(n as i64));
                let change = vec![
                    ("res_id", JsonValue::str_val(res_id)),
                    ("actual_usage", used),
                ];
                if let Err(e) = self.record_change(op_id, principal, "exposure.reconcile", change) {
                    return Self::refusal(request_id, posture, surface, &e);
                }
                let conserved = self.recorded.budget.verify_conservation().is_ok();
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("res_id", JsonValue::str_val(res_id)),
                        ("actual_spent", JsonValue::Int(actual_spent as i64)),
                        ("refunded", JsonValue::Int(refunded as i64)),
                        ("spent", JsonValue::Int(self.recorded.budget.spent() as i64)),
                        (
                            "available",
                            JsonValue::Int(self.recorded.budget.available() as i64),
                        ),
                        ("conserved", JsonValue::Bool(conserved)),
                        (
                            "live_capture_seq",
                            JsonValue::Int(self.recorded.capture_seq as i64),
                        ),
                    ]),
                ))
            }
            Err(err) => {
                let (code, msg) = Self::map_budget_err(err);
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    code,
                    &msg,
                    JsonValue::Null,
                ))
            }
        }
    }

    fn handle_capsule_assemble(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let clearance = match args.get("clearance") {
            None | Some(JsonValue::Null) => Clearance::Public,
            Some(JsonValue::Str(s)) => match s.as_str() {
                "public" => Clearance::Public,
                "internal" => Clearance::Internal,
                "secret" => Clearance::Secret,
                other => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        &format!("invalid clearance `{other}` (public|internal|secret)"),
                        JsonValue::Null,
                    ));
                }
            },
            Some(other) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &format!(
                        "invalid clearance `{}` (public|internal|secret)",
                        other.to_canonical_string()
                    ),
                    JsonValue::Null,
                ));
            }
        };
        let expected_seq = match Self::parse_opt_u64(args, "expected_capture_seq") {
            Ok(opt) => opt.unwrap_or(self.recorded.capture_seq),
            Err(msg) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_ARGUMENT",
                    &msg,
                    JsonValue::Null,
                ));
            }
        };
        let live = LiveBudgetCapture {
            capture_seq: self.recorded.capture_seq,
            budget_spent: self.recorded.budget.spent(),
            budget_available: self.recorded.budget.available(),
        };
        let head = self.witness.head_seq();
        let specs = vec![
            CapsuleFieldSpec {
                key: "witness_head".into(),
                required_clearance: Clearance::Public,
                present: true,
                value: self.witness.head_hash().to_string(),
                observed_cut: head,
                capture_lost: false,
            },
            CapsuleFieldSpec {
                key: "stale_metric".into(),
                required_clearance: Clearance::Public,
                present: true,
                value: "prior-cut-value".into(),
                observed_cut: head.saturating_sub(1),
                capture_lost: false,
            },
            CapsuleFieldSpec {
                key: "missing_zone".into(),
                required_clearance: Clearance::Public,
                present: false,
                value: String::new(),
                observed_cut: head,
                capture_lost: false,
            },
            CapsuleFieldSpec {
                key: "lost_telemetry".into(),
                required_clearance: Clearance::Public,
                present: true,
                value: "unobserved".into(),
                observed_cut: head,
                capture_lost: true,
            },
            CapsuleFieldSpec {
                key: "secret_custody_note".into(),
                required_clearance: Clearance::Secret,
                present: true,
                value: "CAPSULE_SECRET_CANARY_777".into(),
                observed_cut: head,
                capture_lost: false,
            },
        ];
        match assemble_situation_capsule(&self.witness, clearance, &live, expected_seq, &specs) {
            Ok(receipt) => {
                let verified = verify_capsule_receipt(&receipt);
                let fields_map: BTreeMap<String, JsonValue> = receipt
                    .fields
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_json()))
                    .collect();
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("witness_seq", JsonValue::Int(receipt.witness_seq as i64)),
                        ("witness_hash", JsonValue::str_val(&receipt.witness_hash)),
                        (
                            "live_capture_seq",
                            JsonValue::Int(receipt.live_capture_seq as i64),
                        ),
                        (
                            "live_budget_spent",
                            JsonValue::Int(receipt.live_budget_spent as i64),
                        ),
                        (
                            "receipt_digest",
                            JsonValue::str_val(&receipt.receipt_digest),
                        ),
                        ("receipt_verified", JsonValue::Bool(verified)),
                        ("fields", JsonValue::Object(fields_map)),
                    ]),
                ))
            }
            Err(PlaneError::InvalidInput(msg)) if msg.contains("FreshLiveCaptureRequired") => {
                DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "FRESH_LIVE_CAPTURE_REQUIRED",
                    &msg,
                    JsonValue::Null,
                ))
            }
            Err(e) => DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "CAPSULE_ERROR",
                &e.to_string(),
                JsonValue::Null,
            )),
        }
    }

    fn handle_fos_frame(&mut self, line: &str) -> DispatchOutcome {
        let req = match parse_json(line) {
            Ok(v) if matches!(v, JsonValue::Object(_)) => v,
            Ok(_) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    "invalid",
                    MediationPosture::ObserveOnly,
                    "fos",
                    "PARSE_ERROR",
                    "request frame must be a JSON object",
                    JsonValue::Null,
                ));
            }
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
        let Some(req_id) = req
            .get("request_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                "invalid",
                MediationPosture::ObserveOnly,
                "fos",
                "INVALID_ARGUMENT",
                "missing non-empty `request_id`",
                JsonValue::Null,
            ));
        };
        let participating = match req.get("tool_participating") {
            None | Some(JsonValue::Null) => false,
            Some(JsonValue::Bool(b)) => *b,
            Some(_) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    &req_id,
                    MediationPosture::ObserveOnly,
                    "fos",
                    "INVALID_ARGUMENT",
                    "`tool_participating` must be a boolean",
                    JsonValue::Null,
                ));
            }
        };
        let posture = MediationPosture::from_participating(participating);
        let Some(principal) = req
            .get("principal")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                &req_id,
                posture,
                "fos",
                "INVALID_ARGUMENT",
                "missing non-empty `principal`",
                JsonValue::Null,
            ));
        };
        let Some(method) = req
            .get("method")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                &req_id,
                posture,
                "fos",
                "INVALID_ARGUMENT",
                "missing non-empty `method`",
                JsonValue::Null,
            ));
        };
        let op_id = match req.get("op_id") {
            None | Some(JsonValue::Null) => req_id.clone(),
            Some(JsonValue::Str(s)) if !s.is_empty() => s.clone(),
            Some(_) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    &req_id,
                    posture,
                    "fos",
                    "INVALID_ARGUMENT",
                    "`op_id` must be a non-empty string",
                    JsonValue::Null,
                ));
            }
        };
        let args = match req.get("args") {
            None | Some(JsonValue::Null) => JsonValue::obj(vec![]),
            Some(v @ JsonValue::Object(_)) => v.clone(),
            Some(_) => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    &req_id,
                    posture,
                    "fos",
                    "INVALID_ARGUMENT",
                    "`args` must be a JSON object",
                    JsonValue::Null,
                ));
            }
        };

        let reply_id = if let Some(spoofed) = self.faults.mismatch_next_fos_req_id.take() {
            spoofed
        } else {
            req_id
        };
        self.dispatch_method(
            "fos",
            &reply_id,
            &principal,
            participating,
            &op_id,
            &method,
            &args,
        )
    }

    const BASE_METHODS: &'static [&'static str] = &[
        "session.register",
        "depot.publish",
        "oci.import",
        "oci.list",
        "service.list",
        "service.status",
        "service.token",
        "service.start",
        "service.stop",
        "service.fault",
        "service.restart",
        "service.ping",
        "service.check-auth",
        "approval.challenge",
        "approval.vote",
        "approval.status",
        "secret.unlock",
        "secret.add",
        "secret.list",
        "secret.issue-ref",
        "secret.sign",
        "secret.rotate",
        "secret.revoke",
        "secret.export-raw",
        "plane.doctor",
        "plane.confinement",
        "config.get",
        "config.commit",
        "config.rollback",
        "config.trial.start",
        "config.trial.eval",
        "config.views",
        "config.import-view",
        "audit.record",
        "audit.checkpoint",
        "audit.cert.use",
        "audit.cert.non-use",
        "crash.list",
        "crash.view",
        "crash.seal-core",
        "crash.harvest",
        "crash.unlock-vault",
        "crash.open-harvest",
        "graph.add-node",
        "graph.add-edge",
        "graph.query",
        "identity.enroll",
        "identity.password-login",
        "identity.grant-approval",
        "identity.delegate",
        "identity.revoke",
        "identity.auth",
        "identity.bind-agent",
        "anchor.as-of",
        "anchor.capture",
        "anchor.verify",
        "anchor.export-verify",
        "exposure.status",
        "exposure.reserve",
        "exposure.cancel",
        "exposure.reconcile",
        "capsule.assemble",
        "lease.acquire",
        "mail.send",
        "atlas.query",
        "atlas.rebuild",
        "session.replay",
        "op.reconcile",
    ];

    const WORKSPACE_METHODS: &'static [&'static str] = &[
        "oci.materialize",
        "workspace.situation",
        "workspace.atlas",
        "workspace.budget.carve",
        "workspace.lease.acquire",
        "workspace.lease.renew",
        "workspace.lease.release",
        "workspace.lease.list",
        "workspace.edit",
        "workspace.edit.status",
        "workspace.epoch.advance",
        "workspace.idem.compact",
        "workspace.undo",
        "workspace.swarm.run",
        "workspace.swarm.status",
        "workspace.fork",
        "workspace.fork.edit",
        "workspace.compare",
        "workspace.promote",
        "workspace.discard",
    ];

    fn is_served_method(method: &str) -> bool {
        Self::BASE_METHODS.contains(&method) || Self::WORKSPACE_METHODS.contains(&method)
    }

    fn supports_dry_run(method: &str) -> bool {
        method == "workspace.edit"
    }

    // Existing HST.02 operator surface. Only the in-process server owner
    // can grant this view. Ordinary socket peers use the Nerve catalogue.
    fn operator_tools(&self) -> Vec<JsonValue> {
        let mut tool_names: Vec<&str> = Self::BASE_METHODS.to_vec();
        if self.workspace_root.is_some() {
            tool_names.extend_from_slice(Self::WORKSPACE_METHODS);
        }
        tool_names
            .iter()
            .map(|name| {
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val(*name)),
                    ("surface", JsonValue::str_val("mcp")),
                    (
                        "inputSchema",
                        JsonValue::obj(vec![("type", JsonValue::str_val("object"))]),
                    ),
                ])
            })
            .collect()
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
        let (serving, stores) = Self::claim(&jail)?;
        Self::start_internal(jail, None, serving, stores)
    }

    pub fn start_with_workspace(
        jail: ProfileJail,
        workspace_root: PathBuf,
    ) -> Result<Self, PlaneError> {
        let (serving, stores) = Self::claim(&jail)?;
        Self::start_internal(jail, Some(workspace_root), serving, stores)
    }

    /// Start for an operator: only on a profile that belongs to this workspace,
    /// checked before any socket exists.
    pub fn serve_workspace(
        profile_root: &Path,
        workspace_root: &Path,
    ) -> Result<Self, WorkflowError> {
        WorkspaceJail::open(workspace_root)?;
        let jail = ProfileJail::open(profile_root).map_err(WorkflowError::from_plane)?;
        let (serving, stores) = Self::claim(&jail).map_err(WorkflowError::from_plane)?;
        let profile = WorkspaceProfile::offline(profile_root).holding(&stores);
        workspace_situation(profile, workspace_root)?;
        Self::start_internal(jail, Some(workspace_root.to_path_buf()), serving, stores)
            .map_err(WorkflowError::from_plane)
    }

    /// The right to serve this profile, and its stores while they are loaded.
    fn claim(jail: &ProfileJail) -> Result<(WorkspaceLock, WorkspaceLock), PlaneError> {
        let serving = lock_server(jail)?;
        Ok((serving, wait_for_stores(jail, STORES_WAIT)?))
    }

    fn bind_private_unix_socket(
        jail: &ProfileJail,
        sock_name: &str,
    ) -> Result<(UnixListener, PathBuf), PlaneError> {
        let sock_path = jail.resolve_rel(sock_name)?;
        match fs::symlink_metadata(&sock_path) {
            Ok(meta) if meta.file_type().is_socket() => {
                durable::remove(&sock_path)?;
            }
            Ok(_) => {
                return Err(PlaneError::Io(format!(
                    "refusing to unlink non-socket path {}",
                    sock_path.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(PlaneError::Io(e.to_string())),
        }
        // Bind inside a private 0o700 sibling directory with a short path (<= sock_name len
        // so macOS 104-byte SUN_LEN is never exceeded), chmod 0o600, then atomically rename
        // into place to eliminate the bind-then-chmod permission window. The directory
        // stays: most file systems need a free block to make one, but not for a socket.
        let stage_dir = jail.resolve_rel(".s")?;
        match fs::symlink_metadata(&stage_dir) {
            Ok(meta) if meta.is_dir() && meta.permissions().mode() & 0o077 == 0 => {}
            Ok(_) => {
                return Err(PlaneError::Io(format!(
                    "socket staging path {} is not a private directory",
                    stage_dir.display()
                )));
            }
            Err(_) => DirBuilder::new()
                .mode(0o700)
                .create(&stage_dir)
                .map_err(|e| PlaneError::Io(format!("create socket staging dir: {e}")))?,
        }
        let stage_sock = stage_dir.join("s");
        // A server that was killed here left it behind. Only one server at a
        // time gets this far, so it is not in use.
        durable::discard(&stage_sock);
        let bind_res = (|| -> Result<UnixListener, PlaneError> {
            let listener = UnixListener::bind(&stage_sock)
                .map_err(|e| PlaneError::Io(format!("bind {} failed: {e}", sock_path.display())))?;
            fs::set_permissions(&stage_sock, fs::Permissions::from_mode(0o600))
                .map_err(|e| PlaneError::Io(e.to_string()))?;
            durable::rename(&stage_sock, &sock_path)
                .map_err(|e| PlaneError::Io(format!("publish {}: {e}", sock_path.display())))?;
            Ok(listener)
        })();
        durable::discard(&stage_sock);
        Ok((bind_res?, sock_path))
    }

    fn start_internal(
        jail: ProfileJail,
        workspace_root: Option<PathBuf>,
        serving: WorkspaceLock,
        stores: WorkspaceLock,
    ) -> Result<Self, PlaneError> {
        let tool = mcp::situation_tool()?;
        // Both sockets come first, because a full disk can refuse them. Opening the
        // stores cuts unfinished lines, and only a running server can report that.
        let unbind = |sock: &Path| {
            durable::discard(sock);
        };
        let (nerve_listener, nerve_sock) = Self::bind_private_unix_socket(&jail, NERVE_SOCK)?;
        let (mcp_listener, mcp_sock) =
            Self::bind_private_unix_socket(&jail, MCP_SOCK).inspect_err(|_| unbind(&nerve_sock))?;
        let opened = match workspace_root {
            Some(ws) => HostedState::open_with_workspace(jail, ws),
            None => HostedState::open(jail),
        };
        let mut state = opened.inspect_err(|_| {
            unbind(&nerve_sock);
            unbind(&mcp_sock);
        })?;
        drop(stores);
        state.serving = Some(serving);
        let state = Arc::new(Mutex::new(state));
        let stop = Arc::new(AtomicBool::new(false));
        let handled = Arc::new(AtomicU64::new(0));

        let nerve_thread = spawn_listener(
            nerve_listener,
            Arc::clone(&state),
            Arc::clone(&stop),
            Arc::clone(&handled),
        );
        let mcp_thread = mcp::listen(
            mcp_listener,
            Arc::clone(&state),
            Arc::clone(&stop),
            Arc::clone(&handled),
            tool,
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
        end_listener(&self.nerve_sock, self.nerve_thread.take());
        end_listener(&self.mcp_sock, self.mcp_thread.take());
        if let Ok(mut guard) = self.state.lock() {
            guard.reap_all_services();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a command that writes right now saves the view itself"
            )]
            let _ = lock_stores(&guard.jail).and_then(|_lock| {
                guard.refresh()?;
                guard.save_view()
            });
        }
        if fs::symlink_metadata(&self.nerve_sock).is_ok_and(|meta| meta.file_type().is_socket()) {
            durable::remove(&self.nerve_sock)?;
        }
        if fs::symlink_metadata(&self.mcp_sock).is_ok_and(|meta| meta.file_type().is_socket()) {
            durable::remove(&self.mcp_sock)?;
        }
        // The sockets are gone, so the next server may bind its own.
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .serving = None;
        Ok(!self.nerve_sock.exists() && !self.mcp_sock.exists())
    }
}

fn spawn_listener(
    listener: UnixListener,
    state: Arc<Mutex<HostedState>>,
    stop: Arc<AtomicBool>,
    handled: Arc<AtomicU64>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        thread::scope(|scope| {
            let mut live: Vec<thread::ScopedJoinHandle<'_, ()>> = Vec::new();
            for incoming in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = incoming else {
                    continue;
                };
                live.retain(|worker| !worker.is_finished());
                if live.len() >= MAX_NERVE_CONNECTIONS {
                    continue;
                }
                let (state, handled, stop) = (&state, &handled, &stop);
                let worker = thread::Builder::new().spawn_scoped(scope, move || {
                    serve_nerve_connection(stream, state, handled, stop);
                });
                if let Ok(worker) = worker {
                    live.push(worker);
                }
            }
        });
    })
}

fn serve_nerve_connection(
    mut stream: UnixStream,
    state: &Mutex<HostedState>,
    handled: &AtomicU64,
    stop: &AtomicBool,
) {
    if stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .is_err()
        || stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .is_err()
    {
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut raw = Vec::new();
    const SOCKET_READ_CHUNK_BYTES: usize = 4096;
    let mut chunk = [0u8; SOCKET_READ_CHUNK_BYTES];
    let mut complete = false;
    while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.iter().position(|&b| b == b'\n') {
                    raw.truncate(pos + 1);
                    complete = raw.len() <= MAX_FRAME_BYTES;
                    break;
                }
                if raw.len() > MAX_FRAME_BYTES {
                    return;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return,
        }
    }
    if !complete {
        return;
    }
    let Ok(line) = std::str::from_utf8(&raw) else {
        return;
    };
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let outcome = {
        let Ok(mut guard) = state.lock() else {
            return;
        };
        guard.handle_fos_frame(trimmed)
    };
    // Increment before writing the reply so any client observing the reply (or EOF on
    // DropConnection) is guaranteed to see the updated `handled_requests()` count.
    handled.fetch_add(1, Ordering::SeqCst);
    if let DispatchOutcome::Reply(reply) = outcome {
        let mut wire = reply::to_wire(&reply);
        wire.push('\n');
        if wire.len() > MAX_REPLY_FRAME_BYTES {
            let req_id = reply
                .get("meta")
                .and_then(|m| m.get("request_id"))
                .and_then(JsonValue::as_str)
                .unwrap_or("oversized");
            let fallback = HostedState::err_envelope(
                req_id,
                MediationPosture::ObserveOnly,
                "fos",
                "RESPONSE_TOO_LARGE",
                "reply exceeded MAX_REPLY_FRAME_BYTES",
                JsonValue::Null,
            );
            wire = reply::to_wire(&fallback);
            wire.push('\n');
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a client that is gone can ask later what became of its request"
        )]
        let _ = stream.write_all(wire.as_bytes());
    }
    // DropConnection simply drops `stream` (the sole FD) for immediate peer EOF!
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

/// Stop a child and wait for its end.
#[expect(
    clippy::let_underscore_must_use,
    reason = "only a child that has ended already cannot be stopped"
)]
fn end_child(child: &mut Child) -> Option<ExitStatus> {
    let _ = child.kill();
    child.wait().ok()
}

/// Wake the listener of this socket, which then sees that it has to stop, and
/// wait for its end.
#[expect(
    clippy::let_underscore_must_use,
    reason = "the connection only wakes the listener, and one that panicked has ended as well"
)]
pub(crate) fn end_listener(socket: &Path, listener: Option<JoinHandle<()>>) {
    let _ = UnixStream::connect(socket);
    if let Some(listener) = listener {
        let _ = listener.join();
    }
}

fn roundtrip_unix(sock_path: &Path, payload: &JsonValue) -> Result<JsonValue, PlaneError> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| PlaneError::TransportInterrupted(format!("connect failed: {e}")))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(30))))
        .map_err(|e| PlaneError::TransportInterrupted(format!("time limits: {e}")))?;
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
        .take((MAX_REPLY_FRAME_BYTES + 1) as u64)
        .read_line(&mut line)
        .map_err(|e| PlaneError::TransportInterrupted(format!("read failed: {e}")))?;
    if n > MAX_REPLY_FRAME_BYTES {
        return Err(PlaneError::TransportInterrupted(
            "Unix socket reply exceeded MAX_REPLY_FRAME_BYTES".into(),
        ));
    }
    if n == 0 || !line.ends_with('\n') {
        return Err(PlaneError::TransportInterrupted(
            "peer closed Unix socket before sending complete reply".into(),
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
pub struct McpUnixClient<'a> {
    server: &'a HostedServer,
    next_id: u64,
    pending: PendingCallTable,
}

impl<'a> McpUnixClient<'a> {
    /// The profile owner can bind HST.02 calls locally. Knowing the socket
    /// pathname alone does not confer this authority.
    pub fn new(server: &'a HostedServer) -> Self {
        Self {
            server,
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
        ]);
        let reply = match mcp::operator_request(self.server, &req, "profile", participating, "") {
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
                    ("arguments", arguments),
                ]),
            ),
        ]);
        let reply = match mcp::operator_request(self.server, &req, principal, participating, op_id)
        {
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

fn parse_sha256_hex(raw: &str) -> Result<[u8; 32], String> {
    let hex = raw.strip_prefix("sha256:").unwrap_or(raw);
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "sha256 digest must be 64 ASCII hex chars (got len {})",
            hex.len()
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = std::str::from_utf8(&bytes[idx * 2..idx * 2 + 2])
            .map_err(|_| "non-utf8 sha256 hex".to_string())?;
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("invalid hex byte `{pair}` in sha256"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod one_writer_tests {
    use super::*;

    /// The check before each request, without the request. It leaves the copies
    /// in memory alone unless another process wrote (`fos-zckc7.10`).
    #[test]
    fn refresh_reloads_only_what_others_changed() {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let root = std::env::temp_dir().join(format!(
            "one-writer-{}-{}",
            std::process::id(),
            unique.as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let jail = ProfileJail::open(&root).unwrap();
        let mut state = HostedState::open(jail.clone()).unwrap();
        let session = |n: u64| {
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val(format!("s{n}"))),
                ("alias", JsonValue::str_val("a")),
                ("zone_id", JsonValue::str_val("z")),
                ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
            ])
        };
        for n in 0..200 {
            state
                .record_and_apply(
                    &format!("op{n}"),
                    "a",
                    WitnessKind::SessionRegister,
                    session(n),
                )
                .unwrap();
        }
        let view = root.join(ATLAS_FILE);
        let saved = fs::metadata(&view).unwrap().modified().unwrap();
        let mut times = Vec::new();
        for _ in 0..500 {
            let start = Instant::now();
            let lock = lock_stores(&jail).unwrap();
            state.refresh().unwrap();
            drop(lock);
            times.push(start.elapsed());
        }
        assert_eq!(fs::metadata(&view).unwrap().modified().unwrap(), saved);
        times.sort();
        println!(
            "lock and check, log of 200 records unchanged, n={}: median {:?}, longest {:?}",
            times.len(),
            times[times.len() / 2],
            times[times.len() - 1]
        );

        // Another process registers a session. The next number follows it.
        let mut other = HostedWitness::open(&jail, WITNESS_FILE).unwrap();
        other
            .append("theirs", "b", WitnessKind::SessionRegister, session(200))
            .unwrap();
        state.next_session_seq = 1;
        state.refresh().unwrap();
        assert_eq!(state.witness.records().len(), 201);
        assert_eq!(state.next_session_seq, 202);
        assert!(state.atlas.sessions.contains_key("s200"));

        // Start-up gives up on a command that never finishes.
        let stuck = lock_stores(&jail).unwrap();
        let limit = Duration::from_millis(50);
        let start = Instant::now();
        let refused = wait_for_stores(&jail, limit);
        assert!(matches!(refused, Err(PlaneError::ProfileBusy(_))));
        assert!(start.elapsed() >= limit);
        drop(stuck);
        wait_for_stores(&jail, limit).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod settle_tests {
    use super::*;
    use crate::atlas::WHOLE_VIEWS;
    use crate::doctor::{CheckStatus, diagnose_profile_readonly};
    use crate::witness::DiskStep::{Cut, Sync, View, Write};
    use crate::witness::settle_tests::{WHOLE_READS, add, fail, profile, work_counts};
    use crate::workflow::{workspace_init, workspace_lease_list};

    const PINS: &str = "depot/pin_wal.log";
    const ROOTS: &str = "depot/roots.log";
    const LOGS: [&str; 5] = [
        WITNESS_FILE,
        "secrets-witness.log",
        "identity-witness.log",
        PINS,
        ROOTS,
    ];

    fn request(state: &mut HostedState, op_id: &str, method: &str) -> JsonValue {
        let args = JsonValue::obj(vec![
            ("root_name", JsonValue::str_val(op_id)),
            ("content", JsonValue::str_val(op_id)),
        ]);
        match state.dispatch_method("fos", "r", "a", true, op_id, method, &args) {
            DispatchOutcome::Reply(reply) => reply,
            DispatchOutcome::DropConnection => panic!("no reply to {op_id}"),
        }
    }

    fn code(reply: &JsonValue) -> &str {
        let error = reply.get("error").and_then(|e| e.get("code"));
        error.and_then(JsonValue::as_str).unwrap_or("ok")
    }

    fn refusals(state: &mut HostedState) -> Vec<String> {
        let doctor = request(state, "doctor", "plane.doctor");
        let logs = doctor.get("data").and_then(|d| d.get("logs"));
        let Some(JsonValue::Array(refusals)) = logs.and_then(|l| l.get("not_writable")) else {
            panic!("{doctor:?}");
        };
        let store = |r: &JsonValue| r.get("store").and_then(JsonValue::as_str).map(String::from);
        refusals.iter().filter_map(store).collect()
    }

    fn cut_logs(state: &HostedState) -> Vec<&str> {
        let events = state.witness.records().iter().map(|r| &r.payload);
        events
            .filter(|p| p.get("event").and_then(JsonValue::as_str) == Some("log.cut"))
            .filter_map(|p| p.get("log").and_then(JsonValue::as_str))
            .collect()
    }

    /// The five logs are cut at every byte of their last lines. The plane
    /// starts each time with every earlier record. Damage is refused as before.
    #[test]
    fn fos_zckc7_8_the_plane_starts_after_a_crash_inside_any_last_line() {
        // Each start opens a vault, which is slow, so four profiles share them.
        let starts: usize = thread::scope(|scope| {
            let parts = [0, 1, 2, 3].map(|part| scope.spawn(move || start_after_crashes(part)));
            parts.into_iter().map(|part| part.join().unwrap()).sum()
        });
        println!("{starts} starts on logs that were cut inside their last lines");
        assert!(starts > 300);
    }

    fn start_after_crashes(part: usize) -> usize {
        let (root, jail) = profile(&format!("crash{part}"));
        let mut state = HostedState::open(jail.clone()).unwrap();
        assert_eq!(code(&request(&mut state, "one", "depot.publish")), "ok");
        assert_eq!(code(&request(&mut state, "two", "depot.publish")), "ok");
        for op_id in ["x1", "x2"] {
            add(&mut state.witness, op_id).unwrap();
            add(state.vault.witness_mut(), op_id).unwrap();
            add(state.identity.witness_mut(), op_id).unwrap();
        }
        drop(state);
        let whole = LOGS.map(|log| fs::read(root.join(log)).unwrap());
        let last_start = |log: &[u8]| {
            let body = &log[..log.len() - 1];
            body.iter().rposition(|b| *b == b'\n').unwrap() + 1
        };
        // A crash inside the line about root two comes before its publication
        // is marked as done in the other journal.
        let mut inside_publication = whole.clone();
        let done = last_start(&inside_publication[3]);
        let line = String::from_utf8(inside_publication[3].split_off(done)).unwrap();
        assert!(line.contains("TRANSFER"), "{line}");

        let mut starts = 0;
        for (logs, torn) in [
            (&inside_publication, [0, 1, 2, 4].as_slice()),
            (&whole, &[3]),
        ] {
            let longest = torn
                .iter()
                .map(|&at| logs[at].len() - last_start(&logs[at]));
            for lost in (1 + part..=longest.max().unwrap()).step_by(4) {
                let mut kept = logs.clone();
                let mut unfinished = Vec::new();
                for &at in torn {
                    let start = last_start(&logs[at]);
                    let end = (logs[at].len() - lost.min(logs[at].len())).max(start);
                    if end > start {
                        unfinished.push((LOGS[at], start, logs[at][start..end].to_vec()));
                    }
                    kept[at].truncate(end);
                }
                for (log, bytes) in LOGS.iter().zip(&kept) {
                    fs::write(root.join(log), bytes).unwrap();
                }
                let mut state = HostedState::open(jail.clone()).unwrap();
                starts += 1;
                let mut reported = cut_logs(&state);
                reported.sort_unstable();
                let mut expected: Vec<&str> = unfinished.iter().map(|(log, ..)| *log).collect();
                expected.sort_unstable();
                assert_eq!(reported, expected, "{lost} bytes lost");
                for (cut, (log, start, bytes)) in state.cuts.iter().zip(&unfinished) {
                    assert_eq!((cut.log.as_str(), cut.offset), (*log, *start as u64));
                    assert_eq!(cut.blake3, blake3_hex(bytes));
                    assert!(cut.copied && cut.recorded);
                    let side = fs::read_to_string(root.join(format!("{log}.cut"))).unwrap();
                    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                    assert!(side.contains(&format!("\"hex\":\"{hex}\"")), "{log} {lost}");
                }
                for (at, log) in LOGS.iter().enumerate() {
                    let start = if torn.contains(&at) {
                        last_start(&logs[at])
                    } else {
                        logs[at].len()
                    };
                    let now = fs::read(root.join(log)).unwrap();
                    assert_eq!(now[..start], logs[at][..start], "{log} {lost}");
                }
                let roots = state.depot.list_roots("hosted_mvp");
                assert!(roots.iter().any(|root| root.root_name == "one"));
                assert_eq!(refusals(&mut state), Vec::<String>::new());
            }
        }

        // A root that is missing although its publication is marked as done, and
        // a changed byte before an unfinished last line, are damage.
        for damaged in 0..=LOGS.len() {
            let mut logs = whole.clone();
            if let Some(log) = logs.get_mut(damaged) {
                let at = log.len() - 1;
                log.truncate(at);
                log[20] ^= 1;
            } else {
                let start = last_start(&logs[4]);
                logs[4].truncate(start + 9);
            }
            for (log, bytes) in LOGS.iter().zip(&logs) {
                fs::write(root.join(log), bytes).unwrap();
            }
            assert!(HostedState::open(jail.clone()).is_err(), "{damaged}");
        }
        fs::remove_dir_all(&root).unwrap();
        starts
    }

    /// Neither a request nor a record at start-up touches the whole view, so
    /// their cost does not grow with the log (`fos-zckc7.13`).
    #[test]
    fn fos_zckc7_13_no_request_and_no_record_costs_a_whole_view() {
        let (root, jail) = profile("growth");
        let view = root.join(ATLAS_FILE);
        let agreement = || {
            let report = diagnose_profile_readonly(&root, false).unwrap();
            let mut findings = report.findings.into_iter();
            let found = findings.find(|f| f.check_id == "atlas_witness_agreement");
            found.map(|f| (f.status, f.detail)).unwrap()
        };
        let mut state = HostedState::open(jail.clone()).unwrap();
        let saved = fs::read(&view).unwrap();
        const METHODS: [&str; 4] = [
            "lease.acquire",
            "session.register",
            "mail.send",
            "depot.publish",
        ];
        let mut random = 13_u64;
        for n in 0..300 {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let method = METHODS[(random >> 40) as usize % 4];
            let op_id = format!("op{n}");
            let text = JsonValue::str_val(&op_id);
            let mut args = vec![("recipient", JsonValue::str_val("b"))];
            for name in ["path", "idempotency_key", "root_name", "content"] {
                args.push((name, text.clone()));
            }
            let args = JsonValue::obj(args);
            let who = ["a", "b", "c"][(random >> 50) as usize % 3];
            let before = WHOLE_VIEWS.get();
            let reply = state.dispatch_method("fos", "r", who, true, &op_id, method, &args);
            let DispatchOutcome::Reply(reply) = reply else {
                panic!("no reply to {op_id}");
            };
            assert_eq!(code(&reply), "ok", "{method}");
            assert_eq!(WHOLE_VIEWS.get(), before, "{method} at {n}");
            if n % 50 == 0 {
                let read = HostedWitness::verify_and_read_all(&jail, WITNESS_FILE).unwrap();
                let rebuilt = HostedAtlas::rebuild_from_records(&read).unwrap();
                let shown = request(&mut state, "query", "atlas.query");
                let shown = shown.get("data").and_then(|d| d.get("cut_digest"));
                let shown = shown.and_then(JsonValue::as_str);
                assert_eq!(shown, Some(rebuilt.cut_digest().as_str()));
            }
        }
        // The file is behind now, which is no damage.
        assert_eq!(fs::read(&view).unwrap(), saved);
        let (status, detail) = agreement();
        assert_eq!(status, CheckStatus::Passed);
        assert!(detail.contains("not in it yet"), "{detail}");
        let count = state.witness.records().len();
        assert!(count > 500, "{count}");
        drop(state);

        // A start reads every record, and builds the view once, to save it.
        let before = WHOLE_VIEWS.get();
        let state = HostedState::open(jail.clone()).unwrap();
        assert_eq!(WHOLE_VIEWS.get(), before + 1);
        assert_eq!(state.atlas.applied_seq, count as u64);
        let (status, detail) = agreement();
        assert_eq!(status, CheckStatus::Passed);
        assert!(detail.contains("match witness head"), "{detail}");

        // A view that says something else than the log is damage, wherever it stops.
        let part = HostedAtlas::rebuild_from_records(&state.witness.records()[..count / 2]);
        let part = part.unwrap().to_query_json().to_canonical_string();
        fs::write(&view, &part).unwrap();
        assert_eq!(agreement().0, CheckStatus::Passed);
        let ahead = format!("\"applied_seq\":{}", count + 1);
        let stops = format!("\"applied_seq\":{}", count / 2);
        for (from, to) in [("\"b\"", "\"x\""), (&stops, &ahead)] {
            assert!(part.contains(from), "{from}");
            fs::write(&view, part.replacen(from, to, 1)).unwrap();
            assert_eq!(agreement().0, CheckStatus::Failed, "{from}");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    /// Exact work-byte counters (`fos-zckc7.13` criteria #1–#3):
    /// 1. Bytes encoded, hashed, and written for one `lease.acquire` stay
    ///    constant between 100 and 5,000 operations in the log.
    /// 2. Opening a log grows linearly O(N) with length, not O(N^2).
    /// 3. `cut_digest` after the probe agrees with a fresh rebuild from disk.
    #[test]
    fn fos_zckc7_13_lease_acquire_work_bytes_constant_and_open_linear() {
        let write_lease_log = |jail: &ProfileJail, ops: u64| {
            let mut prev_hash = crate::witness::GENESIS_HASH.to_string();
            let mut seq = 0_u64;
            let mut buf = String::with_capacity(ops as usize * 768);
            let mut push_rec = |op_id: &str, kind: WitnessKind, payload: JsonValue| {
                seq += 1;
                let record_hash =
                    WitnessRecord::compute_hash(seq, &prev_hash, op_id, "seed", kind, &payload);
                let rec = WitnessRecord {
                    seq,
                    prev_hash: prev_hash.clone(),
                    op_id: op_id.to_string(),
                    principal: "seed".to_string(),
                    kind,
                    payload,
                    record_hash: record_hash.clone(),
                };
                buf.push_str(&rec.to_json().to_canonical_string());
                buf.push('\n');
                prev_hash = record_hash;
            };
            for i in 0..ops {
                let op_id = format!("op-{i:04}");
                let path = format!("p-{i:04}");
                let lease_num = i + 1;
                let lease_id = format!("lease-{lease_num}");
                push_rec(
                    &op_id,
                    WitnessKind::OpIntent,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("lease.acquire")),
                        ("path", JsonValue::str_val(&path)),
                    ]),
                );
                push_rec(
                    &op_id,
                    WitnessKind::LeaseAcquire,
                    JsonValue::obj(vec![
                        ("path", JsonValue::str_val(&path)),
                        ("lease_id", JsonValue::str_val(&lease_id)),
                        ("fence_token", JsonValue::Int(lease_num as i64)),
                        ("expires_at_ms", JsonValue::Int(2_800_000)),
                    ]),
                );
                push_rec(
                    &op_id,
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("lease.acquire")),
                        (
                            "receipt",
                            JsonValue::obj(vec![
                                ("path", JsonValue::str_val(&path)),
                                ("lease_id", JsonValue::str_val(&lease_id)),
                                ("fence_token", JsonValue::Int(lease_num as i64)),
                                ("expires_at_ms", JsonValue::Int(2_800_000)),
                            ]),
                        ),
                    ]),
                );
            }
            fs::write(jail.resolve_rel(WITNESS_FILE).unwrap(), buf.as_bytes()).unwrap();
        };

        let measure = |name: &str, ops: u64| {
            let (root, jail) = profile(name);
            write_lease_log(&jail, ops);

            let views_before = WHOLE_VIEWS.get();
            let reads_before = WHOLE_READS.get();
            let work_before = work_counts();
            let mut state = HostedState::open(jail.clone()).unwrap();
            let open_work = work_counts().delta(work_before);
            assert_eq!(WHOLE_VIEWS.get() - views_before, 1, "open {ops}");
            assert_eq!(WHOLE_READS.get() - reads_before, 1, "open {ops}");
            assert_eq!(open_work.workspace_replays, ops * 3, "open {ops}");

            state.faults.lease_clock_ms = Some(1_000_000);
            let args = JsonValue::obj(vec![("path", JsonValue::str_val("probe/target"))]);

            let views_before = WHOLE_VIEWS.get();
            let reads_before = WHOLE_READS.get();
            let work_before = work_counts();
            let DispatchOutcome::Reply(reply) = state.dispatch_method(
                "fos",
                "r-probe",
                "probe",
                true,
                "op-probe-9999",
                "lease.acquire",
                &args,
            ) else {
                panic!("missing reply at {ops}");
            };
            let req_work = work_counts().delta(work_before);
            assert_eq!(code(&reply), "ok", "{reply:?}");
            assert_eq!(WHOLE_VIEWS.get() - views_before, 0, "req {ops}");
            assert_eq!(WHOLE_READS.get() - reads_before, 0, "req {ops}");
            assert_eq!(req_work.workspace_replays, 3, "req {ops}");

            let read = HostedWitness::verify_and_read_all(&jail, WITNESS_FILE).unwrap();
            let rebuilt = HostedAtlas::rebuild_from_records(&read).unwrap();
            assert_eq!(state.atlas.cut_digest(), rebuilt.cut_digest(), "cut {ops}");

            drop(state);
            fs::remove_dir_all(&root).unwrap();
            (open_work, req_work)
        };

        let (open_100, req_100) = measure("work100", 100);
        let (open_5000, req_5000) = measure("work5000", 5_000);

        // Criterion #2: opening a 50x longer log grows linearly O(N), never O(N^2) (~2,500x).
        assert!(
            open_5000.encoded_bytes <= open_100.encoded_bytes * 70,
            "open encoded_bytes grew super-linearly: 100={} vs 5000={}",
            open_100.encoded_bytes,
            open_5000.encoded_bytes
        );
        assert!(
            open_5000.hashed_bytes <= open_100.hashed_bytes * 70,
            "open hashed_bytes grew super-linearly: 100={} vs 5000={}",
            open_100.hashed_bytes,
            open_5000.hashed_bytes
        );
        assert!(
            open_5000.written_bytes <= open_100.written_bytes * 70,
            "open written_bytes grew super-linearly: 100={} vs 5000={}",
            open_100.written_bytes,
            open_5000.written_bytes
        );

        // Criterion #1: one `lease.acquire` encodes, hashes, and writes constant bytes
        // at N=100 vs N=5,000 (differing only by the 1-2 extra decimal digits in seq/ids).
        assert!(req_100.written_bytes > 0 && req_5000.written_bytes > 0);
        assert!(req_100.hashed_bytes > 0 && req_5000.hashed_bytes > 0);
        assert!(req_100.encoded_bytes > 0 && req_5000.encoded_bytes > 0);
        assert!(
            req_5000.written_bytes.abs_diff(req_100.written_bytes) <= 64,
            "written_bytes grew with log length: 100={} vs 5000={}",
            req_100.written_bytes,
            req_5000.written_bytes
        );
        assert!(
            req_5000.hashed_bytes.abs_diff(req_100.hashed_bytes) <= 64,
            "hashed_bytes grew with log length: 100={} vs 5000={}",
            req_100.hashed_bytes,
            req_5000.hashed_bytes
        );
        assert!(
            req_5000.encoded_bytes.abs_diff(req_100.encoded_bytes) <= 128,
            "encoded_bytes grew with log length: 100={} vs 5000={}",
            req_100.encoded_bytes,
            req_5000.encoded_bytes
        );
    }

    /// The server goes on without a restart after each kind of failure, and
    /// each reply says whether the change is in the log.
    #[test]
    fn fos_zckc7_8_each_reply_says_whether_the_change_is_recorded() {
        let (root, jail) = profile("replies");
        let mut state = HostedState::open(jail.clone()).unwrap();
        let recorded = |reply: &JsonValue| {
            let evidence = reply.get("error").and_then(|e| e.get("evidence"));
            evidence.and_then(|e| e.get("recorded")).cloned()
        };
        let in_log = |state: &HostedState, op_id: &str| {
            let read = HostedWitness::verify_and_read_all(&jail, WITNESS_FILE).unwrap();
            assert_eq!(read, state.witness.records());
            read.iter().any(|rec| rec.op_id == op_id)
        };

        // Not recorded.
        fail(&[Write]);
        let reply = request(&mut state, "s1", "session.register");
        assert_eq!(code(&reply), "WITNESS_ERROR");
        assert!(!in_log(&state, "s1"));
        assert_eq!(code(&request(&mut state, "s1", "session.register")), "ok");

        // Unknown. Until the log is settled, only reads are answered.
        fail(&[Sync, Cut]);
        let reply = request(&mut state, "s2", "session.register");
        assert_eq!(code(&reply), "OUTCOME_UNKNOWN");
        assert_eq!(recorded(&reply), Some(JsonValue::Null));
        fail(&[Write]);
        let reply = request(&mut state, "s3", "session.register");
        assert_eq!(code(&reply), "CHANGES_REFUSED");
        assert_eq!(recorded(&reply), Some(JsonValue::Bool(false)));
        fail(&[Write]);
        assert_eq!(code(&request(&mut state, "q1", "atlas.query")), "ok");
        fail(&[Write]);
        assert_eq!(refusals(&mut state), [WITNESS_FILE]);
        assert_eq!(code(&request(&mut state, "s3", "session.register")), "ok");
        assert!(in_log(&state, "s2") && in_log(&state, "s3"));
        assert_eq!(refusals(&mut state), Vec::<String>::new());

        // The view cannot be saved. A change does not depend on it, the status
        // says so, and the first request that can saves it (`fos-zckc7.13`).
        let view = root.join(ATLAS_FILE);
        fail(&[View, View, View]);
        assert_eq!(code(&request(&mut state, "v1", "atlas.rebuild")), "ok");
        assert_eq!(code(&request(&mut state, "s4", "session.register")), "ok");
        assert!(in_log(&state, "s4"));
        assert_eq!(refusals(&mut state), [ATLAS_FILE]);
        assert_eq!(fs::read(&view).unwrap(), b"");
        assert_eq!(refusals(&mut state), Vec::<String>::new());
        let whole = HostedAtlas::rebuild_from_records(state.witness.records()).unwrap();
        let whole = whole.to_query_json().to_canonical_string();
        assert_eq!(fs::read_to_string(&view).unwrap(), whole + "\n");

        // A command without a server saves the view itself, and says if it cannot.
        let workspace = root.with_extension("workspace");
        fs::create_dir(&workspace).unwrap();
        fail(&[View]);
        let error = workspace_init(&root, &workspace, 100, 2, 1).unwrap_err();
        assert_eq!(error.code, "RECORDED_VIEW_NOT_UPDATED");
        assert_eq!(error.details.get("recorded"), Some(&JsonValue::Bool(true)));
        let read = HostedWitness::verify_and_read_all(&jail, WITNESS_FILE).unwrap();
        assert!(read.iter().any(|rec| rec.op_id.starts_with("op-ws-init-")));
        fs::remove_dir(&workspace).unwrap();

        // Depot takes no opening record. The first change that finds the disk
        // working again opens it as usual. It has journals to open only after
        // a first publication.
        assert_eq!(code(&request(&mut state, "d0", "depot.publish")), "ok");
        fail(&[Write]);
        state.reload_depot().unwrap();
        fail(&[Write]);
        let reply = request(&mut state, "d1", "depot.publish");
        assert_eq!(code(&reply), "CHANGES_REFUSED");
        assert!(!in_log(&state, "d1"));
        assert_eq!(refusals(&mut state), ["depot"]);
        assert_eq!(code(&request(&mut state, "d1", "depot.publish")), "ok");
        assert_eq!(refusals(&mut state), Vec::<String>::new());

        // The two logs that only the server writes to.
        type LogOf = fn(&mut HostedState) -> &mut HostedWitness;
        let private: [(&str, LogOf); 2] = [
            ("secrets-witness.log", |state| state.vault.witness_mut()),
            ("identity-witness.log", |state| state.identity.witness_mut()),
        ];
        for (name, log) in private {
            assert_eq!(add(log(&mut state), "p1").unwrap(), 1);
            fail(&[Sync, Cut]);
            let error = add(log(&mut state), "p2").unwrap_err();
            assert!(matches!(error, PlaneError::OutcomeUnknown(_)), "{error}");
            fail(&[Write]);
            assert_eq!(refusals(&mut state), [name]);
            assert_eq!(refusals(&mut state), Vec::<String>::new());
            assert_eq!(add(log(&mut state), "p3").unwrap(), 2);
        }

        // Another process died in the middle of a line. A command that only
        // reads leaves the log alone, and the next request settles it.
        let log = root.join(WITNESS_FILE);
        let mut torn = fs::read(&log).unwrap();
        torn.extend_from_slice(b"{\"half");
        fs::write(&log, &torn).unwrap();
        workspace_lease_list(&root).unwrap();
        assert_eq!(fs::read(&log).unwrap(), torn);
        assert_eq!(code(&request(&mut state, "s5", "session.register")), "ok");
        assert_eq!(cut_logs(&state), [WITNESS_FILE]);
        assert!(in_log(&state, "s5"));

        // A restart accepts all of it.
        let head = state.witness.head_seq();
        drop(state);
        let state = HostedState::open(jail.clone()).unwrap();
        assert_eq!(state.witness.head_seq(), head);
        assert_eq!(state.atlas.applied_seq, head);
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod lease_tests {
    use super::*;
    use crate::witness::settle_tests::{CLOCK, WHOLE_READS, profile, work_counts};
    use crate::workflow::workspace_init;

    /// `lease.acquire`, and the three workspace commands.
    const CALLS: [&str; 4] = [
        "lease.acquire",
        "workspace.lease.acquire",
        "workspace.lease.release",
        "workspace.lease.renew",
    ];
    const RELEASE: &str = CALLS[2];
    const RENEW: &str = CALLS[3];
    /// The default, as `nerve/lease.nerve` has it.
    const HALF_HOUR: u64 = 1_800_000;

    pub(super) struct Plane {
        root: PathBuf,
        pub(super) ws: PathBuf,
        pub(super) state: HostedState,
        ops: u64,
    }

    impl Plane {
        pub(super) fn new(name: &str) -> Self {
            let (root, jail) = profile(name);
            let ws = root.with_extension("ws");
            fs::create_dir(&ws).unwrap();
            let ws = fs::canonicalize(ws).unwrap();
            workspace_init(&root, &ws, 1000, 2, 1).unwrap();
            let state = HostedState::open_with_workspace(jail, ws.clone()).unwrap();
            Self {
                root,
                ws,
                state,
                ops: 0,
            }
        }

        fn ask(&mut self, who: &str, method: &str, path: &str) -> JsonValue {
            let args = match path {
                "" => vec![],
                path => vec![("path", JsonValue::str_val(path))],
            };
            self.call(who, method, args)
        }

        pub(super) fn call(
            &mut self,
            who: &str,
            method: &str,
            args: Vec<(&str, JsonValue)>,
        ) -> JsonValue {
            self.ops += 1;
            let op_id = format!("{who}-{}", self.ops);
            let (state, args) = (&mut self.state, JsonValue::obj(args));
            match state.dispatch_method("fos", "r", who, true, &op_id, method, &args) {
                DispatchOutcome::Reply(reply) => reply,
                DispatchOutcome::DropConnection => panic!("no reply to {op_id}"),
            }
        }

        pub(super) fn restart(&mut self) {
            let jail = ProfileJail::open(&self.root).unwrap();
            self.state = HostedState::open_with_workspace(jail, self.ws.clone()).unwrap();
        }

        pub(super) fn remove(self) {
            drop(self.state);
            fs::remove_dir_all(&self.root).unwrap();
            fs::remove_dir_all(&self.ws).unwrap();
        }
    }

    pub(super) fn code(reply: &JsonValue) -> &str {
        let error = reply.get("error").and_then(|e| e.get("code"));
        error.and_then(JsonValue::as_str).unwrap_or("ok")
    }

    /// The choices of one step: `pick(at, of)` is below `of`, and each even `at`
    /// is a choice of its own.
    pub(super) fn dice(seed: u64, step: u64) -> impl Fn(usize, usize) -> usize {
        let digest = blake3_hex(format!("{seed}/{step}").as_bytes());
        let digest = digest.strip_prefix("blake3:").unwrap().to_owned();
        move |at, of| usize::from(u8::from_str_radix(&digest[at..at + 2], 16).unwrap()) % of
    }

    /// A workspace call works on the server's open stores, so its cost does not
    /// include reading the log. Afterwards the server has what the log gives.
    #[test]
    fn fos_zckc7_13_no_workspace_call_reads_the_whole_log() {
        let text = |s: &str| JsonValue::str_val(s);
        let path = |s: &str| ("path", JsonValue::str_val(s));
        let branch = |s: &str| ("branch", JsonValue::str_val(s));
        let key = || ("idempotency_key", JsonValue::str_val("k"));
        let run = || ("run_id", JsonValue::str_val("s"));
        let edit = || vec![path("a"), ("content", text("one")), key()];
        let calls = [
            ("budget.carve", vec![("amount", JsonValue::Int(100))]),
            ("lease.acquire", vec![path("a")]),
            ("lease.renew", vec![path("a")]),
            ("lease.list", vec![]),
            ("edit", edit()),
            ("edit", edit()),
            ("edit.status", vec![key()]),
            ("situation", vec![]),
            ("atlas", vec![]),
            ("fork", vec![branch("f")]),
            (
                "fork.edit",
                vec![branch("f"), path("b"), ("content", text("two"))],
            ),
            ("compare", vec![]),
            ("promote", vec![branch("f")]),
            ("fork", vec![branch("g")]),
            ("discard", vec![branch("g")]),
            ("undo", vec![]),
            ("lease.release", vec![path("a")]),
            ("epoch.advance", vec![("epoch", JsonValue::Int(1))]),
            (
                "idem.compact",
                vec![("compact_through_seq", JsonValue::Int(1))],
            ),
            // Its own edits follow the epoch, which has moved by now.
            ("swarm.run", vec![run(), ("undo", JsonValue::Bool(true))]),
            ("swarm.status", vec![run()]),
            // This one saves the view, which it builds from the records in memory.
            ("atlas", vec![("reset_view", JsonValue::Bool(true))]),
        ];
        let mut plane = Plane::new("lent");
        let view = plane.root.join(ATLAS_FILE);
        let saved = fs::read(&view).unwrap();
        for (call, args) in calls {
            assert_eq!(fs::read(&view).unwrap(), saved, "before {call}");
            let before = WHOLE_READS.get();
            let reply = plane.call("a", &format!("workspace.{call}"), args);
            assert_eq!(WHOLE_READS.get(), before, "{call}");
            assert_eq!(code(&reply), "ok", "{}", reply.to_canonical_string());

            let state = &plane.state;
            let read = HostedWitness::verify_and_read_all(&state.jail, WITNESS_FILE).unwrap();
            assert_eq!(WHOLE_READS.get(), before + 1);
            assert_eq!(state.witness.records(), read, "{call}");
            let whole = HostedAtlas::rebuild_from_records(&read).unwrap();
            assert_eq!(state.atlas.to_query_json(), whole.to_query_json(), "{call}");
            assert!(state.approvals == ApprovalBroker::from_records(&read).unwrap());
        }
        // No client can take a name that the server gives (`fos-zckc7.16`).
        for rec in plane.state.witness.records() {
            let operation = matches!(rec.kind, WitnessKind::OpIntent | WitnessKind::OpCommit);
            let own = is_server_operation(&rec.op_id);
            assert!(own || !operation || rec.op_id.starts_with("a-"), "{rec:?}");
        }
        let whole = plane.state.atlas.to_query_json().to_canonical_string();
        assert_eq!(fs::read_to_string(&view).unwrap(), whole + "\n");
        plane.remove();
    }

    /// With a non-empty `secrets-witness.log` and live vault custody, workspace
    /// calls neither re-read `secrets-witness.log` nor replay earlier records of
    /// `WorkspaceProjection` from seq 1, while external tampering with
    /// `secrets-witness.log` still fails closed (`fos-zckc7.13`).
    #[test]
    fn fos_zckc7_13_workspace_projection_incremental_and_vault_custody_cached() {
        let text = |s: &str| JsonValue::str_val(s);
        let path = |s: &str| ("path", JsonValue::str_val(s));
        let branch = |s: &str| ("branch", JsonValue::str_val(s));
        let key = |s: &str| ("idempotency_key", JsonValue::str_val(s));
        let run = || ("run_id", JsonValue::str_val("s"));

        let mut plane = Plane::new("inc");
        let passphrase = std::env::var("FOS_VAULT_PASSPHRASE")
            .unwrap_or_else(|_| "frankenos-operator-unlock".to_string());
        let unlock = plane.call(
            "operator",
            "secret.unlock",
            vec![("passphrase", text(&passphrase))],
        );
        assert_eq!(code(&unlock), "ok", "{unlock:?}");
        let secret_val = "SUPER-SECRET-TOKEN-999";
        let added = plane.call(
            "operator",
            "secret.add",
            vec![("secret_id", text("api_key")), ("value", text(secret_val))],
        );
        assert_eq!(code(&added), "ok", "{added:?}");
        let secrets_log = plane.root.join("secrets-witness.log");
        assert!(fs::metadata(&secrets_log).unwrap().len() > 0);

        let calls = [
            ("budget.carve", vec![("amount", JsonValue::Int(200))]),
            ("lease.acquire", vec![path("a")]),
            ("lease.renew", vec![path("a")]),
            ("lease.list", vec![]),
            ("edit", vec![path("a"), ("content", text("one")), key("k1")]),
            ("edit", vec![path("a"), ("content", text("one")), key("k1")]),
            ("edit.status", vec![key("k1")]),
            ("situation", vec![]),
            ("fork", vec![branch("f")]),
            (
                "fork.edit",
                vec![branch("f"), path("b"), ("content", text("two"))],
            ),
            ("compare", vec![]),
            ("promote", vec![branch("f")]),
            ("fork", vec![branch("g")]),
            ("discard", vec![branch("g")]),
            ("undo", vec![]),
            ("lease.release", vec![path("a")]),
            ("epoch.advance", vec![("epoch", JsonValue::Int(1))]),
            (
                "idem.compact",
                vec![("compact_through_seq", JsonValue::Int(1))],
            ),
            ("swarm.run", vec![run(), ("undo", JsonValue::Bool(true))]),
            ("swarm.status", vec![run()]),
        ];

        for (call, args) in calls {
            let reads_before = WHOLE_READS.get();
            let work_before = work_counts();
            let recs_before = plane.state.witness.records().len() as u64;

            let reply = plane.call("a", &format!("workspace.{call}"), args);
            let work_delta = work_counts().delta(work_before);
            let recs_after = plane.state.witness.records().len() as u64;

            assert_eq!(
                code(&reply),
                "ok",
                "{call}: {}",
                reply.to_canonical_string()
            );
            assert_eq!(
                WHOLE_READS.get(),
                reads_before,
                "{call} re-read a whole log (including secrets-witness.log)"
            );
            assert_eq!(
                work_delta.workspace_replays,
                recs_after - recs_before,
                "{call} replayed earlier WorkspaceProjection records"
            );

            // Prove cached incremental projection matches a fresh full replay from disk.
            let cached = plane
                .state
                .workspace
                .as_ref()
                .expect("cached workspace projection");
            let fresh = WorkspaceProjection::replay(plane.state.witness.records()).unwrap();
            assert_eq!(cached.initialized, fresh.initialized, "{call}");
            assert_eq!(cached.workspace_root, fresh.workspace_root, "{call}");
            assert_eq!(cached.registered_agents, fresh.registered_agents, "{call}");
            assert_eq!(cached.active_leases, fresh.active_leases, "{call}");
            assert_eq!(cached.edits.len(), fresh.edits.len(), "{call}");
            assert_eq!(cached.branches, fresh.branches, "{call}");
            assert_eq!(cached.idempotency_epoch, fresh.idempotency_epoch, "{call}");
            assert_eq!(
                cached.compacted_through_seq, fresh.compacted_through_seq,
                "{call}"
            );
            assert_eq!(
                cached.compacted_edit_keys, fresh.compacted_edit_keys,
                "{call}"
            );
            assert_eq!(
                cached.refused_exfil_count, fresh.refused_exfil_count,
                "{call}"
            );
            assert_eq!(
                cached
                    .root_budget
                    .as_ref()
                    .map(|b| (b.available(), b.spent(), b.carved_total())),
                fresh
                    .root_budget
                    .as_ref()
                    .map(|b| (b.available(), b.spent(), b.carved_total())),
                "{call}"
            );
        }

        // Re-acquire lease on `a` and verify live secret screening works with zero whole-log reads.
        let reacquire = plane.call("a", "workspace.lease.acquire", vec![path("a")]);
        assert_eq!(code(&reacquire), "ok", "{reacquire:?}");
        let reads_before = WHOLE_READS.get();
        let exfil = plane.call(
            "a",
            "workspace.edit",
            vec![
                path("a"),
                ("content", text(&format!("leak={secret_val}"))),
                ("epoch", JsonValue::Int(1)),
            ],
        );
        assert_eq!(code(&exfil), "EXFIL_REFUSED", "{exfil:?}");
        assert_eq!(WHOLE_READS.get(), reads_before);

        // Negative controls on `secrets-witness.log`: external append, deletion, and tail tamper
        // must all fail closed with `CUSTODY_UNAVAILABLE`.
        let saved_secrets_log = fs::read(&secrets_log).unwrap();

        // 1. External append bypassing the live vault.
        {
            let mut ext = HostedWitness::open(&plane.state.jail, "secrets-witness.log").unwrap();
            ext.append(
                "ext-sec-1",
                "rogue",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("actor", text("rogue")),
                    ("method", text("secret.add")),
                    ("summary", text("added:rogue_key:v1")),
                ]),
            )
            .unwrap();
        }
        let after_append = plane.call(
            "a",
            "workspace.edit",
            vec![
                path("a"),
                ("content", text("clean-1")),
                ("epoch", JsonValue::Int(1)),
            ],
        );
        assert_eq!(
            code(&after_append),
            "CUSTODY_UNAVAILABLE",
            "{after_append:?}"
        );

        // 2. Deleted `secrets-witness.log` while `secrets-custody.sealed` remains.
        fs::remove_file(&secrets_log).unwrap();
        let after_delete = plane.call(
            "a",
            "workspace.edit",
            vec![
                path("a"),
                ("content", text("clean-2")),
                ("epoch", JsonValue::Int(1)),
            ],
        );
        assert_eq!(
            code(&after_delete),
            "CUSTODY_UNAVAILABLE",
            "{after_delete:?}"
        );

        // 3. Altered last-record byte in `secrets-witness.log`.
        let mut tampered = saved_secrets_log.clone();
        let flip = tampered.len() - 2;
        tampered[flip] = if tampered[flip] == b'a' { b'b' } else { b'a' };
        fs::write(&secrets_log, &tampered).unwrap();
        let after_tamper = plane.call(
            "a",
            "workspace.edit",
            vec![
                path("a"),
                ("content", text("clean-3")),
                ("epoch", JsonValue::Int(1)),
            ],
        );
        assert_eq!(
            code(&after_tamper),
            "CUSTODY_UNAVAILABLE",
            "{after_tamper:?}"
        );

        // 4. Restoring the untampered log restores O(1) zero-full-read workspace edits.
        fs::write(&secrets_log, &saved_secrets_log).unwrap();
        let reads_before = WHOLE_READS.get();
        let clean = plane.call(
            "a",
            "workspace.edit",
            vec![
                path("a"),
                ("content", text("clean-4")),
                ("epoch", JsonValue::Int(1)),
            ],
        );
        assert_eq!(code(&clean), "ok", "{clean:?}");
        assert_eq!(WHOLE_READS.get(), reads_before);

        plane.remove();
    }

    /// Holder, lease, token and end, from a reply or from a row of a list.
    type Lease = (String, String, u64, Option<u64>);

    fn lease(of: &JsonValue) -> Lease {
        let text = |key| of.get(key).and_then(JsonValue::as_str).unwrap().to_owned();
        let token = of.get("fence_token").and_then(JsonValue::as_u64).unwrap();
        let end = of.get("expires_at_ms").unwrap().as_u64();
        (text("holder"), text("lease_id"), token, end)
    }

    fn taken(reply: &JsonValue) -> Lease {
        assert_eq!(code(reply), "ok", "{reply:?}");
        lease(reply.get("data").unwrap())
    }

    fn number(lease_id: &str) -> u64 {
        lease_id["lease-".len()..].parse().unwrap()
    }

    fn table(reply: &JsonValue) -> BTreeMap<String, Lease> {
        let Some(JsonValue::Array(rows)) = reply.get("data").and_then(|d| d.get("leases")) else {
            panic!("{reply:?}");
        };
        let path = |row: &JsonValue| reply::text_in(row, "path").map(String::from);
        rows.iter()
            .map(|row| (path(row).unwrap(), lease(row)))
            .collect()
    }

    /// Each fault that was found on 2026-12-21, by its own name.
    #[test]
    fn fos_zckc7_9_a_released_lease_is_gone_and_no_number_comes_back() {
        let [plain, workspace, release, _] = CALLS;
        let mut plane = Plane::new("leases");
        let mut faults = Vec::new();

        let a = taken(&plane.ask("bob", workspace, "a"));
        let z = taken(&plane.ask("bob", plain, "z"));
        if z.2 <= a.2 || number(&z.1) == number(&a.1) {
            faults.push(format!("numbers given twice: {a:?} and {z:?}"));
        }

        assert_eq!(code(&plane.ask("bob", release, "a")), "ok");
        let again = taken(&plane.ask("bob", plain, "a"));
        if again.2 <= a.2.max(z.2) {
            faults.push(format!("the released lease came back: {a:?} and {again:?}"));
        }

        assert_eq!(code(&plane.ask("bob", release, "a")), "ok");
        plane.restart();
        let eve = plane.ask("eve", plain, "a");
        if code(&eve) != "ok" {
            faults.push(format!("the released path stays blocked: {eve:?}"));
        }

        let first = plane.ask("bob", plain, "./b/");
        let second = plane.ask("eve", workspace, "b");
        if code(&first) != "ok" || code(&second) != "LEASE_CONFLICT" {
            faults.push(format!("./b/ and b are two leases: {first:?}, {second:?}"));
        }
        assert!(faults.is_empty(), "{faults:#?}");

        for path in ["", ".", "a/../b", "..", "/a"] {
            let reply = plane.ask("bob", plain, path);
            assert_eq!(code(&reply), "INVALID_ARGUMENT", "{path}");
        }
        plane.remove();
    }

    /// Whether a lease on the one path covers a file that the other covers too.
    fn overlap(one: &str, other: &str) -> bool {
        let below = |a: &str, b: &str| a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'));
        one == other || below(one, other) || below(other, one)
    }

    /// Random calls by three agents on a few paths, in several spellings, with
    /// reloads, restarts and waiting in between, against a table kept by hand.
    #[test]
    fn fos_zckc7_9_both_calls_agree_with_a_small_model() {
        const SPELLINGS: [(&str, &str); 8] = [
            ("a", "a"),
            ("./a", "a"),
            ("a/", "a"),
            ("b", "b"),
            ("b/c", "b/c"),
            ("b//./c", "b/c"),
            ("b/c/d", "b/c/d"),
            ("b.c", "b.c"),
        ];
        const STEPS: u64 = 60;
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        for seed in 0..8_u64 {
            let mut plane = Plane::new(&format!("model{seed}"));
            let mut held: BTreeMap<String, Lease> = BTreeMap::new();
            let (mut last_token, mut numbers) = (0, BTreeSet::new());
            let mut now = 1_000_000;
            for step in 0..STEPS {
                CLOCK.set(Some(now));
                let pick = dice(seed, step);
                let who = ["ann", "bob", "eve"][pick(0, 3)];
                let (spelled, path) = SPELLINGS[pick(2, SPELLINGS.len())];
                let at = format!("seed {seed} step {step}: {who} {spelled}");
                match pick(4, 16) {
                    0 => plane.restart(),
                    1 => plane.state.reload_log().unwrap(),
                    2..=4 => {
                        now += [1, 2_000, 5_000][pick(6, 3)];
                        CLOCK.set(Some(now));
                        let before = held.len();
                        held.retain(|_, lease| now < lease.3.unwrap());
                        *counts.entry("ended".into()).or_default() += (before - held.len()) as u64;
                    }
                    call => {
                        let method = CALLS[call % CALLS.len()];
                        let ttl = [None, Some(1_000), Some(4_000)][pick(6, 3)];
                        let mut args = vec![("path", JsonValue::str_val(spelled))];
                        args.extend(ttl.map(|ttl| ("ttl_ms", JsonValue::Int(ttl))));
                        let reply = plane.call(who, method, args);
                        let end = now + ttl.map_or(HALF_HOUR, |ttl| ttl as u64);
                        let holder = held.get(path).map(|l| l.0.as_str());
                        let mut others = held.iter().filter(|(_, l)| l.0 != who);
                        let expected = match (method == RELEASE || method == RENEW, holder) {
                            (true, None) => "LEASE_NOT_HELD",
                            (true, Some(holder)) if holder != who => "LEASE_HOLDER_MISMATCH",
                            (false, _) if others.any(|(p, _)| overlap(p, path)) => "LEASE_CONFLICT",
                            _ => "ok",
                        };
                        assert_eq!(code(&reply), expected, "{at} {method}");
                        *counts.entry(format!("{method} {expected}")).or_default() += 1;
                        if expected == "ok" && method == RELEASE {
                            held.remove(path);
                        } else if expected == "ok" {
                            let new = taken(&reply);
                            if let Some(old) = held.get_mut(path) {
                                if method == RENEW {
                                    old.3 = old.3.max(Some(end));
                                }
                                assert_eq!(&new, old, "{at}: {method} of a held lease");
                            } else {
                                assert!(new.2 > last_token, "{at}: {new:?} after {last_token}");
                                assert!(numbers.insert(number(&new.1)), "{at}: {new:?}");
                                assert_eq!((new.0.as_str(), new.3), (who, Some(end)), "{at}");
                                last_token = new.2;
                                held.insert(path.to_owned(), new);
                            }
                        }
                    }
                }
                // Atlas also has the leases whose end no record has noted yet.
                let mut atlas = table(&plane.ask("op", "atlas.query", ""));
                atlas.retain(|_, lease| now < lease.3.unwrap());
                assert_eq!(atlas, held, "{at}: Atlas");
                let list = table(&plane.ask("op", "workspace.lease.list", ""));
                assert_eq!(list, held, "{at}: the workspace");
                let records = plane.state.witness.records();
                let rebuilt = HostedAtlas::rebuild_from_records(records).unwrap();
                assert_eq!(rebuilt, plane.state.atlas, "{at}: rebuilt");
            }
            plane.remove();
        }
        println!("8 seeds, {STEPS} steps each: {counts:?}");
        CLOCK.set(None);
        assert_eq!(counts.len(), 11, "every outcome has to occur: {counts:?}");
        assert!(counts["ended"] > 20, "few leases ended: {counts:?}");
    }

    fn edit(plane: &mut Plane, who: &str, path: &str, text: &str) -> JsonValue {
        let args = vec![
            ("path", JsonValue::str_val(path)),
            ("content", JsonValue::str_val(text)),
            ("cost", JsonValue::Int(1)),
            ("idempotency_key", JsonValue::str_val(text)),
        ];
        plane.call(who, "workspace.edit", args)
    }

    /// The leases that the log says have ended by themselves.
    fn ended(plane: &Plane) -> Vec<&str> {
        let records = plane.state.witness.records().iter();
        let of = records
            .filter(|r| r.payload.get("event").and_then(JsonValue::as_str) == Some("lease.expire"));
        of.filter_map(|r| r.payload.get("lease_id")?.as_str())
            .collect()
    }

    /// The holder dies. After the end of the lease another agent gets the path,
    /// and nothing that the first holder still sends has an effect.
    #[test]
    fn fos_zckc7_11_a_lease_ends_by_itself_and_its_holder_is_too_late() {
        for method in &CALLS[..2] {
            let mut plane = Plane::new("ends");
            CLOCK.set(Some(1_000_000));
            let bob = taken(&plane.ask("bob", method, "a"));
            assert_eq!(bob.3, Some(1_000_000 + HALF_HOUR));
            assert_eq!(code(&edit(&mut plane, "bob", "a", "in time")), "ok");
            CLOCK.set(Some(bob.3.unwrap() - 1));
            assert_eq!(code(&plane.ask("eve", method, "a")), "LEASE_CONFLICT");

            CLOCK.set(bob.3);
            let before = plane.state.witness.head_seq();
            let late = edit(&mut plane, "bob", "a", "late");
            assert_eq!(code(&late), "LEASE_REQUIRED");
            for call in [RELEASE, RENEW] {
                assert_eq!(code(&plane.ask("bob", call, "a")), "LEASE_NOT_HELD");
            }
            let list = table(&plane.ask("op", "workspace.lease.list", ""));
            assert!(list.is_empty(), "{list:?}");
            assert_eq!(plane.state.witness.head_seq(), before, "a refusal wrote");

            let eve = taken(&plane.ask("eve", method, "a"));
            assert!(eve.2 > bob.2 && eve.1 != bob.1, "{bob:?} {eve:?}");
            assert_eq!(ended(&plane), [bob.1.as_str()]);
            // The end is recorded, so a clock that goes back changes nothing.
            CLOCK.set(Some(1_000_000));
            for _ in 0..2 {
                let late = edit(&mut plane, "bob", "a", "too late");
                assert_eq!(code(&late), "LEASE_CONFLICT");
                assert_eq!(code(&plane.ask("bob", method, "a")), "LEASE_CONFLICT");
                let release = plane.ask("bob", RELEASE, "a");
                assert_eq!(code(&release), "LEASE_HOLDER_MISMATCH");
                plane.restart();
            }
            assert_eq!(fs::read(plane.ws.join("a")).unwrap(), b"in time");
            CLOCK.set(None);
            plane.remove();
        }
    }

    #[test]
    fn fos_zckc7_11_a_renewal_moves_the_end_and_keeps_the_token() {
        let mut plane = Plane::new("renew");
        CLOCK.set(Some(1_000_000));
        let timed = |plane: &mut Plane, who: &str, method: &str, path: &str, ttl: i64| {
            let path = ("path", JsonValue::str_val(path));
            plane.call(who, method, vec![path, ("ttl_ms", JsonValue::Int(ttl))])
        };
        let none = timed(&mut plane, "bob", RENEW, "a", 1_000);
        assert_eq!(code(&none), "LEASE_NOT_HELD");
        let first = taken(&plane.ask("bob", CALLS[0], "a"));
        let other = timed(&mut plane, "eve", RENEW, "a", 1_000);
        assert_eq!(code(&other), "LEASE_HOLDER_MISMATCH");
        for ttl in [-1, 0, 999, 86_400_001] {
            for (method, path) in [(RENEW, "a"), (CALLS[0], "b"), (CALLS[1], "b")] {
                let reply = timed(&mut plane, "bob", method, path, ttl);
                assert_eq!(code(&reply), "INVALID_ARGUMENT", "{method} {ttl}");
            }
        }
        let shorter = taken(&timed(&mut plane, "bob", RENEW, "a", 1_000));
        assert_eq!(shorter, first, "a renewal made the lease shorter");
        let last = first.3.unwrap() - 1;
        CLOCK.set(Some(last));
        let longer = taken(&timed(&mut plane, "bob", RENEW, "a", 60_000));
        assert_eq!((&longer.1, longer.2), (&first.1, first.2));
        assert_eq!(longer.3, Some(last + 60_000));
        plane.restart();
        CLOCK.set(first.3);
        assert_eq!(code(&plane.ask("eve", CALLS[0], "a")), "LEASE_CONFLICT");
        assert_eq!(code(&edit(&mut plane, "bob", "a", "still mine")), "ok");
        CLOCK.set(longer.3);
        assert_eq!(code(&plane.ask("eve", CALLS[0], "a")), "ok");
        CLOCK.set(None);
        plane.remove();
    }

    /// A lease on a directory covers the files in it, and only those.
    /// Undo and promotion ask for the leases of other agents as well. A set of
    /// files with one leased file changes whole and by force, or not at all.
    #[test]
    fn fos_zckc7_12_a_leased_file_changes_only_by_force() {
        const START: u64 = 1_000_000;
        // Somebody has a lease when ann changes `b` and `d/a`: its path, its
        // holder, the time of the change, and whether the lease is in the way.
        let cases = [
            ("d/a", "bob", START, true),
            ("d", "bob", START, true),
            ("d", "bob", START + HALF_HOUR - 1, true),
            ("d", "bob", START + HALF_HOUR, false),
            ("d/a", "ann", START, false),
            ("d/c", "bob", START, false),
            ("e", "bob", START, false),
        ];
        let text = |s: &str| JsonValue::str_val(s);
        let edit = |path: &str| vec![("path", text(path)), ("content", text("one"))];
        for (n, (path, holder, at, in_the_way)) in cases.into_iter().enumerate() {
            for (method, force) in [
                ("workspace.undo", false),
                ("workspace.undo", true),
                ("workspace.promote", false),
                ("workspace.promote", true),
            ] {
                let case = format!("{n} {method} force={force}");
                CLOCK.set(Some(START));
                let mut plane = Plane::new("force");
                let files = [plane.ws.join("b"), plane.ws.join("d/a")];
                let mut args = vec![("force", JsonValue::Bool(force))];
                if method == "workspace.undo" {
                    for file in ["b", "d/a"] {
                        taken(&plane.ask("ann", CALLS[1], file));
                        assert_eq!(code(&plane.call("ann", "workspace.edit", edit(file))), "ok");
                        assert_eq!(code(&plane.ask("ann", RELEASE, file)), "ok");
                    }
                } else {
                    let branch = ("branch", text("f"));
                    args.push(branch.clone());
                    let fork = plane.call("ann", "workspace.fork", vec![branch.clone()]);
                    assert_eq!(code(&fork), "ok");
                    for file in ["b", "d/a"] {
                        let mut args = edit(file);
                        args.push(branch.clone());
                        assert_eq!(code(&plane.call("ann", "workspace.fork.edit", args)), "ok");
                    }
                }
                let there = files.each_ref().map(|file| file.exists());
                let lease = taken(&plane.ask(holder, CALLS[1], path));
                let before = plane.state.witness.head_seq();
                CLOCK.set(Some(at));
                let reply = plane.call("ann", method, args);
                let now = files.each_ref().map(|file| file.exists());
                let part = |of: &JsonValue, key| of.get(key).unwrap().clone();
                if in_the_way && !force {
                    assert_eq!(code(&reply), "LEASE_CONFLICT", "{case}: {reply:?}");
                    let evidence = part(&part(&reply, "error"), "evidence");
                    let theirs = reply::untrusted(path, holder);
                    assert_eq!(part(&evidence, "leased_path"), theirs, "{case}");
                    assert_eq!(part(&evidence, "lease_id"), text(&lease.1), "{case}");
                    assert_eq!(now, there, "{case}");
                    assert_eq!(plane.state.witness.head_seq(), before, "{case}");
                } else {
                    assert_eq!(code(&reply), "ok", "{case}: {reply:?}");
                    assert_eq!(now, there.map(|was| !was), "{case}");
                    let written = &plane.state.witness.records()[before as usize..];
                    let named = written
                        .iter()
                        .filter_map(|r| r.payload.get("overridden_leases"));
                    let named: Vec<_> = named.flat_map(|n| n.as_array().unwrap()).collect();
                    let told = part(&part(&reply, "data"), "overridden_leases");
                    let marked = named.iter().map(|&n| reply::mark_texts(n.clone(), "log"));
                    assert!(told.as_array().unwrap().iter().cloned().eq(marked));
                    assert_eq!(named.len(), usize::from(in_the_way), "{case}: {named:?}");
                    for name in named {
                        assert_eq!(part(name, "holder"), text(holder), "{case}");
                        assert_eq!(part(name, "lease_id"), text(&lease.1), "{case}");
                        assert_eq!(part(name, "leased_path"), text(path), "{case}");
                    }
                }
                plane.restart();
                plane.remove();
            }
        }
        CLOCK.set(None);
    }

    #[test]
    fn fos_zckc7_11_a_lease_covers_what_is_below_its_path() {
        for method in &CALLS[..2] {
            let mut plane = Plane::new("below");
            CLOCK.set(Some(1_000_000));
            taken(&plane.ask("bob", method, "d/e"));
            for path in ["d", "d/e", "d/e/f", "d/e/f/g"] {
                let refused = plane.ask("eve", method, path);
                assert_eq!(code(&refused), "LEASE_CONFLICT", "{path}");
                let evidence = refused.get("error").and_then(|e| e.get("evidence"));
                let named = |key| reply::text_in(evidence.unwrap(), key);
                let both = (named("path"), named("leased_path"));
                assert_eq!(both, (Some(path), Some("d/e")));
            }
            // In the order of the names these stand before and after `d/e/`.
            for path in ["d/e-2", "d/e.txt", "d/ef"] {
                taken(&plane.ask("eve", method, path));
            }
            assert_eq!(code(&edit(&mut plane, "bob", "d/e/f", "one")), "ok");
            let theirs = edit(&mut plane, "eve", "d/e/f", "two");
            assert_eq!(code(&theirs), "LEASE_CONFLICT");
            // The holder can take a part as well, and give it back alone.
            taken(&plane.ask("bob", method, "d/e/f"));
            assert_eq!(code(&plane.ask("bob", RELEASE, "d/e/f")), "ok");
            assert_eq!(code(&edit(&mut plane, "bob", "d/e/f", "three")), "ok");
            // All four are over, and all four are in the new lease.
            CLOCK.set(Some(1_000_000 + HALF_HOUR));
            taken(&plane.ask("eve", method, "d"));
            assert_eq!(ended(&plane).len(), 4);
            CLOCK.set(None);
            plane.remove();
        }
    }

    /// A lease in the way of a swarm run is known before the run begins.
    #[test]
    fn fos_zckc7_11_a_swarm_run_stops_at_live_leases_and_passes_ended_ones() {
        let mut plane = Plane::new("swarm");
        CLOCK.set(Some(1_000_000));
        let run = |plane: &mut Plane| {
            let args = vec![
                ("run_id", JsonValue::str_val("r")),
                ("agents", JsonValue::Int(2)),
                ("per_agent_budget", JsonValue::Int(10)),
            ];
            plane.call("op", "workspace.swarm.run", args)
        };
        for path in ["swarm", "swarm/r/shared.txt", "swarm/r/agent-2.txt/x"] {
            taken(&plane.ask("bob", CALLS[1], path));
            let before = plane.state.witness.head_seq();
            assert_eq!(code(&run(&mut plane)), "LEASE_CONFLICT", "{path}");
            let after = plane.state.witness.head_seq();
            assert_eq!(after, before, "{path}: the run began");
            assert_eq!(code(&plane.ask("bob", RELEASE, path)), "ok");
        }
        taken(&plane.ask("bob", CALLS[1], "swarm/r"));
        CLOCK.set(Some(1_000_000 + HALF_HOUR));
        let done = run(&mut plane);
        assert_eq!(code(&done), "ok", "{done:?}");
        assert_eq!(ended(&plane).len(), 1);
        CLOCK.set(None);
        plane.restart();
        let id = vec![("run_id", JsonValue::str_val("r"))];
        let found = plane.call("op", "workspace.swarm.status", id);
        assert_eq!(code(&found), "ok", "{found:?}");
        plane.remove();
    }

    /// A record that ends or renews a lease has to name the lease that is held.
    #[test]
    fn fos_zckc7_11_a_record_about_another_lease_is_refused() {
        let mut plane = Plane::new("forged");
        let bob = taken(&plane.ask("bob", CALLS[0], "a"));
        let last = plane.state.witness.records().last().unwrap().clone();
        let with = |event: &str, path: &str, id: &str, token: u64, end: JsonValue| {
            let mut rec = last.clone();
            rec.seq += 1;
            rec.kind = WitnessKind::SessionEvent;
            rec.payload = JsonValue::obj(vec![
                ("event", JsonValue::str_val(event)),
                ("path", JsonValue::str_val(path)),
                ("lease_id", JsonValue::str_val(id)),
                ("fence_token", JsonValue::Int(token as i64)),
                ("expires_at_ms", end),
            ]);
            plane.state.atlas.leases.clone().apply(&rec)
        };
        let end = || JsonValue::Int(5);
        for event in ["lease.expire", "lease.renew"] {
            with(event, "a", &bob.1, bob.2, end()).unwrap();
            for forged in [
                with(event, "b", &bob.1, bob.2, end()),
                with(event, "a", "lease-99", bob.2, end()),
                with(event, "a", &bob.1, bob.2 + 1, end()),
                with(event, "a", &bob.1, bob.2, JsonValue::str_val("5")),
            ] {
                let refused = matches!(forged, Err(PlaneError::ChainTampered(_)));
                assert!(refused, "{event}: {forged:?}");
            }
        }
        plane.remove();
    }

    /// A log from before the fix can hold a token and a number twice.
    #[test]
    fn fos_zckc7_9_an_old_log_opens_and_the_numbers_go_on_above_it() {
        let mut plane = Plane::new("old");
        for (who, path, lease_id) in [
            ("bob", "a", "lease-7"),
            ("eve", "z", "lease_7"),
            ("bob", "./b", "lease_3"),
        ] {
            let payload = JsonValue::obj(vec![
                ("path", JsonValue::str_val(path)),
                ("lease_id", JsonValue::str_val(lease_id)),
                ("fence_token", JsonValue::Int(9)),
            ]);
            plane
                .state
                .witness
                .append(path, who, WitnessKind::LeaseAcquire, payload)
                .unwrap();
        }
        plane.restart();
        for method in &CALLS[..2] {
            assert_eq!(code(&plane.ask("eve", method, "b")), "LEASE_CONFLICT");
        }
        let next = taken(&plane.ask("eve", CALLS[0], "c"));
        assert_eq!((number(&next.1), next.2), (8, 10));
        let next = taken(&plane.ask("eve", CALLS[1], "d"));
        assert_eq!((number(&next.1), next.2), (9, 11));
        // The old leases have no end. They stay until the holder releases them.
        CLOCK.set(Some(u64::MAX - HALF_HOUR));
        assert_eq!(code(&plane.ask("eve", CALLS[1], "a")), "LEASE_CONFLICT");
        assert_eq!(taken(&plane.ask("bob", RENEW, "a")).3, None);
        CLOCK.set(None);
        assert_eq!(code(&plane.ask("bob", RELEASE, "a")), "ok");
        assert_eq!(code(&plane.ask("eve", CALLS[1], "a")), "ok");
        plane.remove();
    }
}

#[cfg(test)]
mod approval_tests {
    use super::lease_tests::{Plane, code, dice};
    use super::*;
    use crate::witness::DiskStep::Write;
    use crate::witness::WitnessRecord;
    use crate::witness::settle_tests::fail;

    /// It may change `net.dns.nameserver`, and it asks for the approvals.
    const OWNER: &str = "admin:net";
    const SPENT: &str = "APPROVAL_ALREADY_CONSUMED";
    const MISMATCH: &str = "APPROVAL_EFFECT_MISMATCH";
    const HOUR_MS: i64 = 3_600_000;
    type Args = Vec<(&'static str, JsonValue)>;

    fn text(of: &JsonValue, key: &str) -> String {
        let value = of.get(key).and_then(JsonValue::as_str);
        value.unwrap_or_else(|| panic!("{key}: {of:?}")).to_owned()
    }

    fn data(reply: &JsonValue) -> JsonValue {
        assert_eq!(code(reply), "ok", "{reply:?}");
        reply.get("data").unwrap().clone()
    }

    /// Ask for an approval of `commit` as things are now.
    fn ask(plane: &mut Plane, id: &str, nonce: &str, ttl_ms: i64) -> JsonValue {
        let effect = nameserver(&head(plane), "10.0.0.54");
        ask_for(plane, id, nonce, ttl_ms, "config.commit", effect)
    }

    fn ask_for(
        plane: &mut Plane,
        id: &str,
        nonce: &str,
        ttl_ms: i64,
        method: &str,
        effect: Args,
    ) -> JsonValue {
        let effect = JsonValue::obj(effect).to_canonical_string();
        let args = vec![
            ("operation_id", JsonValue::str_val(id)),
            ("effect_method", JsonValue::str_val(method)),
            ("effect_args", JsonValue::str_val(effect)),
            ("compensation_summary", JsonValue::str_val("undo")),
            ("presence_nonce", JsonValue::str_val(nonce)),
            ("ttl_ms", JsonValue::Int(ttl_ms)),
        ];
        plane.call(OWNER, "approval.challenge", args)
    }

    fn nameserver(head: &str, address: &str) -> Args {
        let change = ("net.dns.nameserver", JsonValue::str_val(address));
        vec![
            ("expected_head", JsonValue::str_val(head)),
            ("changes", JsonValue::obj(vec![change])),
        ]
    }

    /// Send a request that names this approval.
    fn send(plane: &mut Plane, method: &str, mut args: Args, id: &str) -> JsonValue {
        let who = if method.starts_with("workspace.") {
            "ann"
        } else {
            OWNER
        };
        args.push(("approval_op_id", JsonValue::str_val(id)));
        plane.call(who, method, args)
    }

    fn vote(plane: &mut Plane, who: &str, challenge: &JsonValue, approved: bool) -> String {
        let copy = |key| JsonValue::str_val(text(challenge, key));
        let args = vec![
            ("operation_id", copy("operation_id")),
            ("signed_challenge_digest", copy("canonical_digest")),
            (
                "presented_compensation_summary",
                copy("compensation_summary"),
            ),
            ("presence_nonce", copy("presence_nonce")),
            ("approved", JsonValue::Bool(approved)),
        ];
        code(&plane.call(who, "approval.vote", args)).to_owned()
    }

    /// An approval that is ready to use.
    fn grant(plane: &mut Plane, id: &str) -> JsonValue {
        let challenge = data(&ask(plane, id, id, HOUR_MS));
        assert_eq!(vote(plane, "bob", &challenge, true), "ok");
        challenge
    }

    /// Change the configuration with this approval.
    fn commit(plane: &mut Plane, id: &str, head: &str) -> JsonValue {
        send(plane, "config.commit", nameserver(head, "10.0.0.54"), id)
    }

    fn head(plane: &Plane) -> String {
        plane.state.config.authority_head().to_owned()
    }

    /// How often the log says that the configuration changed.
    fn effects(plane: &Plane) -> usize {
        let commits = |r: &&WitnessRecord| {
            let method = r.payload.get("method").and_then(JsonValue::as_str);
            r.kind == WitnessKind::OpCommit && method == Some("config.commit")
        };
        plane.state.witness.records().iter().filter(commits).count()
    }

    fn state_at(broker: &ApprovalBroker, id: &str, now: u64) -> &'static str {
        let votes = broker.admitted_count_at(id, now);
        match (broker.expires_at_ms(id), broker.spend(id), votes) {
            (_, Some(_), _) => "spent",
            (None, _, 0) => "unknown",
            (_, _, 0) => "pending",
            _ => "ready",
        }
    }

    /// What a caller is told. The approvals in memory have to be the ones that a
    /// restart would read from the log.
    fn status(plane: &mut Plane, id: &str) -> &'static str {
        let args = vec![("operation_id", JsonValue::str_val(id))];
        let data = data(&plane.call("op", "approval.status", args));
        let replayed = ApprovalBroker::from_records(plane.state.witness.records()).unwrap();
        assert_eq!(replayed, plane.state.approvals, "{id}");
        let flag = |key| data.get(key).and_then(JsonValue::as_bool).unwrap();
        let is_set = |key| data.get(key).unwrap() != &JsonValue::Null;
        assert_eq!(flag("consumed"), is_set("spent"), "{data:?}");
        let found = is_set("expires_at_ms");
        match (found, flag("ready_for_execution"), flag("consumed")) {
            (false, false, false) => "unknown",
            (true, false, false) => "pending",
            (true, true, false) => "ready",
            (true, false, true) => "spent",
            odd => panic!("{id}: {odd:?}"),
        }
    }

    /// Which request a refusal names, and what it says about the effect.
    fn spent_by(refusal: &JsonValue) -> (String, String) {
        assert_eq!(code(refusal), SPENT, "{refusal:?}");
        let evidence = refusal.get("error").and_then(|e| e.get("evidence"));
        let spent = evidence.and_then(|e| e.get("spent")).unwrap();
        (text(spent, "op_id"), text(spent, "outcome"))
    }

    #[test]
    fn fos_zckc7_3_an_approval_survives_restarts_and_works_once() {
        let mut plane = Plane::new("approval");
        let mut seen = vec![status(&mut plane, "ap")];
        let challenge = data(&ask(&mut plane, "ap", "n1", HOUR_MS));
        plane.restart();
        seen.push(status(&mut plane, "ap"));
        for (who, answer) in [
            (OWNER, "DEPENDENT_REVIEWER_REFUSED"),
            ("bob", "ok"),
            ("eve", "STALE_PRESENCE_REPLAY"),
        ] {
            assert_eq!(vote(&mut plane, who, &challenge, true), answer, "{who}");
            plane.restart();
        }
        seen.push(status(&mut plane, "ap"));
        let first = head(&plane);
        data(&commit(&mut plane, "ap", &first));
        let used = plane.state.approvals.spend("ap").unwrap().op_id.clone();
        for _ in 0..2 {
            seen.push(status(&mut plane, "ap"));
            let now = head(&plane);
            for reply in [
                commit(&mut plane, "ap", &now),
                ask(&mut plane, "ap", "n2", HOUR_MS),
            ] {
                assert_eq!(spent_by(&reply), (used.clone(), "COMMITTED".into()));
            }
            plane.restart();
        }
        assert_eq!(seen, ["unknown", "pending", "ready", "spent", "spent"]);
        assert_eq!(effects(&plane), 1);

        // The log can end after any record.
        let records = plane.state.witness.records();
        let now = now_ms();
        let after = |n| {
            let broker = ApprovalBroker::from_records(&records[..n]).unwrap();
            state_at(&broker, "ap", now)
        };
        let mut states: Vec<_> = (0..=records.len()).map(after).collect();
        states.dedup();
        assert_eq!(states, ["unknown", "pending", "ready", "spent"]);
        plane.remove();
    }

    /// The server dies between the record of the spend and the effect.
    #[test]
    fn fos_zckc7_3_a_cut_before_the_effect_is_an_unknown_outcome() {
        let mut plane = Plane::new("cutspend");
        grant(&mut plane, "ap");
        let first = head(&plane);
        let spend = Spend::to_record("ap", "config.commit", &first);
        let (state, kind) = (&mut plane.state, WitnessKind::SessionEvent);
        state.record_and_apply("cut", OWNER, kind, spend).unwrap();
        plane.restart();
        for more in 0..2 {
            let now = head(&plane);
            let refused = commit(&mut plane, "ap", &now);
            assert_eq!(spent_by(&refused), ("cut".into(), "UNKNOWN".into()));
            assert_eq!(effects(&plane), more);
            if more == 0 {
                // The same change by the same caller, without the approval, comes
                // right after the spend. It is not the effect of the cut request.
                let args = nameserver(&now, "10.0.0.54");
                data(&plane.call(OWNER, "config.commit", args));
            }
        }
        plane.remove();
    }

    /// A refused effect leaves the approval as it was. So does a full disk.
    #[test]
    fn fos_zckc7_3_a_refused_effect_or_record_costs_nothing() {
        let mut plane = Plane::new("refused");
        fail(&[Write]);
        assert_ne!(code(&ask(&mut plane, "ap", "n", HOUR_MS)), "ok");
        assert_eq!(status(&mut plane, "ap"), "unknown");
        let challenge = data(&ask(&mut plane, "ap", "n", HOUR_MS));
        fail(&[Write]);
        assert_ne!(vote(&mut plane, "bob", &challenge, true), "ok");
        assert_eq!(status(&mut plane, "ap"), "pending");
        assert_eq!(vote(&mut plane, "bob", &challenge, true), "ok");

        let first = head(&plane);
        fail(&[Write]);
        assert_ne!(code(&commit(&mut plane, "ap", &first)), "ok");
        assert_eq!(status(&mut plane, "ap"), "ready");
        let stale = commit(&mut plane, "ap", "another-head");
        assert_eq!(code(&stale), "AUTHORITY_HEAD_MISMATCH", "{stale:?}");
        assert_eq!(status(&mut plane, "ap"), "ready");
        plane.restart();
        let branch = |id: &str| {
            vec![
                ("branch", JsonValue::str_val("b")),
                ("approval_op_id", JsonValue::str_val(id)),
            ]
        };
        let missing = plane.call("ann", "workspace.promote", branch("ap"));
        assert_eq!(code(&missing), "BRANCH_NOT_FOUND", "{missing:?}");
        assert_eq!(status(&mut plane, "ap"), "ready");
        assert_eq!(effects(&plane), 0);

        data(&plane.call("ann", "workspace.fork", branch("")));
        let promote = || vec![("branch", JsonValue::str_val("b"))];
        let method = "workspace.promote";
        let challenge = data(&ask_for(&mut plane, "pr", "pr", HOUR_MS, method, promote()));
        assert_eq!(vote(&mut plane, "bob", &challenge, true), "ok");
        data(&send(&mut plane, method, promote(), "pr"));
        plane.restart();
        assert_eq!(status(&mut plane, "pr"), "spent");
        let again = send(&mut plane, method, promote(), "pr");
        assert_eq!(spent_by(&again).1, "COMMITTED");
        assert_eq!(status(&mut plane, "ap"), "ready");
        plane.remove();
    }

    /// The end of a challenge is a stored time, so a restart does not move it.
    #[test]
    fn fos_zckc7_3_an_expired_approval_stays_expired() {
        let mut plane = Plane::new("expired");
        let challenge = grant(&mut plane, "ap");
        let time = |key| challenge.get(key).and_then(JsonValue::as_u64).unwrap();
        let (from, until) = (time("issued_at_ms"), time("expires_at_ms"));
        let late = data(&ask(&mut plane, "late", "late", 1));
        std::thread::sleep(std::time::Duration::from_millis(5));
        plane.restart();
        let at = [from - 1, from, until, until + 1];
        let states = at.map(|now| state_at(&plane.state.approvals, "ap", now));
        assert_eq!(states, ["pending", "ready", "ready", "pending"]);
        assert_eq!(vote(&mut plane, "bob", &late, true), "CHALLENGE_EXPIRED");
        assert_eq!(status(&mut plane, "late"), "pending");
        plane.remove();
    }

    #[test]
    fn fos_zckc7_3_a_damaged_record_never_becomes_an_approval() {
        let mut plane = Plane::new("damaged");
        grant(&mut plane, "ap");
        let first = head(&plane);
        data(&commit(&mut plane, "ap", &first));
        let records = plane.state.witness.records().iter();
        let records: Vec<_> = records
            .filter(|r| r.payload.get("operation_id").is_some())
            .cloned()
            .collect();
        assert_eq!(records.len(), 3);
        let damaged = |at: usize, key: &str, value: Option<JsonValue>| {
            let mut records = records[..=at].to_vec();
            let JsonValue::Object(fields) = &mut records[at].payload else {
                panic!("{records:?}");
            };
            assert!(fields.remove(key).is_some(), "{key}");
            fields.extend(value.map(|value| (key.to_owned(), value)));
            match ApprovalBroker::from_records(&records) {
                Err(PlaneError::ChainTampered(_)) => {}
                accepted => panic!("record {at}, {key}: {accepted:?}"),
            }
        };
        let mut missing = 0;
        for (at, rec) in records.iter().enumerate() {
            let JsonValue::Object(fields) = &rec.payload else {
                panic!("{rec:?}");
            };
            for key in fields.keys().filter(|k| *k != "method" && *k != "event") {
                damaged(at, key, None);
                missing += 1;
            }
        }
        // Ten fields of the challenge, ten of the vote and two of the spend.
        assert_eq!(missing, 22);
        let JsonValue::Object(mut other) = records[0].payload.get("effect").unwrap().clone() else {
            panic!("{records:?}");
        };
        other.insert("target".into(), JsonValue::str_val("elsewhere"));
        damaged(0, "effect", Some(JsonValue::Object(other)));
        damaged(0, "target_summary", Some(JsonValue::str_val("elsewhere")));
        damaged(0, "expires_at_ms", Some(JsonValue::Int(i64::MAX)));
        damaged(0, "proposer_id", Some(JsonValue::str_val("bob")));
        damaged(1, "approved", Some(JsonValue::Bool(false)));
        damaged(1, "reviewer_id", Some(JsonValue::str_val("eve")));
        damaged(1, "presence_nonce", Some(JsonValue::str_val("another")));

        // On disk the chain covers every byte.
        let log = plane.state.witness.log_path().to_owned();
        let whole = fs::read_to_string(&log).unwrap();
        let forged = whole.replacen("\"approved\":true", "\"approved\":null", 1);
        assert_ne!(forged, whole);
        fs::write(&log, forged).unwrap();
        let opened = HostedState::open(plane.state.jail.clone()).map(|_| ());
        assert!(opened.is_err(), "{opened:?}");
        plane.remove();
    }

    /// Until this change the log had only a summary. It opens, and nothing in it
    /// is an approval.
    #[test]
    fn fos_zckc7_3_an_old_log_opens_without_its_approvals() {
        let mut plane = Plane::new("oldapproval");
        let challenge = JsonValue::obj(vec![
            ("method", JsonValue::str_val("approval.challenge")),
            ("operation_id", JsonValue::str_val("ap")),
            ("proposer_id", JsonValue::str_val(OWNER)),
            ("target_summary", JsonValue::str_val("target")),
            ("canonical_digest", JsonValue::str_val("d")),
            ("expires_at_ms", JsonValue::Int(i64::MAX)),
        ]);
        let vote = JsonValue::obj(vec![
            ("method", JsonValue::str_val("approval.vote")),
            ("operation_id", JsonValue::str_val("ap")),
            ("reviewer_id", JsonValue::str_val("bob")),
            ("approved", JsonValue::Bool(true)),
            ("admitted_count", JsonValue::Int(1)),
        ]);
        let log = &mut plane.state.witness;
        let written = log.append("old1", OWNER, WitnessKind::OpIntent, challenge);
        written.unwrap();
        let written = log.append("old2", "bob", WitnessKind::OpCommit, vote);
        written.unwrap();
        plane.restart();
        assert_eq!(status(&mut plane, "ap"), "unknown");
        let first = head(&plane);
        let refused = commit(&mut plane, "ap", &first);
        assert_eq!(code(&refused), "APPROVAL_REQUIRED", "{refused:?}");
        plane.remove();
    }

    fn put(plane: &mut Plane, branch: &str, content: &str) {
        let args = vec![
            ("branch", JsonValue::str_val(branch)),
            ("path", JsonValue::str_val(branch)),
            ("content", JsonValue::str_val(content)),
        ];
        data(&plane.call("ann", "workspace.fork.edit", args));
    }

    fn fork(plane: &mut Plane, branch: &str) {
        let args = vec![("branch", JsonValue::str_val(branch))];
        data(&plane.call("ann", "workspace.fork", args));
        put(plane, branch, "first");
    }

    /// A service that runs, as far as the server knows.
    fn service(plane: &mut Plane, region_id: u64) {
        let service = LiveService {
            name: "svc".into(),
            state: "ready".into(),
            region_id,
            generation: 1,
            restarts: 0,
            pid: None,
            svc_sock: None,
            active_token: None,
            child: None,
        };
        plane.state.services.insert("svc".into(), service);
    }

    /// An approval works for the request that the reviewer saw, and only while
    /// everything that decides its outcome is as it was then.
    #[test]
    fn fos_9is0m_2_an_approval_is_for_one_effect() {
        let mut plane = Plane::new("effect");
        fork(&mut plane, "safe");
        fork(&mut plane, "other");
        let host = ("zone.hostname", JsonValue::str_val("name"));
        let first = vec![
            ("expected_head", JsonValue::str_val(head(&plane))),
            ("changes", JsonValue::obj(vec![host])),
        ];
        data(&plane.call(OWNER, "config.commit", first));
        let voted_at = head(&plane);
        let promote = |branch: &str, force| {
            let branch = ("branch", JsonValue::str_val(branch));
            vec![branch, ("force", JsonValue::Bool(force))]
        };
        let named = || vec![("name", JsonValue::str_val("svc"))];
        let requests = [
            ("workspace.promote", promote("safe", false)),
            ("workspace.promote", promote("other", false)),
            ("workspace.promote", promote("safe", true)),
            ("config.commit", nameserver(&voted_at, "10.0.0.54")),
            ("config.commit", nameserver(&voted_at, "10.0.0.55")),
            (
                "config.rollback",
                vec![("target_revision", JsonValue::Int(0))],
            ),
            ("service.stop", named()),
            ("service.fault", named()),
        ];
        service(&mut plane, 10);
        let mut identities = Vec::new();
        for (n, (method, args)) in requests.iter().enumerate() {
            let id = format!("a{n}");
            let asked = ask_for(&mut plane, &id, &id, HOUR_MS, method, args.clone());
            let asked = data(&asked);
            assert_eq!(vote(&mut plane, "bob", &asked, true), "ok", "{id}");
            // The reviewer can ask the server what the approval is for.
            let args = vec![("operation_id", JsonValue::str_val(&id))];
            let told = data(&plane.call("bob", "approval.status", args));
            for key in ["effect", "effect_identity", "canonical_digest"] {
                assert_eq!(told.get(key), asked.get(key), "{id} {key}");
            }
            assert!(told.get("presence_nonce").is_none(), "{told:?}");
            identities.push(text(&asked, "effect_identity"));
        }
        plane.restart();
        service(&mut plane, 10);

        // Each approval, with each of the other requests.
        let before = plane.state.witness.head_seq();
        let mut refused = 0;
        for (given, approved) in identities.iter().enumerate() {
            for (used, (method, args)) in requests.iter().enumerate() {
                if given == used {
                    continue;
                }
                let at = format!("the approval of {given}, used for {used}");
                let reply = send(&mut plane, method, args.clone(), &format!("a{given}"));
                assert_eq!(code(&reply), MISMATCH, "{at}: {reply:?}");
                let evidence = reply.get("error").and_then(|e| e.get("evidence")).unwrap();
                let identity = |key| text(evidence.get(key).unwrap(), "effect_identity");
                assert_eq!(identity("approved"), *approved, "{at}");
                assert_eq!(identity("requested"), identities[used], "{at}");
                assert!(
                    !format!("{reply:?}").contains("10.0.0.5"),
                    "{at}: {reply:?}"
                );
                refused += 1;
            }
        }
        assert_eq!(refused, 8 * 7);
        assert_eq!(plane.state.witness.head_seq(), before);

        // The state changes after the vote.
        let try_now = |plane: &mut Plane, n: usize| {
            let (method, args) = requests[n].clone();
            code(&send(plane, method, args, &format!("a{n}"))).to_owned()
        };
        put(&mut plane, "safe", "second");
        assert_eq!(try_now(&mut plane, 0), MISMATCH);
        assert_eq!(try_now(&mut plane, 2), MISMATCH);
        put(&mut plane, "safe", "first");
        assert_eq!(try_now(&mut plane, 0), "ok");
        assert_eq!(try_now(&mut plane, 1), "PROMOTE_BASE_CONFLICT");

        assert_eq!(try_now(&mut plane, 4), "ok");
        assert_eq!(try_now(&mut plane, 3), "AUTHORITY_HEAD_MISMATCH");
        assert_eq!(try_now(&mut plane, 5), MISMATCH);
        let again = nameserver(&head(&plane), "10.0.0.54");
        let again = send(&mut plane, "config.commit", again, "a3");
        assert_eq!(code(&again), MISMATCH, "{again:?}");

        service(&mut plane, 11);
        assert_eq!(try_now(&mut plane, 6), MISMATCH);
        assert_eq!(try_now(&mut plane, 7), MISMATCH);

        // By force, a promotion also removes what others put there since the vote.
        let forced = promote("other", true);
        let method = "workspace.promote";
        let asked = data(&ask_for(
            &mut plane,
            "f",
            "f",
            HOUR_MS,
            method,
            forced.clone(),
        ));
        assert_eq!(vote(&mut plane, "bob", &asked, true), "ok");
        let late = plane.ws.join("late");
        fs::write(&late, "work").unwrap();
        let reply = send(&mut plane, method, forced, "f");
        assert_eq!(code(&reply), MISMATCH, "{reply:?}");
        assert!(late.exists());

        for (id, expected) in [("a0", "spent"), ("a4", "spent"), ("f", "ready")] {
            assert_eq!(status(&mut plane, id), expected, "{id}");
        }
        for n in [1, 2, 3, 5, 6, 7] {
            assert_eq!(status(&mut plane, &format!("a{n}")), "ready", "a{n}");
        }
        plane.remove();
    }

    /// What a forced promotion overrides is a part of what the reviewer approves.
    #[test]
    fn fos_zckc7_12_an_approval_names_the_leases_that_force_overrides() {
        let mut plane = Plane::new("overridden");
        fork(&mut plane, "safe");
        let method = "workspace.promote";
        let promote = |force| {
            let branch = ("branch", JsonValue::str_val("safe"));
            vec![branch, ("force", JsonValue::Bool(force))]
        };
        for (id, force) in [("plain", false), ("early", true)] {
            let asked = ask_for(&mut plane, id, id, HOUR_MS, method, promote(force));
            assert_eq!(vote(&mut plane, "bob", &data(&asked), true), "ok");
        }
        let path = vec![("path", JsonValue::str_val("safe"))];
        let lease = data(&plane.call("cat", "workspace.lease.acquire", path));

        let before = plane.state.witness.head_seq();
        let plain = send(&mut plane, method, promote(false), "plain");
        assert_eq!(code(&plain), "LEASE_CONFLICT", "{plain:?}");
        let early = send(&mut plane, method, promote(true), "early");
        assert_eq!(code(&early), MISMATCH, "{early:?}");
        assert_eq!(plane.state.witness.head_seq(), before);
        for id in ["plain", "early"] {
            assert_eq!(status(&mut plane, id), "ready", "{id}");
        }

        let asked = data(&ask_for(
            &mut plane,
            "told",
            "told",
            HOUR_MS,
            method,
            promote(true),
        ));
        let details = asked.get("effect").unwrap().get("details").unwrap();
        let named = details.get("overridden_leases").unwrap();
        let [named] = named.as_array().unwrap() else {
            panic!("{asked:?}");
        };
        for key in ["holder", "lease_id"] {
            assert_eq!(text(named, key), text(&lease, key));
        }
        assert_eq!(vote(&mut plane, "bob", &asked, true), "ok");
        data(&send(&mut plane, method, promote(true), "told"));
        assert_eq!(fs::read(plane.ws.join("safe")).unwrap(), b"first");
        plane.remove();
    }

    /// The files are read again when a promotion begins.
    #[test]
    fn fos_9is0m_2_files_that_change_in_between_stop_a_promotion() {
        let mut plane = Plane::new("between");
        fork(&mut plane, "safe");
        let root = plane.state.jail.root().to_path_buf();
        let profile = WorkspaceProfile::offline(&root);
        let (jail, records) = (&plane.state.jail, plane.state.witness.records());
        let approved =
            promotion_effect(profile, jail, records, &plane.ws, "safe", "ann", false).unwrap();
        put(&mut plane, "safe", "second");
        let late = workspace_promote(profile, &plane.ws, "safe", "ann", false, Some(&approved));
        assert_eq!(late.unwrap_err().code, MISMATCH);
        assert!(!plane.ws.join("safe").exists());
        plane.remove();
    }

    /// Until `fos-9is0m.2` the caller wrote what an approval was for. Such a log
    /// opens, and its approvals cannot be used. Nobody can write one now.
    #[test]
    fn fos_9is0m_2_an_effect_in_the_words_of_a_caller_counts_for_nothing() {
        let mut plane = Plane::new("words");
        let (issued_at_ms, words) = (now_ms(), "config.commit");
        let expires_at_ms = issued_at_ms + HOUR_MS as u64;
        let digest = ApprovalChallenge::compute_digest(
            "ap",
            OWNER,
            words,
            words,
            "undo",
            "n",
            expires_at_ms,
        );
        let old = ApprovalChallenge {
            operation_id: "ap".into(),
            proposer_id: OWNER.into(),
            effect: None,
            effect_identity: words.into(),
            target_summary: words.into(),
            compensation_summary: "undo".into(),
            presence_nonce: "n".into(),
            issued_at_ms,
            expires_at_ms,
            canonical_digest: digest,
        };
        let old = old.to_record();
        let log = &mut plane.state.witness;
        let written = log.append("old", OWNER, WitnessKind::OpIntent, old.clone());
        written.unwrap();
        plane.restart();
        assert_eq!(vote(&mut plane, "bob", &old, true), "ok");
        plane.restart();
        assert_eq!(status(&mut plane, "ap"), "pending");
        let now = head(&plane);
        let refused = commit(&mut plane, "ap", &now);
        assert_eq!(code(&refused), "APPROVAL_REQUIRED", "{refused:?}");

        let before = plane.state.witness.head_seq();
        let secret = "AWS_SECRET_ACCESS_KEY=x";
        let effect = JsonValue::obj(nameserver(&now, "10.0.0.54")).to_canonical_string();
        for (key, value, expected) in [
            ("effect_identity", words, "INVALID_ARGUMENT"),
            ("target_summary", words, "INVALID_ARGUMENT"),
            ("effect_method", "mail.send", "INVALID_ARGUMENT"),
            ("effect_method", "", "INVALID_ARGUMENT"),
            ("effect_args", "[]", "INVALID_ARGUMENT"),
            ("effect_args", "{", "INVALID_ARGUMENT"),
            ("effect_args", "{}", "INVALID_ARGUMENT"),
            ("presence_nonce", secret, "EXFIL_REFUSED"),
            ("compensation_summary", secret, "EXFIL_REFUSED"),
        ] {
            let mut args = BTreeMap::from([
                ("operation_id", "new"),
                ("effect_method", "config.commit"),
                ("effect_args", effect.as_str()),
                ("compensation_summary", "undo"),
                ("presence_nonce", "new"),
            ]);
            args.insert(key, value);
            let args = args.into_iter().map(|(k, v)| (k, JsonValue::str_val(v)));
            let reply = plane.call(OWNER, "approval.challenge", args.collect());
            assert_eq!(code(&reply), expected, "{key} {value}: {reply:?}");
        }
        assert_eq!(plane.state.witness.head_seq(), before);

        // Asked for again, it is an approval of what the server says.
        grant(&mut plane, "ap");
        data(&commit(&mut plane, "ap", &now));
        plane.remove();
    }

    #[derive(Default)]
    struct Row {
        /// The settings that the request was asked for.
        asked_at: String,
        challenge: Option<JsonValue>,
        nonce_used: bool,
        voters: BTreeSet<&'static str>,
        spent: bool,
    }

    /// Random calls on two approvals, with restarts and refused effects in
    /// between, against a table kept by hand.
    #[test]
    fn fos_zckc7_3_approvals_agree_with_a_small_model() {
        const STEPS: u64 = 40;
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        // In the last three, a commit makes the other approval out of date.
        for seed in [0, 1, 5, 8, 15, 16_u64] {
            let mut plane = Plane::new(&format!("approvals{seed}"));
            let mut table: BTreeMap<&str, Row> = BTreeMap::new();
            let mut changes = 0;
            for step in 0..STEPS {
                let pick = dice(seed, step);
                let id = ["x", "y"][pick(0, 2)];
                let row = table.entry(id).or_default();
                let at = format!("seed-{seed}-step-{step}-{id}");
                let (call, got, expected) = match (pick(2, 8), row.challenge.clone()) {
                    (0, _) => {
                        plane.restart();
                        ("restart", "ok".to_owned(), "ok")
                    }
                    (3..=5, Some(challenge)) => {
                        let (who, approved) = (["bob", "eve"][pick(4, 2)], pick(6, 3) != 0);
                        let got = vote(&mut plane, who, &challenge, approved);
                        let expected = if row.nonce_used {
                            "STALE_PRESENCE_REPLAY"
                        } else if row.voters.contains(who) {
                            "DEPENDENT_REVIEWER_REFUSED"
                        } else {
                            row.nonce_used = true;
                            if approved {
                                row.voters.insert(who);
                            }
                            "ok"
                        };
                        ("vote", got, expected)
                    }
                    (effect @ 6..=7, _) => {
                        let right = effect == 6;
                        let now = if right { head(&plane) } else { "no".into() };
                        let got = code(&commit(&mut plane, id, &now)).to_owned();
                        let expected = if row.spent {
                            SPENT
                        } else if row.voters.is_empty() {
                            "APPROVAL_REQUIRED"
                        } else if right && row.asked_at != now {
                            MISMATCH
                        } else if right {
                            row.spent = true;
                            changes += 1;
                            "ok"
                        } else {
                            "AUTHORITY_HEAD_MISMATCH"
                        };
                        ("commit", got, expected)
                    }
                    _ => {
                        let now = head(&plane);
                        let reply = ask(&mut plane, id, &at, HOUR_MS);
                        if !row.spent {
                            row.challenge = Some(data(&reply));
                            row.nonce_used = false;
                            // It is another effect now, so nobody has voted for it.
                            if row.asked_at != now {
                                row.voters.clear();
                                row.asked_at = now;
                            }
                        }
                        let expected = if row.spent { SPENT } else { "ok" };
                        ("ask", code(&reply).to_owned(), expected)
                    }
                };
                assert_eq!(got, expected, "{at}: {call}");
                *counts.entry(format!("{call} {expected}")).or_default() += 1;
                let expected = if row.spent {
                    "spent"
                } else if row.challenge.is_none() {
                    "unknown"
                } else if row.voters.is_empty() {
                    "pending"
                } else {
                    "ready"
                };
                assert_eq!(status(&mut plane, id), expected, "{at}: {call}");
                assert_eq!(effects(&plane), changes, "{at}: {call}");
            }
            plane.remove();
        }
        println!("6 seeds, {STEPS} steps each: {counts:?}");
        assert_eq!(counts.len(), 11, "every outcome has to occur: {counts:?}");
    }
}

/// What the server confirms comes from the log, so the next server knows it too
/// (`fos-zckc7.15`). And no operation id stops the server (`fos-zckc7.16`).
#[cfg(test)]
mod recorded_tests {
    use super::lease_tests::{Plane, code, dice};
    use super::*;
    use crate::witness::DiskStep::{Cut, Sync, Write};
    use crate::witness::settle_tests::{fail, fail_after};

    const NET: &str = "admin:net";
    const SYS: &str = "admin:sys";
    const DNS: &str = "net.dns.nameserver";
    const DIRTY: &str = "service.ffsd.max_dirty_mb";
    const HOST: &str = "zone.hostname";

    type Args = Vec<(&'static str, JsonValue)>;
    type Page = BTreeMap<&'static str, String>;

    fn text(s: &str) -> JsonValue {
        JsonValue::str_val(s)
    }

    fn data(reply: &JsonValue) -> JsonValue {
        assert_eq!(code(reply), "ok", "{reply:?}");
        reply.get("data").unwrap().clone()
    }

    fn int(of: &JsonValue, key: &str) -> i64 {
        let value = of.get(key).and_then(JsonValue::as_i64);
        value.unwrap_or_else(|| panic!("{key}: {of:?}"))
    }

    fn change(key: &str, value: JsonValue) -> (&'static str, JsonValue) {
        ("changes", JsonValue::obj(vec![(key, value)]))
    }

    fn head(plane: &Plane) -> (&'static str, JsonValue) {
        ("expected_head", text(plane.state.config.authority_head()))
    }

    /// What somebody would write down who sees only requests and replies.
    #[derive(Clone, PartialEq)]
    struct Notes {
        /// The settings of each revision, as JSON.
        pages: Vec<Page>,
        /// The running trial: its id, the page to go back to, and its last tick.
        trial: Option<(String, usize, i64)>,
        trials: BTreeSet<String>,
        /// What each reservation holds, and nothing once it is settled.
        held: BTreeMap<String, Option<i64>>,
        cancelled: BTreeSet<String>,
        used: i64,
        budget_changes: i64,
        /// The place in the log that each anchor names.
        anchors: BTreeMap<String, i64>,
    }

    impl Notes {
        fn new() -> Self {
            let first = [
                ("boot.early.serial_baud", "115200"),
                (DNS, "\"10.0.0.53\""),
                (DIRTY, "64"),
                ("zone.default_user", "\"agent\""),
                (HOST, "\"fos-zone-0\""),
            ];
            Self {
                pages: vec![first.map(|(k, v)| (k, v.to_owned())).into()],
                trial: None,
                trials: BTreeSet::new(),
                held: BTreeMap::new(),
                cancelled: BTreeSet::new(),
                used: 0,
                budget_changes: 1,
                anchors: BTreeMap::new(),
            }
        }

        fn free(&self) -> i64 {
            1000 - 100 - 50 - self.used - self.held.values().flatten().sum::<i64>()
        }
    }

    /// One request, the code that has to come back, and the notes if it is done.
    struct Step {
        who: &'static str,
        method: &'static str,
        args: Args,
        expected: &'static str,
        after: Notes,
    }

    fn step(notes: &Notes, plane: &Plane, pick: impl Fn(usize, usize) -> usize) -> Step {
        let number = |at, of| pick(at, of) as i64;
        let who = [NET, SYS][pick(2, 2)];
        let mut after = notes.clone();
        let last = notes.pages.len() - 1;
        let (key, owner, value) = match pick(4, 8) {
            0..=2 => (DNS, NET, text(&format!("10.0.0.{}", pick(6, 9)))),
            3..=5 => (DIRTY, SYS, JsonValue::Int(8 + number(6, 9))),
            6 => (DIRTY, SYS, JsonValue::Int(7)),
            _ => (HOST, NET, text("not_a_host")),
        };
        let allowed = key != HOST && value != JsonValue::Int(7);
        let mut changed = notes.pages[last].clone();
        changed.insert(key, value.to_canonical_string());
        let right = pick(8, 6) != 0;
        let expected_head = if right {
            head(plane)
        } else {
            ("expected_head", text("another"))
        };
        let of_change = if notes.trial.is_some() {
            "TRIAL_ALREADY_ACTIVE"
        } else if !right {
            "AUTHORITY_HEAD_MISMATCH"
        } else if who != owner {
            "OWNER_PERMISSION_DENIED"
        } else if !allowed {
            "SCHEMA_VIOLATION"
        } else {
            "ok"
        };
        let kind = pick(0, 13);
        let open = notes.held.iter().filter(|(_, held)| held.is_some());
        let open: Vec<&String> = open.map(|(name, _)| name).collect();
        // Cancelled or settled is mostly one that still can be.
        let name = if matches!(kind, 10 | 11) && !open.is_empty() && pick(20, 4) != 0 {
            open[pick(10, open.len())].clone()
        } else {
            format!("r{}", pick(10, 24))
        };
        let res_id = ("res_id", text(&name));
        let held = notes.held.get(&name);
        let (method, args, expected) = match kind {
            0..=2 => {
                after.pages.push(changed);
                let args = vec![expected_head, change(key, value)];
                ("config.commit", args, of_change)
            }
            3 => {
                let target = pick(10, last + 2);
                let page = notes.pages.get(target);
                let foreign = |page: &Page| {
                    let moved = page.iter().filter(|(k, v)| changed_value(notes, k) != *v);
                    who == NET && moved.into_iter().any(|(k, _)| *k == DIRTY)
                };
                let expected = match page {
                    _ if notes.trial.is_some() => "TRIAL_ALREADY_ACTIVE",
                    None => "UNKNOWN_REVISION",
                    Some(page) if foreign(page) => "OWNER_PERMISSION_DENIED",
                    Some(page) => {
                        after.pages.push(page.clone());
                        "ok"
                    }
                };
                let args = vec![("target_revision", JsonValue::Int(target as i64))];
                ("config.rollback", args, expected)
            }
            4 | 5 => {
                let id = format!("t{}", pick(10, 6));
                let expected = if notes.trials.contains(&id) {
                    "OP_ID_CONFLICT"
                } else {
                    of_change
                };
                let until = number(12, 20);
                let args = vec![
                    ("trial_id", text(&id)),
                    expected_head,
                    change(key, value),
                    ("deadline_tick", JsonValue::Int(until)),
                ];
                after.pages.push(changed);
                after.trials.insert(id.clone());
                after.trial = Some((id, last, until));
                ("config.trial.start", args, expected)
            }
            6 | 7 => {
                let (tick, healthy) = (number(10, 20), pick(12, 3) != 0);
                let expected = match after.trial.take() {
                    None => "NO_ACTIVE_TRIAL",
                    Some((_, back, until)) => {
                        if !healthy || tick > until {
                            after.pages.push(notes.pages[back].clone());
                        }
                        "ok"
                    }
                };
                let args = vec![
                    ("now_tick", JsonValue::Int(tick)),
                    ("health_credited", JsonValue::Bool(healthy)),
                ];
                ("config.trial.eval", args, expected)
            }
            8 | 9 => {
                let most = 10 * number(12, 30);
                let expected = if held.is_some() {
                    "DUPLICATE_RESERVATION_ID"
                } else if most > notes.free() {
                    "INSUFFICIENT_AVAILABLE_BUDGET"
                } else {
                    "ok"
                };
                after.held.insert(name, Some(most));
                after.budget_changes += 1;
                let args = vec![res_id, ("max_exposure", JsonValue::Int(most))];
                ("exposure.reserve", args, expected)
            }
            10 => {
                let expected = match held {
                    None => "RESERVATION_NOT_FOUND",
                    Some(None) => "RESERVATION_ALREADY_SETTLED",
                    Some(Some(_)) => "ok",
                };
                after.budget_changes += i64::from(after.cancelled.insert(name));
                ("exposure.cancel", vec![res_id], expected)
            }
            11 => {
                let used = [None, Some(0), Some(10 * number(12, 30))][pick(14, 3)];
                let expected = match held {
                    None => "RESERVATION_NOT_FOUND",
                    Some(None) => "RESERVATION_ALREADY_SETTLED",
                    Some(Some(most)) if used.is_some_and(|used| used > *most) => {
                        "USAGE_EXCEEDS_MAX_EXPOSURE"
                    }
                    Some(Some(most)) => {
                        after.used += used.unwrap_or(*most);
                        "ok"
                    }
                };
                after.held.insert(name, None);
                after.budget_changes += 1;
                let mut args = vec![res_id];
                args.extend(used.map(|used| ("actual_usage", JsonValue::Int(used))));
                ("exposure.reconcile", args, expected)
            }
            _ => {
                let cut = 1 + number(12, plane.state.witness.records().len().min(200));
                after.anchors.insert(name.clone(), cut);
                let args = vec![("anchor_id", text(&name)), ("cut_seq", JsonValue::Int(cut))];
                ("anchor.capture", args, "ok")
            }
        };
        if expected != "ok" {
            after = notes.clone();
        }
        Step {
            who,
            method,
            args,
            expected,
            after,
        }
    }

    fn changed_value<'a>(notes: &'a Notes, key: &str) -> &'a String {
        &notes.pages.last().unwrap()[key]
    }

    /// The server says what the notes say, and its log alone gives the same.
    fn check(plane: &mut Plane, notes: &Notes, at: &str) {
        let shown = data(&plane.call(SYS, "config.get", vec![]));
        assert_eq!(
            int(&shown, "revision"),
            notes.pages.len() as i64 - 1,
            "{at}"
        );
        let Some(JsonValue::Array(entries)) = shown.get("entries") else {
            panic!("{shown:?}");
        };
        assert_eq!(entries.len(), 5);
        for entry in entries {
            let key = entry.get("key").and_then(JsonValue::as_str).unwrap();
            let value = entry.get("value").unwrap().to_canonical_string();
            assert_eq!(&value, changed_value(notes, key), "{at}: {key}");
        }
        let trial = shown.get("active_trial").unwrap();
        let pending = trial.get("outcome").and_then(JsonValue::as_str) == Some("pending");
        let running = pending.then(|| {
            let id = trial.get("trial_id").and_then(JsonValue::as_str).unwrap();
            let back = int(trial, "lkg_revision") as usize;
            (id.to_owned(), back, int(trial, "deadline_tick"))
        });
        assert_eq!(running, notes.trial, "{at}");

        let budget = data(&plane.call(SYS, "exposure.status", vec![]));
        let budget = ["available", "spent", "live_capture_seq"].map(|key| int(&budget, key));
        let expected = [notes.free(), notes.used, notes.budget_changes];
        assert_eq!(budget, expected, "{at}");
        for (id, cut) in &notes.anchors {
            let found = data(&plane.call(SYS, "anchor.verify", vec![("anchor_id", text(id))]));
            assert_eq!(found.get("verified"), Some(&JsonValue::Bool(true)), "{at}");
            assert_eq!(int(&found, "cut_seq"), *cut, "{at}: {id}");
        }
        let (state, records) = (&plane.state, plane.state.witness.records());
        assert!(state.config == config_from(records).unwrap(), "{at}");
        let recorded = Recorded::from_records(records).unwrap();
        assert_eq!(state.recorded, recorded, "{at}");
    }

    /// Random requests, with restarts and with disks that fail during a record.
    /// Each reply is true, and afterwards the change is there whole or not at all.
    #[test]
    fn fos_zckc7_15_the_log_gives_what_was_confirmed() {
        const SEEDS: u64 = 16;
        const STEPS: u64 = 70;
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        for seed in 0..SEEDS {
            let mut plane = Plane::new(&format!("recorded{seed}"));
            let mut notes = Notes::new();
            for nth in 0..STEPS {
                let pick = dice(seed, nth);
                let next = step(&notes, &plane, &pick);
                let at = format!("seed {seed} step {nth}: {} {}", next.who, next.method);
                // Cancelled again, a reservation stays as it is without a record.
                let records = next.expected == "ok"
                    && (next.after != notes || next.method == "anchor.capture");
                let (plan, expected): (&[_], _) = match pick(16, 6) {
                    0 if records => (&[Write], "WITNESS_ERROR"),
                    1 if records => (&[Sync, Cut], "OUTCOME_UNKNOWN"),
                    _ => (&[], next.expected),
                };
                fail(plan);
                let reply = plane.call(next.who, next.method, next.args);
                fail(&[]);
                assert_eq!(code(&reply), expected, "{at}: {reply:?}");
                if expected != "WITNESS_ERROR" {
                    notes = next.after;
                }
                let restart = pick(18, 4) == 0;
                if restart {
                    plane.restart();
                }
                check(&mut plane, &notes, &at);
                let outcome = format!("{} {expected}", next.method);
                if restart {
                    *counts.entry(format!("{outcome}, restart")).or_default() += 1;
                }
                *counts.entry(outcome).or_default() += 1;
            }
            plane.remove();
        }
        println!("{SEEDS} seeds, {STEPS} steps each: {counts:#?}");
        let methods = [
            "config.commit",
            "config.rollback",
            "config.trial.start",
            "config.trial.eval",
            "exposure.reserve",
            "exposure.cancel",
            "exposure.reconcile",
            "anchor.capture",
        ];
        for method in methods {
            for outcome in ["ok", "ok, restart", "WITNESS_ERROR", "OUTCOME_UNKNOWN"] {
                let name = format!("{method} {outcome}");
                assert!(counts.contains_key(&name), "did not occur: {name}");
            }
        }
    }

    /// The disk fails at each record of a change in turn. The reply says what the
    /// log shows: that nothing was written, or how to ask about what began.
    #[test]
    fn fos_zckc7_5_a_refusal_says_what_was_written() {
        let file = |content: &str| {
            vec![
                ("path", text("a")),
                ("content", text(content)),
                ("idempotency_key", text(content)),
            ]
        };
        let branch = |name: &str| vec![("branch", text(name))];
        let mail = vec![
            ("recipient", text("bob")),
            ("idempotency_key", text("m")),
            ("subject", text("s")),
            ("body", text("b")),
        ];
        let calls: [(&str, Args); 6] = [
            ("mail.send", mail),
            ("workspace.edit", file("two")),
            ("workspace.undo", vec![]),
            ("workspace.fork", branch("new")),
            ("workspace.promote", branch("old")),
            ("workspace.discard", branch("old")),
        ];
        for (method, args) in calls {
            let mut unknown = 0;
            for passes in 0.. {
                let name = method.replace('.', "-");
                let mut plane = Plane::new(&format!("began-{name}-{passes}"));
                let amount = vec![("agent", text("ann")), ("amount", JsonValue::Int(90))];
                data(&plane.call("ann", "workspace.budget.carve", amount));
                data(&plane.call("ann", "workspace.lease.acquire", vec![("path", text("a"))]));
                data(&plane.call("ann", "workspace.edit", file("one")));
                data(&plane.call("ann", "workspace.fork", branch("old")));
                let mut change = file("three");
                change.extend(branch("old"));
                change.retain(|(key, _)| *key != "idempotency_key");
                data(&plane.call("ann", "workspace.fork.edit", change));

                let before = plane.state.witness.records().len();
                fail_after(passes, &[Write]);
                let reply = plane.call("ann", method, args.clone());
                fail(&[]);
                let at = format!("{method} after {passes}: {reply:?}");
                if code(&reply) == "ok" {
                    assert!(unknown > 0, "no record failed after a beginning: {at}");
                    if method == "mail.send" {
                        // Only the acknowledgement is missing. The same request adds it.
                        let acked = |reply: &JsonValue| data(reply).get("acked").cloned();
                        assert_eq!(acked(&reply), Some(JsonValue::Bool(false)), "{at}");
                        let again = plane.call("ann", method, args.clone());
                        assert_eq!(acked(&again), Some(JsonValue::Bool(true)), "{again:?}");
                    }
                    plane.remove();
                    break;
                }
                let new = &plane.state.witness.records()[before..];
                let kind = |kind| new.iter().filter(move |r| r.kind == kind);
                let ended = |id: &str| kind(WitnessKind::OpCommit).any(|r| r.op_id == id);
                let open = kind(WitnessKind::OpIntent).find(|r| !ended(&r.op_id));
                let error = reply.get("error").unwrap();
                let wrote = error.get("wrote").and_then(JsonValue::as_str);
                let Some(open) = open else {
                    assert_eq!(wrote, Some("none"), "{at}");
                    assert_eq!(kind(WitnessKind::OpCommit).count(), 0, "{at}");
                    plane.remove();
                    continue;
                };
                unknown += 1;
                assert_eq!(wrote, Some("unknown"), "{at}");
                assert_eq!(
                    error.get("retryable"),
                    Some(&JsonValue::Bool(false)),
                    "{at}"
                );
                assert_eq!(reply::exit_code(&reply), 11, "{at}");
                let name = reply::operation_ref("ann", &open.op_id);
                let fix = error.get("fix").and_then(JsonValue::as_array).unwrap();
                let fix = fix[0].get("command").and_then(JsonValue::as_str);
                assert_eq!(fix, Some(&*format!("fos op status ann {name}")), "{at}");
                let found = plane.call("ann", "op.reconcile", vec![("op_id", text(&name))]);
                let status = data(&found).get("status").cloned();
                assert_eq!(status, Some(text("UnresolvedAfterDurableIntent")), "{at}");
                plane.remove();
            }
        }
    }

    /// An edit and its undo change what is in a file and nothing else about it.
    #[test]
    fn fos_zckc7_7_an_edited_script_stays_executable() {
        use std::os::unix::fs::PermissionsExt;
        let mut plane = Plane::new("script");
        let script = plane.ws.join("run.sh");
        fs::write(&script, "one").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o750)).unwrap();
        let state = || {
            let mode = fs::metadata(&script).unwrap().permissions().mode() & 0o7777;
            (fs::read_to_string(&script).unwrap(), mode)
        };
        let amount = vec![("agent", text("ann")), ("amount", JsonValue::Int(90))];
        data(&plane.call("ann", "workspace.budget.carve", amount));
        let path = || ("path", text("run.sh"));
        data(&plane.call("ann", "workspace.lease.acquire", vec![path()]));
        let key = ("idempotency_key", text("k"));
        let edit = vec![path(), ("content", text("two")), key];
        data(&plane.call("ann", "workspace.edit", edit));
        assert_eq!(state(), ("two".to_owned(), 0o750));
        data(&plane.call("ann", "workspace.undo", vec![]));
        assert_eq!(state(), ("one".to_owned(), 0o750));
        plane.remove();
    }

    /// Two logs refuse records while people try what is forbidden. Each try stays
    /// refused and its reply says that no log has it. No approval can be used, reads
    /// go on, and the first record afterwards gives the numbers.
    #[test]
    fn fos_zckc7_7_a_refusal_without_a_record_is_counted() {
        const TRIES: [(&str, &str, &str, &str); 2] = [
            (
                "identity.password-login",
                "identity.login_denied",
                "username",
                "REMOTE_PASSWORD_AUTH_FORBIDDEN",
            ),
            (
                "secret.export-raw",
                "secret.raw_bytes_denied",
                "secret_id",
                "RAW_BYTES_FORBIDDEN_OUTSIDE_CUSTODY",
            ),
        ];
        let full = || fail(&[Write; 8]);
        let evidence = |reply: &JsonValue| {
            let error = reply.get("error").unwrap();
            assert_eq!(error.get("wrote"), Some(&text("none")), "{reply:?}");
            let evidence = error.get("evidence");
            evidence.and_then(|e| e.get("recorded")).cloned()
        };
        let warned = |reply: &JsonValue| {
            let warnings = reply.get("warnings").and_then(JsonValue::as_array);
            !warnings.unwrap().is_empty()
        };
        let promote = || vec![("branch", text("b")), ("approval_op_id", text("none"))];
        let mut plane = Plane::new("refusals");
        for (method, recorded_as, argument, expected) in TRIES {
            let log = |plane: &Plane| {
                let identity = method.starts_with("identity");
                let log = [plane.state.vault.witness(), plane.state.identity.witness()];
                let log = log[usize::from(identity)];
                (log.records().to_vec(), log.lost().clone())
            };
            let attempt = || vec![(argument, text("root"))];
            let reply = plane.call("eve", method, attempt());
            assert_eq!(code(&reply), expected);
            assert_eq!((evidence(&reply), warned(&reply)), (None, false));
            let (before, _) = log(&plane);

            for nth in 1..=3 {
                full();
                let reply = plane.call("eve", method, attempt());
                assert_eq!(code(&reply), expected, "{nth}");
                assert_eq!(evidence(&reply), Some(JsonValue::Bool(false)), "{nth}");
                assert!(warned(&reply), "{nth}");
                full();
                assert_eq!(code(&plane.call("ann", "atlas.query", vec![])), "ok");
                full();
                let refused = plane.call("ann", "workspace.promote", promote());
                assert_eq!(code(&refused), "CHANGES_REFUSED", "{nth}: {refused:?}");
                let lost = BTreeMap::from([(recorded_as.to_owned(), nth)]);
                assert_eq!(log(&plane), (before.clone(), lost), "{nth}");
            }

            // A workspace call looks at the logs before and after its own change. The
            // numbers find no place at first, and they are not lost by that.
            fail(&[Write]);
            let path = vec![("path", text(method))];
            data(&plane.call("ann", "workspace.lease.acquire", path));
            assert!(log(&plane).1.is_empty());
            fail(&[]);
            let refused = plane.call("ann", "workspace.promote", promote());
            assert_eq!(code(&refused), "APPROVAL_REQUIRED", "{refused:?}");
            let reply = plane.call("eve", method, attempt());
            assert_eq!((evidence(&reply), warned(&reply)), (None, false));
            let (after, lost) = log(&plane);
            assert!(lost.is_empty(), "{lost:?}");
            let [gap, last] = &after[before.len()..] else {
                panic!("{:?}", &after[before.len()..]);
            };
            let counts = JsonValue::obj(vec![(recorded_as, JsonValue::Int(3))]);
            assert_eq!(gap.payload.get("method"), Some(&text("log.gap")));
            assert_eq!(gap.payload.get("lost_refusals"), Some(&counts));
            assert_eq!(last.payload.get("method"), Some(&text(recorded_as)));
            plane.restart();
            assert_eq!(log(&plane).0, after);
            // No number of an operation comes back, whoever asks next.
            for who in ["ann", "bob", "cid", "dan"] {
                let reply = plane.call(who, method, attempt());
                assert_eq!((evidence(&reply), warned(&reply)), (None, false), "{who}");
            }
        }
        plane.remove();
    }

    /// Names and values that a client chose go into these records.
    #[test]
    fn fos_zckc7_15_protected_text_reaches_no_record() {
        let mut plane = Plane::new("protected");
        let secret = || text("AWS_SECRET_ACCESS_KEY=x");
        let most = || ("max_exposure", JsonValue::Int(1));
        let expected = || head(&plane);
        let calls: [(&str, Args); 4] = [
            ("config.commit", vec![expected(), change(HOST, secret())]),
            (
                "config.trial.start",
                vec![
                    ("trial_id", secret()),
                    expected(),
                    change(HOST, text("name")),
                ],
            ),
            ("exposure.reserve", vec![("res_id", secret()), most()]),
            ("anchor.capture", vec![("anchor_id", secret())]),
        ];
        let before = plane.state.witness.records().len();
        for (method, args) in calls {
            let reply = plane.call(NET, method, args);
            assert_eq!(code(&reply), "EXFIL_REFUSED", "{method}: {reply:?}");
        }
        assert_eq!(plane.state.witness.records().len(), before);
        check(&mut plane, &Notes::new(), "refused");
        plane.remove();
    }

    /// Both ways that were found to make a profile unusable for good.
    #[test]
    fn fos_zckc7_16_a_taken_name_stops_one_request() {
        let mut plane = Plane::new("names");
        let trial = |plane: &mut Plane, who: &str, key: &str, value: JsonValue| {
            let args = vec![("trial_id", text("t")), head(plane), change(key, value)];
            plane.call(who, "config.trial.start", args)
        };
        data(&trial(&mut plane, NET, HOST, text("name")));
        let healthy = vec![
            ("now_tick", JsonValue::Int(1)),
            ("health_credited", JsonValue::Bool(true)),
        ];
        data(&plane.call(NET, "config.trial.eval", healthy));
        let before = plane.state.witness.records().len();
        let again = trial(&mut plane, SYS, DIRTY, JsonValue::Int(9));
        assert_eq!(code(&again), "OP_ID_CONFLICT", "{again:?}");
        assert_eq!(plane.state.witness.records().len(), before);
        plane.restart();

        // Somebody has the name of the next edit, in a log from before.
        data(&plane.call("ann", "workspace.lease.acquire", vec![("path", text("a"))]));
        let next = format!("op-edit-{}", plane.state.witness.head_seq() + 2);
        let theirs = JsonValue::obj(vec![
            ("method", text("exposure.reserve")),
            ("res_id", text("theirs")),
            ("max_exposure", JsonValue::Int(1)),
        ]);
        let state = &mut plane.state;
        let taken = state
            .witness
            .append(&next, "eve", WitnessKind::OpCommit, theirs);
        assert_eq!(taken.unwrap().op_id, next);
        let edit = vec![
            ("path", text("a")),
            ("content", text("mine")),
            ("idempotency_key", text("k")),
        ];
        let refused = plane.call("ann", "workspace.edit", edit.clone());
        assert_eq!(code(&refused), "OP_ID_CONFLICT", "{refused:?}");
        assert!(!plane.ws.join("a").exists());
        plane.restart();
        data(&plane.call("ann", "workspace.edit", edit));
        assert_eq!(fs::read(plane.ws.join("a")).unwrap(), b"mine");

        // Nobody gets such a name by a request any more.
        let before = plane.state.witness.records().len();
        let next = format!("op-edit-{}", plane.state.witness.head_seq() + 2);
        for name in [&next, "op-reg-ann-9", "op-lease-acq-9", "trial-start:u"] {
            let args = vec![("res_id", text("r")), ("max_exposure", JsonValue::Int(1))];
            let reply = send(&mut plane, "eve", name, "exposure.reserve", args);
            assert_eq!(code(&reply), "INVALID_ARGUMENT", "{name}: {reply:?}");
        }
        assert_eq!(plane.state.witness.records().len(), before);
        for name in ["op-edit", "op-edit-mine", "op-lease-1", "my-op-edit-9"] {
            assert!(!is_server_operation(name), "{name}");
        }
        plane.remove();
    }

    fn send(plane: &mut Plane, who: &str, id: &str, method: &str, args: Args) -> JsonValue {
        let (state, args) = (&mut plane.state, JsonValue::obj(args));
        match state.dispatch_method("fos", "r", who, true, id, method, &args) {
            DispatchOutcome::Reply(reply) => reply,
            DispatchOutcome::DropConnection => panic!("no reply to {id}"),
        }
    }

    /// Two callers use the same few ids for every kind of request.
    #[test]
    fn fos_zckc7_16_no_operation_id_stops_the_server() {
        const STEPS: u64 = 1000;
        // These take the id of the request into the log.
        const BY_ID: [&str; 14] = [
            "audit.record",
            "session.register",
            "depot.publish",
            "lease.acquire",
            "mail.send",
            "approval.challenge",
            "config.commit",
            "config.rollback",
            "config.trial.start",
            "config.trial.eval",
            "anchor.capture",
            "exposure.reserve",
            "exposure.cancel",
            "exposure.reconcile",
        ];
        let mut plane = Plane::new("ids");
        let tools = plane.state.operator_tools();
        let tools = tools.iter().filter_map(|tool| tool.get("name")?.as_str());
        // These start programs or look at the machine.
        let left_out = ["service.", "crash.", "oci.", "plane."];
        let methods: Vec<&str> = tools
            .filter(|name| !left_out.iter().any(|of| name.starts_with(of)))
            .collect();
        assert!(BY_ID.iter().all(|name| methods.contains(name)));
        let (mut done, mut conflicts) = (BTreeSet::new(), 0);
        for nth in 0..STEPS {
            let pick = dice(16, nth);
            let (admin, change) = match pick(0, 2) {
                0 => (NET, change(HOST, text("name"))),
                _ => (SYS, change(DIRTY, JsonValue::Int(9))),
            };
            let method = match pick(12, 2) {
                0 => BY_ID[pick(4, BY_ID.len())],
                _ => methods[pick(4, methods.len())],
            };
            let who = if method.starts_with("workspace.") {
                ["ann", "bob"][pick(14, 2)]
            } else {
                admin
            };
            // The same few names meet many kinds of request, and then there are new ones.
            let id = format!("{}{}", ["x", "y", "z"][pick(2, 3)], nth / 10);
            let one_of = |at: usize| text(&format!("{}{}", ["a", "b"][pick(at, 2)], nth / 50));
            let mut args = match method {
                "workspace.edit" => vec![("path", one_of(6)), ("content", text("text"))],
                _ => vec![],
            };
            args.push(("idempotency_key", one_of(8)));
            if !method.starts_with("workspace.edit") {
                let effect = vec![change.clone(), head(&plane)];
                let effect = JsonValue::obj(effect).to_canonical_string();
                args.push(("effect_method", text("config.commit")));
                args.push(("effect_args", text(&effect)));
                args.extend([change, head(&plane)]);
                for key in ["path", "branch", "root_name", "run_id", "res_id"] {
                    args.push((key, one_of(6)));
                }
                for key in ["trial_id", "anchor_id", "operation_id"] {
                    args.push((key, text(&id)));
                }
                for key in ["content", "subject", "body", "alias"] {
                    args.push((key, text("text")));
                }
                for key in ["compensation_summary", "presence_nonce"] {
                    args.push((key, text("text")));
                }
                for key in ["amount", "epoch", "max_exposure", "now_tick"] {
                    args.push((key, JsonValue::Int(1)));
                }
                for key in ["target_revision", "compact_through_seq"] {
                    args.push((key, JsonValue::Int(0)));
                }
                args.push(("ttl_ms", JsonValue::Int(60_000)));
                args.push(("recipient", text(NET)));
                args.push(("health_credited", JsonValue::Bool(true)));
            }
            if method == "audit.record" {
                args.push(("handle_id", one_of(8)));
                args.push(("kind", text("read_subtree")));
                args.push(("subtree", text("/elsewhere")));
            }
            let at = format!("step {nth}: {who} {id} {method}");
            let reply = send(&mut plane, who, &id, method, args);
            assert!(!code(&reply).starts_with("WITNESS"), "{at}: {reply:?}");
            match code(&reply) {
                "ok" => drop(done.insert(method)),
                "OP_ID_CONFLICT" => conflicts += 1,
                _ => {}
            }
            if pick(10, 10) == 0 {
                plane.restart();
            }
            let look = send(&mut plane, SYS, "look", "atlas.query", vec![]);
            assert_eq!(code(&look), "ok", "after {at}: {look:?}");
        }
        println!("{STEPS} requests, {conflicts} conflicts, done: {done:?}");
        assert!(conflicts > 20, "{conflicts}");
        for method in BY_ID {
            assert!(done.contains(method), "never done: {method}, of {done:?}");
        }
        assert!(done.len() > 25, "{done:?}");
        // Each record of all this has a rule, and a restart would find the same.
        let audit = &plane.state.audit;
        let records = plane.state.witness.records();
        assert!(*audit == AuditWitness::from_records(records));
        let gaps = audit.create_checkpoint().gaps;
        let unknown = gaps.iter().find(|gap| gap.principal.is_none());
        assert_eq!(unknown, None);
        plane.remove();
    }

    /// The verdict on whether somebody left a place alone, and the reason.
    fn certificate(plane: &mut Plane, who: &str, place: &str) -> (String, String) {
        let args = vec![
            ("root_principal", text(who)),
            ("protected_subtree", text(place)),
        ];
        let told = data(&plane.call("op", "audit.cert.non-use", args));
        let covers = told.get("covers").unwrap();
        for key in ["reads", "network_sends", "changes_past_this_server"] {
            assert_eq!(covers.get(key), Some(&JsonValue::Bool(false)), "{key}");
        }
        let field = |key| told.get(key).and_then(JsonValue::as_str).unwrap_or("");
        (field("verdict").to_owned(), field("reason").to_owned())
    }

    /// Before a restart and after it.
    fn certificates(plane: &mut Plane, expected: &[(&str, &str, &str)]) {
        for restarted in [false, true] {
            if restarted {
                plane.restart();
            }
            for (who, place, verdict) in expected {
                let (told, reason) = certificate(plane, who, place);
                let at = format!("{who} {place}, restarted: {restarted}, {reason}");
                assert_eq!(told, *verdict, "{at}");
            }
        }
    }

    /// The server certified that a file was left alone right after it had changed
    /// that file for the same caller, and again after each restart.
    #[test]
    fn fos_hvqp0_1_a_change_refutes_a_certificate() {
        let mut plane = Plane::new("certificates");
        let path = |s: &str| ("path", text(s));
        let branch = || ("branch", text("b"));
        for who in ["ann", "bob", "eve"] {
            let file = format!("{who}/File");
            data(&plane.call(who, "workspace.lease.acquire", vec![path(&file)]));
            let args = vec![path(&file), ("content", text("x"))];
            data(&plane.call(who, "workspace.edit", args));
        }
        let own = ("agent", text("eve"));
        data(&plane.call("eve", "workspace.undo", vec![own]));
        data(&plane.call("bob", "workspace.fork", vec![branch()]));
        let args = vec![branch(), path("late"), ("content", text("x"))];
        data(&plane.call("bob", "workspace.fork.edit", args));
        data(&plane.call("ann", "workspace.promote", vec![branch()]));
        let args = vec![head(&plane), change(HOST, text("name"))];
        data(&plane.call(NET, "config.commit", args));
        let args = vec![
            ("domain", text("d")),
            ("root_name", text("r")),
            ("content", text("x")),
        ];
        data(&plane.call("eve", "depot.publish", args));
        let args = vec![
            ("recipient", text("bob")),
            ("idempotency_key", text("k")),
            ("subject", text("s")),
            ("body", text("private words")),
        ];
        data(&plane.call("eve", "mail.send", args));
        let on_disk = format!("{}/ann/File", plane.ws.display());
        let args = vec![
            ("handle_id", text("h")),
            ("kind", text("read_subtree")),
            ("subtree", text(&on_disk)),
        ];
        data(&plane.call(SYS, "audit.record", args));

        certificates(
            &mut plane,
            &[
                ("ann", "/workspace/ann/File", "Refuted"),
                ("ann", "/workspace/ann", "Refuted"),
                ("ann", "/workspace/x/../ann//File", "Refuted"),
                // For a Mac this is the same file.
                ("ann", "/workspace/ANN/file", "Refuted"),
                ("ann", &on_disk, "Refuted"),
                ("ann", "/", "Refuted"),
                ("ann", "/workspace/bob", "Verified"),
                ("ann", "/workspace/an", "Verified"),
                // Bob wrote it in a branch, and Ann brought it here.
                ("ann", "/workspace/late", "Refuted"),
                ("bob", "/workspace/late", "Refuted"),
                ("bob", "/forks/b/late", "Refuted"),
                ("ann", "/forks/b/late", "Verified"),
                ("eve", "/workspace/late", "Verified"),
                // An undo is a change too.
                ("eve", "/workspace/eve/File", "Refuted"),
                (NET, "/config/zone.hostname", "Refuted"),
                (NET, "/config/net.dns.nameserver", "Verified"),
                ("ann", "/config", "Verified"),
                ("eve", "/mail/bob", "Refuted"),
                ("ann", "/mail/bob", "Verified"),
                (SYS, "/workspace/ann/File", "Refuted"),
                // A record can speak against these, and nothing speaks for them.
                ("eve", "/depot/d/r", "Refuted"),
                ("eve", "/depot/d/other", "Withheld"),
                ("ann", "/depot/d/r", "Withheld"),
                ("ann", "/services/x", "Withheld"),
                ("ann", "/etc/passwd", "Withheld"),
                ("bob", "/", "Refuted"),
                (NET, "/", "Refuted"),
                ("nobody", "/workspace", "Withheld"),
            ],
        );
        let shown = data(&plane.call("op", "audit.checkpoint", vec![]));
        assert!(!format!("{shown:?}").contains("private words"));

        let args = vec![("root_principal", text("ann"))];
        let told = data(&plane.call("op", "audit.cert.use", args));
        assert_eq!(told.get("verdict"), Some(&text("Withheld")), "{told:?}");
        plane.remove();
    }

    #[test]
    fn fos_hvqp0_1_what_no_record_explains_is_not_certified() {
        let mut plane = Plane::new("unexplained");
        let edit = vec![("path", text("a")), ("content", text("x"))];
        data(&plane.call("ann", "workspace.lease.acquire", vec![("path", text("a"))]));
        data(&plane.call("ann", "workspace.edit", edit));
        // An edit that began, by a server that was killed then.
        let begun = JsonValue::obj(vec![
            ("method", text("workspace.edit")),
            ("path", text("b")),
        ]);
        let log = &mut plane.state.witness;
        let begun = log.append("begun", "bob", WitnessKind::OpIntent, begun);
        let begun = begun.unwrap().seq;
        certificates(
            &mut plane,
            &[
                ("bob", "/workspace/b", "Withheld"),
                ("bob", "/workspace", "Withheld"),
                ("bob", "/workspace/a", "Verified"),
                ("ann", "/workspace/b", "Verified"),
                ("ann", "/workspace/a", "Refuted"),
            ],
        );
        let why = certificate(&mut plane, "bob", "/workspace/b").1;
        assert_eq!(why, format!("no_recorded_outcome:witness_seq={begun}"));

        // A later version of the server records something that this one does not know.
        let log = &mut plane.state.witness;
        let new = JsonValue::obj(vec![("event", text("disk.format"))]);
        let new = log.append("new", "eve", WitnessKind::SessionEvent, new);
        let new = new.unwrap().seq;
        certificates(
            &mut plane,
            &[
                ("bob", "/workspace/a", "Withheld"),
                ("ann", "/workspace/b", "Withheld"),
                ("ann", "/config", "Withheld"),
                ("ann", "/workspace/a", "Refuted"),
            ],
        );
        let why = certificate(&mut plane, "ann", "/config").1;
        assert_eq!(why, format!("record_without_a_rule:witness_seq={new}"));
        plane.remove();
    }

    fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            let mut entries: Vec<_> = fs::read_dir(cur).unwrap().map(Result::unwrap).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let path = entry.path();
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                let ft = entry.file_type().unwrap();
                if ft.is_dir() {
                    walk(base, &path, out);
                } else if ft.is_file() {
                    out.insert(rel, fs::read(&path).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    /// `fos-1hy83`: every served method is asked with `dry_run: true`; only
    /// `workspace.edit` previews and answers ok, every other served method
    /// refuses `DRY_RUN_UNSUPPORTED` (`unsupported`, exit 15, `wrote: none`),
    /// and the profile logs and workspace stay byte-for-byte identical.
    #[test]
    fn fos_1hy83_dry_run_refuses_every_method_without_preview_and_touches_nothing() {
        let mut plane = Plane::new("dry-run-gate");
        // Seed live lease, edit, and file state so undo/fork/carve/etc. have real targets.
        data(&plane.call("ann", "workspace.lease.acquire", vec![("path", text("a"))]));
        data(&plane.call(
            "ann",
            "workspace.edit",
            vec![
                ("path", text("a")),
                ("content", text("before-dry-run")),
                ("idempotency_key", text("seed-edit")),
            ],
        ));
        assert_eq!(fs::read(plane.ws.join("a")).unwrap(), b"before-dry-run");

        let profile_before = snapshot_tree(plane.state.jail.root());
        let ws_before = snapshot_tree(&plane.ws);
        let head_before = plane.state.witness.head_seq();

        let tools = plane.state.operator_tools();
        let methods: Vec<String> = tools
            .iter()
            .filter_map(|t| t.get("name")?.as_str().map(str::to_owned))
            .collect();
        assert_eq!(
            methods.len(),
            HostedState::BASE_METHODS.len() + HostedState::WORKSPACE_METHODS.len()
        );

        let mut previewed = Vec::new();
        let mut refused_count = 0usize;
        for method in &methods {
            let mut args = match method.as_str() {
                "workspace.edit" => vec![
                    ("path", text("a")),
                    ("content", text("preview-only")),
                    ("idempotency_key", text("dry-edit-k1")),
                ],
                "workspace.budget.carve" => {
                    vec![("agent", text("child-1")), ("amount", JsonValue::Int(50))]
                }
                "workspace.fork" => vec![("branch", text("dry-branch"))],
                "workspace.undo" => vec![("agent", text("ann"))],
                "service.start" => vec![("name", text("svc-dry"))],
                "config.commit" => vec![head(&plane), change(HOST, text("dry-host"))],
                "session.register" => vec![("alias", text("dry-sess"))],
                _ => vec![],
            };
            args.push(("dry_run", JsonValue::Bool(true)));
            let reply = plane.call("ann", method, args);
            if method == "workspace.edit" {
                assert_eq!(code(&reply), "ok", "{method}: {reply:?}");
                assert_eq!(
                    reply.get("data").and_then(|d| d.get("dry_run")),
                    Some(&JsonValue::Bool(true)),
                    "{method}: {reply:?}"
                );
                previewed.push(method.clone());
            } else {
                assert_eq!(code(&reply), "DRY_RUN_UNSUPPORTED", "{method}: {reply:?}");
                assert_eq!(reply::exit_code(&reply), 15, "{method}: {reply:?}");
                let err = reply.get("error").unwrap();
                assert_eq!(
                    err.get("class"),
                    Some(&text("unsupported")),
                    "{method}: {reply:?}"
                );
                assert_eq!(err.get("wrote"), Some(&text("none")), "{method}: {reply:?}");
                refused_count += 1;
            }
        }
        assert_eq!(previewed, vec!["workspace.edit".to_string()]);
        assert_eq!(refused_count, methods.len() - 1);

        // Non-boolean `dry_run` fails closed with INVALID_ARGUMENT (exit 2, wrote: none).
        let bad_type = plane.call(
            "ann",
            "workspace.fork",
            vec![("branch", text("b")), ("dry_run", text("true"))],
        );
        assert_eq!(code(&bad_type), "INVALID_ARGUMENT", "{bad_type:?}");
        assert_eq!(reply::exit_code(&bad_type), 2);
        assert_eq!(
            bad_type.get("error").and_then(|e| e.get("wrote")),
            Some(&text("none"))
        );

        // Unknown method with `dry_run: true` still reports UNKNOWN_METHOD (exit 2).
        let unknown = plane.call(
            "ann",
            "no.such.method",
            vec![("dry_run", JsonValue::Bool(true))],
        );
        assert_eq!(code(&unknown), "UNKNOWN_METHOD", "{unknown:?}");
        assert_eq!(reply::exit_code(&unknown), 2);

        // Every byte of both the profile store and workspace stayed completely untouched.
        assert_eq!(plane.state.witness.head_seq(), head_before);
        assert_eq!(snapshot_tree(plane.state.jail.root()), profile_before);
        assert_eq!(snapshot_tree(&plane.ws), ws_before);

        // Control: without `dry_run`, the exact same workspace calls perform their mutation.
        data(&plane.call(
            "ann",
            "workspace.budget.carve",
            vec![("agent", text("child-1")), ("amount", JsonValue::Int(50))],
        ));
        data(&plane.call(
            "ann",
            "workspace.fork",
            vec![("branch", text("live-branch"))],
        ));
        data(&plane.call("ann", "workspace.undo", vec![("agent", text("ann"))]));
        assert!(plane.state.witness.head_seq() > head_before);
        assert!(!plane.ws.join("a").exists());
        plane.remove();
    }

    /// `fos-zckc7.18`: an operation stores the canonical digest of `(method, args)`
    /// on its first record (except `secret.*` / `session.*`). Repeating the same
    /// `op_id` with different arguments fails closed with `IDEMPOTENCY_CONFLICT` and
    /// runs nothing; older records without a digest still replay while stating
    /// `arguments_compared: false`.
    #[test]
    fn fos_zckc7_18_request_digest_stops_reused_op_id_with_other_args() {
        let mut plane = Plane::new("op-digest");
        let first = send(
            &mut plane,
            "ann",
            "op-lease-1",
            "lease.acquire",
            vec![("path", text("src/one.rs"))],
        );
        assert_eq!(code(&first), "ok", "{first:?}");

        // Same op_id + same arguments replays cleanly with arguments_compared = true.
        let same = send(
            &mut plane,
            "ann",
            "op-lease-1",
            "lease.acquire",
            vec![("path", text("src/one.rs"))],
        );
        assert_eq!(code(&same), "ok", "{same:?}");
        assert_eq!(
            same.get("data").and_then(|d| d.get("replayed")),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            same.get("data").and_then(|d| d.get("arguments_compared")),
            Some(&JsonValue::Bool(true))
        );

        // Same op_id + DIFFERENT arguments fails closed with IDEMPOTENCY_CONFLICT; nothing runs!
        let head_before = plane.state.witness.head_seq();
        let diff = send(
            &mut plane,
            "ann",
            "op-lease-1",
            "lease.acquire",
            vec![("path", text("src/two.rs"))],
        );
        assert_eq!(code(&diff), "IDEMPOTENCY_CONFLICT", "{diff:?}");
        assert_eq!(reply::exit_code(&diff), 4);
        assert_eq!(plane.state.witness.head_seq(), head_before);
        assert!(plane.state.atlas.leases.covering("src/two.rs", 0).is_none());

        // Survives restart: Atlas rebuilds request_digest from Witness records.
        plane.restart();
        let diff_after_restart = send(
            &mut plane,
            "ann",
            "op-lease-1",
            "lease.acquire",
            vec![("path", text("src/three.rs"))],
        );
        assert_eq!(
            code(&diff_after_restart),
            "IDEMPOTENCY_CONFLICT",
            "{diff_after_restart:?}"
        );

        // Legacy log record with NO request_digest still replays and reports arguments_compared = false.
        let legacy = JsonValue::obj(vec![
            ("method", text("lease.acquire")),
            (
                "receipt",
                JsonValue::obj(vec![("path", text("src/legacy.rs"))]),
            ),
        ]);
        let appended =
            plane
                .state
                .witness
                .append("legacy-op", "ann", WitnessKind::OpCommit, legacy);
        assert!(appended.is_ok());
        plane.restart();
        let legacy_replay = send(
            &mut plane,
            "ann",
            "legacy-op",
            "lease.acquire",
            vec![("path", text("src/other.rs"))],
        );
        assert_eq!(code(&legacy_replay), "ok", "{legacy_replay:?}");
        assert_eq!(
            legacy_replay.get("data").and_then(|d| d.get("replayed")),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(
            legacy_replay
                .get("data")
                .and_then(|d| d.get("arguments_compared")),
            Some(&JsonValue::Bool(false))
        );
        let warns = legacy_replay
            .get("warnings")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert!(
            warns
                .iter()
                .any(|w| w.as_str().is_some_and(|s| s.contains("not compared"))),
            "{legacy_replay:?}"
        );

        // Secret and session methods NEVER receive a request_digest in the log.
        assert!(HostedState::request_digest_for("secret.add", &JsonValue::Null).is_none());
        assert!(HostedState::request_digest_for("session.register", &JsonValue::Null).is_none());
        let sess = send(
            &mut plane,
            "ann",
            "sess-op-1",
            "session.register",
            vec![("alias", text("ann-1"))],
        );
        assert_eq!(code(&sess), "ok", "{sess:?}");
        for rec in plane.state.witness.records() {
            if rec.op_id == "sess-op-1" {
                assert!(rec.payload.get("request_digest").is_none(), "{rec:?}");
            }
        }
        plane.remove();
    }
}

#[cfg(test)]
mod supervised_exit_tests {
    use super::*;

    #[test]
    fn observe_real_worker_terminations() {
        let root = std::env::temp_dir().join(format!(
            "worker-exit-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let mut state = HostedState::open(ProfileJail::open(&root).unwrap()).unwrap();
        for (index, (field, expected, absent)) in [
            ("signal", 15, "exit_code"),
            ("exit_code", 3, "signal"),
            ("signal", 9, "exit_code"),
            ("exit_code", 0, "signal"),
        ]
        .into_iter()
        .enumerate()
        {
            // Only signal the direct child whose handle the supervisor owns.
            let child = if field == "signal" {
                Command::new("sleep").arg("30").spawn().unwrap()
            } else {
                Command::new("python3")
                    .args(["-IB", "-c", "import sys; sys.exit(int(sys.argv[1]))"])
                    .arg(expected.to_string())
                    .spawn()
                    .unwrap()
            };
            let pid = child.id();
            let name = format!("worker-{index}");
            state.services.insert(
                name.clone(),
                LiveService {
                    name: name.clone(),
                    state: "ready".into(),
                    region_id: 10 + index as u64,
                    generation: 2,
                    restarts: 1,
                    pid: Some(pid),
                    svc_sock: None,
                    active_token: Some(name.clone()),
                    child: Some(child),
                },
            );
            if field == "signal" {
                assert!(
                    Command::new("kill")
                        .arg(if expected == 15 { "-TERM" } else { "-KILL" })
                        .arg(pid.to_string())
                        .status()
                        .unwrap()
                        .success()
                );
            }
            let start = std::time::Instant::now();
            while state.services[&name].child.is_some() {
                assert!(
                    start.elapsed() < Duration::from_secs(5),
                    "{name} not reaped"
                );
                state.reap_if_exited(&name);
                thread::yield_now();
            }
            state.reap_if_exited(&name);
            assert!(state.revoked_service_tokens.contains(&name));
            let records = state.crashes.local_records();
            assert_eq!(records.len(), index + 1);
            let record = records
                .values()
                .find(|r| r.component == format!("service.{name}"))
                .unwrap();
            let view = CrashRecord::view_to_json(&record.view_for(ClearanceLevel::Operator));
            assert_eq!(
                view.get(field).and_then(JsonValue::as_i64),
                Some(expected),
                "{name}: {view:?}"
            );
            assert!(view.get(absent).is_none());
            assert!(view.get("boot_slot").is_none());
            assert!(view.get("symbolized_frames").is_none());
            assert_eq!(
                view.get("backtrace_state").and_then(JsonValue::as_str),
                Some("unavailable")
            );
            assert_eq!(
                view.get("region_id").and_then(JsonValue::as_u64),
                Some(10 + index as u64)
            );
            assert!(view.get("private_payload").is_none());
        }
    }
}
