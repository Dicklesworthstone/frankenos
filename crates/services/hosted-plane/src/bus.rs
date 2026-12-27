//! Real Unix-domain-socket Nerve bus (`nerve.sock` for `fos`, `mcp.sock` for MCP JSON-RPC 2.0),
//! shared `HostedState` backed by isolated Witness + real `depotd::Depot` + derived Atlas,
//! honest `COOPERATIVE_GATE`/`OBSERVE_ONLY` mediation posture, and strict `request_id` clients
//! (`HST.02` G1: `fos-b327`, `fos-m58s`, `fos-p7br`, `fos-go0s`).

use crate::agent_plane::{
    BudgetError, BudgetLedger, CapsuleFieldSpec, Clearance, EpistemicValue, LiveBudgetCapture,
    SituationCapsuleReceipt, assemble_situation_capsule_at_cut, verify_capsule_receipt,
};
use crate::anchors::{
    AsOfOutcome, EvidenceAnchor, UnknownReason, capture_anchor, export_checkpoint_closure,
    query_as_of, restore_into_fresh_profile, verify_anchor, verify_export_closure,
};
use crate::approvals::{
    ApprovalBroker, ApprovalChallenge, ApprovalError, ApprovalVote, Effect, ReviewerIdentity, Spend,
};
use crate::atlas::{
    HostedAtlas, OpLifecycle, OpProjection, SessionProjection, lease_end, workspace_path,
};
use crate::audit::{
    AuditCheckpoint, AuditEffectKind, AuditGap, AuditVerifier, AuditWitness, CertificateVerdict,
    WitnessAuditVerifier, normalize_absolute_subtree,
};
use crate::config::{
    ConfigError, ConfigTransactor, ConfigValue, TrialOutcome, trial_op_id, trial_revert_op_id,
};
use crate::confinement::{ConfinementReport, WorkerTargets, probe_live_host_confinement};
use crate::crash::{
    BootSlot, ClearanceLevel, CrashError, CrashKind, CrashOrigin, CrashRecord, LocalCrashStore,
    SealedCrashBlob,
};
use crate::doctor::{CheckFinding, CheckStatus, compute_overall_status, diagnose_profile_readonly};
use crate::durable::{self, GoOn};
use crate::graph::{EdgeKind, SystemGraph};
use crate::identity::{
    FirstAuthorityManifest, IdentityAuthority, IdentityError, LoginTransport, ModelIdentity,
    StaleAtlasIdentityCache, assert_no_untagged_declared_model,
};
use crate::json::{JsonValue, parse_json};
use crate::methods::{Authority, CONTRACTS, Contract, Method, Way, schema_name};
use crate::reply;
use crate::secrets::{
    BrokerSignRequest, CUSTODY_FILE, CredentialRef, CustodyOp, ObservedBootProfile, SecretError,
    SecretsVault, SimulatedSealPolicy, VaultCustodySummary, VaultRole,
};
use crate::session::{self, Caller, Introduced, MAX_APPROVAL_TTL_MS, Peer, Sessions};
use crate::witness::{
    CutLine, HostedWitness, PlaneError, ProfileJail, REQUEST_DONE, Request, WitnessKind,
    WitnessRecord, keep_cut, now_ms, request_in,
};
use crate::workflow::{
    EditKeyScope, ForkBranchRecord, LiveStores, Touched, WorkflowError, WorkspaceJail,
    WorkspaceLock, WorkspaceProfile, WorkspaceProjection, depot_error, depot_not_writable,
    discard_copies, is_protected, is_server_operation, lease_conflict, live_swarm, lock_server,
    lock_stores, open_depot, promotion_effect, query_workspace_records, record_cut, swarm_receipt,
    try_lock_dir, undo_effect, wait_for_stores, workspace_budget_carve, workspace_compare,
    workspace_discard, workspace_edit_scoped, workspace_edit_status_scoped,
    workspace_epoch_advance, workspace_fork_edit, workspace_fork_from, workspace_idem_compact,
    workspace_lease_acquire, workspace_lease_list, workspace_lease_release, workspace_lease_renew,
    workspace_promote, workspace_situation, workspace_situation_with_confinement, workspace_undo,
};
use depotd::oci::{Content as OciContent, Layer as OciLayer, MAX_ARCHIVE_BYTES};
use depotd::{Depot, DepotError, ObjectKind, blake3_hex};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod mcp;
mod turn;
pub use mcp::serve_stdio;

const MAX_FRAME_BYTES: usize = 65_536;
const MAX_REPLY_FRAME_BYTES: usize = 1_048_576;
/// Maximum wire size of a `receipt` embedded in `op.reconcile` so `fos op status`
/// fits within `MAX_REPLY_FRAME_BYTES` on both Nerve and MCP (where MCP doubles it).
const MAX_OP_RECONCILE_RECEIPT_BYTES: usize = MAX_REPLY_FRAME_BYTES / 3;
const MAX_OCI_LAYERS: usize = 64;
/// How long a worker has for its first line.
const SERVICE_WORKER_LIMIT: Duration = Duration::from_secs(10);
// How long start-up waits for another writer to finish with the stores.
const STORES_WAIT: Duration = Duration::from_secs(10);
const DEFAULT_OCI_DOMAIN: &str = "oci";
const WITNESS_FILE: &str = "witness.log";
const ATLAS_FILE: &str = "atlas.view";

static NEXT_BUS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
const NERVE_SOCK: &str = "nerve.sock";
const MCP_SOCK: &str = "mcp.sock";
/// For people who approve what others ask for (`fos-9is0m.1`).
const OPERATOR_SOCK: &str = "oper.sock";
/// All that the operator's socket serves.
const FOR_OPERATORS: [Method; 5] = [
    Method::ApprovalList,
    Method::ApprovalStatus,
    Method::ApprovalVote,
    Method::SessionEnd,
    Method::SessionRegister,
];

/// Maximum entries returned by `approval.list` before setting `truncated`.
const MAX_APPROVAL_LIST_ENTRIES: usize = 50;

/// Shared summary fields computed once for both `approval.status` and `approval.list`.
struct ApprovalSummary<'a> {
    operation_id: &'a str,
    proposer_id: &'a str,
    effect_method: Option<&'a str>,
    effect_identity: &'a str,
    expires_at_ms: u64,
    admitted_count: usize,
    ready_for_execution: bool,
    consumed: bool,
}

/// All that a request asks for. An approval is what lets it, so the same request
/// can come with one and without. Everyone can read the log and try out which short
/// secret has a digest, so secrets are not part of it.
fn request_digest(contract: &Contract, args: &JsonValue) -> String {
    let mut args = contract.without_secrets(args.clone());
    if let JsonValue::Object(fields) = &mut args {
        fields.remove("approval_op_id");
        let text = |key: &str| fields.get(key).and_then(JsonValue::as_str);
        // A request for approval has the arguments of another one in it.
        if let Some(effect) = text("effect_method").and_then(Method::named)
            && let Some(Ok(asked)) = text("effect_args").map(parse_json)
        {
            let asked = effect.contract().without_secrets(asked);
            fields.insert("effect_args".into(), asked);
        }
    }
    let (method, args) = (contract.name, args.to_canonical_string());
    blake3_hex(format!("fos-request-v1\0{method}\0{args}").as_bytes())
}

/// The depot refuses these names too, but only after the operation has begun.
fn root_name_fault(name: &str) -> Option<&'static str> {
    let mut bytes = name.bytes();
    let unfit = bytes.any(|b| matches!(b, b'\t' | b'\n' | b'\r' | b'|' | b',' | 0));
    (name.is_empty() || name.len() > 128 || unfit)
        .then_some("name the root in 1 to 128 bytes, without `|`, `,` and line breaks")
}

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
    /// A store that stands still: as long as somebody holds this, no request that
    /// reads the files outside of its turn gets any further (`fos-zckc7.4`).
    pub hold_files: Option<Arc<Mutex<()>>>,
    /// Test-only hook: panic inside `serve` when dispatching this `op_id` (`fos-zckc7.26`).
    pub panic_next_op: Option<String>,
    /// Test-only hook: panic inside pre-turn `Work::run` outside `state.lock()` (`fos-zckc7.26`).
    pub panic_next_work: Option<Arc<AtomicBool>>,
    /// Test-only hook: override the worker binary spawned by `service.start`/`service.restart`.
    pub service_worker_bin: Option<PathBuf>,
    /// Test-only hook: override `SERVICE_WORKER_LIMIT` for `service.start`/`service.restart`.
    pub service_worker_limit: Option<Duration>,
    /// Test-only hook: atomically rename this path onto the OCI layer path right before opening.
    #[cfg(test)]
    pub swap_oci_path: Option<PathBuf>,
}

/// Live supervised OS service process tracked by `HostedState` (`RTM.07` hosted slice,
/// `FOS-INV-04` non-overlapping kill/reap/revoke/restart).
struct LiveService {
    name: String,
    /// The principal that may stop it without asking anyone.
    started_by: String,
    state: String,
    region_id: u64,
    generation: u32,
    restarts: u32,
    pid: Option<u32>,
    svc_sock: Option<PathBuf>,
    active_token: Option<String>,
    child: Option<Child>,
}

/// An approval that a request used up, and where the logs ended then.
struct SpentApproval {
    id: String,
    ends: [u64; 3],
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
            Some("exposure.grant") => {
                let amount = number("amount")?;
                self.budget.add_grant(amount).map(|_| true)
            }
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
    /// Also only what the log says.
    sessions: Sessions,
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
    // Held while a server uses this state, so that no second one starts.
    serving: Option<WorkspaceLock>,
    // Why Depot is open for reading only, until a change can open it again.
    depot_refused: Option<String>,
    // Why the last try to save the view failed. The next request tries again.
    view_unsaved: Option<String>,
    // Why settling leftover zone replacement dirs failed on startup or materialize.
    zones_unsettled: Option<String>,
    // The unfinished lines that were cut from the logs.
    cuts: Vec<CutLine>,
    // What the request of this turn found out before it. The owner of this process
    // has no turns and finds out everything during the call.
    ready: Option<turn::Ready>,
    // The files that changed lately, for those who read them before their turn.
    touched: RefCell<Touched>,
}

impl Drop for HostedState {
    fn drop(&mut self) {
        self.reap_all_services();
    }
}

enum DispatchOutcome {
    Reply(JsonValue),
    DropConnection,
    /// This has to be done first, outside of a turn. Nothing has happened yet.
    Later(turn::Work),
}

fn config_from(records: &[WitnessRecord]) -> Result<ConfigTransactor, PlaneError> {
    ConfigTransactor::from_records(ConfigTransactor::default_system_schema(), records)
}

impl HostedState {
    pub fn open(jail: ProfileJail) -> Result<Self, PlaneError> {
        Self::open_internal(jail, None, None)
    }

    pub fn open_with_workspace(
        jail: ProfileJail,
        workspace_root: PathBuf,
    ) -> Result<Self, PlaneError> {
        Self::open_internal(jail, Some(workspace_root), None)
    }

    /// `passphrase` opens the vault. Without one the vault stays locked.
    fn open_internal(
        jail: ProfileJail,
        workspace_root: Option<PathBuf>,
        passphrase: Option<&str>,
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
        // Settle any `.old-*` / `.stage-*` zone replacement leftovers strictly by what is on disk.
        // Missing or non-directory `zones` has nothing to clean up; any other error is recorded
        // so the plane still starts and `oci.materialize` retries before staging.
        let mut zones_unsettled = None;
        if let Some(ws_root) = &workspace_root
            && let Ok(ws_jail) = WorkspaceJail::open(ws_root)
            && let Ok((_, zones_dir)) = ws_jail.resolve_rel("zones")
            && let Err(e) = durable::settle_zone_leftovers(&zones_dir)
        {
            zones_unsettled = Some(e.to_string());
        }
        // Before the view and the counters are read from the log.
        for cut in &mut cuts {
            cut.recorded = record_cut(&mut witness, cut).is_ok();
        }
        let atlas = HostedAtlas::rebuild_from_records(witness.records())?;
        let workspace = WorkspaceProjection::replay(witness.records()).ok();
        let approvals = ApprovalBroker::from_records(witness.records())?;
        let sessions = Sessions::from_records(witness.records())?;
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
        let vault = SecretsVault::open(vault_witness, passphrase, seal_policy, boot_profile);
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
            sessions,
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
            serving: None,
            depot_refused,
            view_unsaved: None,
            zones_unsettled,
            cuts,
            ready: None,
            touched: RefCell::default(),
        };
        state.advance_counters();
        // Revert an expired wall-clock trial on profile open; if the disk refuses
        // the write now, leave the pending trial intact so the next request retries.
        match state.expire_due_trial() {
            Ok(_) | Err(PlaneError::Io(_) | PlaneError::OutcomeUnknown(_)) => {}
            Err(e) => return Err(e),
        }
        // A full disk can refuse the save. The view in memory is complete.
        match state.save_view() {
            Ok(()) | Err(PlaneError::Io(_)) => Ok(state),
            Err(e) => Err(e),
        }
    }

    fn clock_now_ms(&self) -> u64 {
        self.faults.lease_clock_ms.unwrap_or_else(now_ms)
    }

    /// Revert any pending wall-clock configuration trial whose window has ended
    /// (past `deadline_ms` or clock stepped backward before `started_ms`), appending
    /// a `guarded_trial_revert` batch as principal `hosted-plane` (`fos-ckj7`).
    /// On disk failure, nothing is half-committed and the next request retries.
    fn expire_due_trial(&mut self) -> Result<bool, PlaneError> {
        let now = self.clock_now_ms();
        match self.config.revert_expired_trial(&mut self.witness, now) {
            Ok(false) => Ok(false),
            Ok(true) => {
                self.catch_up()?;
                Ok(true)
            }
            Err(ConfigError::Plane(e)) => Err(e),
            Err(e) => Err(PlaneError::InvalidInput(e.to_string())),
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

    /// Build the view again from the whole log and compare it with the one in use. It
    /// takes the place of the saved one in one step, so that one is never lost
    /// (`fos-j446s`). The caller has locked the log, so nobody writes in between.
    fn rebuild_view(&mut self, args: &JsonValue) -> Result<JsonValue, WorkflowError> {
        let records = HostedWitness::verify_and_read_all(&self.jail, WITNESS_FILE);
        let rebuilt = records.and_then(|records| HostedAtlas::rebuild_from_records(&records));
        let rebuilt = rebuilt.map_err(WorkflowError::from_plane)?;
        let last = rebuilt.applied_seq;
        let wanted = args.get("through_seq").and_then(JsonValue::as_u64);
        if let Some(wanted) = wanted.filter(|wanted| *wanted > last) {
            return Err(WorkflowError::new(
                "ATLAS_CUT_AHEAD",
                format!("the log ends at record {last}, so no view can have record {wanted}"),
                JsonValue::obj(vec![("applied_seq", JsonValue::from(last))]),
            ));
        }
        let digest = rebuilt.cut_digest();
        let matched = digest == self.atlas.cut_digest() && last == self.atlas.applied_seq;
        let replaced = HostedAtlas::saved_seq(&self.jail, ATLAS_FILE);
        let dry_run = args.get("dry_run") == Some(&JsonValue::Bool(true));
        if !dry_run {
            self.atlas = rebuilt;
            if let Err(e) = self.save_view() {
                // If the file has changed already, only the step failed that makes its
                // name durable.
                let kept = HostedAtlas::saved_seq(&self.jail, ATLAS_FILE) == replaced;
                let (code, what) = if kept {
                    ("ATLAS_NOT_SAVED", "the last saved view stays as it was")
                } else {
                    ("OUTCOME_UNKNOWN", "a power cut can bring back the last one")
                };
                return Err(WorkflowError::new(
                    code,
                    format!(
                        "the new view is not saved for certain, and {what}. The plane tries again with the next request: {e}"
                    ),
                    JsonValue::obj(vec![("applied_seq", JsonValue::from(last))]),
                ));
            }
        }
        let mut report = vec![
            ("applied_seq", JsonValue::from(last)),
            ("cut_digest", JsonValue::str_val(digest)),
            ("matched_live_cut", JsonValue::Bool(matched)),
            ("isolated_only", JsonValue::Bool(true)),
        ];
        report.extend(replaced.map(|seq| ("replaced_seq", JsonValue::from(seq))));
        report.extend(dry_run.then_some(("dry_run", JsonValue::Bool(true))));
        Ok(JsonValue::obj(report))
    }

    /// The next numbers follow everything in the log, also what others wrote.
    fn advance_counters(&mut self) {
        let after = |count: usize| (count as u64).saturating_add(1);
        let atlas = &self.atlas;
        let max_sess_num = atlas
            .sessions
            .keys()
            .filter_map(|id| id.strip_prefix("sess_")?.parse::<u64>().ok())
            .max()
            .unwrap_or(0);
        self.next_session_seq = self
            .next_session_seq
            .max(after(atlas.sessions.len()))
            .max(max_sess_num.saturating_add(1));
        if let Some(next_mail) = atlas.next_mail_number() {
            self.next_mail_seq = self.next_mail_seq.max(next_mail);
        }
        if !self.crashes.is_attached() {
            self.crashes.attach_jail(&self.jail);
            self.last_sealed_blob = self.crashes.last_sealed_blob().cloned();
        }
        self.next_crash_seq = self.next_crash_seq.max(self.crashes.next_crash_seq());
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
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the vault keeps the failure, and it refuses every other change until the file is in place"
        )]
        let _ = self.vault.finish_change();
        let behind = self.depot.behind_journals();
        if behind.map_err(depot_error)? {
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
        for rec in new(self.sessions.applied_seq()) {
            self.sessions.apply(rec)?;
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
        self.sessions = Sessions::from_records(witness.records())?;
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
            (CUSTODY_FILE, self.vault.unfinished()),
            ("identity-witness.log", self.identity.witness().unsettled()),
            ("depot", self.depot_refused.as_deref()),
            (ATLAS_FILE, self.view_unsaved.as_deref()),
            ("zones", self.zones_unsettled.as_deref()),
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
            let counts = counts.map(|(method, n)| (method.clone(), JsonValue::from(*n)));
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
        let caller = Caller::local(principal);
        let args = as_sent(method, args.clone());
        match self.dispatch_method("fos", op_id, &caller, true, op_id, method, &args) {
            DispatchOutcome::Reply(reply) => reply,
            DispatchOutcome::DropConnection | DispatchOutcome::Later(_) => Self::err_envelope(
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

    fn doubtful_refusals(&self) -> u64 {
        let logs = [self.vault.witness(), self.identity.witness()];
        logs.iter().map(|log| log.doubtful_refusals()).sum()
    }

    /// Why nobody can tell yet what became of this operation, or whether there is one.
    /// Only the last line of a log can be uncertain. A power cut can remove it, or
    /// leave one that this server has not taken in (`fos-a593e`).
    fn doubt_about(&self, op_id: Option<&str>) -> Option<&str> {
        self.logs().into_iter().find_map(|log| {
            let why = log.unsettled()?;
            let is_its_own = |op_id: &str| {
                log.records().last().is_some_and(|last| {
                    let begins = request_in(last);
                    last.op_id == op_id || begins.is_some_and(|request| request.op_id == op_id)
                })
            };
            op_id.is_none_or(is_its_own).then_some(why)
        })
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
    fn sign_off(&self, reply: &mut JsonValue, principal: &str, op_id: &str, method: Method) {
        let contract = method.contract();
        let ok = reply.get("ok").and_then(JsonValue::as_bool) == Some(true);
        if ok {
            let schema = JsonValue::str_val(schema_name(contract.name));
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
        let evidence = reply.get("error").and_then(|e| e.get("evidence"));
        let names_key = evidence.and_then(|e| e.get("key_id")).is_some();
        match method {
            Method::IdentityAuth | Method::IdentityBindAgent => {
                reply::name_session_queries(reply, principal, &operation, contract.repeats());
            }
            // Without a key, the use of the approval is what nobody can tell.
            Method::IdentityEnroll if names_key => reply::name_key_queries(
                reply,
                "`ok` means that the enrollment is in place, and UNKNOWN_KEY that nothing was enrolled",
            ),
            Method::IdentityDelegate if names_key => reply::name_key_queries(
                reply,
                "SELF_APPROVAL_FORBIDDEN means that the agent has this key, and UNKNOWN_KEY that it does not",
            ),
            Method::IdentityRevoke if names_key => reply::name_key_queries(
                reply,
                "KEY_REVOKED_AUTHORITATIVELY means that the key has ended, and `ok` or SELF_APPROVAL_FORBIDDEN that it still works",
            ),
            _ if contract.name.starts_with("secret.") && !contract.repeats() => {
                reply::name_vault_queries(reply);
            }
            _ => reply::name_status_query(reply, principal, &operation),
        }
    }

    /// The operation of this principal that a caller names by its key or by the
    /// reference that a reply gave.
    fn operation_named(&self, principal: &str, name: &str) -> Option<OpProjection> {
        let own = |op_id: &str| self.operation(op_id).filter(|op| op.principal == principal);
        own(name).or_else(|| {
            let shown = self.atlas.operations.keys();
            let mut all = shown.chain(self.logs().into_iter().flat_map(HostedWitness::requests));
            let named = |op_id: &&String| reply::operation_ref(principal, op_id) == name;
            own(all.find(|op_id| name.starts_with("op_") && named(op_id))?)
        })
    }

    /// An operation, or a request that consists of some. What the vault or the
    /// identities have begun is in a log of their own until its receipt is here.
    fn operation(&self, op_id: &str) -> Option<OpProjection> {
        let mut shown = self.atlas.operations.get(op_id).cloned();
        // The receipt of a message is older than its acknowledgement.
        if let Some(op) = shown.as_mut().filter(|op| op.method == "mail.send")
            && let Some(JsonValue::Object(receipt)) = &mut op.receipt
        {
            let id = receipt.get("message_id").and_then(JsonValue::as_str);
            let mail = id.and_then(|id| self.atlas.mail.get(id));
            let acked = mail.is_some_and(|mail| mail.acked);
            receipt.insert("acked".into(), JsonValue::Bool(acked));
        }
        shown.or_else(|| {
            let mut logs = self.logs().into_iter();
            let (request, seq) = logs.find_map(|log| log.begun(op_id))?;
            let who = &request.principal;
            Some(OpProjection::begun(op_id, who, request.method, seq))
        })
    }

    /// What the three logs record from now on belongs to this request.
    fn mark(&mut self, request: Option<&Request>) {
        let (vault, identity) = (self.vault.witness_mut(), self.identity.witness_mut());
        for log in [&mut self.witness, vault, identity] {
            log.serve(request.cloned());
        }
    }

    /// Most changes have records that do not say what the caller was told. Without
    /// that, nobody could answer a repetition (`fos-3uuir`).
    fn keep_receipt(
        &mut self,
        op_id: &str,
        principal: &str,
        method: &str,
        reply: &JsonValue,
    ) -> Result<(), PlaneError> {
        let done = reply.get("ok") == Some(&JsonValue::Bool(true));
        let Some(receipt) = reply.get("data").filter(|_| done) else {
            return Ok(());
        };
        if self.operation(op_id).is_some_and(|op| op.receipt.is_some()) {
            return Ok(());
        }
        let done = JsonValue::obj(vec![
            ("event", JsonValue::str_val(REQUEST_DONE)),
            ("method", JsonValue::str_val(method)),
            ("receipt", receipt.clone()),
        ]);
        let kind = WitnessKind::SessionEvent;
        self.record_and_apply(op_id, principal, kind, done)?;
        Ok(())
    }

    fn record_and_apply(
        &mut self,
        op_id: &str,
        principal: &str,
        kind: WitnessKind,
        payload: JsonValue,
    ) -> Result<u64, PlaneError> {
        self.record_cuts()?;
        self.witness.append(op_id, principal, kind, payload)?;
        self.show_recorded()
    }

    /// The bytes are in the depot and no name leads to them yet. Record which name
    /// is about to, or give the bytes up (`FOS-INV-16`).
    fn begin_publication(
        &mut self,
        op_id: &str,
        principal: &str,
        method: &str,
        domain: &str,
        root_name: &str,
        pub_id: &str,
    ) -> Result<(), PlaneError> {
        let intent = JsonValue::obj(vec![
            ("method", JsonValue::str_val(method)),
            ("domain", JsonValue::str_val(domain)),
            ("root_name", JsonValue::str_val(root_name)),
        ]);
        let begun = self.record_and_apply(op_id, principal, WitnessKind::OpIntent, intent);
        if begun.is_err() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the reply gives the first failure, and an open publication only keeps its objects"
            )]
            let _ = self.depot.cancel_publish(pub_id);
        }
        begun.map(|_| ())
    }

    /// Record the new root, and the receipt that answers a repetition.
    fn end_publication(
        &mut self,
        op_id: &str,
        principal: &str,
        method: &str,
        published: Vec<(&str, JsonValue)>,
        mut receipt: Vec<(&str, JsonValue)>,
    ) -> Result<JsonValue, PlaneError> {
        let published = JsonValue::obj(published);
        let seq = self.record_and_apply(op_id, principal, WitnessKind::DepotPublish, published)?;
        receipt.push(("witness_seq", JsonValue::from(seq)));
        let receipt = JsonValue::obj(receipt);
        let end = JsonValue::obj(vec![
            ("method", JsonValue::str_val(method)),
            ("receipt", receipt.clone()),
        ]);
        self.record_and_apply(op_id, principal, WitnessKind::OpCommit, end)?;
        Ok(receipt)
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
            PlaneError::ProfileBusy(_)
            | PlaneError::ChangesRefused(_)
            | PlaneError::OperationTaken(_)
            | PlaneError::OutcomeUnknown(_)
            | PlaneError::RecordedOnly { .. } => failure.code,
            _ => "WITNESS_ERROR",
        };
        (code, failure.message, failure.details)
    }

    /// The arguments as this method defines them, or a refusal.
    fn arguments(&self, method: Method, given: &JsonValue) -> Result<JsonValue, WorkflowError> {
        let refused = |code, why: String| WorkflowError::new(code, why, JsonValue::Null);
        let mut given = given.clone();
        if let JsonValue::Object(given) = &mut given {
            // Any method may come with this claim. It is judged by now.
            given.remove("claim_posture");
        }
        let args = method.contract().arguments(&given);
        let mut args = args.map_err(|why| refused("INVALID_ARGUMENT", why))?;
        if let JsonValue::Object(args) = &mut args
            && let Some(named) = args.remove("workspace")
        {
            let Some(bound) = &self.workspace_root else {
                let why = "hosted server has no bound workspace_root";
                return Err(refused("WORKSPACE_NOT_BOUND", why.into()));
            };
            let named = named.as_str().unwrap_or_default();
            if named != "bound" && Path::new(named) != bound.as_path() {
                let why = "this plane serves another workspace. `bound` names the one it serves";
                return Err(refused("WORKSPACE_MISMATCH", why.into()));
            }
        }
        Ok(args)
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

    /// One request at a time for the whole profile, also against writers in
    /// other processes (`fos-zckc7.10`).
    #[allow(clippy::too_many_arguments)]
    fn dispatch_method(
        &mut self,
        surface: &str,
        request_id: &str,
        caller: &Caller,
        participating: bool,
        op_id: &str,
        method: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let principal = caller.principal.as_str();
        let posture = MediationPosture::from_participating(participating);
        let refuse = |code: &'static str, why: &str| {
            let refusal = WorkflowError::new(code, why, JsonValue::Null);
            Self::refusal(request_id, posture, surface, &refusal)
        };
        let frame = [("principal", principal), ("op_id", op_id)];
        if let Some((key, _)) = frame.into_iter().find(|(_, name)| !reply::is_name(name)) {
            let why = "is a name: at most 256 visible ASCII characters and no spaces";
            return refuse("INVALID_ARGUMENT", &format!("`{key}` {why}"));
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
        let Some(method) = Method::named(method) else {
            let asked = Some(method).filter(|name| reply::is_name(name));
            let asked = asked.map_or("this method".into(), |name| format!("`{name}`"));
            return refuse(
                "UNKNOWN_METHOD",
                &format!("no interface here defines {asked}"),
            );
        };
        // A method without a preview would ignore the field and make the change
        // (`fos-1hy83`).
        let contract = method.contract();
        let previews =
            contract.previews_itself() || (contract.dry_run && contract.authority.asks());
        match args.get("dry_run") {
            Some(JsonValue::Bool(true)) if !previews => {
                let name = contract.name;
                let why =
                    "has no preview here, so nothing was done. Send it without `dry_run` to do it";
                return refuse("DRY_RUN_UNSUPPORTED", &format!("`{name}` {why}"));
            }
            None | Some(JsonValue::Bool(_)) => {}
            Some(_) => return refuse("INVALID_ARGUMENT", "`dry_run` is `true` or `false`"),
        }
        let args = match self.arguments(method, args) {
            Ok(args) => args,
            Err(refusal) => return Self::refusal(request_id, posture, surface, &refusal),
        };
        let args = &args;

        let ready = lock_stores(&self.jail).and_then(|lock| {
            if args.get("dry_run") == Some(&JsonValue::Bool(true)) {
                // Opening a writer can cut a partial line. Even a refresh
                // without an external writer can retry an Atlas save or
                // append a pending gap. Only project records already held.
                if self.witness.must_reload()? {
                    return Err(PlaneError::ChangesRefused(
                        "Witness needs a refresh before a preview. Check plane.doctor and retry after recovery"
                            .into(),
                    ));
                }
                self.catch_up()?;
            } else {
                self.refresh()?;
                if method != Method::PlaneDoctor {
                    self.expire_due_trial()?;
                }
            }
            Ok(lock)
        });
        match ready {
            Ok(lock) => {
                let before = self.witness.head_seq();
                let (lost, doubtful) = (self.lost_refusals(), self.doubtful_refusals());
                let mut outcome = self.dispatch_locked(
                    &lock,
                    surface,
                    request_id,
                    caller,
                    participating,
                    op_id,
                    method,
                    args,
                );
                match &mut outcome {
                    DispatchOutcome::Reply(reply) => {
                        let refused = reply.get("ok") != Some(&JsonValue::Bool(true));
                        let open = self.unfinished_since(before).filter(|_| refused);
                        if open.is_some()
                            && reply::class_in(reply) != Some(reply::Class::UnknownOutcome)
                        {
                            reply::began(reply);
                        }
                        if self.lost_refusals() > lost {
                            reply::unrecorded(reply, self.doubtful_refusals() > doubtful);
                        }
                        let op_id = open.unwrap_or(op_id);
                        self.sign_off(reply, principal, op_id, method);
                    }
                    DispatchOutcome::Later(turn::Work::RestartService(pending)) => {
                        pending.before = before;
                        pending.lost = self.lost_refusals().saturating_sub(lost);
                        pending.doubtful = self.doubtful_refusals().saturating_sub(doubtful);
                    }
                    _ => {}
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
        caller: &Caller,
        participating: bool,
        op_id: &str,
        method: Method,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let principal = caller.principal.as_str();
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

        let name = method.contract().name;
        let dry_run = args.get("dry_run") == Some(&JsonValue::Bool(true));
        if dry_run && !method.contract().previews_itself() {
            return match self.effect_of(method, principal, args) {
                Ok(effect) => DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("dry_run", JsonValue::Bool(true)),
                        ("effect", effect.to_json()),
                        (
                            "needs_approval",
                            JsonValue::Bool(self.needs_approval(method, principal, args)),
                        ),
                    ]),
                )),
                Err(e) => Self::refusal(request_id, posture, surface, &e),
            };
        }

        // Guard against blindly repeating or conflicting an operation that already has
        // an existing Witness intent/commit record (`FOS-INV-16`).
        let repeats = method.contract().repeats() && !dry_run;
        let request = repeats.then(|| Request {
            op_id: op_id.to_owned(),
            principal: principal.to_owned(),
            method: name.to_owned(),
            digest: request_digest(method.contract(), args),
        });
        if let Some(request) = &request
            && let Some(existing) = self.operation(op_id)
        {
            if existing.principal != principal
                || existing.method != name
                || !self.atlas.can_read_operation(caller, &existing)
            {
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
            let mut logs = self.logs().into_iter();
            let first = logs.find_map(|log| log.request_of(op_id));
            let compared = first.is_some();
            if first.is_some_and(|digest| digest != request.digest) {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "IDEMPOTENCY_CONFLICT",
                    "op_id already names a request with other arguments. Nothing was done for this one",
                    JsonValue::obj(vec![
                        ("op_id", JsonValue::str_val(op_id)),
                        ("effect_repeated", JsonValue::Bool(false)),
                    ]),
                ));
            }
            let done = existing.state == OpLifecycle::Committed;
            match existing.receipt.filter(|_| done) {
                // What the caller was told is not known, even if the change is.
                None => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "UNRESOLVED_OP_REQUIRES_RECONCILE",
                        "operation already has a durable Witness intent; reconcile by op_id before retrying",
                        JsonValue::obj(vec![
                            ("op_id", JsonValue::str_val(op_id)),
                            ("status", JsonValue::str_val(existing.state.as_str())),
                            ("intent_seq", JsonValue::from(existing.intent_seq)),
                            ("effect_repeated", JsonValue::Bool(false)),
                        ]),
                    ));
                }
                Some(receipt) => {
                    // A power cut can still remove the line that has this answer.
                    if let Some(why) = self.doubt_about(Some(op_id)) {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "OUTCOME_UNKNOWN",
                            &format!(
                                "the log has this operation, but its end is not certain, so nobody can tell yet whether it stays there. Nothing was done for this request: {why}"
                            ),
                            JsonValue::obj(vec![
                                ("op_id", JsonValue::str_val(op_id)),
                                ("effect_repeated", JsonValue::Bool(false)),
                            ]),
                        ));
                    }
                    let mut out = match &receipt {
                        JsonValue::Object(m) => m.clone(),
                        _ => BTreeMap::new(),
                    };
                    out.insert("op_id".into(), JsonValue::str_val(op_id));
                    out.insert("replayed".into(), JsonValue::Bool(true));
                    out.insert("effect_repeated".into(), JsonValue::Bool(false));
                    // A log from before `fos-zckc7.18` does not say what was asked.
                    out.insert("request_compared".into(), JsonValue::Bool(compared));
                    out.insert(
                        "execution_count".into(),
                        JsonValue::from(existing.execution_count),
                    );
                    out.insert("receipt".into(), receipt);
                    let out = JsonValue::Object(out);
                    let mut reply = Self::ok_envelope(request_id, posture, surface, out);
                    if !compared {
                        let what = "The log does not say what this operation was asked for, so \
                                    its arguments were not compared with yours";
                        reply::warn(&mut reply, "REQUEST_NOT_COMPARED", what);
                    }
                    return DispatchOutcome::Reply(reply);
                }
            }
        }
        if matches!(
            method,
            Method::ConfigTrialEval | Method::SessionEnd | Method::SessionRegister
        ) && self.operation(op_id).is_some()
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

        let mut spent = match self.authorize(op_id, caller, method, args) {
            Ok(spent) => spent,
            Err(e) => return Self::refusal(request_id, posture, surface, &e),
        };
        let approved = spent.as_ref().map(|spent| spent.effect.clone());
        let mut request = request;
        self.mark(request.as_ref());
        let ends = self.log_ends();
        let mut outcome = self.serve(
            lock,
            surface,
            request_id,
            caller,
            participating,
            op_id,
            method,
            args,
            approved.as_ref(),
        );
        // A request that changed nothing has no record, and can be made again. No
        // record speaks of the saved view, so its rebuild gets one here.
        if request.is_some()
            && (self.log_ends() != ends || method == Method::AtlasRebuild)
            && let DispatchOutcome::Reply(reply) = &mut outcome
            && let Err(e) = self.keep_receipt(op_id, principal, name, reply)
        {
            let again = match self.operation(op_id) {
                Some(_) => "refused as unresolved",
                None => "done again",
            };
            let what = format!(
                "This was done, but the log did not take the receipt for it. If you send it again, it is {again}: {e}"
            );
            reply::warn(reply, "RECEIPT_NOT_RECORDED", &what);
        }
        self.mark(None);
        match &mut outcome {
            DispatchOutcome::Reply(reply) => {
                if let Some(spent) = spent {
                    self.settle_approval(op_id, principal, method, &spent, reply);
                }
            }
            DispatchOutcome::Later(turn::Work::RestartService(pending)) => {
                pending.spent = spent.take();
                pending.request = request.take();
                pending.ends = ends;
            }
            _ => {}
        }
        outcome
    }

    /// Do what this call asks for. `authorize` has let it through.
    #[allow(clippy::too_many_arguments)]
    fn serve(
        &mut self,
        lock: &WorkspaceLock,
        surface: &str,
        request_id: &str,
        caller: &Caller,
        participating: bool,
        op_id: &str,
        method: Method,
        args: &JsonValue,
        approved: Option<&Effect>,
    ) -> DispatchOutcome {
        if self.faults.panic_next_op.as_deref() == Some(op_id) {
            self.faults.panic_next_op = None;
            panic!("injected handler panic for `{op_id}`");
        }
        let principal = caller.principal.as_str();
        let posture = MediationPosture::from_participating(participating);
        match method {
            Method::SessionRegister => {
                self.handle_session_register(request_id, posture, surface, op_id, caller, args)
            }
            Method::SessionEnd => {
                self.handle_session_end(request_id, posture, surface, op_id, caller, args)
            }
            Method::DepotPublish => {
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
                if let Some(why) = root_name_fault(root_name) {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        why,
                        JsonValue::Null,
                    ));
                }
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
                    Err(DepotError::StoreBusy(reason)) => {
                        return DispatchOutcome::Reply(Self::record_error(
                            request_id,
                            posture,
                            surface,
                            &PlaneError::ProfileBusy(reason),
                        ));
                    }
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
                let name = method.contract().name;
                if let Err(e) =
                    self.begin_publication(op_id, principal, name, domain, root_name, &put.pub_id)
                {
                    return DispatchOutcome::Reply(Self::record_error(
                        request_id, posture, surface, &e,
                    ));
                }
                let root = match self.depot.publish_root(
                    root_name,
                    &put.pub_id,
                    &put.digest,
                    put.generation,
                    false,
                ) {
                    Ok(r) => r,
                    Err(DepotError::StoreBusy(reason)) => {
                        return DispatchOutcome::Reply(Self::record_error(
                            request_id,
                            posture,
                            surface,
                            &PlaneError::ProfileBusy(reason),
                        ));
                    }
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
                let published = vec![
                    ("domain", JsonValue::str_val(&root.domain)),
                    ("root_name", JsonValue::str_val(&root.root_name)),
                    ("digest", JsonValue::str_val(&root.digest)),
                    ("generation", JsonValue::from(root.generation)),
                ];
                match self.end_publication(op_id, principal, name, published.clone(), published) {
                    Ok(receipt) => DispatchOutcome::Reply(Self::ok_envelope(
                        request_id, posture, surface, receipt,
                    )),
                    Err(e) => {
                        DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e))
                    }
                }
            }
            Method::LeaseAcquire => {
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
                        ("fence_token", JsonValue::from(existing.fence_token)),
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
                        .map(|(id, token)| (id, token, JsonValue::from(end))),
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
                    ("fence_token", JsonValue::from(fence_token)),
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
                    ("fence_token", JsonValue::from(fence_token)),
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
            Method::MailSend => {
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
                let content_digest = crate::atlas::mail_content_digest(&subject, &body_digest);

                // Check admitted state before appending anything, including unfinished
                // sends that crashed before delivery (`fos-zckc7.27`).
                match self.atlas.lookup_mail(
                    caller,
                    &idem,
                    Some((recipient.as_str(), content_digest.as_str())),
                ) {
                    crate::atlas::MailLookup::Committed(msg) => {
                        let msg = msg.clone();
                        if let Err(e) = self.record_and_apply(
                            op_id,
                            principal,
                            WitnessKind::MailAck,
                            JsonValue::obj(vec![(
                                "message_id",
                                JsonValue::str_val(&msg.message_id),
                            )]),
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
                                ("delivered_count", JsonValue::from(msg.delivered_count)),
                                ("replayed", JsonValue::Bool(true)),
                                ("acked", JsonValue::Bool(true)),
                            ]),
                        ));
                    }
                    crate::atlas::MailLookup::Unresolved(op) => {
                        let existing_op = op.op_id.clone();
                        let status = op.state.as_str();
                        let intent_seq = op.intent_seq;
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "UNRESOLVED_OP_REQUIRES_RECONCILE",
                            "mail send already has a durable Witness intent; reconcile by op_id before retrying",
                            JsonValue::obj(vec![
                                ("op_id", JsonValue::str_val(existing_op)),
                                ("status", JsonValue::str_val(status)),
                                ("intent_seq", JsonValue::from(intent_seq)),
                                ("effect_repeated", JsonValue::Bool(false)),
                            ]),
                        ));
                    }
                    crate::atlas::MailLookup::Conflict => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "IDEM_CONFLICT",
                            "idempotency key already bound to a different mail request",
                            JsonValue::Null,
                        ));
                    }
                    crate::atlas::MailLookup::Withheld => {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "PERMISSION_DENIED",
                            "mail admission for this key cannot be disclosed or reused",
                            JsonValue::Null,
                        ));
                    }
                    crate::atlas::MailLookup::Unused => {}
                }

                if let Some(session) = &caller.session
                    && self
                        .atlas
                        .sessions
                        .get(session)
                        .is_none_or(|s| s.principal != principal)
                {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "SESSION_MISMATCH",
                        "this session does not belong to the sender",
                        JsonValue::Null,
                    ));
                }
                let Some(next_mail) = self.atlas.next_mail_number() else {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_INPUT",
                        "no message number is left above those in the log",
                        JsonValue::Null,
                    ));
                };
                let next_mail = self.next_mail_seq.max(next_mail);

                // Durable Witness OpIntent BEFORE side effects (`FOS-INV-16`, `fos-go0s`)!
                let mut intent = vec![
                    ("method", JsonValue::str_val("mail.send")),
                    ("recipient", JsonValue::str_val(&recipient)),
                    ("idempotency_key", JsonValue::str_val(&idem)),
                    ("mail_content_digest", JsonValue::str_val(&content_digest)),
                ];
                if let Some(session) = &caller.session {
                    intent.push(("sender_session", JsonValue::str_val(session)));
                }
                if let Err(e) = self.record_and_apply(
                    op_id,
                    principal,
                    WitnessKind::OpIntent,
                    JsonValue::obj(intent),
                ) {
                    return DispatchOutcome::Reply(Self::record_error(
                        request_id, posture, surface, &e,
                    ));
                }
                if self.faults.interrupt_after_intent_op.as_deref() == Some(op_id) {
                    self.faults.interrupt_after_intent_op = None;
                    return DispatchOutcome::DropConnection;
                }

                let message_id = format!("msg_{next_mail}");
                self.next_mail_seq = next_mail.saturating_add(1);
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
            Method::AtlasQuery => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                reply::mark_texts(self.atlas.query_for(caller), "hosted-plane"),
            )),
            Method::AtlasRebuild => match self.rebuild_view(args) {
                Ok(report) => {
                    DispatchOutcome::Reply(Self::ok_envelope(request_id, posture, surface, report))
                }
                Err(e) => Self::refusal(request_id, posture, surface, &e),
            },
            Method::SessionReplay => {
                let asked = args.get("name").and_then(JsonValue::as_str);
                if asked.is_some_and(|name| name != principal) {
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
                    .filter(|r| r.principal == principal && self.atlas.can_read_record(caller, r))
                    .map(|r| {
                        let protected_payload = JsonValue::obj(vec![
                            ("state", JsonValue::str_val("Withheld")),
                            ("digest", JsonValue::str_val(&r.record_hash)),
                        ]);
                        JsonValue::obj(vec![
                            ("seq", JsonValue::from(r.seq)),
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
                        ("principal", JsonValue::str_val(principal)),
                        ("event_count", JsonValue::from(events.len() as u64)),
                        ("events", JsonValue::Array(events)),
                        ("redacted", JsonValue::Bool(true)),
                    ]),
                ))
            }
            Method::OpReconcile => {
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
                // What the caller may not read is answered like what does not exist.
                let found = self
                    .operation_named(principal, target_op)
                    .filter(|op| self.atlas.can_read_operation(caller, op));
                if let Some(why) = self.doubt_about(found.as_ref().map(|op| &*op.op_id)) {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "REPORT_UNAVAILABLE",
                        &format!(
                            "nobody can tell yet, because the end of a log is not certain. Either the last known record there is about this operation, or no log has the operation. `fos doctor --json` says which log: {why}"
                        ),
                        JsonValue::Null,
                    ));
                }
                match found {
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
                                self.workspace_now().is_ok_and(|proj| {
                                    proj.active_leases.is_holder(principal, path, now)
                                })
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
                        let mut receipt_omitted = false;
                        let receipt = if receipt != JsonValue::Null
                            && reply::to_wire(&receipt).len() > MAX_OP_RECONCILE_RECEIPT_BYTES
                        {
                            receipt_omitted = true;
                            JsonValue::Null
                        } else {
                            receipt
                        };
                        let data = JsonValue::obj(vec![
                            ("op_id", JsonValue::str_val(&op.op_id)),
                            ("principal", JsonValue::str_val(&op.principal)),
                            ("method", JsonValue::str_val(&op.method)),
                            ("status", JsonValue::str_val(op.state.as_str())),
                            ("intent_seq", JsonValue::from(op.intent_seq)),
                            (
                                "commit_seq",
                                op.commit_seq.map_or(JsonValue::Null, JsonValue::from),
                            ),
                            ("execution_count", JsonValue::from(op.execution_count)),
                            ("effect_repeated", JsonValue::Bool(false)),
                            ("receipt", receipt),
                        ]);
                        let mut reply = Self::ok_envelope(request_id, posture, surface, data);
                        if receipt_omitted {
                            reply::warn(
                                &mut reply,
                                "REPORT_UNAVAILABLE",
                                "the recorded receipt exceeded the frame limit and was omitted; the operation status and sequence numbers above are authoritative",
                            );
                        }
                        DispatchOutcome::Reply(reply)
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
            Method::OciImport => {
                self.handle_oci_import(request_id, posture, surface, op_id, principal, args)
            }
            Method::OciList => self.handle_oci_list(request_id, posture, surface, args),
            Method::OciMaterialize => {
                self.handle_oci_materialize(request_id, posture, surface, op_id, principal, args)
            }
            Method::ServiceList => self.handle_service_list(request_id, posture, surface),
            Method::ServiceStatus => self.handle_service_status(request_id, posture, surface, args),
            Method::ServiceToken => self.handle_service_token(request_id, posture, surface, args),
            Method::ServiceStart => {
                self.handle_service_start(request_id, posture, surface, op_id, principal, args)
            }
            Method::ServiceStop | Method::ServiceFault => self.handle_service_retire(
                request_id,
                posture,
                surface,
                op_id,
                principal,
                method == Method::ServiceFault,
                args,
            ),
            Method::ServiceRestart => {
                self.handle_service_restart(request_id, posture, surface, op_id, principal, args)
            }
            Method::ServicePing => self.handle_service_ping(request_id, posture, surface, args),
            Method::ServiceCheckAuth => {
                self.handle_service_check_auth(request_id, posture, surface, args)
            }
            Method::ApprovalChallenge => {
                self.handle_approval_challenge(request_id, posture, surface, op_id, principal, args)
            }
            Method::ApprovalVote => {
                self.handle_approval_vote(request_id, posture, surface, op_id, caller, args)
            }
            Method::ApprovalList => self.handle_approval_list(request_id, posture, surface, caller),
            Method::ApprovalStatus => {
                self.handle_approval_status(request_id, posture, surface, caller, args)
            }
            Method::SecretUnlock => {
                self.handle_secret_unlock(request_id, posture, surface, principal, args)
            }
            Method::SecretAdd => {
                self.handle_secret_add(request_id, posture, surface, principal, args)
            }
            Method::SecretList => self.handle_secret_list(request_id, posture, surface, principal),
            Method::SecretIssueRef => {
                self.handle_secret_issue_ref(request_id, posture, surface, principal, args)
            }
            Method::SecretSign => {
                self.handle_secret_sign(request_id, posture, surface, caller, args)
            }
            Method::SecretRotate => {
                self.handle_secret_rotate(request_id, posture, surface, principal, args)
            }
            Method::SecretRevoke => {
                self.handle_secret_revoke(request_id, posture, surface, principal, args)
            }
            Method::SecretExportRaw => {
                self.handle_secret_export_raw(request_id, posture, surface, principal, args)
            }
            Method::PlaneDoctor => self.handle_plane_doctor(request_id, posture, surface),
            Method::PlaneConfinement => self.handle_plane_confinement(request_id, posture, surface),
            Method::ConfigGet => self.handle_config_get(request_id, posture, surface, args),
            Method::ConfigCommit => {
                self.handle_config_commit(request_id, posture, surface, op_id, principal, args)
            }
            Method::ConfigRollback => {
                self.handle_config_rollback(request_id, posture, surface, op_id, principal, args)
            }
            Method::ConfigTrialStart => {
                self.handle_config_trial_start(request_id, posture, surface, principal, args)
            }
            Method::ConfigTrialEval => {
                self.handle_config_trial_eval(request_id, posture, surface, op_id, principal, args)
            }
            Method::ConfigViews => {
                self.handle_config_views(request_id, posture, surface, op_id, principal, args)
            }
            Method::ConfigImportView => {
                self.handle_config_import_view(request_id, posture, surface, args)
            }
            Method::AuditRecord => {
                self.handle_audit_record(request_id, posture, surface, op_id, caller, args)
            }
            Method::AuditCheckpoint => {
                self.handle_audit_checkpoint(request_id, posture, surface, caller)
            }
            Method::AuditCertUse => {
                self.handle_audit_cert_use(request_id, posture, surface, caller, args)
            }
            Method::AuditCertNonUse => {
                self.handle_audit_cert_non_use(request_id, posture, surface, caller, args)
            }
            Method::CrashList => self.handle_crash_list(request_id, posture, surface),
            Method::CrashView => {
                self.handle_crash_view(request_id, posture, surface, principal, args)
            }
            Method::CrashSealCore => {
                self.handle_crash_seal_core(request_id, posture, surface, args)
            }
            Method::CrashHarvest => self.handle_crash_harvest(request_id, posture, surface, args),
            Method::CrashUnlockVault => {
                self.handle_crash_unlock_vault(request_id, posture, surface, op_id, principal, args)
            }
            Method::CrashOpenHarvest => {
                self.handle_crash_open_harvest(request_id, posture, surface, args)
            }
            Method::GraphAddNode => self.handle_graph_add_node(request_id, posture, surface, args),
            Method::GraphAddEdge => self.handle_graph_add_edge(request_id, posture, surface, args),
            Method::GraphQuery => self.handle_graph_query(request_id, posture, surface, args),
            Method::IdentityEnroll => {
                self.handle_identity_enroll(request_id, posture, surface, args)
            }
            Method::IdentityPasswordLogin => {
                self.handle_identity_password_login(request_id, posture, surface, args)
            }
            Method::IdentityMayApprove => {
                self.handle_identity_may_approve(request_id, posture, surface, args)
            }
            Method::IdentityDelegate => {
                self.handle_identity_delegate(request_id, posture, surface, args)
            }
            Method::IdentityRevoke => {
                self.handle_identity_revoke(request_id, posture, surface, principal, args)
            }
            Method::IdentityAuth => self.handle_identity_auth(request_id, posture, surface, args),
            Method::IdentityBindAgent => {
                self.handle_identity_bind_agent(request_id, posture, surface, args)
            }
            Method::AnchorAsOf => self.handle_anchor_as_of(request_id, posture, surface, args),
            Method::AnchorCapture => {
                self.handle_anchor_capture(request_id, posture, surface, op_id, principal, args)
            }
            Method::AnchorVerify => self.handle_anchor_verify(request_id, posture, surface, args),
            Method::AnchorExportVerify => {
                self.handle_anchor_export_verify(request_id, posture, surface, args)
            }
            Method::ExposureStatus => self.handle_exposure_status(request_id, posture, surface),
            Method::ExposureGrant => {
                self.handle_exposure_grant(request_id, posture, surface, op_id, principal, args)
            }
            Method::ExposureReserve => {
                self.handle_exposure_reserve(request_id, posture, surface, op_id, principal, args)
            }
            Method::ExposureCancel => {
                self.handle_exposure_cancel(request_id, posture, surface, op_id, principal, args)
            }
            Method::ExposureReconcile => {
                self.handle_exposure_reconcile(request_id, posture, surface, op_id, principal, args)
            }
            Method::CapsuleAssemble => {
                self.handle_capsule_assemble(request_id, posture, surface, principal, args)
            }
            Method::WorkspaceSituation
            | Method::WorkspaceAtlas
            | Method::WorkspaceBudgetCarve
            | Method::WorkspaceLeaseAcquire
            | Method::WorkspaceLeaseRenew
            | Method::WorkspaceLeaseRelease
            | Method::WorkspaceLeaseList
            | Method::WorkspaceEdit
            | Method::WorkspaceEditStatus
            | Method::WorkspaceEpochAdvance
            | Method::WorkspaceIdemCompact
            | Method::WorkspaceUndo
            | Method::WorkspaceSwarmRun
            | Method::WorkspaceSwarmStatus
            | Method::WorkspaceFork
            | Method::WorkspaceForkEdit
            | Method::WorkspaceCompare
            | Method::WorkspacePromote
            | Method::WorkspaceDiscard => {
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
                let preview = args.get("dry_run") == Some(&JsonValue::Bool(true));
                let refused = if preview {
                    // The edit checks its lease, target and budget without
                    // publishing a snapshot or opening Depot for changes.
                    self.witness.require_settled().err()
                } else {
                    self.prepare_depot_change()
                        .and_then(|()| self.record_cuts())
                        .err()
                };
                let copy = self.ready.as_mut().and_then(|ready| ready.copy.take());
                let situation_confinement = (method == Method::WorkspaceSituation)
                    .then(|| self.live_confinement_report(participating));
                let files = turn::known_files(&self.touched, self.ready.as_ref());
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
                    files: Some(files),
                };
                let res: Result<JsonValue, WorkflowError> = match method {
                    Method::WorkspaceSituation => workspace_situation_with_confinement(
                        profile,
                        &ws_root,
                        situation_confinement,
                    ),
                    Method::WorkspaceAtlas => {
                        let kind = args.get("kind").and_then(JsonValue::as_str);
                        let agent = args.get("agent").and_then(JsonValue::as_str);
                        let path = args.get("path").and_then(JsonValue::as_str);
                        query_workspace_records(profile, principal, kind, agent, path)
                    }
                    Method::WorkspaceBudgetCarve => {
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
                    Method::WorkspaceLeaseAcquire | Method::WorkspaceLeaseRenew => {
                        let path = args.get("path").and_then(JsonValue::as_str).unwrap_or("");
                        let reason = args.get("reason").and_then(JsonValue::as_str).unwrap_or("");
                        match Self::parse_opt_u64(args, "ttl_ms") {
                            Err(why) => {
                                Err(WorkflowError::new("INVALID_ARGUMENT", why, JsonValue::Null))
                            }
                            Ok(ttl) if method == Method::WorkspaceLeaseRenew => {
                                workspace_lease_renew(profile, &ws_root, principal, path, ttl)
                            }
                            Ok(ttl) => workspace_lease_acquire(
                                profile, &ws_root, principal, path, reason, ttl,
                            ),
                        }
                    }
                    Method::WorkspaceLeaseRelease => {
                        let path = args.get("path").and_then(JsonValue::as_str).unwrap_or("");
                        workspace_lease_release(profile, &ws_root, principal, path)
                    }
                    Method::WorkspaceLeaseList => workspace_lease_list(profile),
                    Method::WorkspaceEdit | Method::WorkspaceEditStatus => {
                        let text = |key| args.get(key).and_then(JsonValue::as_str);
                        let number = |key| args.get(key).and_then(JsonValue::as_u64);
                        let key = text("idempotency_key");
                        if key == Some("") {
                            return DispatchOutcome::Reply(Self::err_envelope(
                                request_id,
                                posture,
                                surface,
                                "INVALID_ARGUMENT",
                                "an empty `idempotency_key` names no edit",
                                JsonValue::Null,
                            ));
                        }
                        let session = text("key_session");
                        let epoch = number("key_epoch").unwrap_or(0);
                        if method == Method::WorkspaceEditStatus {
                            let key = key.unwrap_or_default();
                            workspace_edit_status_scoped(
                                profile, &ws_root, principal, key, session, epoch,
                            )
                        } else {
                            let scope = EditKeyScope {
                                session,
                                epoch,
                                dry_run: args.get("dry_run") == Some(&JsonValue::Bool(true)),
                            };
                            workspace_edit_scoped(
                                profile,
                                &ws_root,
                                principal,
                                text("path").unwrap_or_default(),
                                text("content").unwrap_or_default().as_bytes(),
                                number("cost").unwrap_or_default(),
                                key,
                                scope,
                            )
                        }
                    }
                    Method::WorkspaceEpochAdvance => {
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
                    Method::WorkspaceIdemCompact => {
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
                    Method::WorkspaceUndo => {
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
                    Method::WorkspaceSwarmRun | Method::WorkspaceSwarmStatus => live_swarm(
                        profile,
                        &ws_root,
                        principal,
                        args,
                        method == Method::WorkspaceSwarmStatus,
                    ),
                    Method::WorkspaceFork => {
                        let branch = args.get("branch").and_then(JsonValue::as_str).unwrap_or("");
                        workspace_fork_from(profile, &ws_root, branch, principal, copy)
                    }
                    Method::WorkspaceForkEdit => {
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
                    Method::WorkspaceCompare => {
                        match Self::parse_opt_string_vec(args, "branches", true) {
                            Ok(branches) => {
                                workspace_compare(profile, &ws_root, branches.as_deref())
                            }
                            Err(msg) => {
                                Err(WorkflowError::new("INVALID_ARGUMENT", msg, JsonValue::Null))
                            }
                        }
                    }
                    Method::WorkspacePromote => {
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
                            files: Some(files),
                        };
                        workspace_promote(profile, &ws_root, branch, principal, force, approved)
                    }
                    Method::WorkspaceDiscard => {
                        let branch = args.get("branch").and_then(JsonValue::as_str).unwrap_or("");
                        workspace_discard(profile, &ws_root, branch, principal)
                    }
                    _ => unreachable!(),
                };
                // The call wrote to the log, but not to everything derived from it.
                if !preview && let Err(e) = self.refresh() {
                    let (code, why) = match method {
                        Method::WorkspaceSituation
                        | Method::WorkspaceAtlas
                        | Method::WorkspaceLeaseList
                        | Method::WorkspaceCompare
                        | Method::WorkspaceEditStatus
                        | Method::WorkspaceSwarmStatus => ("WITNESS_RELOAD_ERROR", e.to_string()),
                        Method::WorkspaceSwarmRun => (
                            "OUTCOME_UNKNOWN",
                            "could not refresh swarm state. Query workspace.swarm.status with the saved run ID".into(),
                        ),
                        Method::WorkspaceEdit => (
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
        if let Some(why) = root_name_fault(image) {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                why,
                JsonValue::Null,
            ));
        }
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
            #[cfg(test)]
            if let Some(replacement) = self.faults.swap_oci_path.take() {
                durable::rename(&replacement, &phys_path)
                    .expect("test TOCTOU swap onto OCI layer path");
            }
            // Open atomically via `O_NONBLOCK | O_NOFOLLOW` + `fstat` so a swapped FIFO
            // can never block `HostedState` and a swapped symlink can never escape the workspace.
            let (file, meta) = match crate::workflow::open_regular_file(&phys_path) {
                Ok(pair) => pair,
                Err(crate::workflow::RegularReadError::NotRegular(e)) => {
                    let (code, msg) = if crate::workflow::is_symlink_error(&e) {
                        ("PERMISSION_DENIED", "OCI layer path cannot be a symlink")
                    } else {
                        ("INVALID_LAYER", "OCI layer path must be a regular file")
                    };
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        code,
                        msg,
                        JsonValue::Null,
                    ));
                }
                Err(crate::workflow::RegularReadError::Io(e)) => {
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
            if meta.len() > remaining_archive_bytes as u64 {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "INVALID_LAYER",
                    "OCI layer exceeds MAX_ARCHIVE_BYTES",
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
            Err(DepotError::StoreBusy(reason)) => {
                return DispatchOutcome::Reply(Self::record_error(
                    request_id,
                    posture,
                    surface,
                    &PlaneError::ProfileBusy(reason),
                ));
            }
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
        const METHOD: &str = "oci.import";
        if let Err(e) =
            self.begin_publication(op_id, principal, METHOD, domain, image, &offer.pub_id)
        {
            return DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e));
        }

        let root = match self.depot.publish_root(
            image,
            &offer.pub_id,
            &offer.digest,
            offer.generation,
            false,
        ) {
            Ok(r) => r,
            Err(DepotError::StoreBusy(reason)) => {
                return DispatchOutcome::Reply(Self::record_error(
                    request_id,
                    posture,
                    surface,
                    &PlaneError::ProfileBusy(reason),
                ));
            }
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
            Err(DepotError::StoreBusy(reason)) => {
                return DispatchOutcome::Reply(Self::record_error(
                    request_id,
                    posture,
                    surface,
                    &PlaneError::ProfileBusy(reason),
                ));
            }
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

        let published = vec![
            ("domain", JsonValue::str_val(&root.domain)),
            ("root_name", JsonValue::str_val(&root.root_name)),
            ("kind", JsonValue::str_val("oci_image")),
            ("digest", JsonValue::str_val(&root.digest)),
            ("generation", JsonValue::from(root.generation)),
            ("layer_count", JsonValue::from(layer_refs.len() as u64)),
            (
                "entry_count",
                JsonValue::from(verified.entries.len() as u64),
            ),
        ];
        let receipt = vec![
            ("image", JsonValue::str_val(&root.root_name)),
            ("domain", JsonValue::str_val(&root.domain)),
            ("digest", JsonValue::str_val(&root.digest)),
            ("generation", JsonValue::from(root.generation)),
            ("layer_count", JsonValue::from(layer_refs.len() as u64)),
            (
                "entry_count",
                JsonValue::from(verified.entries.len() as u64),
            ),
            ("file_count", JsonValue::from(file_count as u64)),
            ("dir_count", JsonValue::from(dir_count as u64)),
            ("elf_entries", JsonValue::Array(elf_entries)),
        ];
        match self.end_publication(op_id, principal, METHOD, published, receipt) {
            Ok(receipt) => {
                DispatchOutcome::Reply(Self::ok_envelope(request_id, posture, surface, receipt))
            }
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
                    ("generation", JsonValue::from(root.generation)),
                    ("layer_count", JsonValue::from(meta.children.len() as u64)),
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
                ("count", JsonValue::from(images.len() as u64)),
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
            Err(DepotError::StoreBusy(reason)) => {
                return DispatchOutcome::Reply(Self::record_error(
                    request_id,
                    posture,
                    surface,
                    &PlaneError::ProfileBusy(reason),
                ));
            }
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
        // If `zones/` already exists, lock it and retry leftover cleanup BEFORE checking
        // `zone_dir`, recording `OpIntent`, or creating any `.stage-*` directory.
        let mut zones_lock = match fs::symlink_metadata(zones_parent) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                self.zones_unsettled = Some(e.to_string());
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "IO_ERROR",
                    &format!("stat zones parent dir: {e}"),
                    JsonValue::Null,
                ));
            }
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "WORKSPACE_ESCAPE_REFUSED",
                    "zones parent path is not a real directory",
                    JsonValue::Null,
                ));
            }
            Ok(_) => match try_lock_dir(zones_parent) {
                Ok(Some(lock)) => {
                    match durable::settle_zone_leftovers_locked(zones_parent, &lock) {
                        Ok(ambiguous) => {
                            if ambiguous.is_empty() {
                                self.zones_unsettled = None;
                            } else {
                                self.zones_unsettled =
                                    Some(durable::format_ambiguous_zones(&ambiguous));
                            }
                            if let Some(candidates) = ambiguous.get(zone_name) {
                                return DispatchOutcome::Reply(Self::err_envelope(
                                    request_id,
                                    posture,
                                    surface,
                                    "OUTCOME_UNKNOWN",
                                    &format!(
                                        "settle zone leftovers: {}",
                                        durable::format_ambiguous_zone(zone_name, candidates)
                                    ),
                                    JsonValue::Null,
                                ));
                            }
                            Some(lock)
                        }
                        Err(e) => {
                            self.zones_unsettled = Some(e.to_string());
                            return DispatchOutcome::Reply(Self::err_envelope(
                                request_id,
                                posture,
                                surface,
                                e.code(),
                                &format!("settle zone leftovers: {e}"),
                                JsonValue::Null,
                            ));
                        }
                    }
                }
                Ok(None) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "WORKSPACE_BUSY",
                        "another plane is materializing a zone in this workspace",
                        JsonValue::Null,
                    ));
                }
                Err(e) => {
                    self.zones_unsettled = Some(e.to_string());
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "IO_ERROR",
                        &format!("lock zones parent dir: {e}"),
                        JsonValue::Null,
                    ));
                }
            },
        };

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
        // while holding `zones_lock` so concurrent profiles never discard in-flight stages.
        if zones_lock.is_none() {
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
            let lock = match try_lock_dir(zones_parent) {
                Ok(Some(lock)) => lock,
                Ok(None) => {
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "WORKSPACE_BUSY",
                        "another plane is materializing a zone in this workspace",
                        JsonValue::Null,
                    ));
                }
                Err(e) => {
                    self.zones_unsettled = Some(e.to_string());
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "IO_ERROR",
                        &format!("lock zones parent dir: {e}"),
                        JsonValue::Null,
                    ));
                }
            };
            match durable::settle_zone_leftovers_locked(zones_parent, &lock) {
                Ok(ambiguous) => {
                    if ambiguous.is_empty() {
                        self.zones_unsettled = None;
                    } else {
                        self.zones_unsettled = Some(durable::format_ambiguous_zones(&ambiguous));
                    }
                    if let Some(candidates) = ambiguous.get(zone_name) {
                        return DispatchOutcome::Reply(Self::err_envelope(
                            request_id,
                            posture,
                            surface,
                            "OUTCOME_UNKNOWN",
                            &format!(
                                "settle zone leftovers: {}",
                                durable::format_ambiguous_zone(zone_name, candidates)
                            ),
                            JsonValue::Null,
                        ));
                    }
                }
                Err(e) => {
                    self.zones_unsettled = Some(e.to_string());
                    return DispatchOutcome::Reply(Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        e.code(),
                        &format!("settle zone leftovers: {e}"),
                        JsonValue::Null,
                    ));
                }
            }
            zones_lock = Some(lock);
        }
        let stage_seq = NEXT_BUS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = zones_parent.join(format!(
            ".stage-{zone_name}-{}-{stage_seq}",
            std::process::id()
        ));
        self.touched.borrow_mut().note(&stage_dir);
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
        for dir in [&zone_dir, &old_dir] {
            self.touched.borrow_mut().note(dir);
        }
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
        drop(zones_lock);

        let tree_digest = blake3_hex(digest_transcript.as_bytes());
        let zone_root_str = zone_dir.to_string_lossy().to_string();
        let receipt = JsonValue::obj(vec![
            ("image", JsonValue::str_val(image_name)),
            ("domain", JsonValue::str_val(domain)),
            ("zone", JsonValue::str_val(zone_name)),
            ("zone_rel", JsonValue::str_val(&zone_rel)),
            ("zone_root", JsonValue::str_val(&zone_root_str)),
            ("entry_count", JsonValue::from(image.entries.len() as u64)),
            ("file_count", JsonValue::from(file_count as u64)),
            ("dir_count", JsonValue::from(dir_count as u64)),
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
                fields.insert("witness_seq".to_string(), JsonValue::from(seq));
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
            if svc.state == "ready" || svc.state == "restarting" {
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

    fn flush_dirty_crashes(&mut self) -> Option<String> {
        if !self.crashes.is_dirty_local() {
            return None;
        }
        match self.crashes.flush_if_dirty() {
            Ok(()) => None,
            Err(err) => Some(format!("local crash metadata could not be saved: {err}")),
        }
    }

    fn warn_crash_flush(reply: &mut JsonValue, warning: Option<String>) {
        if let Some(msg) = warning {
            reply::warn(reply, "REPORT_UNAVAILABLE", &msg);
        }
    }

    fn reap_one_exited_no_flush(&mut self, name: &str) {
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

    fn reap_if_exited(&mut self, name: &str) -> Option<String> {
        self.reap_one_exited_no_flush(name);
        self.flush_dirty_crashes()
    }

    fn reap_all_exited_in_memory(&mut self) {
        let names: Vec<String> = self.services.keys().cloned().collect();
        for n in names {
            self.reap_one_exited_no_flush(&n);
        }
    }

    fn reap_all_exited(&mut self) -> Option<String> {
        self.reap_all_exited_in_memory();
        self.flush_dirty_crashes()
    }

    /// How long reaping a killed worker may wait before giving up as unconfirmed.
    const WORKER_REAP_LIMIT: Duration = Duration::from_secs(5);

    /// Kill a worker child (keeping stdin open so the kill signal is recorded as the
    /// exit cause) and poll `try_wait` up to `limit` so an uninterruptible process
    /// cannot hold `state.lock()` or the profile lock without a bound.
    fn kill_and_wait_bounded(child: &mut Child, limit: Duration) -> std::io::Result<ExitStatus> {
        with_open_input(child, |child| {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if let Err(err) = child.kill() {
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                return Err(err);
            }
            let deadline = Instant::now() + limit;
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                if Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timed out waiting for killed service worker to exit",
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
        })
    }

    /// Read at most 4 KiB of diagnostic stderr within a short bound so an inherited
    /// pipe in a grandchild process cannot hang startup error handling.
    fn read_stderr_bounded(stderr: Option<std::process::ChildStderr>) -> String {
        let Some(stderr) = stderr else {
            return String::new();
        };
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut buf = Vec::new();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "keep whatever diagnostic bytes were read before EOF or error"
            )]
            let _ = stderr.take(4096).read_to_end(&mut buf);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "after the diagnostic time limit nobody waits for stderr"
            )]
            let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
        });
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(text) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "stderr reader already sent its output"
                )]
                let _ = handle.join();
                text
            }
            Err(_) => String::new(),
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
        self.reap_one_exited_no_flush(name);
        if let Some(child) = self
            .services
            .get_mut(name)
            .and_then(|svc| svc.child.as_mut())
        {
            let pid = child.id();
            let status = match Self::kill_and_wait_bounded(child, Self::WORKER_REAP_LIMIT) {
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

    /// Ask a worker whether it is well. `go_on` is asked while it does not answer.
    fn ping_service_sock(
        sock: &Path,
        expected_pid: u32,
        go_on: GoOn<'_>,
    ) -> Result<String, String> {
        go_on().map_err(|e| format!("connect {}: {e}", sock.display()))?;
        let mut stream =
            UnixStream::connect(sock).map_err(|e| format!("connect {}: {e}", sock.display()))?;
        stream
            .set_read_timeout(Some(turn::LOOK_EVERY))
            .and_then(|()| stream.set_write_timeout(Some(turn::LOOK_EVERY)))
            .map_err(|e| format!("time limits of ping: {e}"))?;
        let ping = b"{\"op\":\"ping\"}\n";
        let mut written = 0;
        while written < ping.len() {
            go_on().map_err(|e| format!("write ping: {e}"))?;
            match stream.write(&ping[written..]) {
                Ok(0) => return Err("write ping: socket closed".into()),
                Ok(n) => written += n,
                Err(e) if turn::is_pause(&e) => {}
                Err(e) => return Err(format!("write ping: {e}")),
            }
        }
        let mut line = Vec::new();
        while !line.ends_with(b"\n") {
            go_on().map_err(|e| format!("read pong: {e}"))?;
            let mut chunk = [0_u8; 1024];
            match stream.read(&mut chunk) {
                Ok(0) => return Err("service worker closed socket without complete pong".into()),
                Ok(n) => line.extend_from_slice(&chunk[..n]),
                Err(e) if turn::is_pause(&e) => {}
                Err(e) => return Err(format!("read pong: {e}")),
            }
            if line.len() > MAX_FRAME_BYTES {
                return Err("pong exceeded MAX_FRAME_BYTES".into());
            }
        }
        let line = String::from_utf8_lossy(&line);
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

    /// Spawn a supervised worker, wait for its ready line, and verify its initial
    /// ping, bounded by both `limit` and `go_on`. Kills and reaps the child and
    /// removes its socket on any failure, timeout, or cancellation.
    #[allow(clippy::too_many_arguments)]
    fn spawn_service_worker_at(
        jail: &ProfileJail,
        worker_bin: Option<&Path>,
        name: &str,
        region_id: u64,
        generation: u32,
        token: &str,
        limit: Duration,
        go_on: GoOn<'_>,
    ) -> Result<(Child, u32, PathBuf, String), String> {
        let deadline = Instant::now() + limit;
        let check = || -> std::io::Result<()> {
            go_on()?;
            if Instant::now() >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "service-worker start deadline exceeded",
                ));
            }
            Ok(())
        };
        check().map_err(|e| format!("spawn service-worker `{name}`: {e}"))?;
        let exe = worker_bin
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("FOS_HOSTED_PLANE_BIN").map(PathBuf::from))
            .or_else(|| std::env::current_exe().ok())
            .ok_or_else(|| "cannot resolve hosted-plane binary path".to_string())?;
        // Keep socket filename shorter than `nerve.sock` (10 bytes) so if the
        // profile bus bound cleanly, per-service sockets never exceed `SUN_LEN`.
        let svc_sock = jail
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
            durable::discard(&svc_sock);
            return Err("service-worker missing stdout pipe".into());
        };
        let child_stderr = child.stderr.take();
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
        let ready_line = loop {
            match rx.recv_timeout(turn::LOOK_EVERY) {
                Ok(Ok((n, line))) if n > 0 && n <= MAX_FRAME_BYTES && line.ends_with('\n') => {
                    break Ok(line);
                }
                Ok(Ok((n, _))) if n > MAX_FRAME_BYTES => {
                    break Err("service-worker ready line exceeded MAX_FRAME_BYTES".to_string());
                }
                Ok(Ok(_)) => {
                    break Err("service-worker exited without complete ready line".into());
                }
                Ok(Err(e)) => break Err(format!("read service-worker ready line: {e}")),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err("service-worker ready-line reader ended unexpectedly".into());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Err(e) = check() {
                        break Err(format!(
                            "service-worker timed out waiting for ready line: {e}"
                        ));
                    }
                }
            }
        };
        if ready_line.is_err() {
            end_child(&mut child);
            durable::discard(&svc_sock);
            // Wait briefly for the reader thread to observe EOF after the worker is killed;
            // detach instead of blocking forever if a grandchild inherited stdout.
            if rx.recv_timeout(Duration::from_millis(100)).is_ok() || reader_handle.is_finished() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a reader that panicked sent nothing, which is refused above"
                )]
                let _ = reader_handle.join();
            }
        } else {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "reader already sent its result on the channel"
            )]
            let _ = reader_handle.join();
        }
        let ready_line = ready_line?;
        let ready = match parse_json(ready_line.trim()) {
            Ok(v) if v.get("ready").and_then(JsonValue::as_bool) == Some(true) => v,
            other => {
                let status = end_child(&mut child);
                let err_buf = Self::read_stderr_bounded(child_stderr);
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
        let token_digest = match Self::ping_service_sock(&svc_sock, child_pid, &check) {
            Ok(d) => d,
            Err(e) => {
                end_child(&mut child);
                durable::discard(&svc_sock);
                return Err(format!("service-worker initial ping failed: {e}"));
            }
        };
        Ok((child, child_pid, svc_sock, token_digest))
    }

    fn spawn_service_worker(
        &self,
        name: &str,
        region_id: u64,
        generation: u32,
        token: &str,
    ) -> Result<(Child, u32, PathBuf, String), String> {
        Self::spawn_service_worker_at(
            &self.jail,
            self.faults.service_worker_bin.as_deref(),
            name,
            region_id,
            generation,
            token,
            self.faults
                .service_worker_limit
                .unwrap_or(SERVICE_WORKER_LIMIT),
            &|| Ok(()),
        )
    }

    fn handle_service_list(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
    ) -> DispatchOutcome {
        let crash_warn = self.reap_all_exited();
        let mut items = Vec::with_capacity(self.services.len());
        for svc in self.services.values() {
            items.push(JsonValue::obj(vec![
                ("name", JsonValue::str_val(&svc.name)),
                ("state", JsonValue::str_val(&svc.state)),
                ("region_id", JsonValue::from(svc.region_id)),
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
        let mut reply = Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("count", JsonValue::from(items.len() as u64)),
                (
                    "revoked_total",
                    JsonValue::from(self.revoked_service_tokens.len() as u64),
                ),
                ("services", JsonValue::Array(items)),
            ]),
        );
        Self::warn_crash_flush(&mut reply, crash_warn);
        DispatchOutcome::Reply(reply)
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
        let crash_warn = self.reap_if_exited(name);
        let Some(svc) = self.services.get(name) else {
            let mut reply = Self::err_envelope(
                request_id,
                posture,
                surface,
                "SERVICE_NOT_FOUND",
                &format!("unknown supervised service `{name}`"),
                JsonValue::Null,
            );
            Self::warn_crash_flush(&mut reply, crash_warn);
            return DispatchOutcome::Reply(reply);
        };
        let mut reply = Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("name", JsonValue::str_val(&svc.name)),
                ("state", JsonValue::str_val(&svc.state)),
                ("region_id", JsonValue::from(svc.region_id)),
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
                    JsonValue::from(self.revoked_service_tokens.len() as u64),
                ),
            ]),
        );
        Self::warn_crash_flush(&mut reply, crash_warn);
        DispatchOutcome::Reply(reply)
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
        let crash_warn = self.reap_if_exited(name);
        let Some(svc) = self.services.get(name) else {
            let mut reply = Self::err_envelope(
                request_id,
                posture,
                surface,
                "SERVICE_NOT_FOUND",
                &format!("unknown supervised service `{name}`"),
                JsonValue::Null,
            );
            Self::warn_crash_flush(&mut reply, crash_warn);
            return DispatchOutcome::Reply(reply);
        };
        let Some(ref tok) = svc.active_token else {
            let mut reply = Self::err_envelope(
                request_id,
                posture,
                surface,
                "NO_ACTIVE_TOKEN",
                &format!(
                    "service `{name}` has no live authority token (state={})",
                    svc.state
                ),
                JsonValue::Null,
            );
            Self::warn_crash_flush(&mut reply, crash_warn);
            return DispatchOutcome::Reply(reply);
        };
        let mut reply = Self::ok_envelope(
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
        );
        Self::warn_crash_flush(&mut reply, crash_warn);
        DispatchOutcome::Reply(reply)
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
        let crash_warn = self.reap_if_exited(name);
        if self
            .services
            .get(name)
            .is_some_and(|s| s.child.is_some() || s.state == "restarting")
        {
            let mut reply = Self::err_envelope(
                request_id,
                posture,
                surface,
                "SERVICE_ALREADY_RUNNING",
                &format!("service `{name}` is already running"),
                JsonValue::Null,
            );
            Self::warn_crash_flush(&mut reply, crash_warn);
            return DispatchOutcome::Reply(reply);
        }
        let prev_gen = self.services.get(name).map_or(0, |s| s.generation);
        let prev_restarts = self.services.get(name).map_or(0, |s| s.restarts);
        let expected_gen = prev_gen.saturating_add(1);
        let pre = self
            .ready
            .as_mut()
            .and_then(|ready| ready.spawned.take())
            .filter(|spawned| spawned.name == name && spawned.generation == expected_gen);
        let (region_id, generation, token, mut worker) = match pre {
            Some(spawned) => match spawned.outcome {
                Ok(worker) => (spawned.region_id, spawned.generation, spawned.token, worker),
                Err(msg) => {
                    let mut reply = Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "SERVICE_SPAWN_ERROR",
                        &msg,
                        JsonValue::Null,
                    );
                    Self::warn_crash_flush(&mut reply, crash_warn);
                    return DispatchOutcome::Reply(reply);
                }
            },
            None if self.ready.is_some() => {
                // Reserve the region id under the state lock before releasing locks
                // to spawn off-lock so no concurrent start or restart can reuse
                // `s{region_id}.sock`.
                let region_id = self.next_service_region_id;
                self.next_service_region_id = self.next_service_region_id.saturating_add(1);
                return DispatchOutcome::Later(turn::Work::SpawnService {
                    jail: self.jail.clone(),
                    worker_bin: self.faults.service_worker_bin.clone(),
                    limit: self
                        .faults
                        .service_worker_limit
                        .unwrap_or(SERVICE_WORKER_LIMIT),
                    name: name.to_string(),
                    region_id,
                    generation: expected_gen,
                });
            }
            None => {
                let region_id = self.next_service_region_id;
                self.next_service_region_id = self.next_service_region_id.saturating_add(1);
                let generation = expected_gen;
                let token = format!(
                    "svc:{name}:r{region_id}:g{generation}:{}",
                    Self::random_service_token_hex(name, region_id, generation)
                );
                let (child, pid, svc_sock, token_digest) =
                    match self.spawn_service_worker(name, region_id, generation, &token) {
                        Ok(v) => v,
                        Err(msg) => {
                            let mut reply = Self::err_envelope(
                                request_id,
                                posture,
                                surface,
                                "SERVICE_SPAWN_ERROR",
                                &msg,
                                JsonValue::Null,
                            );
                            Self::warn_crash_flush(&mut reply, crash_warn);
                            return DispatchOutcome::Reply(reply);
                        }
                    };
                (
                    region_id,
                    generation,
                    token,
                    turn::SpawnedWorker {
                        child: Some(child),
                        pid,
                        svc_sock,
                        token_digest,
                    },
                )
            }
        };

        if let Err(e) = self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("service.start")),
                ("service", JsonValue::str_val(name)),
                ("region_id", JsonValue::from(region_id)),
                ("generation", JsonValue::Int(i64::from(generation))),
            ]),
        ) {
            let mut reply = Self::record_error(request_id, posture, surface, &e);
            Self::warn_crash_flush(&mut reply, crash_warn);
            return DispatchOutcome::Reply(reply);
        }

        let child = worker.child.take();
        let pid = worker.pid;
        let svc_sock = worker.svc_sock.clone();
        let token_digest = worker.token_digest.clone();
        let sock_str = svc_sock.to_string_lossy().to_string();
        self.services.insert(
            name.to_string(),
            LiveService {
                name: name.to_string(),
                started_by: principal.to_string(),
                state: "ready".into(),
                region_id,
                generation,
                restarts: prev_restarts,
                pid: Some(pid),
                svc_sock: Some(svc_sock),
                active_token: Some(token.clone()),
                child,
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
            ("region_id", JsonValue::from(region_id)),
            ("generation", JsonValue::Int(i64::from(generation))),
            ("restarts", JsonValue::Int(i64::from(prev_restarts))),
            ("pid", JsonValue::Int(i64::from(pid))),
            ("svc_sock", JsonValue::str_val(&sock_str)),
            ("token_digest", JsonValue::str_val(&token_digest)),
            ("ping_ok", JsonValue::Bool(true)),
        ]);
        let mut reply = match self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("service.start")),
                ("receipt", receipt),
            ]),
        ) {
            Ok(seq) => Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val(name)),
                    ("state", JsonValue::str_val("ready")),
                    ("region_id", JsonValue::from(region_id)),
                    ("generation", JsonValue::Int(i64::from(generation))),
                    ("restarts", JsonValue::Int(i64::from(prev_restarts))),
                    ("pid", JsonValue::Int(i64::from(pid))),
                    ("active_token", JsonValue::str_val(&token)),
                    ("ping_ok", JsonValue::Bool(true)),
                    ("witness_seq", JsonValue::from(seq)),
                ]),
            ),
            Err(e) => Self::record_error(request_id, posture, surface, &e),
        };
        Self::warn_crash_flush(&mut reply, crash_warn);
        DispatchOutcome::Reply(reply)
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
        if self
            .services
            .get(name)
            .is_some_and(|s| s.state == "restarting")
        {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "WORKSPACE_BUSY",
                &format!("service `{name}` is restarting; retry after it settles"),
                JsonValue::obj(vec![("dispatched", JsonValue::Bool(false))]),
            ));
        }
        let action = if is_fault { "fault" } else { "stop" };
        let next_state = if is_fault { "closed" } else { "stopped" };
        // The log says who ends the process before it ends (DEC-66). A cut or a full disk
        // in between leaves an operation without an end, and not a process that is gone.
        let service = &self.services[name];
        let intent = JsonValue::obj(vec![
            ("method", JsonValue::str_val(format!("service.{action}"))),
            ("service", JsonValue::str_val(name)),
            ("region_id", JsonValue::from(service.region_id)),
            ("generation", JsonValue::Int(i64::from(service.generation))),
        ]);
        if let Err(e) = self.record_and_apply(op_id, principal, WitnessKind::OpIntent, intent) {
            return DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e));
        }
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
            ("retired_region", JsonValue::from(old_region)),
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
            Ok(seq) => {
                let mut reply = Self::ok_envelope(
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
                        ("retired_region", JsonValue::from(old_region)),
                        (
                            "retired_token",
                            retired_tok
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::str_val),
                        ),
                        ("witness_seq", JsonValue::from(seq)),
                    ]),
                );
                // Persist any newly recorded worker exit durably and warn if it
                // could not be written to disk.
                if let Err(err) = self.crashes.flush_if_dirty() {
                    let msg = format!(
                        "service {action} was committed, but local crash metadata could not be saved: {err}"
                    );
                    reply::warn(&mut reply, "REPORT_UNAVAILABLE", &msg);
                }
                DispatchOutcome::Reply(reply)
            }
            Err(e) => {
                let crash_warn = self.flush_dirty_crashes();
                let mut reply = Self::record_error(request_id, posture, surface, &e);
                Self::warn_crash_flush(&mut reply, crash_warn);
                DispatchOutcome::Reply(reply)
            }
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
        let before = self.services.get(name);
        if before.is_some_and(|service| service.state == "restarting") {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "WORKSPACE_BUSY",
                &format!("service `{name}` is already restarting; retry after it settles"),
                JsonValue::obj(vec![("dispatched", JsonValue::Bool(false))]),
            ));
        }
        let started_by = before.map_or(principal, |service| &service.started_by);
        let started_by = started_by.to_string();
        let new_region = self.next_service_region_id;
        self.next_service_region_id = self.next_service_region_id.saturating_add(1);
        if let Err(e) = self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("service.restart")),
                ("service", JsonValue::str_val(name)),
                ("region_id", JsonValue::from(new_region)),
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
        self.services
            .entry(name.to_string())
            .or_insert_with(|| LiveService {
                name: name.to_string(),
                started_by: started_by.clone(),
                state: "restarting".into(),
                region_id: 0,
                generation: prev_gen,
                restarts: prev_restarts,
                pid: None,
                svc_sock: None,
                active_token: None,
                child: None,
            });
        let generation = prev_gen.saturating_add(1);
        let restarts = prev_restarts.saturating_add(1);
        let new_token = format!(
            "svc:{name}:r{new_region}:g{generation}:{}",
            Self::random_service_token_hex(name, new_region, generation)
        );

        // When served via `turn::attend`, release the state and profile locks while
        // spawning and pinging the replacement worker so other clients are not blocked.
        if self.ready.is_some() {
            return DispatchOutcome::Later(turn::Work::RestartService(Box::new(
                turn::PendingRestart {
                    jail: self.jail.clone(),
                    worker_bin: self.faults.service_worker_bin.clone(),
                    worker_limit: self
                        .faults
                        .service_worker_limit
                        .unwrap_or(SERVICE_WORKER_LIMIT),
                    name: name.to_string(),
                    started_by,
                    new_region,
                    generation,
                    restarts,
                    new_token,
                    old_pid,
                    old_region,
                    retired_tok,
                    request_id: request_id.to_string(),
                    posture,
                    surface: surface.to_string(),
                    op_id: op_id.to_string(),
                    principal: principal.to_string(),
                    before: 0,
                    lost: 0,
                    doubtful: 0,
                    spent: None,
                    request: None,
                    ends: [0; 3],
                },
            )));
        }

        let spawned = self
            .spawn_service_worker(name, new_region, generation, &new_token)
            .map(|(child, pid, svc_sock, token_digest)| turn::SpawnedWorker {
                child: Some(child),
                pid,
                svc_sock,
                token_digest,
            });
        self.commit_service_restart(
            request_id,
            posture,
            surface,
            op_id,
            principal,
            name,
            started_by,
            old_pid,
            old_region,
            retired_tok,
            new_region,
            generation,
            restarts,
            new_token,
            spawned,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_service_restart(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        name: &str,
        started_by: String,
        old_pid: Option<u32>,
        old_region: u64,
        retired_tok: Option<String>,
        new_region: u64,
        generation: u32,
        restarts: u32,
        new_token: String,
        spawned: Result<turn::SpawnedWorker, String>,
    ) -> DispatchOutcome {
        let mut worker = match spawned {
            Ok(worker) => worker,
            Err(msg) => {
                if let Some(svc) = self.services.get_mut(name) {
                    svc.state = "stopped".into();
                }
                let crash_warn = self.flush_dirty_crashes();
                let mut reply = Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "SERVICE_SPAWN_ERROR",
                    &msg,
                    JsonValue::Null,
                );
                Self::warn_crash_flush(&mut reply, crash_warn);
                return DispatchOutcome::Reply(reply);
            }
        };
        let child = worker.child.take();
        let new_pid = worker.pid;
        let svc_sock = worker.svc_sock.clone();
        let token_digest = worker.token_digest.clone();
        self.services.insert(
            name.to_string(),
            LiveService {
                name: name.to_string(),
                started_by,
                state: "ready".into(),
                region_id: new_region,
                generation,
                restarts,
                pid: Some(new_pid),
                svc_sock: Some(svc_sock),
                active_token: Some(new_token.clone()),
                child,
            },
        );
        let svc_node = format!("svc:{name}");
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
            ("old_region", JsonValue::from(old_region)),
            ("new_region", JsonValue::from(new_region)),
            ("generation", JsonValue::Int(i64::from(generation))),
            ("restarts", JsonValue::Int(i64::from(restarts))),
            ("token_digest", JsonValue::str_val(&token_digest)),
            ("ping_ok", JsonValue::Bool(true)),
        ]);
        let crash_warn = self.flush_dirty_crashes();
        let mut reply = match self.record_and_apply(
            op_id,
            principal,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("service.restart")),
                ("receipt", receipt),
            ]),
        ) {
            Ok(seq) => Self::ok_envelope(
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
                    ("old_region", JsonValue::from(old_region)),
                    ("new_region", JsonValue::from(new_region)),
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
                    ("witness_seq", JsonValue::from(seq)),
                ]),
            ),
            Err(e) => Self::record_error(request_id, posture, surface, &e),
        };
        Self::warn_crash_flush(&mut reply, crash_warn);
        DispatchOutcome::Reply(reply)
    }

    /// Finish a `service.restart` whose replacement worker was spawned outside the
    /// state and profile locks.
    fn finish_service_restart(&mut self, restarted: turn::Restarted) -> DispatchOutcome {
        let turn::Restarted { pending, outcome } = restarted;
        let pending = *pending;
        let turn::PendingRestart {
            name,
            started_by,
            new_region,
            generation,
            restarts,
            new_token,
            old_pid,
            old_region,
            retired_tok,
            request_id,
            posture,
            surface,
            op_id,
            principal,
            before,
            lost: phase1_lost,
            doubtful: phase1_doubtful,
            spent,
            request,
            ends,
            ..
        } = pending;
        let (lost_before_phase2, doubtful_before_phase2) =
            (self.lost_refusals(), self.doubtful_refusals());
        let ready = lock_stores(&self.jail).and_then(|lock| {
            self.refresh()?;
            Ok(lock)
        });
        let mut outcome = match ready {
            Ok(_lock) => {
                self.mark(request.as_ref());
                let mut outcome = self.commit_service_restart(
                    &request_id,
                    posture,
                    &surface,
                    &op_id,
                    &principal,
                    &name,
                    started_by,
                    old_pid,
                    old_region,
                    retired_tok,
                    new_region,
                    generation,
                    restarts,
                    new_token,
                    outcome,
                );
                if request.is_some()
                    && self.log_ends() != ends
                    && let DispatchOutcome::Reply(reply) = &mut outcome
                    && let Err(e) = self.keep_receipt(&op_id, &principal, "service.restart", reply)
                {
                    let again = match self.operation(&op_id) {
                        Some(_) => "refused as unresolved",
                        None => "done again",
                    };
                    let what = format!(
                        "This was done, but the log did not take the receipt for it. If you send it again, it is {again}: {e}"
                    );
                    reply::warn(reply, "RECEIPT_NOT_RECORDED", &what);
                }
                self.mark(None);
                if let (Some(spent), DispatchOutcome::Reply(reply)) = (&spent, &mut outcome) {
                    self.settle_approval(&op_id, &principal, Method::ServiceRestart, spent, reply);
                }
                outcome
            }
            Err(e) => {
                drop(outcome);
                if let Some(svc) = self.services.get_mut(&name) {
                    svc.state = "stopped".into();
                }
                let crash_warn = self
                    .crashes
                    .is_dirty_local()
                    .then(|| format!("local crash metadata could not be saved: {e}"));
                let refusal = WorkflowError::from_plane(e);
                let mut reply = Self::err_envelope(
                    &request_id,
                    posture,
                    &surface,
                    refusal.code,
                    &refusal.message,
                    refusal.details,
                );
                Self::warn_crash_flush(&mut reply, crash_warn);
                if let Some(spent) = &spent {
                    self.settle_approval(
                        &op_id,
                        &principal,
                        Method::ServiceRestart,
                        spent,
                        &mut reply,
                    );
                }
                DispatchOutcome::Reply(reply)
            }
        };
        if let DispatchOutcome::Reply(reply) = &mut outcome {
            let refused = reply.get("ok") != Some(&JsonValue::Bool(true));
            let has_open_intent = refused
                && self
                    .witness
                    .records()
                    .get(before as usize..)
                    .is_some_and(|new| {
                        let intent = new
                            .iter()
                            .any(|r| r.kind == WitnessKind::OpIntent && r.op_id == op_id);
                        let commit = new
                            .iter()
                            .any(|r| r.kind == WitnessKind::OpCommit && r.op_id == op_id);
                        intent && !commit
                    });
            if has_open_intent && reply::class_in(reply) != Some(reply::Class::UnknownOutcome) {
                reply::began(reply);
            }
            if phase1_lost > 0 || self.lost_refusals() > lost_before_phase2 {
                reply::unrecorded(
                    reply,
                    phase1_doubtful > 0 || self.doubtful_refusals() > doubtful_before_phase2,
                );
            }
            self.sign_off(reply, &principal, &op_id, Method::ServiceRestart);
        }
        outcome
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
        let crash_warn = self.reap_if_exited(name);
        let Some(svc) = self.services.get(name) else {
            let mut reply = Self::err_envelope(
                request_id,
                posture,
                surface,
                "SERVICE_NOT_FOUND",
                &format!("unknown supervised service `{name}`"),
                JsonValue::Null,
            );
            Self::warn_crash_flush(&mut reply, crash_warn);
            return DispatchOutcome::Reply(reply);
        };
        let (Some(pid), Some(sock)) = (svc.pid, svc.svc_sock.as_deref()) else {
            let mut reply = Self::err_envelope(
                request_id,
                posture,
                surface,
                "SERVICE_NOT_RUNNING",
                &format!("service `{name}` is not running (state={})", svc.state),
                JsonValue::Null,
            );
            Self::warn_crash_flush(&mut reply, crash_warn);
            return DispatchOutcome::Reply(reply);
        };
        let ready = self.ready.as_ref().and_then(|ready| ready.pong.as_ref());
        let said = match ready.filter(|pong| pong.region == svc.region_id) {
            Some(pong) => pong.said.clone(),
            // The owner of this process asks, and sets no deadline.
            None => {
                let until = Instant::now() + turn::USUAL_LIMIT;
                Self::ping_service_sock(sock, pid, &|| {
                    if Instant::now() < until {
                        Ok(())
                    } else {
                        Err(std::io::ErrorKind::TimedOut.into())
                    }
                })
            }
        };
        match said {
            Ok(token_digest) => {
                let mut reply = Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("name", JsonValue::str_val(&svc.name)),
                        ("pid", JsonValue::Int(i64::from(pid))),
                        ("region_id", JsonValue::from(svc.region_id)),
                        ("generation", JsonValue::Int(i64::from(svc.generation))),
                        ("token_digest", JsonValue::str_val(&token_digest)),
                        ("pong", JsonValue::Bool(true)),
                    ]),
                );
                Self::warn_crash_flush(&mut reply, crash_warn);
                DispatchOutcome::Reply(reply)
            }
            Err(msg) => {
                let crash_warn = self.reap_if_exited(name).or(crash_warn);
                let mut reply = Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "SERVICE_DEAD",
                    &msg,
                    JsonValue::Null,
                );
                Self::warn_crash_flush(&mut reply, crash_warn);
                DispatchOutcome::Reply(reply)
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
        let crash_warn = self.reap_if_exited(name);
        if self.revoked_service_tokens.contains(token) {
            let mut reply = Self::err_envelope(
                request_id,
                posture,
                surface,
                "REVOKED_AUTHORITY",
                &format!("authority token for `{name}` was revoked"),
                JsonValue::obj(vec![("name", JsonValue::str_val(name))]),
            );
            Self::warn_crash_flush(&mut reply, crash_warn);
            return DispatchOutcome::Reply(reply);
        }
        let mut reply = match self.services.get(name) {
            Some(svc)
                if svc.state == "ready"
                    && svc.pid.is_some()
                    && svc.active_token.as_deref() == Some(token) =>
            {
                Self::ok_envelope(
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
                        ("region_id", JsonValue::from(svc.region_id)),
                        ("generation", JsonValue::Int(i64::from(svc.generation))),
                    ]),
                )
            }
            _ => Self::err_envelope(
                request_id,
                posture,
                surface,
                "DENIED",
                &format!("token not authorized for live service `{name}`"),
                JsonValue::obj(vec![("name", JsonValue::str_val(name))]),
            ),
        };
        Self::warn_crash_flush(&mut reply, crash_warn);
        DispatchOutcome::Reply(reply)
    }

    /// What this request would do now, worked out without doing any of it. What
    /// would be refused now is refused here (`fos-9is0m.2`).
    fn effect_of(
        &self,
        method: Method,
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
        let contract = method.contract();
        if !contract.authority.asks() {
            let asking = CONTRACTS.iter().filter(|c| c.authority.asks());
            let asking: Vec<_> = asking.map(|c| c.name).collect();
            let why = format!(
                "`{}` takes no approval. These do: {}",
                contract.name,
                asking.join(", ")
            );
            return Err(refused("INVALID_ARGUMENT", why));
        }
        let (target, details) = match method {
            // Nobody is asked about a request that cannot work.
            Method::CrashUnlockVault
                if args.get("lock") != Some(&JsonValue::Bool(true))
                    && text("vault_key").is_none_or(str::is_empty) =>
            {
                return Err(invalid("missing `vault_key`"));
            }
            Method::WorkspacePromote => {
                let force = Self::parse_opt_bool(args, "force").map_err(|why| invalid(&why))?;
                let Some(root) = &self.workspace_root else {
                    let why = "hosted server has no bound workspace_root";
                    return Err(refused("WORKSPACE_NOT_BOUND", why.into()));
                };
                let profile = WorkspaceProfile {
                    vault: Some(&self.vault),
                    now_ms: self.faults.lease_clock_ms,
                    files: Some(turn::known_files(&self.touched, self.ready.as_ref())),
                    ..WorkspaceProfile::offline(self.jail.root())
                };
                let workspace = self.workspace_now()?;
                let branch = text("branch").unwrap_or("");
                let force = force.unwrap_or(false);
                return promotion_effect(
                    profile, &self.jail, &workspace, root, branch, principal, force,
                );
            }
            Method::WorkspaceDiscard => {
                let name = text("branch").unwrap_or("");
                let Some(branch) = self.branch(name) else {
                    let why = format!("fork branch `{name}` does not exist");
                    return Err(refused("BRANCH_NOT_FOUND", why));
                };
                let details = vec![
                    ("agent", JsonValue::str_val(&branch.agent)),
                    ("fork_seq", JsonValue::from(branch.fork_seq)),
                    ("edits", JsonValue::from(branch.edit_count)),
                    ("state", JsonValue::str_val(branch.status.as_str())),
                ];
                (name.to_string(), JsonValue::obj(details))
            }
            Method::WorkspaceUndo => {
                let to_seq = args.get("to_seq").and_then(JsonValue::as_u64);
                let force = args.get("force") == Some(&JsonValue::Bool(true));
                let workspace = self.workspace_now()?;
                return Ok(undo_effect(&workspace, text("agent"), to_seq, force));
            }
            Method::ServiceStop
            | Method::ServiceFault
            | Method::ServiceRestart
            | Method::ServiceToken => {
                let name = text("name").filter(|name| Self::validate_service_name(name));
                let name = name.ok_or_else(|| invalid("missing or invalid service `name`"))?;
                let Some(service) = self.services.get(name) else {
                    let why = format!("unknown supervised service `{name}`");
                    return Err(refused("SERVICE_NOT_FOUND", why));
                };
                // The process that runs now. A later one has another region.
                let region = JsonValue::from(service.region_id);
                let generation = JsonValue::Int(i64::from(service.generation));
                let instance = vec![("region_id", region), ("generation", generation)];
                (name.to_string(), JsonValue::obj(instance))
            }
            Method::ConfigCommit | Method::ConfigTrialStart => {
                let head = text("expected_head").filter(|head| !head.is_empty());
                let head = head.ok_or_else(|| invalid("missing non-empty `expected_head`"))?;
                let changes = self.parse_config_changes(args);
                let changes = changes.map_err(|(code, why)| refused(code, why))?;
                let allowed = self.config.check_commit(principal, head, &changes);
                allowed.map_err(config_refused)?;
                let mut details = vec![("changes", self.config_changes_json(&changes))];
                let mut target = head;
                if let Some(trial) = text("trial_id") {
                    for used in [trial_op_id(trial), trial_revert_op_id(trial)] {
                        if self.atlas.operations.contains_key(&used)
                            || self.witness.begun(&used).is_some()
                        {
                            return Err(refused(
                                "OP_ID_CONFLICT",
                                "trial_id already exists in Witness operation ledger".into(),
                            ));
                        }
                    }
                    let window_ms = Self::parse_opt_u64(args, "window_ms")
                        .map_err(|msg| invalid(&msg))?
                        .unwrap_or(crate::config::DEFAULT_TRIAL_WINDOW_MS);
                    crate::config::validate_trial_window_ms(window_ms).map_err(config_refused)?;
                    details.push(("window_ms", JsonValue::from(window_ms)));
                    details.push(("expected_head", JsonValue::str_val(head)));
                    target = trial;
                }
                (target.to_string(), JsonValue::obj(details))
            }
            Method::ConfigTrialEval => {
                let trial = self.config.pending_trial();
                let trial = trial.ok_or_else(|| config_refused(ConfigError::NoActiveTrial))?;
                let health_credited = args.get("health_credited") == Some(&JsonValue::Bool(true));
                if health_credited && trial.is_ended(self.clock_now_ms()) {
                    return Err(config_refused(ConfigError::NoActiveTrial));
                }
                let given = |key| args.get(key).cloned().unwrap_or(JsonValue::Null);
                let details = vec![
                    ("trial_head", JsonValue::str_val(&trial.trial_head)),
                    ("health_credited", given("health_credited")),
                ];
                (trial.trial_id.clone(), JsonValue::obj(details))
            }
            Method::ConfigRollback => {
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
            Method::ExposureGrant => {
                let amount = args
                    .get("amount")
                    .and_then(JsonValue::as_u64)
                    .ok_or_else(|| invalid("missing integer `amount`"))?;
                let mut after = self.recorded.budget.clone();
                after.add_grant(amount).map_err(|err| {
                    let (code, msg) = Self::map_budget_err(err);
                    refused(code, msg)
                })?;
                (
                    contract.subject(args),
                    contract.shown(args, ("by", principal)),
                )
            }
            Method::SecretIssueRef => {
                // The name of the client can be another agent's by the time of the call.
                let session = self.client_session(args)?;
                let mut details = contract.shown(args, ("by", principal));
                if let JsonValue::Object(fields) = &mut details {
                    fields.insert("session_id".into(), JsonValue::str_val(session));
                }
                (contract.subject(args), details)
            }
            // The arguments decide the outcome, together with who sends them.
            _ => (
                contract.subject(args),
                contract.shown(args, ("by", principal)),
            ),
        };
        Ok(Effect {
            method: contract.name.into(),
            target,
            details,
        })
    }

    /// The session that the client of a credential reference has now. Agents can read
    /// the reference in the log, so it works for this session and no other
    /// (`fos-zckc7.19`).
    fn client_session(&self, args: &JsonValue) -> Result<String, WorkflowError> {
        let client = args.get("client_id").and_then(JsonValue::as_str);
        let client = client.unwrap_or("");
        let held = self.sessions.held_by(client, false, now_ms());
        held.map(|(id, _)| id.to_owned()).ok_or_else(|| {
            let why = format!(
                "`{client}` has no session now, and a reference works for one session only. A client gets its session with its first request"
            );
            WorkflowError::new("SESSION_NOT_FOUND", why, JsonValue::Null)
        })
    }

    /// The workspace that the log gives now. The server keeps it, so usually no
    /// record is read again (`fos-zckc7.13`).
    fn workspace_now(&self) -> Result<Cow<'_, WorkspaceProjection>, WorkflowError> {
        let records = self.witness.records();
        match &self.workspace {
            Some(kept) if kept.is_of(records) => Ok(Cow::Borrowed(kept)),
            _ => WorkspaceProjection::replay(records).map(Cow::Owned),
        }
    }

    fn branch(&self, name: &str) -> Option<ForkBranchRecord> {
        let workspace = self.workspace_now().ok()?;
        workspace.branches.get(name).cloned()
    }

    /// Whether a person has to approve this call (plan §22.5). What an agent does
    /// with its own branch, service or trial needs nobody else.
    fn needs_approval(&self, method: Method, principal: &str, args: &JsonValue) -> bool {
        let text = |key| args.get(key).and_then(JsonValue::as_str);
        let set = |key| args.get(key) == Some(&JsonValue::Bool(true));
        match method.contract().authority {
            // The method itself answers a vote, or says why nobody may call it.
            Authority::Session | Authority::Vote | Authority::Never => return false,
            // To lock something only protects it.
            Authority::Always => return method != Method::CrashUnlockVault || !set("lock"),
            Authority::Others => {}
        }
        let by_caller = |who: Option<&str>| who == Some(principal) && !set("force");
        let own = match method {
            Method::WorkspacePromote | Method::WorkspaceDiscard => {
                let branch = text("branch").and_then(|name| self.branch(name));
                by_caller(branch.as_ref().map(|branch| branch.agent.as_str()))
            }
            Method::WorkspaceUndo => by_caller(text("agent")),
            Method::ServiceStop
            | Method::ServiceFault
            | Method::ServiceRestart
            | Method::ServiceToken => {
                let service = text("name").and_then(|name| self.services.get(name));
                by_caller(service.map(|service| service.started_by.as_str()))
            }
            Method::ConfigTrialEval => by_caller(self.config.trial_owner()),
            // A caller cannot give itself a clearance.
            Method::CapsuleAssemble | Method::CrashOpenHarvest | Method::CrashView => {
                text("clearance").is_none_or(|clearance| clearance == "public")
            }
            _ => false,
        };
        !own
    }

    /// Let this call through, and use up the approval that it names. Whoever owns
    /// this process needs none.
    fn authorize(
        &mut self,
        op_id: &str,
        caller: &Caller,
        method: Method,
        args: &JsonValue,
    ) -> Result<Option<SpentApproval>, WorkflowError> {
        let principal = caller.principal.as_str();
        let named = args.get("approval_op_id").and_then(JsonValue::as_str);
        if let Some(id) = named {
            return self
                .spend_approval(op_id, principal, args, method, id)
                .map(Some);
        }
        if caller.is_local() || !self.needs_approval(method, principal, args) {
            return Ok(None);
        }
        let effect = self.effect_of(method, principal, args)?;
        let name = &effect.method;
        let why = format!(
            "`{name}` needs the approval of a person here. Nothing was done. Ask with approval.challenge and these `effect_method` and `effect_args`. The person answers at a terminal with `fos approval vote OPERATION_ID`. Then send this again with that `operation_id` as `approval_op_id`"
        );
        let asked = JsonValue::Object(method.contract().to_ask(args));
        let asked = method.contract().as_sent(asked);
        let details = JsonValue::obj(vec![
            ("requested", effect.name()),
            ("effect_method", JsonValue::str_val(name)),
            (
                "effect_args",
                JsonValue::str_val(asked.to_canonical_string()),
            ),
        ]);
        Err(WorkflowError::new("APPROVAL_REQUIRED", why, details))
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

    /// Use up this approval. It has to be one of what the request would do now. The
    /// log says so before the effect begins, so no cut can lead to a second effect.
    fn spend_approval(
        &mut self,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
        method: Method,
        aid: &str,
    ) -> Result<SpentApproval, WorkflowError> {
        let approved = self.check_approval_ready(aid).map_err(|(code, why)| {
            let details = JsonValue::obj(vec![
                ("approval_op_id", JsonValue::str_val(aid)),
                ("spent", self.spend_json(aid)),
            ]);
            WorkflowError::new(code, why, details)
        })?;
        let effect = self.effect_of(method, principal, args)?;
        if effect != *approved {
            let details = JsonValue::obj(vec![
                ("approval_op_id", JsonValue::str_val(aid)),
                ("approved", approved.name()),
                ("requested", effect.name()),
            ]);
            let why = format!(
                "approval `{aid}` is for another effect, or for another state of its target. It was not used. Ask for an approval of this request with approval.challenge"
            );
            return Err(WorkflowError::new("APPROVAL_EFFECT_MISMATCH", why, details));
        }
        // Whoever approved it was told who asked for it (plan §22.5).
        let asked_by = self.approvals.challenge(aid);
        let asked_by = asked_by.map_or("", |ch| ch.proposer_id.as_str());
        if asked_by != principal {
            let details = JsonValue::obj(vec![
                ("approval_op_id", JsonValue::str_val(aid)),
                ("asked_by", JsonValue::str_val(asked_by)),
            ]);
            let why = format!(
                "`{asked_by}` asked for approval `{aid}`, and nobody else can use it. It was not used. Ask for one of your own with approval.challenge"
            );
            return Err(WorkflowError::new("APPROVAL_EFFECT_MISMATCH", why, details));
        }
        let record = Spend::to_record(aid, &effect.method, &effect.target);
        match self.record_and_apply(op_id, principal, WitnessKind::SessionEvent, record) {
            // The log has the record. Only the view of it is behind.
            Ok(_) | Err(PlaneError::RecordedOnly { .. }) => Ok(SpentApproval {
                id: aid.to_string(),
                ends: self.log_ends(),
                effect,
            }),
            Err(e) => {
                let (code, why, details) = Self::map_record_err(&e);
                Err(WorkflowError::new(code, why, details))
            }
        }
    }

    fn logs(&self) -> [&HostedWitness; 3] {
        [&self.witness, self.vault.witness(), self.identity.witness()]
    }

    fn log_ends(&self) -> [u64; 3] {
        self.logs().map(HostedWitness::head_seq)
    }

    /// If the call was refused and the logs show that it did nothing, its approval
    /// can be used again. Otherwise a refusal says that it stays used up.
    fn settle_approval(
        &mut self,
        op_id: &str,
        principal: &str,
        method: Method,
        spent: &SpentApproval,
        reply: &mut JsonValue,
    ) {
        let Some(class) = reply::class_in(reply) else {
            return;
        };
        // No log shows these: a process that was stopped halfway, or a guess at a key.
        let unseen = matches!(
            method,
            Method::ServiceStop
                | Method::ServiceFault
                | Method::ServiceRestart
                | Method::SecretUnlock
                | Method::CrashUnlockVault
                | Method::CrashOpenHarvest
        );
        let nothing_done = !unseen && class != reply::Class::UnknownOutcome;
        if nothing_done && self.refresh().is_ok() && self.log_ends() == spent.ends {
            let record = Spend::return_record(&spent.id);
            let kind = WitnessKind::SessionEvent;
            if let Ok(_) | Err(PlaneError::RecordedOnly { .. }) =
                self.record_and_apply(op_id, principal, kind, record)
            {
                return;
            }
        }
        let id = &spent.id;
        let more = format!(". Approval `{id}` stays used up. Look at it with approval.status");
        reply::add_to_message(reply, &more);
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
            ("witness_seq", JsonValue::from(spend.seq)),
            ("outcome", JsonValue::str_val(outcome)),
        ])
    }

    /// What this approval is for, if it can be used now.
    fn check_approval_ready(
        &self,
        approval_op_id: &str,
    ) -> Result<&Effect, (&'static str, String)> {
        self.check_approval_ready_at(approval_op_id, now_ms())
    }

    fn check_approval_ready_at(
        &self,
        approval_op_id: &str,
        now: u64,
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
        if self.approvals.admitted_count_at(approval_op_id, now) == 0 {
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

    /// Single source for all approval summary fields shared by `approval.status` and `approval.list`.
    fn approval_summary(&self, operation_id: &str, now: u64) -> Option<ApprovalSummary<'_>> {
        let ch = self.approvals.challenge(operation_id)?;
        let admitted_count = self.approvals.admitted_count_at(operation_id, now);
        let consumed = self.approvals.spend(operation_id).is_some();
        let ready_for_execution = self.check_approval_ready_at(operation_id, now).is_ok();
        Some(ApprovalSummary {
            operation_id: &ch.operation_id,
            proposer_id: &ch.proposer_id,
            effect_method: ch.effect.as_ref().map(|e| e.method.as_str()),
            effect_identity: &ch.effect_identity,
            expires_at_ms: ch.expires_at_ms,
            admitted_count,
            ready_for_execution,
            consumed,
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
            SecretError::PassphraseNotSet => "PASSPHRASE_NOT_SET",
            SecretError::PassphraseIsPublic => "PASSPHRASE_IS_PUBLIC",
            SecretError::PassphraseNotNew => "PASSPHRASE_NOT_NEW",
            SecretError::NothingSealed => "NOTHING_SEALED",
            SecretError::ReleaseProfileMismatch { .. } => "RELEASE_PROFILE_MISMATCH",
            SecretError::HostConfigDigestMismatch { .. } => "HOST_CONFIG_DIGEST_MISMATCH",
            SecretError::UnsignedReleaseRefused => "UNSIGNED_RELEASE_REFUSED",
            SecretError::RollbackBelowFloor { .. } => "ROLLBACK_BELOW_FLOOR",
            SecretError::RawBytesForbiddenOutsideCustody => "RAW_BYTES_FORBIDDEN_OUTSIDE_CUSTODY",
            SecretError::UnknownSecret(_) => "UNKNOWN_SECRET",
            SecretError::SecretRevoked(_) => "SECRET_REVOKED",
            SecretError::VersionConflict { .. } => "SECRET_VERSION_CONFLICT",
            SecretError::UnknownCredentialRef(_) => "UNKNOWN_CREDENTIAL_REF",
            SecretError::ClientIdentityMismatch => "CLIENT_IDENTITY_MISMATCH",
            SecretError::OperationNotAuthorized(_) => "OPERATION_NOT_AUTHORIZED",
            SecretError::DestinationNotAuthorized { .. } => "DESTINATION_NOT_AUTHORIZED",
            SecretError::SessionBindingMismatch { .. } => "SESSION_BINDING_MISMATCH",
            SecretError::CredentialRefExhausted(_) => "CREDENTIAL_REF_EXHAUSTED",
            SecretError::UpstreamRedirectOrEchoForbidden => "UPSTREAM_REDIRECT_OR_ECHO_FORBIDDEN",
            SecretError::Witness(_) => "WITNESS_ERROR",
            SecretError::OutcomeUnknown(_) => "OUTCOME_UNKNOWN",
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

    fn vault_role(principal: &str, operator: bool) -> VaultRole {
        if operator {
            let operator_id = principal.to_string();
            VaultRole::OperatorUnlock { operator_id }
        } else {
            let client_id = principal.to_string();
            VaultRole::BrokerClient { client_id }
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
        let Some(method) = Method::named(effect_method) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "`effect_method` is not the name of a method",
                JsonValue::Null,
            ));
        };
        let effect_args = method.contract().without_secrets(effect_args);
        let effect = self.arguments(method, &effect_args);
        let effect = effect.and_then(|args| self.effect_of(method, proposer_id, &args));
        let effect = match effect {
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
            Ok(_) => {
                let asked = self.atlas.operations.get(op_id);
                let receipt = asked.and_then(|op| op.receipt.clone());
                let receipt = receipt.unwrap_or(JsonValue::Null);
                DispatchOutcome::Reply(Self::ok_envelope(request_id, posture, surface, receipt))
            }
            Err(e) => DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e)),
        }
    }

    /// Take a new session into the log. The secret is not in it, and no reply
    /// repeats the secret.
    fn handle_session_register(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        caller: &Caller,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let alias = args.get("alias").and_then(JsonValue::as_str);
        let alias = alias.unwrap_or(&caller.principal);
        let new = self
            .refuse_protected([alias])
            .and_then(|()| self.sessions.introduced(caller, now_ms()));
        let new = match new {
            Ok(new) => new,
            Err(e) => return Self::refusal(request_id, posture, surface, &e),
        };
        let known = match new {
            Introduced::Known(id) => Some(id.to_owned()),
            _ => None,
        };
        let replayed = known.is_some();
        let session_id = known.unwrap_or_else(|| format!("sess_{}", self.next_session_seq));
        if !replayed {
            let zone_id = format!("hosted_zone_{}", self.next_session_seq);
            let mut fields = session::record_of(&new, caller, &self.look());
            fields.extend([
                ("session_id", JsonValue::str_val(&session_id)),
                ("alias", JsonValue::str_val(alias)),
                ("zone_id", JsonValue::str_val(zone_id)),
                ("posture", JsonValue::str_val(posture.as_str())),
            ]);
            self.next_session_seq = self.next_session_seq.saturating_add(1);
            let (kind, payload) = (WitnessKind::SessionRegister, JsonValue::obj(fields));
            if let Err(e) = self.record_and_apply(op_id, &caller.principal, kind, payload) {
                return DispatchOutcome::Reply(Self::record_error(
                    request_id, posture, surface, &e,
                ));
            }
        }
        let shown = self.atlas.sessions.get(&session_id);
        let text = |of: fn(&SessionProjection) -> &String| {
            shown.map_or(JsonValue::Null, |s| JsonValue::str_val(of(s)))
        };
        let recorded = shown.and_then(|s| s.event_seqs.first());
        let session = self.sessions.get(&session_id);
        let expires = session.map_or(JsonValue::Null, |s| JsonValue::from(s.expires_ms));
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val(&session_id)),
                ("principal", JsonValue::str_val(&caller.principal)),
                ("alias", text(|s| &s.alias)),
                ("zone_id", text(|s| &s.zone_id)),
                (
                    "witness_seq",
                    recorded.map_or(JsonValue::Null, |seq| JsonValue::from(*seq)),
                ),
                // Null for a name without a secret, which is no session.
                ("expires_ms", expires),
                ("replayed", JsonValue::Bool(replayed)),
            ]),
        ))
    }

    /// A caller ends its own session or one that it started. A person ends any,
    /// because a client can lose its secret, and its name with it.
    fn handle_session_end(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        caller: &Caller,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let refusal = |code: &'static str, why: &str| {
            let refusal = WorkflowError::new(code, why, JsonValue::Null);
            Self::refusal(request_id, posture, surface, &refusal)
        };
        let named = args.get("name").and_then(JsonValue::as_str);
        let ended = match named {
            None => caller.session.clone(),
            Some(name) => {
                let now = now_ms();
                let agent = self.sessions.held_by(name, false, now);
                let held = agent.or_else(|| self.sessions.held_by(name, true, now));
                held.map(|(id, _)| id.to_owned())
            }
        };
        let Some(ended) = ended else {
            return refusal("SESSION_NOT_FOUND", "nobody of this name has a session");
        };
        let own = caller.session.as_deref();
        if !own.is_some_and(|own| self.sessions.started(own, &ended)) {
            if !caller.operator {
                return refusal("PERMISSION_DENIED", "this session did not start that one");
            }
            // The name is free afterwards, so one agent could take the place of another.
            if let Some(why) = self.sessions.nobody_asked(caller, now_ms(), &self.look()) {
                return refusal("PERMISSION_DENIED", &why);
            }
        }
        let payload = JsonValue::obj(vec![
            ("event", JsonValue::str_val("session.end")),
            ("session_id", JsonValue::str_val(&ended)),
        ]);
        let kind = WitnessKind::SessionEvent;
        match self.record_and_apply(op_id, &caller.principal, kind, payload) {
            Ok(seq) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(&ended)),
                    ("witness_seq", JsonValue::from(seq)),
                ]),
            )),
            Err(e) => DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e)),
        }
    }

    fn handle_approval_vote(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        caller: &Caller,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let principal = caller.principal.as_str();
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
        let reviewer_id = principal;
        // Who started the reviewer is what the session says, not what a request says.
        let spawner_id = caller.spawners.first();
        let spawner_id = spawner_id.map_or("init.supervisor", String::as_str);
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
        let cast_at_ms = now_ms();
        let vote = ApprovalVote {
            operation_id: operation_id.to_string(),
            presented_compensation_summary: presented_compensation_summary.to_string(),
            signed_challenge_digest: signed_challenge_digest.to_string(),
            presence_nonce: presence_nonce.to_string(),
            reviewer: ReviewerIdentity {
                principal_id: reviewer_id.to_string(),
                controller_chain: caller.spawners.clone(),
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
        let proposer = self.approvals.challenge(operation_id);
        let proposer = proposer.map_or("", |ch| ch.proposer_id.as_str());
        let sessions = &self.sessions;
        let dependence = sessions.dependence(proposer, caller, now_ms(), &self.look());
        if let Some(why) = dependence {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "DEPENDENT_REVIEWER_REFUSED",
                &why,
                JsonValue::obj(vec![
                    ("operation_id", JsonValue::str_val(operation_id)),
                    ("reviewer_id", JsonValue::str_val(reviewer_id)),
                ]),
            ));
        }
        let consumed = self.approvals.spend(operation_id).is_some();
        let record = vote.to_record(proposer, admitted_count);
        match self.record_and_apply(op_id, reviewer_id, WitnessKind::OpCommit, record) {
            Ok(seq) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("operation_id", JsonValue::str_val(operation_id)),
                    ("reviewer_id", JsonValue::str_val(reviewer_id)),
                    ("approved", JsonValue::Bool(approved)),
                    ("admitted_count", JsonValue::from(admitted_count as u64)),
                    ("consumed", JsonValue::Bool(consumed)),
                    (
                        "ready_for_execution",
                        JsonValue::Bool(self.check_approval_ready(operation_id).is_ok()),
                    ),
                    ("witness_seq", JsonValue::from(seq)),
                ]),
            )),
            Err(e) => DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e)),
        }
    }

    fn mark_approval_entry(entry: JsonValue, proposer_id: &str) -> JsonValue {
        reply::mark_texts(entry, proposer_id)
    }

    fn approval_list_entry_json(summary: &ApprovalSummary<'_>) -> JsonValue {
        let entry = JsonValue::obj(vec![
            ("operation_id", JsonValue::str_val(summary.operation_id)),
            ("proposer_id", JsonValue::str_val(summary.proposer_id)),
            (
                "effect_method",
                summary
                    .effect_method
                    .map_or(JsonValue::Null, JsonValue::str_val),
            ),
            (
                "effect_identity",
                JsonValue::str_val(summary.effect_identity),
            ),
            ("expires_at_ms", JsonValue::from(summary.expires_at_ms)),
            (
                "admitted_count",
                JsonValue::from(summary.admitted_count as u64),
            ),
            (
                "ready_for_execution",
                JsonValue::Bool(summary.ready_for_execution),
            ),
        ]);
        Self::mark_approval_entry(entry, summary.proposer_id)
    }

    fn approval_list_data(&self, caller: &Caller, now: u64) -> JsonValue {
        let mut visible = Vec::new();
        let mut others_count = 0u64;
        for ch in self.approvals.challenges() {
            // A request counts for nothing before `issued_at_ms` (`approvals.md:64`),
            // after expiry, or once a later log record proved expiry; used approvals are excluded.
            if self.approvals.is_expired(&ch.operation_id, now) {
                continue;
            }
            let Some(summary) = self.approval_summary(&ch.operation_id, now) else {
                continue;
            };
            if summary.consumed {
                continue;
            }
            if caller.operator || summary.proposer_id == caller.principal {
                visible.push(summary);
            } else {
                others_count = others_count.saturating_add(1);
            }
        }
        visible.sort_by(|a, b| {
            a.expires_at_ms
                .cmp(&b.expires_at_ms)
                .then_with(|| a.operation_id.cmp(b.operation_id))
        });
        let total = visible.len() as u64;
        let ready_to_use = visible.iter().filter(|s| s.ready_for_execution).count() as u64;
        let waiting_for_decision = total.saturating_sub(ready_to_use);
        let truncated = visible.len() > MAX_APPROVAL_LIST_ENTRIES;
        let entries: Vec<JsonValue> = visible
            .iter()
            .take(MAX_APPROVAL_LIST_ENTRIES)
            .map(Self::approval_list_entry_json)
            .collect();
        JsonValue::obj(vec![
            (
                "waiting_for_decision",
                JsonValue::from(waiting_for_decision),
            ),
            ("ready_to_use", JsonValue::from(ready_to_use)),
            ("total", JsonValue::from(total)),
            ("truncated", JsonValue::Bool(truncated)),
            ("others_count", JsonValue::from(others_count)),
            ("entries", JsonValue::Array(entries)),
        ])
    }

    fn handle_approval_list(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        caller: &Caller,
    ) -> DispatchOutcome {
        let data = self.approval_list_data(caller, now_ms());
        DispatchOutcome::Reply(Self::ok_envelope(request_id, posture, surface, data))
    }

    fn handle_approval_status(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        caller: &Caller,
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
        let now = now_ms();
        let summary = self.approval_summary(operation_id, now);
        // Null means that the log holds no such request. Only who can vote is told
        // the nonce.
        let challenge = self.approvals.challenge(operation_id);
        let term = |of: fn(&ApprovalChallenge) -> &String| {
            challenge.map_or(JsonValue::Null, |ch| JsonValue::str_val(of(ch)))
        };
        let effect = challenge.and_then(|ch| ch.effect.as_ref());
        let proposer = summary.as_ref().map_or("hosted-plane", |s| s.proposer_id);
        let consumed = summary.as_ref().map_or_else(
            || self.approvals.spend(operation_id).is_some(),
            |s| s.consumed,
        );
        let mut status = vec![
            (
                "operation_id",
                JsonValue::str_val(summary.as_ref().map_or(operation_id, |s| s.operation_id)),
            ),
            (
                "expires_at_ms",
                summary
                    .as_ref()
                    .map_or(JsonValue::Null, |s| JsonValue::from(s.expires_at_ms)),
            ),
            (
                "admitted_count",
                JsonValue::from(summary.as_ref().map_or(0, |s| s.admitted_count) as u64),
            ),
            ("consumed", JsonValue::Bool(consumed)),
            ("spent", self.spend_json(operation_id)),
            (
                "ready_for_execution",
                JsonValue::Bool(summary.as_ref().is_some_and(|s| s.ready_for_execution)),
            ),
            (
                "proposer_id",
                summary
                    .as_ref()
                    .map_or(JsonValue::Null, |s| JsonValue::str_val(s.proposer_id)),
            ),
            ("effect", effect.map_or(JsonValue::Null, Effect::to_json)),
            (
                "effect_identity",
                summary
                    .as_ref()
                    .map_or(JsonValue::Null, |s| JsonValue::str_val(s.effect_identity)),
            ),
            ("compensation_summary", term(|ch| &ch.compensation_summary)),
            ("canonical_digest", term(|ch| &ch.canonical_digest)),
        ];
        if caller.operator {
            status.push(("presence_nonce", term(|ch| &ch.presence_nonce)));
        }
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            reply::mark_texts(JsonValue::obj(status), proposer),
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
        let role = Self::vault_role(principal, true);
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
        let role = Self::vault_role(principal, true);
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
                    ("version", JsonValue::from(version)),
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
    ) -> DispatchOutcome {
        let role = Self::vault_role(principal, true);
        match self.vault.list_metadata(&role) {
            Ok(items) => {
                let rows: Vec<JsonValue> = items
                    .into_iter()
                    .map(|m| {
                        JsonValue::obj(vec![
                            ("secret_id", JsonValue::str_val(&m.secret_id)),
                            ("version", JsonValue::from(m.version)),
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
                        ("count", JsonValue::from(rows.len() as u64)),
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
        let session_id = match self.client_session(args) {
            Ok(session_id) => session_id,
            Err(e) => return Self::refusal(request_id, posture, surface, &e),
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
        let role = Self::vault_role(principal, true);
        let cred = CredentialRef {
            ref_id: ref_id.to_string(),
            client_id: client_id.to_string(),
            secret_id: secret_id.to_string(),
            adapter: adapter.to_string(),
            allowed_destination: allowed_destination.to_string(),
            allowed_ops,
            bound_session_id: session_id.clone(),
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
                    ("session_id", JsonValue::str_val(session_id)),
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
        caller: &Caller,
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
        let role = Self::vault_role(&caller.principal, false);
        let req = BrokerSignRequest {
            ref_id: ref_id.to_string(),
            client_id: caller.principal.clone(),
            // A session has no empty number, so whoever has none signs nothing.
            session_binding: caller.session.clone().unwrap_or_default(),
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
                    ("secret_version", JsonValue::from(rcpt.secret_version)),
                    ("destination", JsonValue::str_val(&rcpt.destination)),
                    ("session_id", JsonValue::str_val(&rcpt.session_binding)),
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
        let Some(expected) = args.get("expected_version").and_then(JsonValue::as_u64) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `expected_version`",
                JsonValue::Null,
            ));
        };
        let role = Self::vault_role(principal, true);
        match self
            .vault
            .rotate_secret(&role, secret_id, value.as_bytes().to_vec(), expected)
        {
            Ok(version) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("secret_id", JsonValue::str_val(secret_id)),
                    ("version", JsonValue::from(version)),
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
        let role = Self::vault_role(principal, true);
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
        let role = Self::vault_role(principal, false);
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
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
    ) -> DispatchOutcome {
        let mut report = match diagnose_profile_readonly(self.jail.root(), false) {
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
        let mut services_ready = 0usize;
        let mut dead_services: Vec<String> = Vec::new();
        let mut unverified_services: Vec<String> = Vec::new();
        let crash_records = self.crashes.local_records();
        let crash_id_for = |name: &str, region_id: u64| -> Option<&str> {
            let component = format!("service.{name}");
            crash_records
                .values()
                .filter(|rec| rec.component == component && rec.region_id == region_id)
                .map(|rec| rec.crash_id.as_str())
                .max()
        };
        for svc in self.services.values_mut() {
            match svc.state.as_str() {
                "ready" => {
                    // Non-blocking `try_wait()` checks OS process liveness without mutating
                    // any file on disk (unlike `reap_if_exited`, which unlinks sockets).
                    match (svc.pid, svc.child.as_mut()) {
                        (Some(pid), Some(child)) => match child.try_wait() {
                            Ok(None) => services_ready += 1,
                            Ok(Some(status)) => {
                                dead_services
                                    .push(format!("{}(pid={pid},status={status})", svc.name));
                            }
                            Err(err) => {
                                unverified_services
                                    .push(format!("{}(pid={pid},err={err})", svc.name));
                            }
                        },
                        _ => {
                            unverified_services.push(format!("{}(no child handle)", svc.name));
                        }
                    }
                }
                "crashed" => match crash_id_for(&svc.name, svc.region_id) {
                    Some(id) => {
                        dead_services.push(format!("{}(crashed,crash_id={id})", svc.name));
                    }
                    None => {
                        dead_services.push(format!("{}(crashed)", svc.name));
                    }
                },
                "closed" => {
                    if let Some(id) = crash_id_for(&svc.name, svc.region_id) {
                        dead_services.push(format!("{}(closed,crash_id={id})", svc.name));
                    }
                }
                "stopped" => {}
                "restarting" => {
                    unverified_services.push(format!("{}(restarting)", svc.name));
                }
                "wait_unconfirmed" => {
                    unverified_services.push(format!("{}(wait_unconfirmed)", svc.name));
                }
                other => {
                    unverified_services.push(format!("{}({other})", svc.name));
                }
            }
        }
        let liveness_finding = if !dead_services.is_empty() {
            let mut detail = format!(
                "service process(es) crashed or exited: {}",
                dead_services.join(", ")
            );
            if !unverified_services.is_empty() {
                detail.push_str(&format!("; unverified: {}", unverified_services.join(", ")));
            }
            detail.push_str(
                "; checked via supervision state and child try_wait (service socket ping not run)",
            );
            CheckFinding {
                check_id: "service_process_liveness".into(),
                invariant: "REL.05".into(),
                status: CheckStatus::Failed,
                severity: "critical".into(),
                detail,
                repair_action: Some("reconcile_or_restart_exited_services".into()),
                missing_prerequisites: Vec::new(),
            }
        } else if !unverified_services.is_empty() {
            CheckFinding {
                check_id: "service_process_liveness".into(),
                invariant: "REL.05".into(),
                status: CheckStatus::DidNotRun,
                severity: "warning".into(),
                detail: format!(
                    "could not verify process liveness for service(s): {}; checked via child try_wait (service socket ping not run)",
                    unverified_services.join(", ")
                ),
                repair_action: None,
                missing_prerequisites: vec!["service_child_handle".into()],
            }
        } else {
            CheckFinding {
                check_id: "service_process_liveness".into(),
                invariant: "REL.05".into(),
                status: CheckStatus::Passed,
                severity: "info".into(),
                detail: format!(
                    "verified {services_ready}/{services_total} service process(es) alive via child try_wait (service socket ping not run)"
                ),
                repair_action: None,
                missing_prerequisites: Vec::new(),
            }
        };
        report.findings.push(liveness_finding);
        report.overall_status = compute_overall_status(&report.findings);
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
                ("observed_reads", JsonValue::from(report.observed_reads)),
                ("observed_writes", JsonValue::from(report.observed_writes)),
                (
                    "pre_tree_digest",
                    JsonValue::str_val(&report.pre_tree_digest),
                ),
                (
                    "post_tree_digest",
                    JsonValue::str_val(&report.post_tree_digest),
                ),
                ("tree_unchanged", JsonValue::Bool(report.tree_unchanged)),
                ("services_total", JsonValue::from(services_total as u64)),
                ("services_ready", JsonValue::from(services_ready as u64)),
                (
                    "revoked_service_tokens",
                    JsonValue::from(self.revoked_service_tokens.len() as u64),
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
                        JsonValue::from(intervening.len() as u64),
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
                JsonValue::obj(vec![("revision", JsonValue::from(r))]),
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
                ("trial_revision", JsonValue::from(t.trial_revision)),
                ("lkg_revision", JsonValue::from(t.lkg_revision)),
                (
                    "started_ms",
                    t.started_ms().map_or(JsonValue::Null, JsonValue::from),
                ),
                (
                    "deadline_ms",
                    t.deadline_ms().map_or(JsonValue::Null, JsonValue::from),
                ),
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
                ("revision", JsonValue::from(self.config.revision())),
                (
                    "authority_head",
                    JsonValue::str_val(self.config.authority_head()),
                ),
                (
                    "history_len",
                    JsonValue::from(self.config.history().len() as u64),
                ),
                (
                    "spent_authority_units",
                    JsonValue::from(self.config.spent_authority_units()),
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
        let rev = match self.config.commit_batch(
            &mut self.witness,
            op_id,
            principal,
            expected_head,
            changes,
        ) {
            Ok(r) => r,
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
                ("revision", JsonValue::from(rev.revision)),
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
        let rev =
            match self
                .config
                .rollback_to_revision(&mut self.witness, op_id, principal, target_rev)
            {
                Ok(r) => r,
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
                ("revision", JsonValue::from(rev.revision)),
                ("restored_from", JsonValue::from(target_rev)),
                ("prev_head", JsonValue::str_val(&rev.prev_head)),
                ("new_head", JsonValue::str_val(&rev.new_head)),
                (
                    "history_len",
                    JsonValue::from(self.config.history().len() as u64),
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
        let window_ms = match Self::parse_opt_u64(args, "window_ms") {
            Ok(opt) => opt.unwrap_or(crate::config::DEFAULT_TRIAL_WINDOW_MS),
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
        for used in [trial_op_id(trial_id), trial_revert_op_id(trial_id)] {
            if self.atlas.operations.contains_key(&used) || self.witness.begun(&used).is_some() {
                return DispatchOutcome::Reply(Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "OP_ID_CONFLICT",
                    "trial_id already exists in Witness operation ledger",
                    JsonValue::obj(vec![("op_id", JsonValue::str_val(&used))]),
                ));
            }
        }
        let started_ms = self.clock_now_ms();
        let trial = match self.config.start_config_trial(
            &mut self.witness,
            trial_id,
            principal,
            expected_head,
            changes,
            started_ms,
            window_ms,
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
                ("trial_revision", JsonValue::from(trial.trial_revision)),
                ("trial_head", JsonValue::str_val(&trial.trial_head)),
                ("lkg_revision", JsonValue::from(trial.lkg_revision)),
                ("lkg_head", JsonValue::str_val(&trial.lkg_head)),
                (
                    "started_ms",
                    trial.started_ms().map_or(JsonValue::Null, JsonValue::from),
                ),
                (
                    "deadline_ms",
                    trial.deadline_ms().map_or(JsonValue::Null, JsonValue::from),
                ),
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
        let now = self.clock_now_ms();
        let outcome = match self.config.evaluate_trial_cut(
            &mut self.witness,
            op_id,
            principal,
            now,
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
                ("revision", JsonValue::from(self.config.revision())),
                (
                    "authority_head",
                    JsonValue::str_val(self.config.authority_head()),
                ),
                (
                    "history_len",
                    JsonValue::from(self.config.history().len() as u64),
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
            self.touched.borrow_mut().note(&etc_dir);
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
                ("revision", JsonValue::from(self.config.revision())),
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

    /// Probe host confinement over the live supervised workers currently owned by this
    /// `HostedState`, without spawning processes or trusting unowned `broker.sock` files.
    fn live_confinement_report(&mut self, participating: bool) -> ConfinementReport {
        let mut worker_pids = Vec::new();
        let mut unverified = None;
        for svc in self.services.values_mut() {
            if let Some(child) = svc.child.as_mut() {
                match child.try_wait() {
                    Ok(None) => worker_pids.push(child.id()),
                    Ok(Some(_)) => {}
                    Err(e) => {
                        unverified = Some(format!("worker `{}` try_wait failed: {e}", svc.name));
                        break;
                    }
                }
            } else if svc.state == "ready" {
                unverified = Some(format!("worker `{}` has no child handle", svc.name));
                break;
            }
        }
        let targets = match unverified {
            Some(reason) => WorkerTargets::Unverified(reason),
            None => WorkerTargets::Running(&worker_pids),
        };
        // The hosted plane starts no egress broker; never probe an untrusted socket path.
        probe_live_host_confinement(participating, targets, None)
    }

    /// Pure-R0 truthful host confinement probe (`HST.03` / `fos-9is0m`).
    fn handle_plane_confinement(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
    ) -> DispatchOutcome {
        let participating = posture == MediationPosture::CooperativeGate;
        let report = self.live_confinement_report(participating);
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

    /// Audit view scoped to what `caller` may observe (`fos-3a9uy`, mail 59004).
    /// The local profile owner keeps the full log. Socket callers see only mail admitted
    /// under their own session and carry an unconditional `/mail` scope gap so non-use
    /// under `/mail` is withheld rather than inferred from redaction (plan §22.12).
    fn audit_for(&self, caller: &Caller) -> Cow<'_, AuditWitness> {
        if caller.is_local() {
            return Cow::Borrowed(&self.audit);
        }
        let scope_gaps = vec![AuditGap {
            principal: None,
            subtree: "/mail".into(),
            why: "mail_not_visible_across_sessions".into(),
        }];
        Cow::Owned(AuditWitness::from_records_for(
            self.witness.records(),
            |rec| self.atlas.can_read_record(caller, rec),
            scope_gaps,
        ))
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
        caller: &Caller,
        args: &JsonValue,
    ) -> DispatchOutcome {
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
        let principal = caller.principal.as_str();
        if let Err(e) = self.record_change(op_id, principal, "audit.record", fields) {
            return Self::refusal(request_id, posture, surface, &e);
        }
        let audit = self.audit_for(caller);
        let Some(rec) = audit.last() else {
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
        let merkle_root = audit.merkle_root();
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("seq", JsonValue::from(rec.seq)),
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
        caller: &Caller,
    ) -> DispatchOutcome {
        let audit = self.audit_for(caller);
        let ckpt = audit.create_checkpoint();
        let scope_counts: BTreeMap<String, JsonValue> = ckpt
            .scope_counts
            .iter()
            .map(|(k, &v)| (k.clone(), JsonValue::from(v as u64)))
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
                ("start_seq", JsonValue::from(ckpt.start_seq)),
                ("end_seq", JsonValue::from(ckpt.end_seq)),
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
        caller: &Caller,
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
        let audit = self.audit_for(caller);
        let ckpt = audit.create_checkpoint();
        let cert = audit.build_use_certificate(root_principal, allowed_sinks);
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
                ("start_seq", JsonValue::from(cert.start_seq)),
                ("end_seq", JsonValue::from(cert.end_seq)),
                ("merkle_root", JsonValue::str_val(&cert.merkle_root)),
                ("receipt_count", JsonValue::from(cert.receipts.len() as u64)),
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
        caller: &Caller,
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
        let audit = self.audit_for(caller);
        let ckpt = audit.create_checkpoint();
        let place = self.audited_place(protected_subtree);
        let cert = audit.build_non_use_certificate(root_principal, &place);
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
                ("start_seq", JsonValue::from(cert.start_seq)),
                ("end_seq", JsonValue::from(cert.end_seq)),
                ("merkle_root", JsonValue::str_val(&cert.merkle_root)),
                (
                    "receipt_count",
                    JsonValue::from(cert.receipts_in_scope.len() as u64),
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
            CrashError::PrivatePayloadNotKept(_) | CrashError::LegacyPartitionUnopenable => {
                "REPORT_UNAVAILABLE"
            }
            CrashError::HarvestHistoryFull(_) => "HARVEST_HISTORY_FULL",
            CrashError::OutcomeUnknown(_) => "OUTCOME_UNKNOWN",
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
        let crash_warn = self.reap_all_exited();
        if let Err(err) = self.crashes.check_healthy() {
            let (code, msg) = Self::map_crash_err(err);
            let mut reply =
                Self::err_envelope(request_id, posture, surface, code, &msg, JsonValue::Null);
            Self::warn_crash_flush(&mut reply, crash_warn);
            return DispatchOutcome::Reply(reply);
        }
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
        let mut reply = Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("count", JsonValue::from(items.len() as u64)),
                (
                    "harvested_count",
                    JsonValue::from(self.crashes.harvested_count() as u64),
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
                    JsonValue::from(self.crashes.external_egress_bytes),
                ),
                ("crashes", JsonValue::Array(items)),
                ("harvested_ids", JsonValue::Array(harvested)),
            ]),
        );
        Self::warn_crash_flush(&mut reply, crash_warn);
        let evicted_local = self.crashes.evicted_record_count();
        let evicted_harvested = self.crashes.evicted_harvested_count();
        if evicted_local > 0 || evicted_harvested > 0 {
            let msg = format!(
                "older crash records were removed to retain the newest {}: evicted_records={evicted_local}, evicted_harvested={evicted_harvested}",
                crate::crash::MAX_RETAINED_CRASH_RECORDS
            );
            reply::warn(&mut reply, "REPORT_UNAVAILABLE", &msg);
        }
        if self.crashes.has_legacy_unopenable_partition() {
            reply::warn(
                &mut reply,
                "REPORT_UNAVAILABLE",
                "crash_partition.sealed holds a core from an earlier version that can no longer be opened",
            );
        }
        DispatchOutcome::Reply(reply)
    }

    fn handle_crash_view(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let crash_warn = self.reap_all_exited();
        let Some(crash_id) = args
            .get("crash_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        else {
            let mut reply = Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing `crash_id`",
                JsonValue::Null,
            );
            Self::warn_crash_flush(&mut reply, crash_warn);
            return DispatchOutcome::Reply(reply);
        };
        let clearance_s = match args.get("clearance") {
            None | Some(JsonValue::Null) => "public",
            Some(v) => match v.as_str() {
                Some(s) => s,
                None => {
                    let mut reply = Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "INVALID_ARGUMENT",
                        "invalid `clearance` (public|operator|private_secret)",
                        JsonValue::Null,
                    );
                    Self::warn_crash_flush(&mut reply, crash_warn);
                    return DispatchOutcome::Reply(reply);
                }
            },
        };
        let Some(clearance) = Self::parse_clearance(clearance_s) else {
            let mut reply = Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "invalid `clearance` (public|operator|private_secret)",
                JsonValue::Null,
            );
            Self::warn_crash_flush(&mut reply, crash_warn);
            return DispatchOutcome::Reply(reply);
        };
        if let Err(err) = self.crashes.check_healthy() {
            let (code, msg) = Self::map_crash_err(err);
            let mut reply =
                Self::err_envelope(request_id, posture, surface, code, &msg, JsonValue::Null);
            Self::warn_crash_flush(&mut reply, crash_warn);
            return DispatchOutcome::Reply(reply);
        }
        let view_res = if clearance == ClearanceLevel::PrivateSecret {
            if !self.crashes.vault_is_unlocked() {
                let mut reply = Self::err_envelope(
                    request_id,
                    posture,
                    surface,
                    "VAULT_LOCKED",
                    "vault must be unlocked before reading private_secret crash clearance",
                    JsonValue::Null,
                );
                Self::warn_crash_flush(&mut reply, crash_warn);
                return DispatchOutcome::Reply(reply);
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
                    let mut reply = Self::err_envelope(
                        request_id,
                        posture,
                        surface,
                        "VAULT_LOCKED",
                        "operator secrets vault must be unlocked before reading unsealed private_secret crash payloads",
                        JsonValue::Null,
                    );
                    Self::warn_crash_flush(&mut reply, crash_warn);
                    return DispatchOutcome::Reply(reply);
                }
                self.crashes.view_local_crash(crash_id, clearance)
            }
        } else {
            self.crashes.view_local_crash(crash_id, clearance)
        };
        let mut reply = match view_res {
            Ok(view) => Self::ok_envelope(
                request_id,
                posture,
                surface,
                CrashRecord::view_to_json(&view),
            ),
            Err(err) => {
                let (code, msg) = Self::map_crash_err(err);
                Self::err_envelope(request_id, posture, surface, code, &msg, JsonValue::Null)
            }
        };
        Self::warn_crash_flush(&mut reply, crash_warn);
        DispatchOutcome::Reply(reply)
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
        if let Err(err) = self.crashes.check_healthy() {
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
        let blocked_pending = self
            .crashes
            .pending_partition_blocked_by_full_history()
            .map(str::to_owned);
        if self.crashes.is_harvested(crash_id)
            || (self.crashes.partition_pending() && blocked_pending.is_none())
        {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "CRASH_CONFLICT",
                "record already harvested or partition awaiting harvest",
                JsonValue::Null,
            ));
        }
        if self.crashes.is_private_payload_not_kept(crash_id) {
            let (code, msg) =
                Self::map_crash_err(CrashError::PrivatePayloadNotKept(crash_id.to_string()));
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                code,
                &msg,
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
        let encoded_partition = LocalCrashStore::encode_partition_blob(&blob);
        let plaintext_absent = record.private_payload.is_empty()
            || !String::from_utf8_lossy(&encoded_partition).contains(&record.private_payload);
        let digest = record.record_digest.clone();
        let mac_hex = blob.mac_hex.clone();
        let ct_bytes = blob.ciphertext_hex.len() / 2;
        let meta_only = blob.nested_fault_metadata_only;
        let part_path = match self.crashes.write_partition_blob_durable(blob.clone()) {
            Ok(p) => p,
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
        self.last_sealed_blob = Some(blob);
        let mut reply = Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("crash_id", JsonValue::str_val(crash_id)),
                ("record_digest", JsonValue::str_val(digest)),
                ("nested_fault_metadata_only", JsonValue::Bool(meta_only)),
                ("mac_hex", JsonValue::str_val(&mac_hex)),
                ("ciphertext_bytes", JsonValue::from(ct_bytes as u64)),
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
                    JsonValue::from(self.crashes.external_egress_bytes),
                ),
            ]),
        );
        if self.crashes.last_seal_replaced_legacy() {
            reply::warn(
                &mut reply,
                "REPORT_UNAVAILABLE",
                "replaced an unopenable crash_partition.sealed core from an earlier version",
            );
        }
        if let Some(replaced_id) = blocked_pending {
            reply::warn(
                &mut reply,
                "HARVEST_HISTORY_FULL",
                &format!(
                    "replaced unharvestable pending partition `{replaced_id}` because evicted harvest history is full; inspect crashes with `crash.list` / `crash.open-harvest` and rotate to a fresh profile to harvest again"
                ),
            );
        }
        DispatchOutcome::Reply(reply)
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
        if let Err(err) = self.crashes.check_healthy() {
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
        let res = if replay_last {
            match self.last_sealed_blob.clone() {
                Some(blob) => self.crashes.harvest_explicit_blob(active_slot, blob),
                None => Err(CrashError::NotFound("no previous sealed blob".into())),
            }
        } else {
            self.crashes.harvest_on_fallback_boot(active_slot)
        };
        match res {
            Ok(harvested_id) => {
                self.last_sealed_blob = self.crashes.last_sealed_blob().cloned();
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("crash_id", JsonValue::str_val(&harvested_id)),
                        ("active_slot", JsonValue::str_val(active_slot.as_str())),
                        (
                            "harvested_count",
                            JsonValue::from(self.crashes.harvested_count() as u64),
                        ),
                        (
                            "external_egress_bytes",
                            JsonValue::from(self.crashes.external_egress_bytes),
                        ),
                    ]),
                ))
            }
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
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let kind = WitnessKind::SessionEvent;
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
            // This only takes rights away, so it does not wait for the log.
            self.crashes.lock_vault();
            let closed = JsonValue::obj(vec![("event", JsonValue::str_val("crash.vault_closed"))]);
            let recorded = self.record_and_apply(op_id, principal, kind, closed);
            let mut reply = Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("vault_unlocked", JsonValue::Bool(false)),
                    (
                        "external_egress_bytes",
                        JsonValue::from(self.crashes.external_egress_bytes),
                    ),
                ]),
            );
            if let Err(e) = recorded {
                let what =
                    format!("The vault is closed, but the log did not take a record of it: {e}");
                reply::warn(&mut reply, "VAULT_CLOSED_NOT_RECORDED", &what);
            }
            return DispatchOutcome::Reply(reply);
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
        if let Err(err) = self.crashes.check_healthy() {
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
        // The log says who opens it before anybody can read what is in it (DEC-66).
        let opened = JsonValue::obj(vec![("event", JsonValue::str_val("crash.vault_opened"))]);
        if let Err(e) = self.record_and_apply(op_id, principal, kind, opened) {
            return DispatchOutcome::Reply(Self::record_error(request_id, posture, surface, &e));
        }
        self.crashes.unlock_vault(key);
        DispatchOutcome::Reply(Self::ok_envelope(
            request_id,
            posture,
            surface,
            JsonValue::obj(vec![
                ("vault_unlocked", JsonValue::Bool(true)),
                (
                    "external_egress_bytes",
                    JsonValue::from(self.crashes.external_egress_bytes),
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
                    JsonValue::from(self.graph.scope_generation(scope)),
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
                    JsonValue::from(self.graph.scope_generation(scope)),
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
                ("cut_generation", JsonValue::from(view.cut_generation)),
                ("reachable_nodes", JsonValue::Array(nodes_json)),
                ("reachable_edges", JsonValue::Array(edges_json)),
                (
                    "visible_nodes_scanned",
                    JsonValue::from(view.charge.visible_nodes_scanned as u64),
                ),
                (
                    "visible_edges_scanned",
                    JsonValue::from(view.charge.visible_edges_scanned as u64),
                ),
                ("fuel_units", JsonValue::from(view.charge.fuel_units)),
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
            IdentityError::OutcomeUnknown(_) => "OUTCOME_UNKNOWN",
        };
        (code, err.to_string())
    }

    /// A change of this key that was refused. If the log may have it all the same,
    /// the refusal names the key, which shows later what became of it.
    fn key_refusal(
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        key_id: &str,
        err: IdentityError,
    ) -> DispatchOutcome {
        let evidence = match &err {
            IdentityError::OutcomeUnknown(_) => {
                JsonValue::obj(vec![("key_id", JsonValue::str_val(key_id))])
            }
            _ => JsonValue::Null,
        };
        let (code, msg) = Self::map_identity_err(err);
        DispatchOutcome::Reply(Self::err_envelope(
            request_id, posture, surface, code, &msg, evidence,
        ))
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
                        ("auth_epoch", JsonValue::from(self.identity.auth_epoch())),
                        ("witness_anchor", JsonValue::str_val(&anchor)),
                    ]),
                ))
            }
            Err(err) => Self::key_refusal(request_id, posture, surface, &approval_key_id, err),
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

    fn handle_identity_may_approve(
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
        match self.identity.may_approve(key_id) {
            Ok(()) => DispatchOutcome::Reply(Self::ok_envelope(
                request_id,
                posture,
                surface,
                JsonValue::obj(vec![
                    ("key_id", JsonValue::str_val(key_id)),
                    ("approval_permitted", JsonValue::Bool(true)),
                    ("auth_epoch", JsonValue::from(self.identity.auth_epoch())),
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
                        ("auth_epoch", JsonValue::from(self.identity.auth_epoch())),
                        ("witness_anchor", JsonValue::str_val(&anchor)),
                    ]),
                ))
            }
            Err(err) => Self::key_refusal(request_id, posture, surface, new_key_id, err),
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
                    ("auth_epoch", JsonValue::from(self.identity.auth_epoch())),
                    (
                        "stale_atlas_still_active",
                        JsonValue::Bool(self.stale_identity_cache.appears_active(key_id)),
                    ),
                    ("witness_anchor", JsonValue::str_val(&anchor)),
                ]),
            )),
            Err(err) => Self::key_refusal(request_id, posture, surface, key_id, err),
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
                    ("cut_seq", JsonValue::from(cut_seq)),
                    ("head_seq", JsonValue::from(self.witness.head_seq())),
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
                        ("head_seq", JsonValue::from(self.witness.head_seq())),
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
                    ("cut_seq", JsonValue::from(anchor.cut_seq)),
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
        let Some(anchor) = self.recorded.anchors.get(anchor_id).cloned() else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "ANCHOR_NOT_FOUND",
                &format!("unknown anchor `{anchor_id}`"),
                JsonValue::Null,
            ));
        };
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
                    ("cut_seq", JsonValue::from(cut_seq)),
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
        let verified = match verify_export_closure(&exp1.canonical_bytes) {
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
        let restore_res = restore_into_fresh_profile(&exp1.canonical_bytes, &restore_dir);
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
                ("prefix_seq", JsonValue::from(prefix_seq)),
                ("head_hash", JsonValue::str_val(&verified.head_hash)),
                ("atlas_digest", JsonValue::str_val(&verified.atlas_digest)),
                (
                    "closure_digest",
                    JsonValue::str_val(&verified.closure_digest),
                ),
                (
                    "bundle_bytes",
                    JsonValue::from(exp1.canonical_bytes.len() as u64),
                ),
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
                    JsonValue::from(self.recorded.budget.total_grant()),
                ),
                (
                    "cleanup_reserve",
                    JsonValue::from(self.recorded.budget.cleanup_reserve()),
                ),
                (
                    "final_turn_reserve",
                    JsonValue::from(self.recorded.budget.final_turn_reserve()),
                ),
                ("spent", JsonValue::from(self.recorded.budget.spent())),
                (
                    "carved_total",
                    JsonValue::from(self.recorded.budget.carved_total()),
                ),
                (
                    "unsettled_exposure_total",
                    JsonValue::from(self.recorded.budget.unsettled_exposure_total()),
                ),
                (
                    "available",
                    JsonValue::from(self.recorded.budget.available()),
                ),
                ("conserved", JsonValue::Bool(conserved)),
                (
                    "live_capture_seq",
                    JsonValue::from(self.recorded.capture_seq),
                ),
            ]),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_exposure_grant(
        &mut self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        op_id: &str,
        principal: &str,
        args: &JsonValue,
    ) -> DispatchOutcome {
        let Some(amount) = args.get("amount").and_then(JsonValue::as_u64) else {
            return DispatchOutcome::Reply(Self::err_envelope(
                request_id,
                posture,
                surface,
                "INVALID_ARGUMENT",
                "missing integer `amount`",
                JsonValue::Null,
            ));
        };
        // Tried on a copy first so an overflowing grant is refused before anything is recorded.
        let mut after = self.recorded.budget.clone();
        match after.add_grant(amount) {
            Ok(_) => {
                let change = vec![("amount", JsonValue::from(amount))];
                if let Err(e) = self.record_change(op_id, principal, "exposure.grant", change) {
                    return Self::refusal(request_id, posture, surface, &e);
                }
                let conserved = self.recorded.budget.verify_conservation().is_ok();
                DispatchOutcome::Reply(Self::ok_envelope(
                    request_id,
                    posture,
                    surface,
                    JsonValue::obj(vec![
                        ("amount", JsonValue::from(amount)),
                        (
                            "total_grant",
                            JsonValue::from(self.recorded.budget.total_grant()),
                        ),
                        (
                            "available",
                            JsonValue::from(self.recorded.budget.available()),
                        ),
                        ("conserved", JsonValue::Bool(conserved)),
                        (
                            "live_capture_seq",
                            JsonValue::from(self.recorded.capture_seq),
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
                    ("max_exposure", JsonValue::from(max_exposure)),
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
                        ("max_exposure", JsonValue::from(max_exposure)),
                        ("available", JsonValue::from(available)),
                        (
                            "unsettled_exposure_total",
                            JsonValue::from(self.recorded.budget.unsettled_exposure_total()),
                        ),
                        (
                            "live_capture_seq",
                            JsonValue::from(self.recorded.capture_seq),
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
                            JsonValue::from(self.recorded.budget.available()),
                        ),
                        (
                            "unsettled_exposure_total",
                            JsonValue::from(self.recorded.budget.unsettled_exposure_total()),
                        ),
                        (
                            "live_capture_seq",
                            JsonValue::from(self.recorded.capture_seq),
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
                let used = actual_usage.map_or(JsonValue::Null, JsonValue::from);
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
                        ("actual_spent", JsonValue::from(actual_spent)),
                        ("refunded", JsonValue::from(refunded)),
                        ("spent", JsonValue::from(self.recorded.budget.spent())),
                        (
                            "available",
                            JsonValue::from(self.recorded.budget.available()),
                        ),
                        ("conserved", JsonValue::Bool(conserved)),
                        (
                            "live_capture_seq",
                            JsonValue::from(self.recorded.capture_seq),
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

    /// Assemble a clearance-scoped situation capsule from `HostedState` at one verified
    /// Witness cut (`cut_seq`). Every budget number in the receipt (`live_capture_seq`,
    /// `live_budget_spent`, `live_budget_available`, and `fields["budget_available"]`)
    /// comes from the `Recorded` state at `cut_seq`. `expected_capture_seq` is the
    /// caller's expected budget `capture_seq` at `cut_seq` (`None` uses the cut's own
    /// `capture_seq`; a mismatched `Some(s)` fails closed with `FreshLiveCaptureRequired`).
    /// Values that changed after `cut_seq` are never shown as current; fields above
    /// `clearance` yield a constant-size `Withheld` tag.
    pub fn assemble_capsule_at_cut(
        &self,
        cut_seq: u64,
        principal: &str,
        clearance: Clearance,
        expected_capture_seq: Option<u64>,
    ) -> Result<SituationCapsuleReceipt, PlaneError> {
        let head = self.witness.head_seq();
        if cut_seq > head {
            return Err(PlaneError::InvalidInput(format!(
                "requested cut_seq={cut_seq} exceeds witness head_seq={head}"
            )));
        }

        let (cut_hash, atlas_owned, sessions_owned, config_owned, recorded_owned);
        let (atlas, sessions, config, recorded): (
            &HostedAtlas,
            &Sessions,
            &ConfigTransactor,
            &Recorded,
        ) = if cut_seq == head {
            cut_hash = self.witness.head_hash().to_string();
            (&self.atlas, &self.sessions, &self.config, &self.recorded)
        } else {
            let cut_len = usize::try_from(cut_seq).map_err(|_| {
                PlaneError::InvalidInput(format!("cut_seq index overflow: {cut_seq}"))
            })?;
            let prefix = self.witness.records().get(..cut_len).ok_or_else(|| {
                PlaneError::ChainTampered(format!(
                    "witness missing prefix through cut_seq={cut_seq}"
                ))
            })?;
            cut_hash = prefix.last().map_or_else(
                || crate::witness::GENESIS_HASH.to_string(),
                |r| r.record_hash.clone(),
            );
            atlas_owned = HostedAtlas::rebuild_from_records(prefix)?;
            sessions_owned = Sessions::from_records(prefix)?;
            config_owned = config_from(prefix)?;
            recorded_owned = Recorded::from_records(prefix)?;
            (
                &atlas_owned,
                &sessions_owned,
                &config_owned,
                &recorded_owned,
            )
        };

        let expected_seq = expected_capture_seq.unwrap_or(recorded.capture_seq);
        let live = LiveBudgetCapture {
            capture_seq: recorded.capture_seq,
            budget_spent: recorded.budget.spent(),
            budget_available: recorded.budget.available(),
        };

        let caller_sessions: Vec<&SessionProjection> = atlas
            .sessions
            .values()
            .filter(|s| {
                s.principal == principal
                    && !sessions.get(&s.session_id).is_some_and(|live| live.ended)
            })
            .collect();
        let caller_sessions_json = JsonValue::Array(
            caller_sessions
                .iter()
                .map(|s| JsonValue::str_val(&s.session_id))
                .collect(),
        )
        .to_canonical_string();
        let caller_zone = caller_sessions.last().map(|s| s.zone_id.clone());
        let sessions_cut = atlas.applied_seq.min(sessions.applied_seq());

        let (workspace_present, workspace_value, workspace_lost) = if self.workspace_root.is_none()
        {
            (false, String::new(), false)
        } else if cut_seq < head {
            (false, String::new(), true)
        } else {
            match &self.workspace {
                Some(ws) if ws.initialized => (true, "bound".to_string(), false),
                Some(_) => (false, String::new(), false),
                None => (false, String::new(), true),
            }
        };

        let (vault_present, vault_value, vault_lost) = if clearance >= Clearance::Secret {
            if cut_seq < head {
                // Vault custody lives on secrets-witness.log and has no snapshot at a prior witness.log cut.
                (false, String::new(), true)
            } else {
                match self.vault.custody_summary() {
                    VaultCustodySummary::Unlocked { total, active } => (
                        true,
                        format!("unlocked:total={total}:active={active}"),
                        false,
                    ),
                    VaultCustodySummary::Locked => (true, "locked".into(), false),
                    VaultCustodySummary::SealDenied => (false, String::new(), true),
                }
            }
        } else {
            (false, String::new(), false)
        };

        let specs = vec![
            CapsuleFieldSpec {
                key: "witness_head".into(),
                required_clearance: Clearance::Public,
                present: true,
                value: cut_hash,
                observed_cut: cut_seq,
                capture_lost: false,
            },
            CapsuleFieldSpec {
                key: "atlas_cut_digest".into(),
                required_clearance: Clearance::Public,
                present: true,
                value: atlas.cut_digest(),
                observed_cut: atlas.applied_seq,
                capture_lost: false,
            },
            CapsuleFieldSpec {
                key: "config_authority_head".into(),
                required_clearance: Clearance::Public,
                present: true,
                value: config.authority_head().to_string(),
                observed_cut: config.applied_seq(),
                capture_lost: false,
            },
            CapsuleFieldSpec {
                key: "budget_available".into(),
                required_clearance: Clearance::Public,
                present: true,
                value: recorded.budget.available().to_string(),
                observed_cut: recorded.applied_seq,
                capture_lost: false,
            },
            CapsuleFieldSpec {
                key: "caller_sessions".into(),
                required_clearance: Clearance::Public,
                present: true,
                value: caller_sessions_json,
                observed_cut: sessions_cut,
                capture_lost: false,
            },
            CapsuleFieldSpec {
                key: "caller_zone".into(),
                required_clearance: Clearance::Public,
                present: caller_zone.is_some(),
                value: caller_zone.unwrap_or_default(),
                observed_cut: sessions_cut,
                capture_lost: false,
            },
            CapsuleFieldSpec {
                key: "workspace_status".into(),
                required_clearance: Clearance::Public,
                present: workspace_present,
                value: workspace_value,
                observed_cut: cut_seq,
                capture_lost: workspace_lost,
            },
            CapsuleFieldSpec {
                key: "vault_custody".into(),
                required_clearance: Clearance::Secret,
                present: vault_present,
                value: vault_value,
                observed_cut: cut_seq,
                capture_lost: vault_lost,
            },
        ];
        assemble_situation_capsule_at_cut(
            &self.witness,
            cut_seq,
            clearance,
            &live,
            expected_seq,
            &specs,
        )
    }

    fn handle_capsule_assemble(
        &self,
        request_id: &str,
        posture: MediationPosture,
        surface: &str,
        principal: &str,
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
        match self.assemble_capsule_at_cut(
            self.witness.head_seq(),
            principal,
            clearance,
            expected_seq,
        ) {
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
                        ("witness_seq", JsonValue::from(receipt.witness_seq)),
                        ("witness_hash", JsonValue::str_val(&receipt.witness_hash)),
                        (
                            "live_capture_seq",
                            JsonValue::from(receipt.live_capture_seq),
                        ),
                        (
                            "live_budget_spent",
                            JsonValue::from(receipt.live_budget_spent),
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

    /// The request in a line of `nerve.sock`, or the reply that says why there is none.
    fn fos_frame(line: &str) -> Result<JsonValue, JsonValue> {
        let why = match parse_json(line) {
            Ok(request @ JsonValue::Object(_)) => return Ok(request),
            Ok(_) => "request frame must be a JSON object".to_owned(),
            Err(e) => e,
        };
        let posture = MediationPosture::ObserveOnly;
        let reply = Self::err_envelope(
            "invalid",
            posture,
            "fos",
            "PARSE_ERROR",
            &why,
            JsonValue::Null,
        );
        Err(reply)
    }

    /// The reply to a request from a socket, as it goes out.
    fn answer(
        &mut self,
        surface: &str,
        req: &JsonValue,
        operator: bool,
        peer: Peer,
    ) -> DispatchOutcome {
        let method = req.get("method").and_then(JsonValue::as_str);
        let method = method.and_then(Method::named);
        match self.outcome(surface, req, operator, peer) {
            DispatchOutcome::Reply(reply) => DispatchOutcome::Reply(Way::Out.reply(reply, method)),
            dropped => dropped,
        }
    }

    /// What a request from a socket does. Its session says who sent it, whatever
    /// form it came in.
    fn outcome(
        &mut self,
        surface: &str,
        req: &JsonValue,
        operator: bool,
        peer: Peer,
    ) -> DispatchOutcome {
        if let Some(restarted) = self.ready.as_mut().and_then(|ready| ready.restarted.take()) {
            return self.finish_service_restart(restarted);
        }
        let Some(req_id) = req
            .get("request_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return DispatchOutcome::Reply(Self::err_envelope(
                "invalid",
                MediationPosture::ObserveOnly,
                surface,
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
                    surface,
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
                surface,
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
                surface,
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
                    surface,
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
                    surface,
                    "INVALID_ARGUMENT",
                    "`args` must be a JSON object",
                    JsonValue::Null,
                ));
            }
        };

        let asked = Method::named(&method);
        let served = if operator {
            asked.is_some_and(|method| FOR_OPERATORS.contains(&method))
        } else {
            asked != Some(Method::ApprovalVote)
        };
        let caller = if !served {
            Err(WorkflowError::new(
                "WRONG_CHANNEL",
                "approvals are given on the operator's socket, and nothing else is done there",
                JsonValue::Null,
            ))
        } else if asked == Some(Method::SessionRegister) {
            session::newcomer(req, &principal, operator, peer)
        } else {
            let secret = req.get("session").and_then(JsonValue::as_str);
            let sessions = &self.sessions;
            sessions.caller(secret, &principal, operator, peer, now_ms())
        };
        let caller = match caller {
            Ok(caller) => caller,
            Err(e) => return Self::refusal(&req_id, posture, surface, &e),
        };
        // A client that names the interface was made from it. Another version may
        // mean something else by the same words.
        let made_for = req.get("interface").filter(|v| **v != JsonValue::Null);
        if let (Some(made_for), Some(asked)) = (made_for, asked)
            && made_for.as_str() != Some(asked.contract().interface)
        {
            let here = asked.contract().interface;
            let why = format!(
                "`{method}` belongs to `{here}` here, and the request names another interface"
            );
            let refusal = WorkflowError::new("INTERFACE_MISMATCH", why, JsonValue::Null);
            return Self::refusal(&req_id, posture, surface, &refusal);
        }
        if let Some(asked) = asked
            && let Some(work) = self.needs(&caller, asked, &op_id, &args)
        {
            return DispatchOutcome::Later(work);
        }
        let planted = (surface == "fos").then(|| self.faults.mismatch_next_fos_req_id.take());
        let reply_id = planted.flatten().unwrap_or(req_id);
        self.dispatch_method(
            surface,
            &reply_id,
            &caller,
            participating,
            &op_id,
            &method,
            &args,
        )
    }

    /// The methods that an agent can use on this plane.
    fn offered(&self) -> impl Iterator<Item = &'static Contract> {
        let bound = self.workspace_root.is_some();
        let usable = |of: &&Contract| !matches!(of.authority, Authority::Vote | Authority::Never);
        let served = CONTRACTS.iter().filter(usable);
        served.filter(move |of| bound || !of.name.starts_with("workspace."))
    }
}

/// Real multi-surface Unix-domain-socket server (`nerve.sock`, `mcp.sock` and
/// `oper.sock`) confined strictly inside `ProfileJail`.
pub struct HostedServer {
    state: Arc<Mutex<HostedState>>,
    lines: Arc<turn::Lines>,
    stop: Arc<AtomicBool>,
    handled: Arc<AtomicU64>,
    nerve_sock: PathBuf,
    mcp_sock: PathBuf,
    operator_sock: PathBuf,
    wakes: Vec<UnixStream>,
    nerve_thread: Option<JoinHandle<()>>,
    mcp_thread: Option<JoinHandle<()>>,
    operator_thread: Option<JoinHandle<()>>,
    #[cfg(test)]
    accept_rounds: [Arc<AtomicU64>; 3],
    torn_down: bool,
}

impl HostedServer {
    pub fn start(jail: ProfileJail) -> Result<Self, PlaneError> {
        let (serving, stores) = Self::claim(&jail)?;
        Self::start_internal(jail, None, None, serving, stores)
    }

    pub fn start_with_workspace(
        jail: ProfileJail,
        workspace_root: PathBuf,
    ) -> Result<Self, PlaneError> {
        let (serving, stores) = Self::claim(&jail)?;
        Self::start_internal(jail, Some(workspace_root), None, serving, stores)
    }

    /// Start for an operator: only on a profile that belongs to this workspace,
    /// checked before any socket exists. `passphrase` opens its vault.
    pub fn serve_workspace(
        profile_root: &Path,
        workspace_root: &Path,
        passphrase: Option<&str>,
    ) -> Result<Self, WorkflowError> {
        WorkspaceJail::open(workspace_root)?;
        let jail = ProfileJail::open(profile_root).map_err(WorkflowError::from_plane)?;
        let (serving, stores) = Self::claim(&jail).map_err(WorkflowError::from_plane)?;
        let profile = WorkspaceProfile::offline(profile_root).holding(&stores);
        workspace_situation(profile, workspace_root)?;
        let workspace_root = Some(workspace_root.to_path_buf());
        Self::start_internal(jail, workspace_root, passphrase, serving, stores)
            .map_err(WorkflowError::from_plane)
    }

    /// Give the vault of this profile another passphrase (`fos-phl4l.1`). For the owner
    /// of the files, while no server runs. A person at this computer is the approval.
    /// Says why the files are not all in place yet, if so. The next unlock finishes that,
    /// with the new passphrase.
    pub fn reseal_vault(
        profile_root: &Path,
        old: &str,
        new: &str,
    ) -> Result<Option<String>, WorkflowError> {
        let refusal = |why| {
            let (code, message) = HostedState::map_secret_err(why);
            WorkflowError::new(code, message, JsonValue::Null)
        };
        let jail = ProfileJail::open_existing(profile_root).map_err(WorkflowError::from_plane)?;
        // What comes next would make a profile of any other directory, and a new log
        // where the one of a sealed file is missing.
        let has = |file| {
            let path = jail.resolve_rel(file).map_err(WorkflowError::from_plane);
            path.map(|path| path.is_file())
        };
        if !has("secrets-witness.log")? {
            return Err(if has(CUSTODY_FILE)? {
                let why = format!(
                    "`{CUSTODY_FILE}` is here, and `secrets-witness.log`, which belongs to it, is not. No passphrase opens the vault without it. Put back both files from the same copy. Nothing changed"
                );
                WorkflowError::new("WITNESS_ERROR", why, JsonValue::Null)
            } else {
                refusal(SecretError::NothingSealed)
            });
        }
        // Before the stores are open, and until they are closed again.
        let _alone = Self::claim(&jail).map_err(WorkflowError::from_plane)?;
        let mut state =
            HostedState::open_internal(jail, None, None).map_err(WorkflowError::from_plane)?;
        let vault = &mut state.vault;
        vault.reseal("operator", old, new).map_err(refusal)?;
        Ok(vault.unfinished().map(str::to_owned))
    }

    /// The right to serve this profile, and its stores while they are loaded.
    fn claim(jail: &ProfileJail) -> Result<(WorkspaceLock, WorkspaceLock), PlaneError> {
        let serving = lock_server(jail)?;
        Ok((serving, wait_for_stores(jail, STORES_WAIT)?))
    }

    pub(crate) fn bind_private_unix_socket(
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
        let stage_sock = stage_dir.join(if sock_name == "broker.sock" { "b" } else { "s" });
        // A server that was killed here left it behind. Only one server at a
        // time gets this far, so it is not in use.
        durable::discard(&stage_sock);
        let bind_res = (|| -> Result<UnixListener, PlaneError> {
            let listener = UnixListener::bind(&stage_sock)
                .map_err(|e| PlaneError::Io(format!("bind {} failed: {e}", sock_path.display())))?;
            // On Linux `shutdown(2)` on a cloned listener fd wakes a blocking `accept(2)`
            // even when the socket path was unlinked; macOS keeps non-blocking polling.
            listener
                .set_nonblocking(!cfg!(target_os = "linux"))
                .map_err(|e| {
                    PlaneError::Io(format!(
                        "set_nonblocking {} failed: {e}",
                        sock_path.display()
                    ))
                })?;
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
        passphrase: Option<&str>,
        serving: WorkspaceLock,
        stores: WorkspaceLock,
    ) -> Result<Self, PlaneError> {
        let tool = mcp::situation_tool()?;
        discard_copies(&jail)?;
        // The sockets come first, because a full disk can refuse them. Opening the
        // stores cuts unfinished lines, and only a running server can report that.
        let unbind = |socks: &[&Path]| {
            for sock in socks {
                durable::discard(sock);
            }
        };
        let (nerve_listener, nerve_sock) = Self::bind_private_unix_socket(&jail, NERVE_SOCK)?;
        let (mcp_listener, mcp_sock) = Self::bind_private_unix_socket(&jail, MCP_SOCK)
            .inspect_err(|_| unbind(&[&nerve_sock]))?;
        let (operator_listener, operator_sock) =
            Self::bind_private_unix_socket(&jail, OPERATOR_SOCK)
                .inspect_err(|_| unbind(&[&nerve_sock, &mcp_sock]))?;
        let wakes = (|| -> Result<Vec<UnixStream>, PlaneError> {
            Ok(vec![
                listener_wake(&nerve_listener)?,
                listener_wake(&mcp_listener)?,
                listener_wake(&operator_listener)?,
            ])
        })()
        .inspect_err(|_| unbind(&[&nerve_sock, &mcp_sock, &operator_sock]))?;
        let opened = HostedState::open_internal(jail, workspace_root, passphrase);
        let mut state =
            opened.inspect_err(|_| unbind(&[&nerve_sock, &mcp_sock, &operator_sock]))?;
        drop(stores);
        state.serving = Some(serving);
        let state = Arc::new(Mutex::new(state));
        let stop = Arc::new(AtomicBool::new(false));
        let handled = Arc::new(AtomicU64::new(0));
        let lines = Arc::new(turn::Lines::default());

        #[cfg(test)]
        let accept_rounds = [
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        ];
        let listen = |listener, operator, #[cfg(test)] rounds| {
            let (state, stop) = (Arc::clone(&state), Arc::clone(&stop));
            let (lines, handled) = (Arc::clone(&lines), Arc::clone(&handled));
            spawn_listener(
                listener,
                operator,
                state,
                lines,
                stop,
                handled,
                #[cfg(test)]
                rounds,
            )
        };
        let nerve_thread = listen(
            nerve_listener,
            false,
            #[cfg(test)]
            Arc::clone(&accept_rounds[0]),
        );
        let operator_thread = listen(
            operator_listener,
            true,
            #[cfg(test)]
            Arc::clone(&accept_rounds[2]),
        );
        let mcp_thread = mcp::listen(
            mcp_listener,
            Arc::clone(&state),
            Arc::clone(&lines),
            Arc::clone(&stop),
            Arc::clone(&handled),
            tool,
            #[cfg(test)]
            Arc::clone(&accept_rounds[1]),
        );

        Ok(Self {
            state,
            lines,
            stop,
            handled,
            nerve_sock,
            mcp_sock,
            operator_sock,
            wakes,
            nerve_thread: Some(nerve_thread),
            mcp_thread: Some(mcp_thread),
            operator_thread: Some(operator_thread),
            #[cfg(test)]
            accept_rounds,
            torn_down: false,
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

    pub fn operator_socket(&self) -> &Path {
        &self.operator_sock
    }

    pub fn state(&self) -> &Arc<Mutex<HostedState>> {
        &self.state
    }

    #[cfg(test)]
    pub(crate) fn accept_rounds(&self) -> [u64; 3] {
        [
            self.accept_rounds[0].load(Ordering::SeqCst),
            self.accept_rounds[1].load(Ordering::SeqCst),
            self.accept_rounds[2].load(Ordering::SeqCst),
        ]
    }

    /// Check whether a pending guarded configuration trial has passed its server
    /// deadline (or experienced a backward clock step) and append its revert batch
    /// without waiting for a client request (`fos-ckj7`). Uses no extra thread.
    pub fn tick_expired_trial(&self) {
        if self.lines.is_broken() {
            return;
        }
        let Ok(mut guard) = self.state.try_lock() else {
            return;
        };
        let now = guard.clock_now_ms();
        if !guard
            .config
            .pending_trial()
            .is_some_and(|t| t.is_ended(now))
        {
            return;
        }
        let Ok(_lock) = lock_stores(&guard.jail) else {
            return;
        };
        if guard.refresh().is_ok()
            && let Ok(true) = guard.expire_due_trial()
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "view_unsaved keeps any save error and the next request retries"
            )]
            let _ = guard.save_view();
        }
    }
    /// Cleanly stop the Unix listeners, join threads, unlink sockets, and verify teardown.
    pub fn shutdown(mut self) -> Result<bool, PlaneError> {
        self.teardown()
    }

    fn teardown(&mut self) -> Result<bool, PlaneError> {
        let socks = [&self.nerve_sock, &self.mcp_sock, &self.operator_sock];
        if self.torn_down {
            return Ok(!socks.iter().any(|sock| sock.exists()));
        }
        self.torn_down = true;
        self.stop.store(true, Ordering::SeqCst);
        // On Linux `shutdown(2)` on a duplicate of each listening socket wakes
        // blocked `accept(2)` immediately even if the socket path was unlinked;
        // on macOS `shutdown(2)` returns ENOTCONN and non-blocking loops check `stop`.
        for wake in &self.wakes {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort wake for blocking accept(2); macOS returns ENOTCONN harmlessly"
            )]
            let _ = wake.shutdown(Shutdown::Both);
        }
        let nerve = self.nerve_thread.take();
        let mcp = self.mcp_thread.take();
        let operator = self.operator_thread.take();
        for listener in [nerve, mcp, operator].into_iter().flatten() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a listener that panicked has ended as well"
            )]
            let _ = listener.join();
        }
        let broken = self.is_broken();
        let mut crash_flush_err: Option<String> = None;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !broken {
            match lock_stores(&guard.jail) {
                Ok(_lock) => {
                    crash_flush_err = guard.reap_all_exited();
                    if guard.refresh().is_ok() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "a command that writes right now saves the view itself"
                        )]
                        let _ = guard.save_view();
                    }
                }
                Err(err) => {
                    guard.reap_all_exited_in_memory();
                    if guard.crashes.is_dirty_local() {
                        crash_flush_err = Some(format!(
                            "local crash metadata could not be saved during shutdown: {err}"
                        ));
                    }
                }
            }
        }
        guard.reap_all_services();
        drop(guard);
        let mut remove_err = None;
        for sock in socks {
            if fs::symlink_metadata(sock).is_ok_and(|meta| meta.file_type().is_socket())
                && let Err(e) = durable::remove(sock)
                && remove_err.is_none()
            {
                remove_err = Some(e);
            }
        }
        // Always release `server.lock` even if unlinking one socket failed.
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .serving = None;
        if let Some(e) = remove_err {
            return Err(e.into());
        }
        if let Some(msg) = crash_flush_err {
            return Err(PlaneError::Io(msg));
        }
        Ok(!socks.iter().any(|sock| sock.exists()))
    }
}

impl Drop for HostedServer {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort teardown when HostedServer is dropped without calling shutdown()"
        )]
        let _ = self.teardown();
    }
}

/// How long an in-flight reply write may flush once `stop` is set before aborting
/// a client that is not reading.
const STOP_FLUSH_GRACE: Duration = Duration::from_millis(200);

/// Write a reply frame to a client Unix stream in `turn::LOOK_EVERY` timeout chunks.
/// While running, normal slow clients get the full `limit` (30 s); once `stop` is
/// set, healthy readers still flush within `STOP_FLUSH_GRACE` while a non-reading
/// client cannot stall `HostedServer::shutdown()`.
fn write_reply_bounded(
    stream: &mut UnixStream,
    bytes: &[u8],
    stop: &AtomicBool,
    limit: Duration,
) -> std::io::Result<()> {
    stream.set_write_timeout(Some(turn::LOOK_EVERY))?;
    let overall = Instant::now() + limit;
    let mut stop_deadline: Option<Instant> = None;
    let check_limits = |stop_deadline: &mut Option<Instant>| -> std::io::Result<()> {
        let now = Instant::now();
        if now >= overall {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out writing reply to client",
            ));
        }
        if stop.load(Ordering::SeqCst) {
            let grace = *stop_deadline.get_or_insert_with(|| now + STOP_FLUSH_GRACE);
            if now >= grace {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "server stopped while client was not reading reply",
                ));
            }
        }
        Ok(())
    };
    // Bound each write(2) call to a small chunk so Linux `unix_stream_sendmsg`
    // returns to userspace between chunks instead of looping internally while a
    // trickle-reading client drains bytes faster than `SO_SNDTIMEO`.
    const WRITE_CHUNK_BYTES: usize = 8_192;
    let mut written = 0;
    while written < bytes.len() {
        check_limits(&mut stop_deadline)?;
        let end = (written + WRITE_CHUNK_BYTES).min(bytes.len());
        match stream.write(&bytes[written..end]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write reply to client",
                ));
            }
            Ok(n) => {
                written += n;
                if written < bytes.len() {
                    check_limits(&mut stop_deadline)?;
                }
            }
            Err(e) if turn::is_pause(&e) => {
                check_limits(&mut stop_deadline)?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Peek non-blocking for an already-buffered JSON request line on `stream`.
pub(super) fn peek_buffered_json(stream: &mut UnixStream) -> Option<JsonValue> {
    if stream.set_nonblocking(true).is_err() {
        return None;
    }
    let mut buf = [0u8; 4096];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return None,
    };
    let end = buf[..n].iter().position(|&b| b == b'\n').unwrap_or(n);
    let line = std::str::from_utf8(&buf[..end]).ok()?.trim();
    if line.is_empty() {
        None
    } else {
        parse_json(line).ok()
    }
}

fn reject_busy_nerve(mut stream: UnixStream, stop: &AtomicBool) {
    let req_id = peek_buffered_json(&mut stream)
        .and_then(|req| {
            req.get("request_id")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .unwrap_or_else(|| "busy".to_owned());
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let reply = HostedState::err_envelope(
        &req_id,
        MediationPosture::ObserveOnly,
        "fos",
        "WORKSPACE_BUSY",
        "too many open connections; nothing was done. Retry shortly",
        JsonValue::Null,
    );
    let mut wire = reply::to_wire(&reply);
    wire.push('\n');
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort bounded busy refusal; client may have closed already"
    )]
    let _ = write_reply_bounded(
        &mut stream,
        wire.as_bytes(),
        stop,
        Duration::from_millis(100),
    );
}

fn listener_wake(listener: &UnixListener) -> Result<UnixStream, PlaneError> {
    let dup = listener
        .try_clone()
        .map_err(|e| PlaneError::Io(format!("clone listener for shutdown wake: {e}")))?;
    Ok(UnixStream::from(OwnedFd::from(dup)))
}
fn spawn_listener(
    listener: UnixListener,
    operator: bool,
    state: Arc<Mutex<HostedState>>,
    lines: Arc<turn::Lines>,
    stop: Arc<AtomicBool>,
    handled: Arc<AtomicU64>,
    #[cfg(test)] rounds: Arc<AtomicU64>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        thread::scope(|scope| {
            let mut live: Vec<thread::ScopedJoinHandle<'_, ()>> = Vec::new();
            let mut idle = Duration::from_micros(200);
            while !stop.load(Ordering::SeqCst) {
                #[cfg(test)]
                rounds.fetch_add(1, Ordering::SeqCst);
                match listener.accept() {
                    Ok((stream, _)) => {
                        idle = Duration::from_micros(200);
                        live.retain(|worker| !worker.is_finished());
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let Some(slot) = lines.try_acquire_connection(operator) else {
                            reject_busy_nerve(stream, &stop);
                            continue;
                        };
                        if stream.set_nonblocking(false).is_err() {
                            continue;
                        }
                        let (state, lines, handled, stop) = (&state, &lines, &handled, &stop);
                        let worker = thread::Builder::new().spawn_scoped(scope, move || {
                            let _slot = slot;
                            serve_nerve_connection(stream, operator, state, lines, handled, stop);
                        });
                        if let Ok(worker) = worker {
                            live.push(worker);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        live.retain(|worker| !worker.is_finished());
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(idle);
                        idle = (idle * 2).min(turn::LOOK_EVERY);
                    }
                    Err(_) => {
                        live.retain(|worker| !worker.is_finished());
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(turn::LOOK_EVERY);
                    }
                }
            }
        });
    })
}

/// Build the bounded fallback envelope when a reply exceeds `MAX_REPLY_FRAME_BYTES`.
/// When a mutating call committed (`ok: true`, not `dry_run`, `effect != R0`), report
/// `wrote: "complete"`, `op_id`, and `fos op status` instead of claiming `"none"`.
pub(super) fn oversized_reply_fallback(
    reply: &JsonValue,
    principal: Option<&str>,
    op_id: Option<&str>,
    method: Option<Method>,
    dry_run: bool,
    surface: &str,
) -> JsonValue {
    let orig_meta = reply.get("meta");
    let req_id = orig_meta
        .and_then(|m| m.get("request_id"))
        .and_then(JsonValue::as_str)
        .unwrap_or("oversized");
    let posture = orig_meta
        .and_then(|m| m.get("posture"))
        .and_then(JsonValue::as_str)
        .map_or(MediationPosture::ObserveOnly, |p| {
            if p == "COOPERATIVE_GATE" {
                MediationPosture::CooperativeGate
            } else {
                MediationPosture::ObserveOnly
            }
        });
    let mut meta = HostedState::meta_json(req_id, posture, surface);
    if let (JsonValue::Object(dst), Some(JsonValue::Object(src))) = (&mut meta, orig_meta) {
        for key in ["anchor", "idempotency"] {
            if let Some(val) = src.get(key) {
                dst.insert(key.to_string(), val.clone());
            }
        }
    }
    let committed = reply.get("ok") == Some(&JsonValue::Bool(true))
        && !dry_run
        && reply.get("data").and_then(|d| d.get("dry_run")) != Some(&JsonValue::Bool(true))
        && method.is_some_and(|m| m.contract().effect != crate::methods::Effect::R0);
    if committed && let (Some(principal), Some(op_id)) = (principal, op_id) {
        let op_ref = orig_meta
            .and_then(|m| m.get("idempotency"))
            .and_then(|i| i.get("key"))
            .and_then(JsonValue::as_str)
            .map(String::from)
            .unwrap_or_else(|| reply::operation_ref(principal, op_id));
        return reply::committed_too_large(meta, principal, op_id, &op_ref);
    }
    reply::refusal(
        meta,
        "RESPONSE_TOO_LARGE",
        "reply exceeded MAX_REPLY_FRAME_BYTES",
        JsonValue::Null,
    )
}

fn serve_nerve_connection(
    mut stream: UnixStream,
    operator: bool,
    state: &Mutex<HostedState>,
    lines: &turn::Lines,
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
            Err(e) if turn::is_pause(&e) => continue,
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
    let peer = Peer::of(&stream);
    let parsed_req = HostedState::fos_frame(trimmed);
    let req_ctx = parsed_req.as_ref().ok().map(|req| {
        let principal = req
            .get("principal")
            .and_then(JsonValue::as_str)
            .map(String::from);
        let op_id = req
            .get("op_id")
            .and_then(JsonValue::as_str)
            .map(String::from);
        let method = req
            .get("method")
            .and_then(JsonValue::as_str)
            .and_then(Method::named);
        let dry_run =
            req.get("args").and_then(|a| a.get("dry_run")) == Some(&JsonValue::Bool(true));
        (principal, op_id, method, dry_run)
    });
    let answered = parsed_req.and_then(|request| {
        let refused = |e: &WorkflowError| HostedState::refused_early("fos", &request, e);
        let limit = turn::limit_of(request.get("deadline_ms")).map_err(|e| refused(&e))?;
        let gone = || turn::is_gone(&stream);
        let limits = turn::Limits::new(limit, &gone, stop);
        turn::attend(state, lines, &limits, |host| {
            Some(host.answer("fos", &request, operator, peer))
        })
        .or_else(|ended| match ended.refusal() {
            Some(e) => Err(refused(&e)),
            None => Ok(None),
        })
    });
    let outcome = answered.unwrap_or_else(|reply| Some(DispatchOutcome::Reply(reply)));
    // Increment before writing the reply so any client observing the reply (or EOF on
    // DropConnection) is guaranteed to see the updated `handled_requests()` count.
    handled.fetch_add(1, Ordering::SeqCst);
    if let Some(DispatchOutcome::Reply(reply)) = outcome {
        let mut wire = reply::to_wire(&reply);
        wire.push('\n');
        if wire.len() > MAX_REPLY_FRAME_BYTES {
            let (principal, op_id, method, dry_run) = match req_ctx.as_ref() {
                Some((p, o, m, d)) => (p.as_deref(), o.as_deref(), *m, *d),
                None => (None, None, None, false),
            };
            let fallback =
                oversized_reply_fallback(&reply, principal, op_id, method, dry_run, "fos");
            wire = reply::to_wire(&fallback);
            wire.push('\n');
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a client that is gone can ask later what became of its request"
        )]
        let _ = write_reply_bounded(&mut stream, wire.as_bytes(), stop, Duration::from_secs(30));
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

/// End a child in this way while its input stays open. `wait` closes the input first,
/// and a worker ends by itself when that happens. On a busy computer it was faster
/// than the signal that the server had sent, and the crash got the wrong cause.
fn with_open_input<T>(child: &mut Child, end: impl FnOnce(&mut Child) -> T) -> T {
    let input = child.stdin.take();
    let ended = end(child);
    child.stdin = input;
    ended
}

/// Stop a child and wait for its end within a bound.
fn end_child(child: &mut Child) -> Option<ExitStatus> {
    HostedState::kill_and_wait_bounded(child, HostedState::WORKER_REAP_LIMIT).ok()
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

/// The arguments of a call with their wide integers in the form for a request.
fn as_sent(method: &str, args: JsonValue) -> JsonValue {
    match Method::named(method) {
        Some(method) => method.contract().as_sent(args),
        None => args,
    }
}

/// The secrets of the sessions of this process, by socket and principal.
static SECRETS: Mutex<BTreeMap<(PathBuf, String), String>> = Mutex::new(BTreeMap::new());

/// Real `fos` CLI Unix-socket client speaking Nerve envelopes over `nerve.sock`. It
/// takes and gives numbers where a definition has them, and sends the wide ones as
/// the text that they are on a socket (`fos-zckc7.22`).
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

    /// The secret of this principal. Until the server knows it, only
    /// `session.register` can use it.
    fn secret_of(&self, principal: &str) -> Result<String, PlaneError> {
        let mut known = SECRETS.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (self.sock_path.clone(), principal.to_owned());
        if let Some(secret) = known.get(&key) {
            return Ok(secret.clone());
        }
        let secret = session::new_secret().map_err(|e| PlaneError::Io(e.to_string()))?;
        known.insert(key, secret.clone());
        Ok(secret)
    }

    /// Tell the server about this principal. The first request of a new one does
    /// this by itself.
    pub fn introduce(&self, principal: &str) -> Result<(), PlaneError> {
        let frame = JsonValue::obj(vec![
            ("request_id", JsonValue::str_val("introduce")),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val(principal)),
            ("tool_participating", JsonValue::Bool(true)),
            ("session", JsonValue::str_val(self.secret_of(principal)?)),
            ("method", JsonValue::str_val("session.register")),
        ]);
        let reply = roundtrip_unix(&self.sock_path, &frame)?;
        let code = reply.get("error").and_then(|e| e.get("code"));
        code.and_then(JsonValue::as_str).map_or(Ok(()), |code| {
            Err(PlaneError::InvalidInput(format!(
                "`{principal}` was not introduced: {code}"
            )))
        })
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
        let secret = self.secret_of(principal)?;
        self.pending.register(request_id, method)?;
        let req = JsonValue::obj(vec![
            ("request_id", JsonValue::str_val(request_id)),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val(principal)),
            ("session", JsonValue::str_val(secret)),
            ("tool_participating", JsonValue::Bool(participating)),
            ("op_id", JsonValue::str_val(op_id)),
            ("method", JsonValue::str_val(method)),
            ("args", as_sent(method, args)),
        ]);
        // A request without a session was not looked at. So it can be sent again.
        let answer = roundtrip_unix(&self.sock_path, &req).and_then(|reply| {
            let code = reply.get("error").and_then(|e| e.get("code"));
            if code.and_then(JsonValue::as_str) != Some("SESSION_UNKNOWN") {
                return Ok(reply);
            }
            self.introduce(principal)?;
            roundtrip_unix(&self.sock_path, &req)
        });
        let reply = match answer {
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
        Ok(Way::Back.reply(reply, Method::named(method)))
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

/// Real MCP JSON-RPC 2.0 Unix-socket client speaking over `mcp.sock`. Each request
/// has a channel of its own, which presents the session of its principal.
pub struct McpUnixClient {
    sock_path: PathBuf,
    /// Knows the sessions of this process and introduces new ones.
    sessions: FosUnixClient,
    next_id: u64,
    pending: PendingCallTable,
}

impl McpUnixClient {
    pub fn new(server: &HostedServer) -> Self {
        Self {
            sock_path: server.mcp_socket().to_path_buf(),
            sessions: FosUnixClient::new(server.nerve_socket().to_path_buf()),
            next_id: 1,
            pending: PendingCallTable::new(),
        }
    }

    fn request_as(
        &self,
        principal: &str,
        participating: bool,
        request: &JsonValue,
    ) -> Result<JsonValue, PlaneError> {
        let secret = self.sessions.secret_of(principal)?;
        let who = (principal, secret.as_str(), participating);
        match mcp::request_as(&self.sock_path, who, request) {
            // The handshake was refused, so the request was not sent yet.
            Err(PlaneError::InvalidInput(why)) if why.starts_with("SESSION_UNKNOWN") => {
                self.sessions.introduce(principal)?;
                mcp::request_as(&self.sock_path, who, request)
            }
            reply => reply,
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
        let reply = match self.request_as("profile", participating, &req) {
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
        let method = Method::of_tool(tool_name).or_else(|| Method::named(tool_name));
        let arguments = match method {
            Some(method) => method.contract().as_sent(arguments),
            None => arguments,
        };
        let req = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::str_val("2.0")),
            ("id", JsonValue::str_val(request_id)),
            ("method", JsonValue::str_val("tools/call")),
            (
                "params",
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val(tool_name)),
                    ("arguments", arguments),
                    (
                        "_meta",
                        JsonValue::obj(vec![(mcp::OP_ID_KEY, JsonValue::str_val(op_id))]),
                    ),
                ]),
            ),
        ]);
        let mut reply = match self.request_as(principal, participating, &req) {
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
        if let JsonValue::Object(fields) = &mut reply
            && let Some(JsonValue::Object(result)) = fields.get_mut("result")
            && let Some(envelope) = result.get_mut("structuredContent")
        {
            let sent = std::mem::replace(envelope, JsonValue::Null);
            *envelope = Way::Back.reply(sent, method);
        }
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
        let args = Method::named(method).unwrap().contract().of_these(vec![
            ("root_name", JsonValue::str_val(op_id)),
            ("content", JsonValue::str_val(op_id)),
        ]);
        let (caller, args) = (Caller::local("a"), as_sent(method, args));
        match state.dispatch_method("fos", "r", &caller, true, op_id, method, &args) {
            DispatchOutcome::Reply(reply) => reply,
            _ => panic!("no reply to {op_id}"),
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
            let args = Method::named(method).unwrap().contract().of_these(args);
            let who = ["a", "b", "c"][(random >> 50) as usize % 3];
            let before = WHOLE_VIEWS.get();
            let who = Caller::local(who);
            let reply = state.dispatch_method("fos", "r", &who, true, &op_id, method, &args);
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
                &Caller::local("probe"),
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
        let last = fs::read(&view).unwrap();
        fail(&[View, View, View]);
        let reply = request(&mut state, "v1", "atlas.rebuild");
        assert_eq!(code(&reply), "ATLAS_NOT_SAVED");
        assert!(!in_log(&state, "v1"));
        assert_eq!(code(&request(&mut state, "s4", "session.register")), "ok");
        assert!(in_log(&state, "s4"));
        assert_eq!(refusals(&mut state), [ATLAS_FILE]);
        assert_eq!(fs::read(&view).unwrap(), last);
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

    #[test]
    fn busy_depot_store_returns_workspace_busy_not_damage() {
        let (root, jail) = profile("depot_busy");
        let workspace = root.with_extension("workspace");
        fs::create_dir(&workspace).unwrap();
        let depot_dir = root.join("depot");
        fs::create_dir_all(&depot_dir).unwrap();

        // Hold the Depot directory lock from outside: `open_depot` via `workspace_init`
        // must return `WORKSPACE_BUSY` (retryable) without falling through to `read_hosted`
        // (waiting once, ~5s, not twice) and without reporting integrity damage.
        let held = fs::File::open(&depot_dir).unwrap();
        held.lock().unwrap();
        let start = Instant::now();
        let busy = workspace_init(&root, &workspace, 100, 2, 1).unwrap_err();
        let waited = start.elapsed();
        assert_eq!(busy.code, "WORKSPACE_BUSY", "got {busy:?}");
        assert!(
            waited < Duration::from_secs(9),
            "open_depot waited twice ({waited:?})"
        );
        let env = busy.to_envelope();
        let err_obj = env.get("error").unwrap();
        assert_eq!(err_obj.get("retryable"), Some(&JsonValue::Bool(true)));
        assert_eq!(err_obj.get("retry_after_ms"), Some(&JsonValue::Int(250)));

        // Releasing the directory lock lets the exact same call succeed cleanly.
        held.unlock().unwrap();
        drop(held);
        workspace_init(&root, &workspace, 100, 2, 1).unwrap();

        // Same check on an already-open `HostedState` invoking `depot.publish`:
        // lock contention on `depot.put` returns `WORKSPACE_BUSY`, never damage.
        let mut state = HostedState::open(jail).unwrap();
        let held = fs::File::open(&depot_dir).unwrap();
        held.lock().unwrap();
        let reply = request(&mut state, "p1", "depot.publish");
        assert_eq!(code(&reply), "WORKSPACE_BUSY", "got {reply:?}");
        assert_eq!(
            reply.get("error").and_then(|e| e.get("retryable")),
            Some(&JsonValue::Bool(true))
        );
        held.unlock().unwrap();
        drop(held);
        assert_eq!(code(&request(&mut state, "p1", "depot.publish")), "ok");

        fs::remove_dir_all(&workspace).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod lease_tests {
    use super::*;
    use crate::witness::DiskStep::{Rename, Sync, SyncDir, View, Write};
    use crate::witness::settle_tests::{CLOCK, WHOLE_READS, profile, work_counts};
    use crate::witness::settle_tests::{add, all_failed, fail, fail_after};
    use crate::workflow::workspace_init;
    use std::os::unix::fs::MetadataExt;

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
        pub(super) root: PathBuf,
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
            self.call_as(&Caller::local(who), method, &JsonValue::obj(args))
        }

        /// The same call from an agent at a socket.
        pub(super) fn agent(&mut self, who: &str, method: &str, args: &JsonValue) -> JsonValue {
            let caller = Caller {
                operator: false,
                ..Caller::local(who)
            };
            self.call_as(&caller, method, args)
        }

        pub(super) fn call_as(
            &mut self,
            who: &Caller,
            method: &str,
            args: &JsonValue,
        ) -> JsonValue {
            self.ops += 1;
            let op_id = format!("{}-{}", who.principal, self.ops);
            self.call_as_op(who, &op_id, method, args)
        }

        pub(super) fn call_op(
            &mut self,
            who: &str,
            op_id: &str,
            method: &str,
            args: Vec<(&str, JsonValue)>,
        ) -> JsonValue {
            self.call_as_op(&Caller::local(who), op_id, method, &JsonValue::obj(args))
        }

        pub(super) fn call_as_op(
            &mut self,
            who: &Caller,
            op_id: &str,
            method: &str,
            args: &JsonValue,
        ) -> JsonValue {
            let known = self.state.witness.records().len();
            let (state, args) = (&mut self.state, as_sent(method, args.clone()));
            match state.dispatch_method("fos", "r", who, true, op_id, method, &args) {
                DispatchOutcome::Reply(reply) => {
                    self.judge(method, &reply, known);
                    reply
                }
                _ => panic!("no reply to {op_id}"),
            }
        }

        /// Whatever a test asks for: the audit has a rule for each new record
        /// (`fos-hvqp0.1`), and a reply that names the state of the view gives the
        /// digest that the log gives (`fos-zckc7.13`). The receipt of the request holds
        /// the reply, so the digest is the one before it. A stored receipt has the one
        /// of its time, and `atlas.rebuild` can stop at an earlier record.
        fn judge(&self, method: &str, reply: &JsonValue, known: usize) {
            let records = self.state.witness.records();
            for rec in records.get(known..).unwrap_or_default() {
                assert!(crate::audit::has_rule(rec), "{method}: {rec:?}");
            }
            let of = |key| reply.get("data").and_then(|data| data.get(key));
            if method == "atlas.rebuild" || of("replayed") == Some(&JsonValue::Bool(true)) {
                return;
            }
            let new = records.last().filter(|_| records.len() > known);
            let receipt =
                new.is_some_and(|rec| crate::witness::is_request_done(rec.kind, &rec.payload));
            let before = &records[..records.len() - usize::from(receipt)];
            for name in ["atlas_cut_digest", "cut_digest"] {
                if let Some(shown) = of(name).and_then(JsonValue::as_str) {
                    let rebuilt = HostedAtlas::rebuild_from_records(before).unwrap();
                    assert_eq!(shown, rebuilt.cut_digest(), "{method}");
                }
            }
        }

        pub(super) fn restart(&mut self) {
            let jail = ProfileJail::open(&self.root).unwrap();
            self.state = HostedState::open_with_workspace(jail, self.ws.clone()).unwrap();
        }

        pub(super) fn remove(mut self) {
            self.state.reap_all_services();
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
            (
                "budget.carve",
                vec![("agent", text("a")), ("amount", JsonValue::Int(100))],
            ),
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
        assert_eq!(fs::read(&view).unwrap(), saved);
        plane.remove();
    }

    /// The saved view is whole at every moment. No query writes it, and a rebuild that
    /// fails leaves the last one (`fos-j446s`).
    #[test]
    fn fos_j446s_a_rebuild_never_loses_the_saved_view() {
        let mut plane = Plane::new("view");
        let view = plane.root.join(ATLAS_FILE);
        // Its bytes, which file it is and when it changed: a reader that empties it and
        // writes the same bytes again is seen too.
        let seen = || {
            let of = fs::metadata(&view).unwrap();
            let when = (of.ino(), of.ctime(), of.ctime_nsec());
            (fs::read(&view).unwrap(), when)
        };
        let send = |plane: &mut Plane, op_id: &str, args: Vec<(&str, JsonValue)>| {
            let (who, args) = (Caller::local("a"), JsonValue::obj(args));
            let method = "atlas.rebuild";
            let args = as_sent(method, args);
            let state = &mut plane.state;
            match state.dispatch_method("fos", "r", &who, true, op_id, method, &args) {
                DispatchOutcome::Reply(reply) => reply,
                _ => panic!("no reply to {op_id}"),
            }
        };
        let through = |n: u64| vec![("through_seq", JsonValue::Int(n as i64))];
        let number = |reply: &JsonValue, key: &str| {
            let data = reply.get("data").unwrap();
            data.get(key).and_then(JsonValue::as_u64)
        };
        // The file is what the log gives at the record that it names.
        let whole = |plane: &Plane| {
            let saved = HostedAtlas::saved_seq(&plane.state.jail, ATLAS_FILE).unwrap();
            let records = &plane.state.witness.records()[..saved as usize];
            let atlas = HostedAtlas::rebuild_from_records(records).unwrap();
            let expected = atlas.to_query_json().to_canonical_string() + "\n";
            assert_eq!(fs::read_to_string(&view).unwrap(), expected);
            saved
        };
        let head = |plane: &Plane| plane.state.witness.head_seq();

        // What writes nothing.
        assert_eq!(code(&plane.ask("a", "lease.acquire", "p")), "ok");
        let (before, end) = (seen(), head(&plane));
        let old = vec![("reset_view", JsonValue::Bool(true))];
        let reply = plane.call("a", "workspace.atlas", old);
        assert_eq!(code(&reply), "INVALID_ARGUMENT", "{reply:?}");
        for method in ["atlas.query", "workspace.atlas", "workspace.situation"] {
            assert_eq!(code(&plane.call("a", method, vec![])), "ok", "{method}");
        }
        let tried = send(&mut plane, "try", vec![("dry_run", JsonValue::Bool(true))]);
        assert_eq!(number(&tried, "applied_seq"), Some(end), "{tried:?}");
        assert!(number(&tried, "replaced_seq") < Some(end), "{tried:?}");
        let ahead = send(&mut plane, "ahead", through(end + 1));
        assert_eq!(code(&ahead), "ATLAS_CUT_AHEAD");
        assert_eq!(reply::exit_code(&ahead), 4);
        assert_eq!((seen(), head(&plane)), (before, end));

        // A step fails before the new view has its name.
        for (nth, step) in [View, Write, Sync, Rename].into_iter().enumerate() {
            let path = format!("p{nth}");
            assert_eq!(code(&plane.ask("a", "lease.acquire", &path)), "ok");
            let (before, end) = (seen(), head(&plane));
            fail(&[step]);
            let reply = send(&mut plane, "fails", vec![]);
            assert!(all_failed(), "{step:?}");
            assert_eq!(code(&reply), "ATLAS_NOT_SAVED", "{step:?}: {reply:?}");
            let wrote = reply.get("error").and_then(|e| e.get("wrote"));
            assert_eq!(wrote, Some(&JsonValue::str_val("none")), "{step:?}");
            assert_eq!((seen(), head(&plane)), (before, end), "{step:?}");
            whole(&plane);
        }
        // And one after that.
        assert_eq!(code(&plane.ask("a", "lease.acquire", "last")), "ok");
        fail(&[SyncDir]);
        let reply = send(&mut plane, "fails", vec![]);
        assert!(all_failed());
        assert_eq!(code(&reply), "OUTCOME_UNKNOWN", "{reply:?}");
        assert_eq!(whole(&plane), head(&plane));

        // The same request again gets its receipt, and nothing is done.
        let end = head(&plane);
        let first = send(&mut plane, "once", through(end));
        assert_eq!(number(&first, "applied_seq"), Some(end), "{first:?}");
        let matched = first.get("data").and_then(|d| d.get("matched_live_cut"));
        assert_eq!(matched, Some(&JsonValue::Bool(true)));
        assert_eq!((whole(&plane), head(&plane)), (end, end + 1));
        let before = seen();
        plane.restart();
        let started = seen();
        assert_ne!(before, started, "a server saves the view when it starts");
        let again = send(&mut plane, "once", through(end));
        let receipt = again.get("data").and_then(|d| d.get("receipt"));
        assert_eq!(receipt, first.get("data"), "{again:?}");
        let other = send(&mut plane, "once", through(1));
        assert_eq!(code(&other), "IDEMPOTENCY_CONFLICT");
        assert_eq!((seen(), head(&plane)), (started, end + 1));

        // Without room for the receipt it is done, and can be done again.
        fail_after(1, &[Write]);
        let reply = send(&mut plane, "no-receipt", vec![]);
        assert!(all_failed());
        assert_eq!(code(&reply), "ok", "{reply:?}");
        assert!(format!("{reply:?}").contains("RECEIPT_NOT_RECORDED"));
        let reply = send(&mut plane, "no-receipt", vec![]);
        assert_eq!(number(&reply, "replaced_seq"), Some(end + 1), "{reply:?}");

        // Somebody else wrote to the log, and the file is damaged.
        for damage in ["", "{", "{\"applied_seq\":\"x\"}\n", "\u{0}\u{0}"] {
            let jail = ProfileJail::open(&plane.root).unwrap();
            let mut log = HostedWitness::open(&jail, WITNESS_FILE).unwrap();
            let end = add(&mut log, "other").unwrap();
            drop(log);
            fs::write(&view, damage).unwrap();
            let reply = send(&mut plane, &format!("after-{end}"), vec![]);
            assert_eq!(number(&reply, "applied_seq"), Some(end), "{reply:?}");
            assert_eq!(number(&reply, "replaced_seq"), None, "{reply:?}");
            assert_eq!(whole(&plane), end);
        }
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
        let preview = || ("dry_run", JsonValue::Bool(true));

        let mut plane = super::approval_tests::with_key("inc");
        let secret_val = "a-value-that-is-long";
        let secrets_log = plane.root.join("secrets-witness.log");
        assert!(fs::metadata(&secrets_log).unwrap().len() > 0);

        let calls = [
            (
                "budget.carve",
                vec![("agent", text("a")), ("amount", JsonValue::Int(200))],
            ),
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
            ("promote", vec![branch("f"), preview()]),
            ("promote", vec![branch("f")]),
            ("fork", vec![branch("g")]),
            ("discard", vec![branch("g"), preview()]),
            ("discard", vec![branch("g")]),
            ("undo", vec![preview()]),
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
                ("key_epoch", JsonValue::Int(1)),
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
                ("key_epoch", JsonValue::Int(1)),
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
                ("key_epoch", JsonValue::Int(1)),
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
                ("key_epoch", JsonValue::Int(1)),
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
                ("key_epoch", JsonValue::Int(1)),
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
                        let ttl = ttl.filter(|_| method != RELEASE);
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
    use crate::witness::DiskStep::{Cut, Rename, Sync, Write};
    use crate::witness::WitnessRecord;
    use crate::witness::settle_tests::{all_failed, fail, fail_after};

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

    pub(super) fn ask_for(
        plane: &mut Plane,
        id: &str,
        nonce: &str,
        ttl_ms: i64,
        method: &str,
        effect: Args,
    ) -> JsonValue {
        let effect = as_sent(method, JsonValue::obj(effect)).to_canonical_string();
        let who = asker(method);
        let args = vec![
            ("operation_id", JsonValue::str_val(id)),
            ("effect_method", JsonValue::str_val(method)),
            ("effect_args", JsonValue::str_val(effect)),
            ("compensation_summary", JsonValue::str_val("undo")),
            ("presence_nonce", JsonValue::str_val(nonce)),
            ("ttl_ms", JsonValue::Int(ttl_ms)),
        ];
        plane.call(who, "approval.challenge", args)
    }

    /// Who asks for the approval of such a request, and sends it.
    fn asker(method: &str) -> &'static str {
        match method.starts_with("workspace.") {
            true => "ann",
            false => OWNER,
        }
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
        args.push(("approval_op_id", JsonValue::str_val(id)));
        plane.call(asker(method), method, args)
    }

    pub(super) fn vote(
        plane: &mut Plane,
        who: &str,
        challenge: &JsonValue,
        approved: bool,
    ) -> String {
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
    pub(super) fn status(plane: &mut Plane, id: &str) -> &'static str {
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

        let promote = || vec![("branch", JsonValue::str_val("b"))];
        data(&plane.call("ann", "workspace.fork", promote()));
        let method = "workspace.promote";
        let challenge = data(&ask_for(&mut plane, "pr", "pr", HOUR_MS, method, promote()));
        assert_eq!(vote(&mut plane, "bob", &challenge, true), "ok");
        data(&send(&mut plane, method, promote(), "pr"));
        plane.restart();
        assert_eq!(status(&mut plane, "pr"), "spent");
        let again = send(&mut plane, method, promote(), "pr");
        assert_eq!(spent_by(&again).1, "COMMITTED");
        assert_eq!(status(&mut plane, "ap"), "ready");
        // Now actually use `ap` after its earlier spend+return cycle and restart.
        data(&commit(&mut plane, "ap", &first));
        assert_eq!(status(&mut plane, "ap"), "spent");
        plane.restart();
        assert_eq!(status(&mut plane, "ap"), "spent");
        assert_eq!(effects(&plane), 1);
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
            // Requests of older logs have no digest (`fos-zckc7.18`), and votes in them
            // do not say who asked.
            let known = ["method", "event", "request_digest_v1", "asked_by"];
            for key in fields.keys().filter(|k| !known.contains(&k.as_str())) {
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
        damaged(1, "asked_by", Some(JsonValue::str_val("eve")));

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
            started_by: OWNER.into(),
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
            let told = data(&plane.call("bob", "approval.status", args.clone()));
            for key in ["effect", "effect_identity", "canonical_digest"] {
                assert_eq!(told.get(key), asked.get(key), "{id} {key}");
            }
            // What a vote needs is only for people (`fos-9is0m.1`).
            assert_eq!(told.get("presence_nonce"), asked.get("presence_nonce"));
            let agent = Caller {
                operator: false,
                ..Caller::local("bob")
            };
            let (op_id, args) = (format!("agent-{n}"), JsonValue::obj(args));
            let state = &mut plane.state;
            let DispatchOutcome::Reply(told) =
                state.dispatch_method("fos", "r", &agent, true, &op_id, "approval.status", &args)
            else {
                panic!("no reply");
            };
            let told = data(&told);
            assert_eq!(told.get("effect"), asked.get("effect"), "{id}");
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
        // For the same request, only the one who asked can use it.
        for n in [0, 6] {
            let (method, mut args) = requests[n].clone();
            args.push(("approval_op_id", JsonValue::str_val(format!("a{n}"))));
            let reply = plane.call("cat", method, args);
            assert_eq!(code(&reply), MISMATCH, "a{n}: {reply:?}");
            let evidence = reply.get("error").and_then(|e| e.get("evidence")).unwrap();
            assert_eq!(text(evidence, "asked_by"), asker(method), "a{n}");
        }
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

    /// The definitions say what a person has to approve. An agent that sends such a
    /// call without an approval learns how to ask for one, and nothing has happened.
    #[test]
    fn fos_zckc7_6_no_effect_begins_without_its_approval() {
        const SECRET: &str = "words-of-a-secret";
        let word = |s: &str| JsonValue::str_val(s);
        let mut plane = Plane::new("gate");
        fork(&mut plane, "safe");
        service(&mut plane, 10);
        introduce(&mut plane, "eve", "d");
        let trial = |plane: &Plane| {
            let mut args = nameserver(&head(plane), "10.0.0.54");
            args.extend([
                ("trial_id", word("t")),
                ("window_ms", JsonValue::Int(60_000)),
            ]);
            args
        };
        // The least that each method takes, about things that are not the caller's.
        let least = |plane: &Plane, contract: &Contract| {
            let needed = contract.params.iter().filter(|param| param.required);
            let mut args: Args = needed.map(|param| (param.name, word("x"))).collect();
            for (name, value) in &mut args {
                *value = match *name {
                    "branch" => word("safe"),
                    "name" => word("svc"),
                    "passphrase" | "value" => word(SECRET),
                    // A reference is for a client that has a session.
                    "client_id" => word("eve"),
                    "amount" | "epoch" | "compact_through_seq" | "expected_version" => {
                        JsonValue::Int(1)
                    }
                    "target_revision" => JsonValue::Int(0),
                    _ => continue,
                };
            }
            args.retain(|(name, _)| !["expected_head", "changes", "trial_id"].contains(name));
            if contract.params.iter().any(|param| param.name == "changes") {
                args.extend(trial(plane));
            }
            args.push(("clearance", word("private_secret")));
            args.push(("vault_key", word(SECRET)));
            contract.of_these(args)
        };
        for args in [vec![], vec![("vault_key", word(""))]] {
            let reply = plane.agent("eve", "crash.unlock-vault", &JsonValue::obj(args));
            assert_eq!(code(&reply), "INVALID_ARGUMENT", "{reply:?}");
        }
        let files = |plane: &Plane| {
            let entries = fs::read_dir(&plane.ws).unwrap();
            let mut names: Vec<_> = entries.map(|e| e.unwrap().file_name()).collect();
            names.sort();
            names
        };
        let (evaluated, others): (Vec<_>, Vec<_>) = CONTRACTS
            .iter()
            .filter(|contract| contract.authority.asks())
            .partition(|contract| contract.method == Method::ConfigTrialEval);
        for contract in others.into_iter().chain(evaluated) {
            let name = contract.name;
            if contract.method == Method::ConfigTrialEval {
                let args = trial(&plane);
                data(&plane.call(OWNER, "config.trial.start", args));
            }
            // Only this name may change the setting.
            let who = match name {
                "config.commit" | "config.rollback" | "config.trial.start" => OWNER,
                _ => "eve",
            };
            let args = least(&plane, contract);
            let before = (plane.state.log_ends(), files(&plane));
            let reply = plane.agent(who, name, &args);
            assert_eq!(code(&reply), "APPROVAL_REQUIRED", "{name}: {reply:?}");
            assert!(!format!("{reply:?}").contains(SECRET), "{name}: {reply:?}");
            let evidence = reply.get("error").and_then(|e| e.get("evidence"));
            let evidence = evidence.unwrap();
            assert_eq!(text(evidence, "effect_method"), name);
            if contract.dry_run {
                let JsonValue::Object(mut args) = args else {
                    panic!("{name}")
                };
                args.insert("dry_run".into(), JsonValue::Bool(true));
                let told = data(&plane.agent(who, name, &JsonValue::Object(args)));
                let needed = told.get("needs_approval");
                assert_eq!(needed, Some(&JsonValue::Bool(true)), "{name}");
            }
            assert_eq!((plane.state.log_ends(), files(&plane)), before, "{name}");
            assert_eq!(plane.state.services["svc"].state, "ready", "{name}");
        }

        // What belongs to the caller needs nobody else, unless it goes over others.
        let token = Some("live-token".to_owned());
        plane.state.services.get_mut("svc").unwrap().active_token = token;
        let yes = || JsonValue::Bool(true);
        let branch = || ("branch", word("safe"));
        let ann = || ("agent", word("ann"));
        for (who, method, args, needed) in [
            (
                "ann",
                "workspace.promote",
                vec![branch(), ("force", yes())],
                true,
            ),
            ("ann", "workspace.promote", vec![branch()], false),
            ("ann", "workspace.undo", vec![ann(), ("force", yes())], true),
            ("bob", "workspace.undo", vec![ann()], true),
            ("ann", "workspace.undo", vec![ann()], false),
            ("ann", "capsule.assemble", vec![], false),
            ("ann", "crash.unlock-vault", vec![("lock", yes())], false),
            ("eve", "service.token", vec![("name", word("svc"))], true),
            (OWNER, "service.token", vec![("name", word("svc"))], false),
            (OWNER, "service.stop", vec![("name", word("svc"))], false),
        ] {
            let reply = plane.agent(who, method, &JsonValue::obj(args));
            let expected = if needed { "APPROVAL_REQUIRED" } else { "ok" };
            assert_eq!(code(&reply), expected, "{who} {method}: {reply:?}");
            let told = format!("{reply:?}").contains("live-token");
            // Whoever stops the service learns which token is worth nothing now.
            let worthless = plane.state.revoked_service_tokens.contains("live-token");
            assert_eq!(worthless, method == "service.stop", "{who} {method}");
            let may_know = worthless || (who, method) == (OWNER, "service.token");
            assert_eq!(told, may_know, "{who} {method}");
        }
        plane.remove();
    }

    /// Nobody can look up the passphrase of a server that was given none.
    #[test]
    fn fos_zckc7_6_a_vault_without_a_passphrase_stays_locked() {
        let mut plane = Plane::new("nopass");
        // Older versions had the first one built in. No source has the whole text.
        for guess in [["frankenos", "operator", "unlock"].join("-"), "x".into()] {
            let given = vec![("passphrase", JsonValue::str_val(&*guess))];
            let reply = plane.call(OWNER, "secret.unlock", given);
            assert_eq!(code(&reply), "PASSPHRASE_NOT_SET", "{guess}: {reply:?}");
        }
        let key = ["secret_id", "value"].map(|name| (name, JsonValue::str_val("k")));
        let reply = plane.call(OWNER, "secret.add", key.to_vec());
        assert_ne!(code(&reply), "ok", "{reply:?}");
        plane.remove();
    }

    pub(super) fn words(given: &[(&'static str, &str)]) -> Args {
        let given = given.iter();
        given.map(|(k, v)| (*k, JsonValue::str_val(*v))).collect()
    }

    /// The server starts, and somebody opens its vault.
    fn open_vault(plane: &mut Plane) {
        let jail = ProfileJail::open(&plane.root).unwrap();
        let state = HostedState::open_internal(jail, Some(plane.ws.clone()), Some("pass"));
        plane.state = state.unwrap();
        data(&plane.call(OWNER, "secret.unlock", words(&[("passphrase", "pass")])));
    }

    /// A plane with the secret `key`.
    pub(super) fn with_key(name: &str) -> Plane {
        let mut plane = Plane::new(name);
        open_vault(&mut plane);
        let key = words(&[("secret_id", "key"), ("value", "a-value-that-is-long")]);
        data(&plane.call(OWNER, "secret.add", key));
        plane
    }

    /// The log takes the record of a change of the vault, and the disk does not let
    /// the new file take its place. The change holds, `plane.doctor` says what is
    /// left, and the first request that can does it.
    #[test]
    fn fos_phl4l_2_the_server_finishes_a_change_of_its_vault() {
        let mut plane = with_key("vault-late");
        let rotate = |plane: &mut Plane, version| {
            let mut args = words(&[("secret_id", "key"), ("value", "another-that-is-long")]);
            args.push(("expected_version", JsonValue::Int(version)));
            let reply = plane.call(OWNER, "secret.rotate", args);
            assert!(all_failed(), "{reply:?}");
            reply
        };
        let waiting = |plane: &mut Plane| {
            let logs = data(&plane.call(OWNER, "plane.doctor", vec![]));
            let logs = logs.get("logs").and_then(|logs| logs.get("not_writable"));
            assert!(all_failed());
            logs.unwrap().to_canonical_string()
        };
        // The first of the two names is the one of the pending file.
        fail_after(1, &[Rename]);
        data(&rotate(&mut plane, 1));
        fail(&[Rename]);
        let left = waiting(&mut plane);
        assert!(left.contains("\"secrets-custody.sealed\""), "{left}");
        // The request tries at its beginning, and the change tries once more.
        fail(&[Rename, Rename]);
        assert_eq!(code(&rotate(&mut plane, 2)), "WITNESS_ERROR");
        assert_eq!(waiting(&mut plane), "[]");
        data(&rotate(&mut plane, 2));
        open_vault(&mut plane);
        data(&rotate(&mut plane, 3));
        // The log may have this one, and the reply does not say that nothing was
        // written. The next request finds out.
        fail_after(1, &[Sync, Cut]);
        let reply = rotate(&mut plane, 4);
        assert_eq!(code(&reply), "OUTCOME_UNKNOWN");
        let error = reply.get("error").unwrap();
        assert_eq!(error.get("wrote"), Some(&JsonValue::str_val("unknown")));
        // No log keeps the name of this call, so its status would be "NotFound".
        let fix = error.get("fix").and_then(JsonValue::as_array).unwrap();
        let fix: Vec<_> = fix.iter().map(|step| text(step, "command")).collect();
        assert_eq!(fix, ["fos doctor --json", "fos secret list"]);
        data(&rotate(&mut plane, 4));
        plane.remove();
    }

    /// A new session of an agent, as the server knows it later.
    pub(super) fn introduce(plane: &mut Plane, who: &str, digest: &str) -> Caller {
        let caller = Caller {
            operator: false,
            introduces: Some((digest.into(), None)),
            ..Caller::local(who)
        };
        let none = JsonValue::obj(vec![]);
        let session = data(&plane.call_as(&caller, "session.register", &none));
        Caller {
            session: Some(text(&session, "session_id")),
            introduces: None,
            ..caller
        }
    }

    fn end(plane: &mut Plane, who: &Caller) {
        data(&plane.call_as(who, "session.end", &JsonValue::obj(vec![])));
    }

    /// Two signatures with `key` for `ann`.
    fn issue(id: &str) -> Args {
        let mut args = words(&[
            ("ref_id", id),
            ("client_id", "ann"),
            ("secret_id", "key"),
            ("allowed_destination", "https://api.example"),
        ]);
        args.push(("remaining_uses", JsonValue::Int(2)));
        args
    }

    fn sign(plane: &mut Plane, who: &Caller, more: &[(&'static str, &str)]) -> String {
        let mut args = words(&[
            ("ref_id", "r"),
            ("destination", "https://api.example"),
            ("payload_digest", "blake3:00"),
        ]);
        args.extend(words(more));
        code(&plane.call_as(who, "secret.sign", &JsonValue::obj(args))).to_owned()
    }

    /// Everyone can read a reference in the log, so its text proves nothing.
    #[test]
    fn fos_zckc7_19_a_reference_works_for_the_session_that_got_it() {
        const MOVED: &str = "SESSION_BINDING_MISMATCH";
        let mut plane = with_key("reference");
        let early = plane.call(OWNER, "secret.issue-ref", issue("r"));
        assert_eq!(code(&early), "SESSION_NOT_FOUND", "{early:?}");

        let first = introduce(&mut plane, "ann", "d1");
        let eve = introduce(&mut plane, "eve", "d2");
        let issued = data(&plane.call(OWNER, "secret.issue-ref", issue("r")));
        assert_eq!(Some(text(&issued, "session_id")), first.session);
        assert_eq!(sign(&mut plane, &eve, &[]), "UNKNOWN_CREDENTIAL_REF");
        assert_eq!(sign(&mut plane, &first, &[]), "ok");

        end(&mut plane, &first);
        let second = introduce(&mut plane, "ann", "d3");
        assert_ne!(first.session, second.session);
        assert_eq!(sign(&mut plane, &second, &[]), MOVED);
        let number = first.session.clone().unwrap();
        let claim = [("session_binding", number.as_str())];
        assert_eq!(sign(&mut plane, &second, &claim), "INVALID_ARGUMENT");
        let nobody = Caller {
            session: None,
            ..second
        };
        assert_eq!(sign(&mut plane, &nobody, &[]), MOVED);
        // A socket refuses the ended session. Here it shows that no refusal was a use.
        assert_eq!(sign(&mut plane, &first, &[]), "ok");
        assert_eq!(sign(&mut plane, &first, &[]), "CREDENTIAL_REF_EXHAUSTED");

        open_vault(&mut plane);
        assert_eq!(sign(&mut plane, &first, &[]), "UNKNOWN_CREDENTIAL_REF");
        plane.remove();
    }

    /// A person approves a reference for one agent, not for whoever has its name later.
    #[test]
    fn fos_zckc7_19_an_approval_names_the_session_that_gets_the_reference() {
        let method = "secret.issue-ref";
        let mut plane = with_key("reference-asked");
        let early = ask_for(&mut plane, "early", "n0", HOUR_MS, method, issue("r"));
        assert_eq!(code(&early), "SESSION_NOT_FOUND", "{early:?}");

        let first = introduce(&mut plane, "ann", "d1");
        for (id, nonce) in [("kept", "n1"), ("late", "n2")] {
            let asked = ask_for(&mut plane, id, nonce, HOUR_MS, method, issue("r"));
            assert_eq!(vote(&mut plane, "bob", &data(&asked), true), "ok");
        }
        data(&send(&mut plane, method, issue("r"), "kept"));
        end(&mut plane, &first);
        introduce(&mut plane, "ann", "d2");
        let late = send(&mut plane, method, issue("r"), "late");
        assert_eq!(code(&late), MISMATCH, "{late:?}");
        assert_eq!(status(&mut plane, "late"), "ready");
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
        let approved = {
            let (jail, now) = (&plane.state.jail, plane.state.workspace_now().unwrap());
            promotion_effect(profile, jail, &now, &plane.ws, "safe", "ann", false).unwrap()
        };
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

    #[test]
    fn fos_approval_list_five_states_matches_status_and_survives_restart() {
        let mut plane = Plane::new("approval-list-5");
        let h = head(&plane);

        // 1. Waiting (no votes).
        let ch_wait = data(&ask(&mut plane, "op-wait", "n-wait", HOUR_MS));
        // 2. Voted, but not enough (denied vote -> admitted_count 0, ready false).
        let ch_deny = data(&ask(&mut plane, "op-deny", "n-deny", HOUR_MS + 1_000));
        assert_eq!(vote(&mut plane, "bob", &ch_deny, false), "ok");
        // 3. Ready (admitted vote -> ready_for_execution true).
        let ch_ready = data(&ask(&mut plane, "op-ready", "n-ready", HOUR_MS + 2_000));
        assert_eq!(vote(&mut plane, "bob", &ch_ready, true), "ok");
        // 4. Used (approved and spent).
        let ch_used = data(&ask(&mut plane, "op-used", "n-used", HOUR_MS + 3_000));
        assert_eq!(vote(&mut plane, "bob", &ch_used, true), "ok");
        data(&commit(&mut plane, "op-used", &h));
        // 5. Expired (short TTL that has already passed).
        let _ch_exp = data(&ask(&mut plane, "op-exp", "n-exp", 1));
        std::thread::sleep(Duration::from_millis(15));

        let check_all = |plane: &mut Plane, label: &str| {
            let list = data(&plane.call("op", "approval.list", vec![]));
            assert_eq!(
                list.get("waiting_for_decision").and_then(JsonValue::as_u64),
                Some(2),
                "{label}: waiting_for_decision: {list:?}"
            );
            assert_eq!(
                list.get("ready_to_use").and_then(JsonValue::as_u64),
                Some(1),
                "{label}: ready_to_use: {list:?}"
            );
            assert_eq!(
                list.get("total").and_then(JsonValue::as_u64),
                Some(3),
                "{label}: total: {list:?}"
            );
            assert_eq!(
                list.get("truncated").and_then(JsonValue::as_bool),
                Some(false),
                "{label}: truncated"
            );
            assert_eq!(
                list.get("others_count").and_then(JsonValue::as_u64),
                Some(0),
                "{label}: others_count"
            );
            let entries = list
                .get("entries")
                .and_then(JsonValue::as_array)
                .expect("entries");
            let ids: Vec<&str> = entries
                .iter()
                .map(|e| e.get("operation_id").and_then(JsonValue::as_str).unwrap())
                .collect();
            assert_eq!(ids, vec!["op-wait", "op-deny", "op-ready"], "{label}");

            // Every shared field equals `approval.status`, and no bulky/sensitive fields leak.
            for entry in entries {
                let id = entry
                    .get("operation_id")
                    .and_then(JsonValue::as_str)
                    .unwrap();
                let st = data(&plane.call(
                    "op",
                    "approval.status",
                    vec![("operation_id", JsonValue::str_val(id))],
                ));
                assert_eq!(
                    entry.get("operation_id"),
                    st.get("operation_id"),
                    "{label} {id}"
                );
                assert_eq!(
                    entry.get("proposer_id"),
                    st.get("proposer_id"),
                    "{label} {id}"
                );
                assert_eq!(
                    entry.get("effect_method"),
                    st.get("effect").and_then(|e| e.get("method")),
                    "{label} {id}"
                );
                assert_eq!(
                    entry.get("effect_identity"),
                    st.get("effect_identity"),
                    "{label} {id}"
                );
                assert_eq!(
                    entry.get("expires_at_ms"),
                    st.get("expires_at_ms"),
                    "{label} {id}"
                );
                assert_eq!(
                    entry.get("admitted_count"),
                    st.get("admitted_count"),
                    "{label} {id}"
                );
                assert_eq!(
                    entry.get("ready_for_execution"),
                    st.get("ready_for_execution"),
                    "{label} {id}"
                );
                for forbidden in ["effect", "compensation_summary", "presence_nonce", "files"] {
                    assert!(
                        entry.get(forbidden).is_none(),
                        "{label}: short form must omit `{forbidden}`: {entry:?}"
                    );
                }
            }

            // Clock before `issued_at_ms` counts for nothing (`approvals.md:64`).
            let before_issued = ch_wait
                .get("expires_at_ms")
                .and_then(JsonValue::as_u64)
                .unwrap()
                .saturating_sub(HOUR_MS as u64)
                .saturating_sub(1);
            let early = plane
                .state
                .approval_list_data(&Caller::local("op"), before_issued);
            assert_eq!(early.get("total").and_then(JsonValue::as_u64), Some(0));
            assert_eq!(
                early
                    .get("entries")
                    .and_then(JsonValue::as_array)
                    .map(<[_]>::len),
                Some(0)
            );
        };

        check_all(&mut plane, "live");
        plane.restart();
        check_all(&mut plane, "restarted");
        plane.remove();
    }

    #[test]
    fn fos_approval_list_agent_vs_operator_visibility() {
        let mut plane = Plane::new("approval-list-vis");
        let eff = JsonValue::obj(vec![("vault_key", JsonValue::str_val("vault-key-vis"))])
            .to_canonical_string();
        let mut args = |who: &str, id: &str, nonce: &str| {
            let req = vec![
                ("operation_id", JsonValue::str_val(id)),
                ("effect_method", JsonValue::str_val("crash.unlock-vault")),
                ("effect_args", JsonValue::str_val(&eff)),
                ("compensation_summary", JsonValue::str_val("undo")),
                ("presence_nonce", JsonValue::str_val(nonce)),
                ("ttl_ms", JsonValue::Int(HOUR_MS)),
            ];
            data(&plane.call(who, "approval.challenge", req))
        };
        let _a = args("ann", "op-ann", "n-ann");
        let _b = args("bob", "op-bob", "n-bob");

        let call_as = |plane: &mut Plane, who: &str, operator: bool| -> JsonValue {
            let caller = Caller {
                operator,
                ..Caller::local(who)
            };
            let DispatchOutcome::Reply(rep) = plane.state.dispatch_method(
                "fos",
                "r",
                &caller,
                true,
                &format!("list-{who}-{operator}"),
                "approval.list",
                &JsonValue::obj(vec![]),
            ) else {
                panic!("no reply");
            };
            data(&rep)
        };

        let ann = call_as(&mut plane, "ann", false);
        assert_eq!(ann.get("total").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(ann.get("others_count").and_then(JsonValue::as_u64), Some(1));
        assert!(!ann.to_canonical_string().contains("op-bob"));
        assert!(!ann.to_canonical_string().contains("\"bob\""));

        let bob = call_as(&mut plane, "bob", false);
        assert_eq!(bob.get("total").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(bob.get("others_count").and_then(JsonValue::as_u64), Some(1));
        assert!(!bob.to_canonical_string().contains("op-ann"));
        assert!(!bob.to_canonical_string().contains("\"ann\""));

        let op = call_as(&mut plane, "op", true);
        assert_eq!(op.get("total").and_then(JsonValue::as_u64), Some(2));
        assert_eq!(op.get("others_count").and_then(JsonValue::as_u64), Some(0));
        let proposers: Vec<&str> = op
            .get("entries")
            .and_then(JsonValue::as_array)
            .unwrap()
            .iter()
            .map(|e| e.get("proposer_id").and_then(JsonValue::as_str).unwrap())
            .collect();
        assert!(proposers.contains(&"ann") && proposers.contains(&"bob"));
        plane.remove();
    }

    #[test]
    fn fos_approval_list_marks_each_entry_with_its_own_proposer() {
        // Verifies `mark_approval_entry` attributes free-text fields per entry to that
        // entry's own proposer rather than a single shared author.
        let ann = HostedState::mark_approval_entry(
            JsonValue::obj(vec![
                ("operation_id", JsonValue::str_val("op-ann")),
                ("proposer_id", JsonValue::str_val("ann")),
                ("reason", JsonValue::str_val("ann text")),
            ]),
            "ann",
        );
        let bob = HostedState::mark_approval_entry(
            JsonValue::obj(vec![
                ("operation_id", JsonValue::str_val("op-bob")),
                ("proposer_id", JsonValue::str_val("bob")),
                ("reason", JsonValue::str_val("bob text")),
            ]),
            "bob",
        );
        let origin = |entry: &JsonValue| {
            entry
                .get("reason")
                .and_then(|r| r.get("value"))
                .and_then(|v| v.get("origin"))
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
        };
        assert_eq!(origin(&ann).as_deref(), Some("ann"));
        assert_eq!(origin(&bob).as_deref(), Some("bob"));
    }

    #[test]
    fn fos_approval_list_caps_at_50_ordered_with_truncated_marker() {
        let mut plane = Plane::new("approval-list-51");
        // Insert 51 active requests with reverse TTLs so ordering by (expires_at_ms, operation_id)
        // is verified rather than insertion order.
        for i in 1..=51i64 {
            let id = format!("op-cap-{i:02}");
            let nonce = format!("n-cap-{i:02}");
            let ttl = HOUR_MS + (52 - i) * 10_000;
            data(&ask(&mut plane, &id, &nonce, ttl));
        }
        let list = data(&plane.call("op", "approval.list", vec![]));
        assert_eq!(list.get("total").and_then(JsonValue::as_u64), Some(51));
        assert_eq!(
            list.get("waiting_for_decision").and_then(JsonValue::as_u64),
            Some(51)
        );
        assert_eq!(
            list.get("ready_to_use").and_then(JsonValue::as_u64),
            Some(0)
        );
        assert_eq!(
            list.get("truncated").and_then(JsonValue::as_bool),
            Some(true)
        );
        let entries = list
            .get("entries")
            .and_then(JsonValue::as_array)
            .expect("entries");
        assert_eq!(entries.len(), 50);
        // Earliest expiry (`op-cap-51`) comes first; latest (`op-cap-01`) is omitted.
        assert_eq!(
            entries[0].get("operation_id").and_then(JsonValue::as_str),
            Some("op-cap-51")
        );
        assert!(
            entries
                .iter()
                .all(|e| e.get("operation_id").and_then(JsonValue::as_str) != Some("op-cap-01"))
        );
        let mut prev = (0u64, "");
        for entry in entries {
            let exp = entry
                .get("expires_at_ms")
                .and_then(JsonValue::as_u64)
                .unwrap();
            let id = entry
                .get("operation_id")
                .and_then(JsonValue::as_str)
                .unwrap();
            assert!(
                (exp, id) >= prev,
                "entries must be sorted by (expires_at_ms, operation_id)"
            );
            prev = (exp, id);
        }
        plane.remove();
    }
}

/// What the server confirms comes from the log, so the next server knows it too
/// (`fos-zckc7.15`). And no operation id stops the server (`fos-zckc7.16`).
#[cfg(test)]
mod recorded_tests {
    use super::approval_tests::{ask_for, introduce, status, vote, words};
    use super::lease_tests::{Plane, code, dice};
    use super::*;
    use crate::witness::DiskStep::{Cut, Sync, SyncDir, Write};
    use crate::witness::settle_tests::{all_failed, fail, fail_after};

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
        granted: i64,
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
                granted: 1000,
                used: 0,
                budget_changes: 1,
                anchors: BTreeMap::new(),
            }
        }

        fn free(&self) -> i64 {
            self.granted - 100 - 50 - self.used - self.held.values().flatten().sum::<i64>()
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
        let kind = pick(0, 14);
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
                let window = 1_000 * (10 + number(12, 50));
                let args = vec![
                    ("trial_id", text(&id)),
                    expected_head,
                    change(key, value),
                    ("window_ms", JsonValue::Int(window)),
                ];
                after.pages.push(changed);
                after.trials.insert(id.clone());
                after.trial = Some((id, last, window));
                ("config.trial.start", args, expected)
            }
            6 | 7 => {
                let healthy = pick(12, 2) != 0;
                let expected = match after.trial.take() {
                    None => "NO_ACTIVE_TRIAL",
                    Some((_, back, _)) => {
                        if !healthy {
                            after.pages.push(notes.pages[back].clone());
                        }
                        "ok"
                    }
                };
                let args = vec![("health_credited", JsonValue::Bool(healthy))];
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
            12 => {
                let amount = 10 * (1 + number(12, 20));
                let overflow = pick(14, 6) == 0;
                let (sent, expected) = if overflow {
                    (JsonValue::from(u64::MAX), "CONSERVATION_VIOLATION")
                } else {
                    after.granted += amount;
                    after.budget_changes += 1;
                    (JsonValue::Int(amount), "ok")
                };
                ("exposure.grant", vec![("amount", sent)], expected)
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
            let span = int(trial, "deadline_ms") - int(trial, "started_ms");
            (id.to_owned(), back, span)
        });
        assert_eq!(running, notes.trial, "{at}");

        let budget_data = data(&plane.call(SYS, "exposure.status", vec![]));
        assert_eq!(
            budget_data.get("conserved"),
            Some(&JsonValue::Bool(true)),
            "{at}"
        );
        let budget = ["total_grant", "available", "spent", "live_capture_seq"]
            .map(|key| int(&budget_data, key));
        let expected = [
            notes.granted,
            notes.free(),
            notes.used,
            notes.budget_changes,
        ];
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
            "exposure.grant",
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

    /// `fos-zckc7.17`: after 850 units are spent, the owner adds 200 and a
    /// reservation of 150 succeeds; after a restart the numbers are the same.
    #[test]
    fn fos_zckc7_17_owner_grant_raises_provider_budget_across_restart() {
        let mut plane = Plane::new("grant-restart");
        data(&plane.call(
            "ann",
            "exposure.reserve",
            vec![
                ("res_id", text("r1")),
                ("max_exposure", JsonValue::Int(850)),
            ],
        ));
        data(&plane.call(
            "ann",
            "exposure.reconcile",
            vec![
                ("res_id", text("r1")),
                ("actual_usage", JsonValue::Int(850)),
            ],
        ));
        let exhausted = plane.call(
            "ann",
            "exposure.reserve",
            vec![
                ("res_id", text("r-before")),
                ("max_exposure", JsonValue::Int(1)),
            ],
        );
        assert_eq!(code(&exhausted), "INSUFFICIENT_AVAILABLE_BUDGET");

        let granted = plane.call(
            "op",
            "exposure.grant",
            vec![("amount", JsonValue::Int(200))],
        );
        assert_eq!(code(&granted), "ok", "{granted:?}");
        let g = data(&granted);
        assert_eq!(int(&g, "amount"), 200);
        assert_eq!(int(&g, "total_grant"), 1200);
        assert_eq!(int(&g, "available"), 200);
        assert_eq!(g.get("conserved"), Some(&JsonValue::Bool(true)));

        let reserved = plane.call(
            "ann",
            "exposure.reserve",
            vec![
                ("res_id", text("r2")),
                ("max_exposure", JsonValue::Int(150)),
            ],
        );
        assert_eq!(code(&reserved), "ok", "{reserved:?}");

        let check_status = |plane: &mut Plane| {
            let st = data(&plane.call("ann", "exposure.status", vec![]));
            assert_eq!(int(&st, "total_grant"), 1200);
            assert_eq!(int(&st, "spent"), 850);
            assert_eq!(int(&st, "unsettled_exposure_total"), 150);
            assert_eq!(int(&st, "available"), 50);
            assert_eq!(st.get("conserved"), Some(&JsonValue::Bool(true)));
            assert_eq!(int(&st, "live_capture_seq"), 5);
        };
        check_status(&mut plane);
        plane.restart();
        check_status(&mut plane);
        plane.remove();
    }

    /// `fos-zckc7.17`: a caller other than the owner is refused and nothing is
    /// recorded; an owner-approved call via `approval.challenge` + `approval.vote`
    /// succeeds and survives restart, while self-approval and approval theft fail closed.
    #[test]
    fn fos_zckc7_17_non_owner_refused_and_approved_grant_succeeds() {
        let mut plane = Plane::new("grant-auth");
        let before_records = plane.state.witness.records().len();

        // Agent without owner approval is refused; nothing is recorded or added.
        let refused = plane.agent(
            "ann",
            "exposure.grant",
            &JsonValue::obj(vec![("amount", JsonValue::Int(200))]),
        );
        assert_eq!(code(&refused), "APPROVAL_REQUIRED", "{refused:?}");
        assert_eq!(plane.state.witness.records().len(), before_records);
        let st = data(&plane.call("ann", "exposure.status", vec![]));
        assert_eq!(int(&st, "total_grant"), 1000);
        assert_eq!(int(&st, "available"), 850);
        assert_eq!(int(&st, "live_capture_seq"), 1);

        // Agent asks for approval; cannot self-approve; person approves; another agent
        // cannot steal the approval; proposer completes the grant and it survives restart.
        let asked = data(&plane.agent(
            "ann",
            "approval.challenge",
            &JsonValue::obj(vec![
                ("operation_id", text("grant-200")),
                ("effect_method", text("exposure.grant")),
                ("effect_args", text(r#"{"amount":"200"}"#)),
                ("compensation_summary", text("none")),
                ("presence_nonce", text("nonce-grant")),
                ("ttl_ms", JsonValue::Int(3_600_000)),
            ]),
        ));
        let digest = asked.get("canonical_digest").unwrap().clone();
        let vote_args = vec![
            ("operation_id", text("grant-200")),
            ("presence_nonce", text("nonce-grant")),
            ("signed_challenge_digest", digest),
            ("presented_compensation_summary", text("none")),
            ("approved", JsonValue::Bool(true)),
        ];
        let self_vote = plane.call("ann", "approval.vote", vote_args.clone());
        assert_eq!(
            code(&self_vote),
            "DEPENDENT_REVIEWER_REFUSED",
            "{self_vote:?}"
        );

        let approved = plane.call("bob", "approval.vote", vote_args);
        assert_eq!(code(&approved), "ok", "{approved:?}");

        // Another agent cannot steal ann's approved grant.
        let stolen = plane.agent(
            "eve",
            "exposure.grant",
            &JsonValue::obj(vec![
                ("amount", JsonValue::Int(200)),
                ("approval_op_id", text("grant-200")),
            ]),
        );
        assert_eq!(code(&stolen), "APPROVAL_EFFECT_MISMATCH", "{stolen:?}");

        // Proposer uses the owner's approval and the grant is recorded.
        let done = plane.agent(
            "ann",
            "exposure.grant",
            &JsonValue::obj(vec![
                ("amount", JsonValue::Int(200)),
                ("approval_op_id", text("grant-200")),
            ]),
        );
        assert_eq!(code(&done), "ok", "{done:?}");
        assert_eq!(int(&data(&done), "total_grant"), 1200);
        plane.restart();
        let st_after = data(&plane.call("ann", "exposure.status", vec![]));
        assert_eq!(int(&st_after, "total_grant"), 1200);
        assert_eq!(int(&st_after, "available"), 1050);
        assert_eq!(st_after.get("conserved"), Some(&JsonValue::Bool(true)));
        plane.remove();
    }

    /// `fos-zckc7.17`: an overflowing grant is refused before anything is recorded
    /// (never wrapping negative), and a damaged grant record is refused as damage, not zero.
    #[test]
    fn fos_zckc7_17_overflow_refused_before_record_and_damaged_grant_refused() {
        let mut plane = Plane::new("grant-overflow");
        let before_records = plane.state.witness.records().len();

        // Immediate overflow from 1000 + u64::MAX is refused before recording for both owner and agent.
        let owner_ov = plane.call(
            "op",
            "exposure.grant",
            vec![("amount", JsonValue::from(u64::MAX))],
        );
        assert_eq!(code(&owner_ov), "CONSERVATION_VIOLATION", "{owner_ov:?}");
        assert_eq!(plane.state.witness.records().len(), before_records);

        let agent_ov = plane.agent(
            "ann",
            "exposure.grant",
            &JsonValue::obj(vec![("amount", JsonValue::from(u64::MAX))]),
        );
        assert_eq!(code(&agent_ov), "CONSERVATION_VIOLATION", "{agent_ov:?}");
        assert_eq!(plane.state.witness.records().len(), before_records);

        // Granting up to exact u64::MAX succeeds without negative wrapping and survives restart.
        let to_max = u64::MAX - 1000;
        let max_reply = plane.call(
            "op",
            "exposure.grant",
            vec![("amount", JsonValue::from(to_max))],
        );
        assert_eq!(code(&max_reply), "ok", "{max_reply:?}");
        assert_eq!(
            data(&max_reply)
                .get("total_grant")
                .and_then(JsonValue::as_u64),
            Some(u64::MAX)
        );
        assert_eq!(
            data(&max_reply)
                .get("available")
                .and_then(JsonValue::as_u64),
            Some(u64::MAX - 150)
        );
        plane.restart();
        let st = data(&plane.call("op", "exposure.status", vec![]));
        assert_eq!(
            st.get("total_grant").and_then(JsonValue::as_u64),
            Some(u64::MAX)
        );
        assert_eq!(
            st.get("available").and_then(JsonValue::as_u64),
            Some(u64::MAX - 150)
        );
        assert_eq!(st.get("conserved"), Some(&JsonValue::Bool(true)));

        // Adding 1 more now overflows and is refused before recording.
        let before_plus_one = plane.state.witness.records().len();
        let plus_one = plane.call("op", "exposure.grant", vec![("amount", JsonValue::Int(1))]);
        assert_eq!(code(&plus_one), "CONSERVATION_VIOLATION", "{plus_one:?}");
        assert_eq!(plane.state.witness.records().len(), before_plus_one);
        plane.remove();

        // Damaged grant records in Witness must be refused as ChainTampered, never treated as 0.
        let damaged_payloads = [
            JsonValue::obj(vec![("method", text("exposure.grant"))]),
            JsonValue::obj(vec![
                ("method", text("exposure.grant")),
                ("amount", JsonValue::Null),
            ]),
            JsonValue::obj(vec![
                ("method", text("exposure.grant")),
                ("amount", text("200")),
            ]),
            JsonValue::obj(vec![
                ("method", text("exposure.grant")),
                ("amount", JsonValue::Int(-5)),
            ]),
            JsonValue::obj(vec![
                ("method", text("exposure.grant")),
                ("amount", JsonValue::from(u64::MAX)),
            ]),
        ];
        for (idx, payload) in damaged_payloads.into_iter().enumerate() {
            let mut bad_plane = Plane::new(&format!("grant-dmg-{idx}"));
            bad_plane
                .state
                .witness
                .append("op-dmg", "op", WitnessKind::OpCommit, payload)
                .unwrap();
            let err = Recorded::from_records(bad_plane.state.witness.records());
            assert!(
                matches!(err, Err(PlaneError::ChainTampered(_))),
                "damaged payload #{idx} must fail as ChainTampered, got {err:?}"
            );
            let reopened = HostedState::open(bad_plane.state.jail.clone()).map(|_| ());
            assert!(
                matches!(reopened, Err(PlaneError::ChainTampered(_))),
                "reopening profile with damaged grant #{idx} must fail as ChainTampered, got {reopened:?}"
            );
            bad_plane.remove();
        }
    }

    /// `fos-zckc7.17` + `orders/lane1-sixth.md` Part 1: repeating `exposure.grant`
    /// with the same `op_id` and `amount` replays the stored receipt live and across
    /// restart without double-granting, while a different `amount` refuses
    /// `IDEMPOTENCY_CONFLICT`.
    #[test]
    fn fos_zckc7_17_repeat_grant_replays_receipt_without_double_granting() {
        let mut plane = Plane::new("grant-idem");
        let first = send(
            &mut plane,
            "op",
            "op-grant-idem-1",
            "exposure.grant",
            vec![("amount", JsonValue::Int(200))],
        );
        assert_eq!(code(&first), "ok", "{first:?}");
        let first_data = data(&first);
        assert_eq!(int(&first_data, "total_grant"), 1200);
        let ends_after_first = plane.state.log_ends();

        let repeat_live = send(
            &mut plane,
            "op",
            "op-grant-idem-1",
            "exposure.grant",
            vec![("amount", JsonValue::Int(200))],
        );
        assert_eq!(code(&repeat_live), "ok", "{repeat_live:?}");
        let live_data = data(&repeat_live);
        assert_eq!(live_data.get("replayed"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            live_data.get("request_compared"),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(live_data.get("receipt"), Some(&first_data));
        assert_eq!(plane.state.log_ends(), ends_after_first);

        let conflict = send(
            &mut plane,
            "op",
            "op-grant-idem-1",
            "exposure.grant",
            vec![("amount", JsonValue::Int(250))],
        );
        assert_eq!(code(&conflict), "IDEMPOTENCY_CONFLICT", "{conflict:?}");

        plane.restart();
        let repeat_after = send(
            &mut plane,
            "op",
            "op-grant-idem-1",
            "exposure.grant",
            vec![("amount", JsonValue::Int(200))],
        );
        assert_eq!(code(&repeat_after), "ok", "{repeat_after:?}");
        let after_data = data(&repeat_after);
        assert_eq!(after_data.get("replayed"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            after_data.get("request_compared"),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(after_data.get("receipt"), Some(&first_data));

        let st = data(&plane.call("op", "exposure.status", vec![]));
        assert_eq!(int(&st, "total_grant"), 1200);
        assert_eq!(st.get("conserved"), Some(&JsonValue::Bool(true)));
        plane.remove();
    }

    /// Catches `handle_plane_doctor` silently skipping unknown service states or
    /// skipping `crashed` services; verifies `stopped` stays `"passed"`, `crashed`
    /// fails with name (and crash_id when present), and unknown states yield `"did-not-run"`.
    #[test]
    fn fos_rel05_plane_doctor_service_state_matrix() {
        let mut plane = Plane::new("doctor-states");
        let liveness = |plane: &mut Plane| -> (String, String, String) {
            let doc = data(&plane.call("op", "plane.doctor", vec![]));
            let overall = doc
                .get("overall_status")
                .and_then(JsonValue::as_str)
                .unwrap()
                .to_string();
            let finding = doc
                .get("findings")
                .and_then(JsonValue::as_array)
                .unwrap()
                .iter()
                .find(|f| {
                    f.get("check_id").and_then(JsonValue::as_str)
                        == Some("service_process_liveness")
                })
                .unwrap();
            (
                overall,
                finding
                    .get("status")
                    .and_then(JsonValue::as_str)
                    .unwrap()
                    .to_string(),
                finding
                    .get("detail")
                    .and_then(JsonValue::as_str)
                    .unwrap()
                    .to_string(),
            )
        };

        let insert_svc = |plane: &mut Plane, name: &str, state: &str, region_id: u64| {
            plane.state.services.insert(
                name.into(),
                LiveService {
                    name: name.into(),
                    started_by: "op".into(),
                    state: state.into(),
                    region_id,
                    generation: 1,
                    restarts: 0,
                    pid: None,
                    svc_sock: None,
                    active_token: None,
                    child: None,
                },
            );
        };

        // Stopped service -> passed.
        insert_svc(&mut plane, "svc-stopped", "stopped", 1);
        let (overall, status, _) = liveness(&mut plane);
        assert_eq!((overall.as_str(), status.as_str()), ("passed", "passed"));

        // Unknown state -> never silently skipped, must report did-not-run.
        insert_svc(&mut plane, "svc-unknown", "mystery_state", 2);
        let (overall, status, detail) = liveness(&mut plane);
        assert_eq!(
            (overall.as_str(), status.as_str()),
            ("did-not-run", "did-not-run"),
            "unknown state must be did-not-run: {detail}"
        );
        assert!(detail.contains("svc-unknown") && detail.contains("mystery_state"));

        // Crashed service without crash record -> failed with service name.
        plane.state.services.remove("svc-unknown");
        insert_svc(&mut plane, "svc-crashed", "crashed", 3);
        let (overall, status, detail) = liveness(&mut plane);
        assert_eq!(
            (overall.as_str(), status.as_str()),
            ("failed", "failed"),
            "crashed state must fail: {detail}"
        );
        assert!(detail.contains("svc-crashed"));
        plane.remove();
    }

    /// Catches `handle_plane_doctor` misclassifying `closed` services: without a crash
    /// record of that region `closed` behaves like `stopped` (`passed`), with a crash
    /// record of that region (after `service.fault`) it reports `failed` naming the
    /// service and crash record ID, while `restarting` reports `did-not-run`.
    #[test]
    fn fos_rel05_plane_doctor_closed_and_restarting_states() {
        let mut plane = Plane::new("doctor-closed");
        let liveness = |plane: &mut Plane| -> (String, String, String) {
            let doc = data(&plane.call("op", "plane.doctor", vec![]));
            let overall = doc
                .get("overall_status")
                .and_then(JsonValue::as_str)
                .unwrap()
                .to_string();
            let finding = doc
                .get("findings")
                .and_then(JsonValue::as_array)
                .unwrap()
                .iter()
                .find(|f| {
                    f.get("check_id").and_then(JsonValue::as_str)
                        == Some("service_process_liveness")
                })
                .unwrap();
            (
                overall,
                finding
                    .get("status")
                    .and_then(JsonValue::as_str)
                    .unwrap()
                    .to_string(),
                finding
                    .get("detail")
                    .and_then(JsonValue::as_str)
                    .unwrap()
                    .to_string(),
            )
        };
        let insert_svc = |plane: &mut Plane, name: &str, state: &str, region_id: u64| {
            plane.state.services.insert(
                name.into(),
                LiveService {
                    name: name.into(),
                    started_by: "op".into(),
                    state: state.into(),
                    region_id,
                    generation: 1,
                    restarts: 0,
                    pid: None,
                    svc_sock: None,
                    active_token: None,
                    child: None,
                },
            );
        };

        // `restarting` -> `did-not-run`.
        insert_svc(&mut plane, "svc-restart", "restarting", 10);
        let (overall, status, detail) = liveness(&mut plane);
        assert_eq!(
            (overall.as_str(), status.as_str()),
            ("did-not-run", "did-not-run"),
            "restarting must be did-not-run: {detail}"
        );
        plane.state.services.remove("svc-restart");

        // `closed` without a crash record for that region -> same as `stopped` (`passed`).
        insert_svc(&mut plane, "svc-closed", "closed", 20);
        let (overall, status, detail) = liveness(&mut plane);
        assert_eq!(
            (overall.as_str(), status.as_str()),
            ("passed", "passed"),
            "closed without crash record must stay passed: {detail}"
        );

        // A crash record from a *different* region does not fail region 20.
        use std::os::unix::process::ExitStatusExt;
        plane.state.crashes.store_local_crash(CrashRecord::worker(
            "crash-fault-0001",
            CrashKind::ComponentFault,
            "service.svc-closed",
            std::process::ExitStatus::from_raw(9),
            19,
            1,
            "old-region",
        ));
        let (overall, status, detail) = liveness(&mut plane);
        assert_eq!(
            (overall.as_str(), status.as_str()),
            ("passed", "passed"),
            "crash record from earlier region must not fail region 20: {detail}"
        );

        // `closed` WITH a crash record for region 20 -> `failed`, naming service and crash_id.
        plane.state.crashes.store_local_crash(CrashRecord::worker(
            "crash-fault-0002",
            CrashKind::ComponentFault,
            "service.svc-closed",
            std::process::ExitStatus::from_raw(9),
            20,
            2,
            "faulted-region",
        ));
        let (overall, status, detail) = liveness(&mut plane);
        assert_eq!(
            (overall.as_str(), status.as_str()),
            ("failed", "failed"),
            "closed with crash record for same region must fail: {detail}"
        );
        assert!(
            detail.contains("svc-closed") && detail.contains("crash-fault-0002"),
            "detail must name service and crash_id: {detail}"
        );
        plane.remove();
    }

    /// Part A (`fos-ckj7`, `fos-a2p2`, `fos-qbvtt`): catches caller-supplied `now_tick`
    /// letting a caller confirm a guarded trial after its server wall-clock window has ended,
    /// instead of the server refusing confirmation and appending `guarded_trial_revert` as
    /// principal `hosted-plane`.
    #[test]
    fn fos_ckj7_trial_uses_server_clock_not_caller_now_tick() {
        let mut plane = Plane::new("trial-clock");
        plane.state.faults.lease_clock_ms = Some(100_000);
        let started = plane.call(
            NET,
            "config.trial.start",
            vec![
                ("trial_id", text("t-clock")),
                head(&plane),
                change(DNS, text("10.9.9.9")),
                ("window_ms", JsonValue::Int(5_000)),
            ],
        );
        assert_eq!(code(&started), "ok", "{started:?}");
        let sdata = data(&started);
        assert_eq!(int(&sdata, "started_ms"), 100_000);
        assert_eq!(int(&sdata, "deadline_ms"), 105_000);

        // Advance server clock past deadline_ms -> confirmation MUST be refused and the
        // server itself appends `guarded_trial_revert` as principal `hosted-plane`.
        plane.state.faults.lease_clock_ms = Some(105_001);
        let late_confirm = plane.call(
            NET,
            "config.trial.eval",
            vec![("health_credited", JsonValue::Bool(true))],
        );
        assert_eq!(code(&late_confirm), "NO_ACTIVE_TRIAL", "{late_confirm:?}");
        let rev = plane
            .state
            .config
            .history()
            .last()
            .expect("revert revision");
        assert_eq!(rev.kind, crate::config::BatchKind::GuardedTrialRevert);
        assert_eq!(rev.principal, "hosted-plane");
        // Bounds check: window_ms outside 1_000..=86_400_000 is refused before recording.
        let before_bounds = plane.state.witness.records().len();
        for bad_window in [0_i64, 999, 86_400_001] {
            let refused = plane.call(
                NET,
                "config.trial.start",
                vec![
                    ("trial_id", text(&format!("bad-{bad_window}"))),
                    head(&plane),
                    change(DNS, text("10.9.9.8")),
                    ("window_ms", JsonValue::Int(bad_window)),
                ],
            );
            assert_eq!(
                code(&refused),
                "SCHEMA_VIOLATION",
                "{bad_window}: {refused:?}"
            );
        }
        assert_eq!(plane.state.witness.records().len(), before_bounds);

        // Confirmation at exact deadline_ms still succeeds.
        plane.state.faults.lease_clock_ms = Some(200_000);
        let started_ok = plane.call(
            NET,
            "config.trial.start",
            vec![
                ("trial_id", text("t-exact")),
                head(&plane),
                change(DNS, text("10.8.8.8")),
                ("window_ms", JsonValue::Int(1_000)),
            ],
        );
        assert_eq!(code(&started_ok), "ok", "{started_ok:?}");
        plane.state.faults.lease_clock_ms = Some(201_000);
        let exact_confirm = plane.call(
            NET,
            "config.trial.eval",
            vec![("health_credited", JsonValue::Bool(true))],
        );
        assert_eq!(code(&exact_confirm), "ok", "{exact_confirm:?}");
        assert_eq!(
            plane.state.config.effective(DNS),
            Some(&ConfigValue::Text("10.8.8.8".into()))
        );
        plane.remove();
    }

    /// Part A.3: clock step backward (`now < started_ms`) and forward jump (`now > deadline_ms`)
    /// both treat the trial as ended and append `guarded_trial_revert` as `hosted-plane`.
    #[test]
    fn fos_ckj7_clock_step_back_and_jump_ahead_revert_trial() {
        for (tag, jump_to) in [("step-back", 99_999_u64), ("jump-ahead", 500_000_u64)] {
            let mut plane = Plane::new(&format!("trial-{tag}"));
            plane.state.faults.lease_clock_ms = Some(100_000);
            data(&plane.call(
                NET,
                "config.trial.start",
                vec![
                    ("trial_id", text(tag)),
                    head(&plane),
                    change(DNS, text("10.77.77.77")),
                    ("window_ms", JsonValue::Int(10_000)),
                ],
            ));
            plane.state.faults.lease_clock_ms = Some(jump_to);
            let confirm = plane.call(
                NET,
                "config.trial.eval",
                vec![("health_credited", JsonValue::Bool(true))],
            );
            assert_eq!(code(&confirm), "NO_ACTIVE_TRIAL", "{tag}: {confirm:?}");
            let rev = plane.state.config.history().last().expect("revert");
            assert_eq!(
                rev.kind,
                crate::config::BatchKind::GuardedTrialRevert,
                "{tag}"
            );
            assert_eq!(rev.principal, "hosted-plane", "{tag}");
            assert_eq!(
                plane.state.config.effective(DNS),
                Some(&ConfigValue::Text("10.0.0.53".into())),
                "{tag}"
            );
            plane.remove();
        }
    }

    /// Part A.4: logs from older `main` carrying only `deadline_tick` still open and
    /// never expire on the clock; they end only via explicit `config.trial.eval` using
    /// `health_credited` alone.
    #[test]
    fn fos_ckj7_legacy_deadline_tick_log_opens_and_ends_only_by_eval() {
        for (tag, confirm_it) in [("legacy-confirm", true), ("legacy-revert", false)] {
            let mut plane = Plane::new(tag);
            let prev = plane.state.config.authority_head().to_owned();
            let changes =
                BTreeMap::from([(DNS.to_owned(), ConfigValue::Text("10.66.66.66".into()))]);
            // Append an exact legacy `deadline_tick`-only guarded_trial record directly.
            let revision = plane.state.config.revision() + 1;
            let mut input = format!("FOS-CFG-V1\0{prev}\0{revision}\0{NET}\0guarded_trial\0");
            for (k, v) in &changes {
                input.push_str(k);
                input.push('=');
                input.push_str(&v.canonical_repr());
                input.push('\n');
            }
            let new_head = blake3_hex(input.as_bytes());
            let legacy_payload = JsonValue::obj(vec![
                ("method", text("config.commit")),
                ("batch_kind", text("guarded_trial")),
                ("revision", JsonValue::Int(revision as i64)),
                ("prev_head", text(&prev)),
                ("new_head", text(&new_head)),
                ("changes", JsonValue::obj(vec![(DNS, text("10.66.66.66"))])),
                ("trial_id", text("legacy-t")),
                ("deadline_tick", JsonValue::Int(5)),
            ]);
            plane
                .state
                .witness
                .append(
                    "trial-start:legacy-t",
                    NET,
                    WitnessKind::OpCommit,
                    legacy_payload,
                )
                .unwrap();

            // Reopen with wall clock far in the future -> legacy trial stays Pending!
            plane.restart();
            let shown = data(&plane.call(SYS, "config.get", vec![]));
            let active = shown.get("active_trial").expect("active_trial");
            assert_eq!(active.get("outcome"), Some(&text("pending")), "{tag}");
            assert_eq!(active.get("started_ms"), Some(&JsonValue::Null), "{tag}");
            assert_eq!(active.get("deadline_ms"), Some(&JsonValue::Null), "{tag}");
            assert_eq!(
                plane.state.config.effective(DNS),
                Some(&ConfigValue::Text("10.66.66.66".into())),
                "{tag}"
            );

            // Ends only on explicit `config.trial.eval` with `health_credited`.
            let eval = data(&plane.call(
                NET,
                "config.trial.eval",
                vec![("health_credited", JsonValue::Bool(confirm_it))],
            ));
            let expected_outcome = if confirm_it { "confirmed" } else { "reverted" };
            let expected_dns = if confirm_it {
                "10.66.66.66"
            } else {
                "10.0.0.53"
            };
            assert_eq!(eval.get("outcome"), Some(&text(expected_outcome)), "{tag}");
            assert_eq!(
                plane.state.config.effective(DNS),
                Some(&ConfigValue::Text(expected_dns.into())),
                "{tag}"
            );
            plane.remove();
        }
    }

    /// Part A.5: a failing disk while writing the automatic `guarded_trial_revert`
    /// leaves nothing half-done, and the next request retries cleanly.
    #[test]
    fn fos_ckj7_failing_disk_during_auto_revert_leaves_nothing_half_done_and_retries() {
        for (tag, steps, expected_code) in [
            ("write-fail", &[Write][..], "IO_ERROR"),
            ("sync-cut", &[Sync, Cut][..], "OUTCOME_UNKNOWN"),
        ] {
            let mut plane = Plane::new(&format!("trial-disk-{tag}"));
            plane.state.faults.lease_clock_ms = Some(100_000);
            data(&plane.call(
                NET,
                "config.trial.start",
                vec![
                    ("trial_id", text("t-disk")),
                    head(&plane),
                    change(DNS, text("10.55.55.55")),
                    ("window_ms", JsonValue::Int(2_000)),
                ],
            ));
            let seq_before = plane.state.witness.head_seq();
            plane.state.faults.lease_clock_ms = Some(103_000);

            fail(steps);
            let failed = plane.call(
                NET,
                "config.trial.eval",
                vec![("health_credited", JsonValue::Bool(true))],
            );
            fail(&[]);
            assert_eq!(code(&failed), expected_code, "{tag}: {failed:?}");
            if expected_code == "IO_ERROR" {
                assert_eq!(
                    failed.get("error").and_then(|e| e.get("wrote")),
                    Some(&text("none")),
                    "{tag}"
                );
                assert_eq!(plane.state.witness.head_seq(), seq_before, "{tag}");
                assert!(plane.state.config.pending_trial().is_some(), "{tag}");
            }

            // Next request retries cleanly, reverts as `hosted-plane`, and matches log replay.
            let after = data(&plane.call(SYS, "config.get", vec![]));
            assert_eq!(
                after
                    .get("active_trial")
                    .and_then(|t| t.get("outcome"))
                    .and_then(JsonValue::as_str),
                Some("reverted"),
                "{tag}: {after:?}"
            );
            assert_eq!(
                plane.state.config.effective(DNS),
                Some(&ConfigValue::Text("10.0.0.53".into())),
                "{tag}"
            );
            let rev = plane.state.config.history().last().expect("revert rev");
            assert_eq!(rev.principal, "hosted-plane", "{tag}");
            assert_eq!(
                plane.state.config,
                config_from(plane.state.witness.records()).unwrap(),
                "{tag}"
            );
            plane.remove();
        }
    }

    /// Catches `config.trial.start` accepting a `trial_id` whose `trial-revert:<id>`
    /// op_id was already used by a client in an older log (before `trial-revert:` was
    /// reserved), which would later make automatic revert fail with `OperationTaken`
    /// on every request and on profile reopen.
    #[test]
    fn fos_ckj7_trial_start_refuses_preexisting_trial_revert_op_id() {
        let mut plane = Plane::new("trial-revert-taken");
        // Seed a pre-Part-A client operation occupying `trial-revert:taken`.
        plane
            .state
            .witness
            .append(
                "trial-revert:taken",
                "alice",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![("method", text("zone.register"))]),
            )
            .unwrap();
        plane.restart();

        let dry = plane.call(
            NET,
            "config.trial.start",
            vec![
                ("trial_id", text("taken")),
                head(&plane),
                change(DNS, text("10.77.77.77")),
                ("window_ms", JsonValue::Int(2_000)),
                ("dry_run", JsonValue::Bool(true)),
            ],
        );
        assert_eq!(code(&dry), "OP_ID_CONFLICT", "{dry:?}");

        let real = plane.call(
            NET,
            "config.trial.start",
            vec![
                ("trial_id", text("taken")),
                head(&plane),
                change(DNS, text("10.77.77.77")),
                ("window_ms", JsonValue::Int(2_000)),
            ],
        );
        assert_eq!(code(&real), "OP_ID_CONFLICT", "{real:?}");
        assert_eq!(
            real.get("error")
                .and_then(|e| e.get("evidence"))
                .and_then(|d| d.get("op_id"))
                .and_then(JsonValue::as_str),
            Some("trial-revert:taken")
        );
        assert!(plane.state.config.pending_trial().is_none());
        plane.restart();
        plane.remove();
    }

    /// Part B: catches opening a profile ignoring `.old-<zone>-<pid>-<n>` and
    /// `.stage-<zone>-<pid>-<n>` leftovers under `<workspace>/zones/` after a power cut
    /// during zone replacement (losing the zone when `dest` is missing, or leaving stray dirs).
    #[test]
    fn part_b_reopen_settles_zone_replace_leftovers_across_every_cut() {
        let mut plane = Plane::new("zone-cuts");
        let zones = plane.ws.join("zones");
        fs::create_dir_all(&zones).unwrap();

        // Cut 1a: staging leftover beside existing zone -> keep zone, discard stage.
        fs::create_dir_all(zones.join("zone-a")).unwrap();
        fs::write(zones.join("zone-a/v"), "v1").unwrap();
        fs::create_dir_all(zones.join(".stage-zone-a-999-1")).unwrap();
        fs::write(zones.join(".stage-zone-a-999-1/v"), "partial").unwrap();

        // Cut 1b: staging leftover with no prior zone -> discard stage, zone stays absent.
        fs::create_dir_all(zones.join(".stage-zone-b-999-2")).unwrap();
        fs::write(zones.join(".stage-zone-b-999-2/v"), "partial").unwrap();

        // Cut 2: cut between `dest -> old` and `stage -> dest` (hyphenated zone name `zone-0`) ->
        // no `zone-0`, `.old-zone-0-999-3` has "v1", `.stage-zone-0-999-3` has "v2" ->
        // must put `.old-*` back at `zone-0` and discard `.stage-*`!
        fs::create_dir_all(zones.join(".old-zone-0-999-3")).unwrap();
        fs::write(zones.join(".old-zone-0-999-3/v"), "v1").unwrap();
        fs::create_dir_all(zones.join(".stage-zone-0-999-3")).unwrap();
        fs::write(zones.join(".stage-zone-0-999-3/v"), "v2").unwrap();

        // Cut 3: cut after `stage -> dest`, before discarding `.old-*` ->
        // `zone-c` has "v2", `.old-zone-c-999-4` has "v1" -> keep "v2", discard `.old-*`!
        fs::create_dir_all(zones.join("zone-c")).unwrap();
        fs::write(zones.join("zone-c/v"), "v2").unwrap();
        fs::create_dir_all(zones.join(".old-zone-c-999-4")).unwrap();
        fs::write(zones.join(".old-zone-c-999-4/v"), "v1").unwrap();

        plane.restart();

        assert_eq!(
            fs::read_to_string(zones.join("zone-a/v")).unwrap(),
            "v1",
            "cut 1a: existing zone-a must stay intact"
        );
        assert!(
            !zones.join("zone-b").exists(),
            "cut 1b: staged-only zone-b must stay absent"
        );
        assert_eq!(
            fs::read_to_string(zones.join("zone-0/v"))
                .expect("cut 2: missing zone-0 must be restored from .old-zone-0-999-3"),
            "v1"
        );
        assert_eq!(
            fs::read_to_string(zones.join("zone-c/v")).unwrap(),
            "v2",
            "cut 3: present zone-c must keep v2"
        );
        let mut remaining: Vec<String> = fs::read_dir(&zones)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        remaining.sort();
        assert_eq!(
            remaining,
            vec!["zone-0", "zone-a", "zone-c"],
            "all .old-* and .stage-* leftovers must be settled"
        );
        plane.remove();
    }

    /// Part B review #2: catches a second plane (with its own profile on the same workspace)
    /// deleting `.stage-*` while the first plane holds the lock on `zones/` during staging.
    #[test]
    fn part_b_review_2_locked_zones_dir_skips_cleanup() {
        let plane1 = Plane::new("zone-lock-1");
        let zones = plane1.ws.join("zones");
        fs::create_dir_all(zones.join(".stage-zone-a-999-1")).unwrap();
        fs::write(zones.join(".stage-zone-a-999-1/f"), "in-progress").unwrap();

        // Hold the flock on `zones/` as plane 1 would while materializing.
        let lock_file = fs::File::open(&zones).unwrap();
        lock_file.try_lock().unwrap();

        // Open a SECOND profile on the SAME workspace while the lock is held.
        let profile2 = std::env::temp_dir().join(format!(
            "fos-zone-lock-p2-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&profile2).unwrap();
        let jail2 = ProfileJail::open(&profile2).unwrap();
        let _state2 = HostedState::open_with_workspace(jail2, plane1.ws.clone())
            .expect("second profile must open cleanly while zones/ is locked");

        assert_eq!(
            fs::read_to_string(zones.join(".stage-zone-a-999-1/f"))
                .expect("held lock must prevent second profile from deleting in-flight .stage-*"),
            "in-progress"
        );
        drop(lock_file);

        // Once the lock is released, opening settles the abandoned stage cleanly.
        let jail2b = ProfileJail::open(&profile2).unwrap();
        let _state2b = HostedState::open_with_workspace(jail2b, plane1.ws.clone()).unwrap();
        assert!(!zones.join(".stage-zone-a-999-1").exists());
        fs::remove_dir_all(&profile2).unwrap();
        plane1.remove();
    }

    /// Part B review #3: catches `open_internal` failing to start when `zones` in the
    /// user's workspace is a regular file or has an ambiguous/unsettled cleanup error,
    /// and verifies `oci.materialize` retries cleanup and refuses before creating `.stage-*`.
    #[test]
    fn part_b_review_3_zones_file_or_error_never_blocks_startup_and_materialize_retries() {
        // (a) `zones` is a regular file in the user's workspace -> plane starts cleanly, file untouched.
        let mut plane = Plane::new("zone-user-file");
        fs::write(plane.ws.join("zones"), "my-project-file").unwrap();
        plane.restart();
        assert_eq!(
            fs::read_to_string(plane.ws.join("zones")).unwrap(),
            "my-project-file"
        );
        let doc = data(&plane.call("ann", "plane.doctor", vec![]));
        let not_writable = doc
            .get("logs")
            .and_then(|l| l.get("not_writable"))
            .and_then(JsonValue::as_array)
            .unwrap();
        assert!(
            !not_writable
                .iter()
                .any(|e| e.get("store").and_then(JsonValue::as_str) == Some("zones")),
            "regular file named zones needs no cleanup and should not report error: {not_writable:?}"
        );
        plane.remove();

        // (b) Cleanup error (ambiguous multi-PID `.old-*`) -> plane STILL starts and reports it,
        //     and `oci.materialize` retries cleanup before staging and refuses without creating `.stage-*`.
        let mut plane = Plane::new("zone-ambig-open");
        let zones = plane.ws.join("zones");
        fs::create_dir_all(zones.join(".old-z1-100-1")).unwrap();
        fs::write(zones.join(".old-z1-100-1/v"), "a").unwrap();
        fs::create_dir_all(zones.join(".old-z1-200-2")).unwrap();
        fs::write(zones.join(".old-z1-200-2/v"), "b").unwrap();

        // Publish a minimal OCI image (two 512-byte zero tar blocks) so `oci.materialize` reaches staging/cleanup.
        let tar = [0u8; 1024];
        let layer = OciLayer {
            sha256: fos_kernel_crypto::sha256::sha256(&tar),
            archive: &tar,
        };
        let offer = plane
            .state
            .depot
            .import_oci_layers(DEFAULT_OCI_DOMAIN, &[layer], "op-oci-seed", "ann")
            .unwrap();
        plane
            .state
            .depot
            .publish_root("app", &offer.pub_id, &offer.digest, offer.generation, false)
            .unwrap();

        plane.restart();
        let doc = data(&plane.call("ann", "plane.doctor", vec![]));
        let not_writable = doc
            .get("logs")
            .and_then(|l| l.get("not_writable"))
            .and_then(JsonValue::as_array)
            .unwrap();
        assert!(
            not_writable
                .iter()
                .any(|e| e.get("store").and_then(JsonValue::as_str) == Some("zones")),
            "plane.doctor must report unsettled zones cleanup error: {not_writable:?}"
        );

        let mat = plane.call(
            "ann",
            "oci.materialize",
            vec![("image", text("app")), ("zone", text("z1"))],
        );
        assert_ne!(
            code(&mat),
            "ok",
            "oci.materialize must refuse ambiguous zone z1: {mat:?}"
        );
        assert!(
            !fs::read_dir(&zones).unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".stage-")),
            "oci.materialize must refuse before creating any .stage-* dir"
        );
        assert!(zones.join(".old-z1-100-1").is_dir() && zones.join(".old-z1-200-2").is_dir());
        assert!(!zones.join("z1").exists());
        plane.remove();
    }

    /// #58875: ambiguous `.old-*` leftovers for `zone-x` must refuse `oci.materialize`
    /// only for `zone-x` (with actionable remediation text), let unrelated `zone-y`
    /// proceed, leave both `zone-x` leftovers intact, and keep `plane.doctor` naming them.
    #[test]
    fn part_b_58875_ambiguous_zone_only_refuses_that_zone_with_remediation() {
        let mut plane = Plane::new("zone-ambig-scoped");
        let zones = plane.ws.join("zones");
        fs::create_dir_all(zones.join(".old-zone-x-100-1")).unwrap();
        fs::write(zones.join(".old-zone-x-100-1/v"), "from-100").unwrap();
        fs::create_dir_all(zones.join(".old-zone-x-200-2")).unwrap();
        fs::write(zones.join(".old-zone-x-200-2/v"), "from-200").unwrap();

        let tar = [0u8; 1024];
        let layer = OciLayer {
            sha256: fos_kernel_crypto::sha256::sha256(&tar),
            archive: &tar,
        };
        let offer = plane
            .state
            .depot
            .import_oci_layers(DEFAULT_OCI_DOMAIN, &[layer], "op-oci-58875", "ann")
            .unwrap();
        plane
            .state
            .depot
            .publish_root("app", &offer.pub_id, &offer.digest, offer.generation, false)
            .unwrap();

        plane.restart();

        // Unrelated `zone-y` must materialize cleanly while leaving `zone-x`'s leftovers intact.
        let mat_y = plane.call(
            "ann",
            "oci.materialize",
            vec![("image", text("app")), ("zone", text("zone-y"))],
        );
        assert_eq!(
            mat_y.get("ok").and_then(JsonValue::as_bool),
            Some(true),
            "oci.materialize of unrelated zone-y must succeed: {mat_y:?}"
        );
        assert!(zones.join("zone-y").is_dir());

        // Ambiguous `zone-x` must be refused with clear instructions.
        let mat_x = plane.call(
            "ann",
            "oci.materialize",
            vec![("image", text("app")), ("zone", text("zone-x"))],
        );
        assert_eq!(
            mat_x.get("ok").and_then(JsonValue::as_bool),
            Some(false),
            "oci.materialize of ambiguous zone-x must be refused: {mat_x:?}"
        );
        let msg = mat_x
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        assert!(
            msg.contains(
                "rename the copy that you want to zone-x, and move the others out of zones/"
            ),
            "refusal for zone-x must state remediation clearly, got: {msg:?}"
        );

        // Both leftovers of `zone-x` remain untouched, no `.stage-*`, no `zone-x`.
        assert!(!zones.join("zone-x").exists());
        assert_eq!(
            fs::read_to_string(zones.join(".old-zone-x-100-1/v")).unwrap(),
            "from-100"
        );
        assert_eq!(
            fs::read_to_string(zones.join(".old-zone-x-200-2/v")).unwrap(),
            "from-200"
        );
        assert!(
            !fs::read_dir(&zones).unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".stage-")),
            "no .stage-* directory may be left behind"
        );

        // `plane.doctor` still names `zone-x` and both leftovers even after `zone-y` succeeded.
        let doc = data(&plane.call("ann", "plane.doctor", vec![]));
        let zones_entry = doc
            .get("logs")
            .and_then(|l| l.get("not_writable"))
            .and_then(JsonValue::as_array)
            .unwrap()
            .iter()
            .find(|e| e.get("store").and_then(JsonValue::as_str) == Some("zones"))
            .expect("plane.doctor must keep reporting unsettled zones entry");
        let reason = zones_entry
            .get("reason")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        assert!(
            reason.contains("zone-x")
                && reason.contains(".old-zone-x-100-1")
                && reason.contains(".old-zone-x-200-2"),
            "plane.doctor must name zone-x and both leftovers, got: {reason:?}"
        );

        plane.remove();
    }

    /// #58896 point 3: refusal records for unknown keys and remote password attempts must
    /// use reserved `system/...` principals that no client session (and no delegated key)
    /// can ever register, and `system/init` must be equally unregistrable by any session.
    #[test]
    fn part_d_58896_3_system_principals_reserved_from_sessions_and_used_for_refusals() {
        let mut plane = Plane::new("sys-principals");
        with_secret_and_key(&mut plane);

        // Trigger unknown-key refusals and remote password login refusal (including bad username).
        let _ = plane.call("op", "identity.auth", words(&[("key_id", "no-such-key")]));
        let _ = plane.call(
            "op",
            "identity.may-approve",
            words(&[("key_id", "no-such-key")]),
        );
        let mut missing_bind = bind("m");
        missing_bind[0].1 = text("no-such-key");
        let _ = plane.call("op", "identity.bind-agent", missing_bind);
        let _ = plane.call(
            "op",
            "identity.password-login",
            words(&[("username", "alice")]),
        );
        assert!(
            plane
                .state
                .identity
                .authenticate_password_remote("bad\0user")
                .is_err()
        );

        // Collect every principal recorded by those 5 refusals plus `system/init`.
        let recs = plane.state.identity.witness().records();
        let mut actors: Vec<String> = recs[recs.len() - 5..]
            .iter()
            .map(|r| r.principal.clone())
            .collect();
        actors.push("system/init".to_string());

        for actor in &actors {
            assert!(
                actor.starts_with("system/"),
                "internal refusal actor `{actor}` must live under reserved `system/` prefix"
            );
            // Prove NO socket session can ever register this principal name.
            let secret = crate::session::new_secret().unwrap();
            let frame = JsonValue::obj(vec![
                ("request_id", text("r-sys")),
                ("surface", text("fos")),
                ("principal", text(actor)),
                ("session", text(&secret)),
                ("method", text("session.register")),
            ]);
            let reply =
                match plane
                    .state
                    .answer("fos", &frame, false, crate::session::Peer::default())
                {
                    DispatchOutcome::Reply(v) => v,
                    _ => panic!("expected synchronous refusal for `{actor}`"),
                };
            assert_eq!(
                code(&reply),
                "INVALID_ARGUMENT",
                "session.register must refuse reserved principal `{actor}`: {reply:?}"
            );
        }

        // Also prove a delegated key cannot claim a `system/` principal.
        let del = plane.call(
            "op",
            "identity.delegate",
            words(&[
                ("delegator_key_id", "l"),
                ("new_key_id", "k-sys"),
                ("agent_principal", "system/spoof"),
                ("pubkey_fp", "fp-sys"),
            ]),
        );
        assert_eq!(
            del.get("ok").and_then(JsonValue::as_bool),
            Some(false),
            "identity.delegate must refuse `system/` principal: {del:?}"
        );

        plane.remove();
    }

    /// #58882 D1: on a new profile without `depot/` (or with 0 objects checked),
    /// `plane.doctor` reports `depot_object_integrity == "did-not-run"` while
    /// `overall_status` as a whole remains `"passed"` (healthy).
    #[test]
    fn part_58882_d1_fresh_plane_doctor_is_healthy_with_depot_did_not_run() {
        let mut plane = Plane::new("d1-fresh-plane");
        let depot_dir = plane.root.join("depot");
        if depot_dir.exists() {
            fs::remove_dir_all(&depot_dir).expect("remove empty depot/");
        }
        let doc = data(&plane.call("op", "plane.doctor", vec![]));
        assert_eq!(
            doc.get("overall_status").and_then(JsonValue::as_str),
            Some("passed"),
            "fresh profile without depot/ must remain healthy overall: {doc:?}"
        );
        let depot_finding = doc
            .get("findings")
            .and_then(JsonValue::as_array)
            .unwrap()
            .iter()
            .find(|f| {
                f.get("check_id").and_then(JsonValue::as_str) == Some("depot_object_integrity")
            })
            .expect("depot_object_integrity finding");
        assert_eq!(
            depot_finding.get("status").and_then(JsonValue::as_str),
            Some("did-not-run"),
            "depot_object_integrity must report did-not-run when depot/ is absent: {depot_finding:?}"
        );
        plane.remove();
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
        let svc = || vec![("name", text("svc"))];
        let calls: [(&str, Args); 8] = [
            ("service.stop", svc()),
            ("service.fault", svc()),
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
                with_service(&mut plane);

                let before = plane.state.witness.records().len();
                fail_after(passes, &[Write]);
                let reply = plane.call("ann", method, args.clone());
                fail(&[]);
                let at = format!("{method} after {passes}: {reply:?}");
                let (runs, ends) = (svc_runs(&mut plane), method.starts_with("service."));
                if code(&reply) == "ok" {
                    assert_eq!(runs, !ends, "{at}");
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
                    assert!(runs, "{at}");
                    assert_eq!(wrote, Some("none"), "{at}");
                    assert_eq!(kind(WitnessKind::OpCommit).count(), 0, "{at}");
                    plane.remove();
                    continue;
                };
                unknown += 1;
                assert_eq!(runs, !ends, "{at}");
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
            let codes = warnings.unwrap().iter().map(|w| w.get("code").cloned());
            let codes: Vec<_> = codes.collect();
            assert!(codes.is_empty() || codes == [Some(text("REFUSAL_NOT_RECORDED"))]);
            !codes.is_empty()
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
                // Another process wrote to the main log.
                fail(&[]);
                plane.state.reload_log().unwrap();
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

    /// Each place where the vault or the identities refuse on the record, first while
    /// their log takes none. The refusal is the same as with a record, and the log says
    /// afterwards what it has missed.
    #[test]
    fn fos_zckc7_7_each_refusal_stands_without_its_record() {
        /// What the log calls it, how the reason there begins, and what the caller gets.
        type Refusal = [&'static str; 3];
        fn check(plane: &mut Plane, refusal: Refusal, ask: impl Fn(&mut Plane) -> JsonValue) {
            let [name, why, expected] = refusal;
            let log = |plane: &Plane| {
                let logs = [plane.state.vault.witness(), plane.state.identity.witness()];
                let log = logs[usize::from(name.starts_with("identity"))];
                (log.records().to_vec(), log.lost().clone())
            };
            let (before, _) = log(plane);
            fail(&[Write; 8]);
            let reply = ask(plane);
            fail(&[]);
            assert_eq!(code(&reply), expected, "{why}: {reply:?}");
            let lost = BTreeMap::from([(name.to_owned(), 1)]);
            assert_eq!(log(plane), (before.clone(), lost), "{why}");
            if let Some(warnings) = reply.get("warnings").and_then(JsonValue::as_array) {
                let codes = warnings.iter().filter_map(|w| w.get("code"));
                assert!(
                    codes.eq([&text("REFUSAL_NOT_RECORDED")]),
                    "{why}: {reply:?}"
                );
            }

            data(&plane.call("ann", "atlas.query", vec![]));
            assert_eq!(code(&ask(plane)), expected, "{why}");
            let (after, lost) = log(plane);
            assert!(lost.is_empty(), "{why}: {lost:?}");
            let [gap, last] = &after[before.len()..] else {
                panic!("{why}: {:?}", &after[before.len()..]);
            };
            let missed = JsonValue::obj(vec![(name, JsonValue::Int(1))]);
            assert_eq!(gap.payload.get("lost_refusals"), Some(&missed), "{why}");
            assert_eq!(last.payload.get("method"), Some(&text(name)), "{why}");
            let told = ["detail", "summary"].map(|key| last.payload.get(key));
            let told = told.into_iter().flatten().find_map(JsonValue::as_str);
            assert!(told.unwrap().starts_with(why), "{why}: {told:?}");
        }

        const LOGIN: &str = "identity.login_denied";
        const APPROVAL: &str = "identity.approval_denied";
        const BIND: &str = "identity.delegated_bind_denied";
        const TO: &str = "https://api.example";
        let mut plane = Plane::new("stores");
        with_secret_and_key(&mut plane);
        let delegate = |from| {
            let to = [("new_key_id", "gone"), ("agent_principal", "bob")];
            let key = [("delegator_key_id", from), ("pubkey_fp", "f5")];
            words(&[key, to].concat())
        };
        data(&plane.call("op", "identity.delegate", delegate("l")));
        let key = |id| words(&[("key_id", id)]);
        data(&plane.call("op", "identity.revoke", key("gone")));
        let bound = |id| {
            let mut args = bind("m");
            args[0].1 = text(id);
            args
        };
        let at_console = words(&[("key_id", "r"), ("transport", "local-console")]);
        let enroll_replay = words(&[
            ("enrollment_id", "e"),
            ("login_key_id", "l"),
            ("login_fp", "f1"),
            ("approval_key_id", "a"),
            ("approval_fp", "f2"),
            ("recovery_key_id", "r"),
            ("recovery_fp", "f3"),
        ]);
        let [revoked, no_key] = ["revoked_authoritatively", "KEY_REVOKED_AUTHORITATIVELY"];
        let early = "DELEGATED_KEY_REVOKED_BEFORE_BIND";
        #[rustfmt::skip]
        let served = [
            ("identity.enroll", enroll_replay.clone(), ["identity.enroll_denied", "enrollment_already_consumed", "ENROLLMENT_ALREADY_CONSUMED"]),
            ("identity.password-login", words(&[("username", "root")]), [LOGIN, "remote_password_auth_forbidden", "REMOTE_PASSWORD_AUTH_FORBIDDEN"]),
            ("identity.auth", key("missing"), [LOGIN, "unknown_key", "UNKNOWN_KEY"]),
            ("identity.auth", key("gone"), [LOGIN, revoked, no_key]),
            ("identity.auth", key("k"), [LOGIN, "delegated_agent_key_requires_session_bind", "INCOMPLETE_ATTRIBUTION"]),
            ("identity.auth", key("a"), [LOGIN, "approval_key_cannot_login", "KEY_ROLE_FORBIDDEN"]),
            ("identity.auth", key("r"), [LOGIN, "console_recovery_remote_forbidden", "CONSOLE_RECOVERY_KEY_FORBIDDEN_REMOTELY"]),
            ("identity.auth", at_console, [LOGIN, "recovery_epoch_mismatch", "RECOVERY_EPOCH_MISMATCH"]),
            ("identity.may-approve", key("missing"), [APPROVAL, "unknown_key", "UNKNOWN_KEY"]),
            ("identity.may-approve", key("gone"), [APPROVAL, revoked, no_key]),
            ("identity.may-approve", key("l"), [APPROVAL, "self_approval_forbidden", "SELF_APPROVAL_FORBIDDEN"]),
            ("identity.delegate", delegate("gone"), ["identity.delegate_denied", "revoked_delegator", no_key]),
            ("identity.delegate", delegate("r"), ["identity.delegate_denied", "console_recovery_cannot_delegate", "KEY_ROLE_FORBIDDEN"]),
            ("identity.bind-agent", bound("missing"), [BIND, "unknown_key", "UNKNOWN_KEY"]),
            ("identity.bind-agent", bound("gone"), [BIND, "delegated_key_revoked_before_bind", early]),
            ("identity.bind-agent", bound("l"), [BIND, "non_delegated_key_role", "INCOMPLETE_ATTRIBUTION"]),
            ("secret.export-raw", words(&[("secret_id", "s")]), ["secret.raw_bytes_denied", "refused_raw_export", "RAW_BYTES_FORBIDDEN_OUTSIDE_CUSTODY"]),
        ];
        let mut tried = served.len();
        for (method, args, refusal) in served {
            check(&mut plane, refusal, |plane| {
                plane.call("op", method, args.clone())
            });
        }

        // Unenrolled profile rejects wrong host_challenge on the record.
        let mut fresh = Plane::new("enroll-host-mismatch");
        let mut wrong_host = enroll_replay;
        wrong_host.push(("host_challenge", text("wrong-chal")));
        check(
            &mut fresh,
            [
                "identity.enroll_denied",
                "enrollment_host_mismatch",
                "ENROLLMENT_HOST_MISMATCH",
            ],
            |plane| plane.call("op", "identity.enroll", wrong_host.clone()),
        );
        fresh.remove();
        tried += 1;

        // The session that got the reference is over.
        let first = introduce(&mut plane, "ann", "d1");
        let reference = [("ref_id", "r"), ("client_id", "ann"), ("secret_id", "s")];
        let to = [("allowed_destination", TO)];
        let issue = words(&[&reference[..], &to].concat());
        data(&plane.call("op", "secret.issue-ref", issue));
        data(&plane.call_as(&first, "session.end", &JsonValue::obj(vec![])));
        let second = introduce(&mut plane, "ann", "d2");
        let sign = [
            ("ref_id", "r"),
            ("destination", TO),
            ("payload_digest", "d"),
        ];
        let sign = JsonValue::obj(words(&sign));
        let moved = ["session_binding_mismatch", "SESSION_BINDING_MISMATCH"];
        let refusal = ["secret.broker_sign_denied", moved[0], moved[1]];
        check(&mut plane, refusal, |plane| {
            plane.call_as(&second, "secret.sign", &sign)
        });
        // No method does this, so the vault itself is asked.
        let echo = [
            "redirect_or_echo_forbidden",
            "UPSTREAM_REDIRECT_OR_ECHO_FORBIDDEN",
        ];
        for (echoed, [why, expected]) in [(true, echo), (false, moved)] {
            let refusal = ["secret.broker_inject_denied", why, expected];
            check(&mut plane, refusal, |plane| {
                let role = HostedState::vault_role("ann", false);
                let vault = &mut plane.state.vault;
                let refused = vault.broker_inject_upstream(&role, "r", "other", TO, echoed);
                let (code, _) = HostedState::map_secret_err(refused.unwrap_err());
                JsonValue::obj(vec![("error", JsonValue::obj(vec![("code", text(code))]))])
            });
        }

        // The vault stays shut, for what is in its file and for what has started.
        let unlock = |plane: &mut Plane| {
            let passphrase = words(&[("passphrase", "words")]);
            plane.call("op", "secret.unlock", passphrase)
        };
        with_shut_vault(&mut plane);
        fs::write(plane.root.join("secrets-custody.sealed"), "x").unwrap();
        let denied = "secret.unlock_denied";
        let refusal = [denied, "custody_unavailable:partial", "WITNESS_ERROR"];
        check(&mut plane, refusal, unlock);
        let other = ObservedBootProfile {
            release_profile: "other".into(),
            rollback_counter: 1,
            host_config_digest: String::new(),
            release_signed: true,
        };
        plane.state.vault.set_observed_boot_profile(other);
        let refusal = [denied, "seal_mismatch", "RELEASE_PROFILE_MISMATCH"];
        check(&mut plane, refusal, unlock);
        plane.remove();

        tried += 5;
        let stores = concat!(include_str!("identity.rs"), include_str!("secrets.rs"));
        for place in ["self.record_refusal(", "_denied\","] {
            let places = stores.matches(place).count();
            assert_eq!(places, tried, "a refusal without a try: {place}");
        }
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
        let healthy = vec![("health_credited", JsonValue::Bool(true))];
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
        let (state, args) = (&mut plane.state, as_sent(method, JsonValue::obj(args)));
        let who = Caller::local(who);
        match state.dispatch_method("fos", "r", &who, true, id, method, &args) {
            DispatchOutcome::Reply(reply) => reply,
            _ => panic!("no reply to {id}"),
        }
    }

    /// Two callers use the same few ids for every kind of request.
    #[test]
    fn fos_zckc7_16_no_operation_id_stops_the_server() {
        const STEPS: u64 = 1500;
        // These take the id of the request into the log.
        const BY_ID: [&str; 15] = [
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
            "exposure.grant",
            "exposure.reserve",
            "exposure.cancel",
            "exposure.reconcile",
        ];
        let mut plane = Plane::new("ids");
        // These start programs or look at the machine.
        let left_out = ["service.", "crash.", "oci.", "plane."];
        let methods: Vec<&str> = CONTRACTS
            .iter()
            .map(|of| of.name)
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
                for key in ["amount", "epoch", "max_exposure"] {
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
            let contract = Method::named(method).unwrap().contract();
            args.retain(|(key, _)| {
                let mut params = contract.params.iter();
                (contract.keyed && *key == "idempotency_key")
                    || params.any(|param| param.name == *key)
            });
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

    /// The id of a request that changed something never answers for another request.
    #[test]
    fn fos_zckc7_18_an_operation_id_names_one_request() {
        let mut plane = Plane::new("one-request");
        let lease = |path: &str| vec![("path", text(path))];
        let publish = |content: &str| vec![("root_name", text("r")), ("content", text(content))];
        let mail = |body: &str| {
            let to = vec![("recipient", text("bob")), ("idempotency_key", text("k"))];
            [to, vec![("body", text(body))]].concat()
        };
        let requests = [
            ("lease.acquire", lease("a"), lease("b")),
            ("depot.publish", publish("a"), publish("b")),
            ("mail.send", mail("a"), mail("b")),
        ];
        // A log from before says nothing about the arguments. A digest that was made
        // in another way says no more.
        let log = &mut plane.state.witness;
        for (op_id, digest) in [("old", None), ("other-way", Some("blake3:00"))] {
            let receipt = ("receipt", JsonValue::obj(lease("old")));
            let mut old = vec![("method", text("lease.acquire")), receipt];
            old.extend(digest.map(|digest| ("request_digest", text(digest))));
            log.append(op_id, "ann", WitnessKind::OpCommit, JsonValue::obj(old))
                .unwrap();
        }
        // Nobody knows how this one ended, and that is no answer to another request.
        let args = JsonValue::obj(lease("open"));
        let digest = request_digest(Method::LeaseAcquire.contract(), &args);
        log.serve(Some(Request {
            op_id: "open".into(),
            principal: "ann".into(),
            method: "lease.acquire".into(),
            digest,
        }));
        let open = JsonValue::obj(vec![("method", text("lease.acquire"))]);
        log.append("open", "ann", WitnessKind::OpIntent, open)
            .unwrap();
        // The view learns of these two by reading the log.
        plane.restart();
        for (method, first, _) in &requests {
            data(&send(&mut plane, "ann", method, method, first.clone()));
        }

        for restarted in [false, true] {
            if restarted {
                plane.restart();
            }
            let before = plane.state.witness.records().len();
            for (method, first, other) in &requests {
                let at = format!("{method}, restarted: {restarted}");
                let again = send(&mut plane, "ann", method, method, first.clone());
                assert_eq!(again.get("warnings"), Some(&JsonValue::Array(vec![])));
                let again = data(&again);
                for key in ["replayed", "request_compared"] {
                    assert_eq!(again.get(key), Some(&JsonValue::Bool(true)), "{at}");
                }
                let refused = send(&mut plane, "ann", method, method, other.clone());
                assert_eq!(code(&refused), "IDEMPOTENCY_CONFLICT", "{at}: {refused:?}");
                assert_eq!(reply::exit_code(&refused), 4, "{at}");
            }
            for (op_id, path) in [("old", "old"), ("old", "new"), ("other-way", "new")] {
                let again = send(&mut plane, "ann", op_id, "lease.acquire", lease(path));
                let warned = format!("{:?}", again.get("warnings"));
                assert!(warned.contains("REQUEST_NOT_COMPARED"), "{again:?}");
                let again = data(&again);
                let compared = again.get("request_compared");
                assert_eq!(compared, Some(&JsonValue::Bool(false)), "{again:?}");
            }
            for (path, expected) in [
                ("open", "UNRESOLVED_OP_REQUIRES_RECONCILE"),
                ("other", "IDEMPOTENCY_CONFLICT"),
            ] {
                let reply = send(&mut plane, "ann", "open", "lease.acquire", lease(path));
                assert_eq!(code(&reply), expected, "{reply:?}");
            }
            // No session can take the id either.
            let reply = send(&mut plane, "eve", "old", "session.register", vec![]);
            assert_eq!(code(&reply), "OP_ID_CONFLICT", "{reply:?}");
            assert_eq!(plane.state.witness.records().len(), before);
        }
        // Everyone can read the log, so no digest depends on a secret.
        let add = |value: &str| {
            let args = JsonValue::obj(vec![("secret_id", text("k")), ("value", text(value))]);
            request_digest(Method::SecretAdd.contract(), &args)
        };
        assert_eq!(add("one"), add("two"));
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

    /// `fos-1hy83`: every method is asked with `dry_run: true`. An edit and a change
    /// that a person approves have a preview. Every other method refuses, and no file
    /// of the profile or the workspace changes.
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

        // Leave a real save pending. A preview must not secretly complete it
        // in the refresh before dispatch or after an edit's resource checks.
        fail(&[crate::witness::DiskStep::View]);
        assert!(plane.state.save_view().is_err());
        assert!(all_failed());
        let pending = plane.state.view_unsaved.clone();
        assert!(pending.is_some());
        let profile_stamp = |root: &Path| {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(root).unwrap();
            (meta.ino(), meta.mode(), meta.ctime(), meta.ctime_nsec())
        };
        let stamp = profile_stamp(plane.state.jail.root());
        let profile_before = snapshot_tree(plane.state.jail.root());
        let ws_before = snapshot_tree(&plane.ws);
        let head_before = plane.state.witness.head_seq();

        let mut previewed = Vec::new();
        let mut refused_count = 0usize;
        for contract in &CONTRACTS {
            let method = contract.name;
            let mut args = match method {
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
                "exposure.grant" => vec![("amount", JsonValue::Int(50))],
                "session.register" => vec![("alias", text("dry-sess"))],
                _ => vec![],
            };
            args.push(("dry_run", JsonValue::Bool(true)));
            let reply = plane.call("ann", method, args);
            if contract.previews_itself() {
                assert_eq!(code(&reply), "ok", "{method}: {reply:?}");
                assert_eq!(
                    reply.get("data").and_then(|d| d.get("dry_run")),
                    Some(&JsonValue::Bool(true)),
                    "{method}: {reply:?}"
                );
                previewed.push(method);
            } else if contract.dry_run && contract.authority.asks() {
                // Most of these calls lack an argument, and that is a refusal too.
                let told = reply.get("data").and_then(|d| d.get("dry_run"));
                let previews = told == Some(&JsonValue::Bool(true));
                assert!(previews || code(&reply) != "ok", "{method}: {reply:?}");
                assert_ne!(code(&reply), "DRY_RUN_UNSUPPORTED", "{method}");
                previewed.push(method);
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
        assert!(previewed.contains(&"workspace.edit"));
        assert_eq!((previewed.len(), refused_count), (24, 67), "{previewed:?}");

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
        assert_eq!(plane.state.view_unsaved, pending);
        assert_eq!(profile_stamp(plane.state.jail.root()), stamp);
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
        assert!(plane.state.view_unsaved.is_none());

        // A refresh which reopens a changed log may cut a partial line.
        // Leave the bytes for a writer and refuse a stale preview.
        let log = plane.root.join(WITNESS_FILE);
        let mut partial = fs::read(&log).unwrap();
        partial.extend_from_slice(b"{\"seq\":");
        fs::write(&log, &partial).unwrap();
        let before = snapshot_tree(plane.state.jail.root());
        let reply = plane.call(
            "ann",
            "atlas.rebuild",
            vec![("dry_run", JsonValue::Bool(true))],
        );
        assert_eq!(code(&reply), "CHANGES_REFUSED", "{reply:?}");
        assert_eq!(snapshot_tree(plane.state.jail.root()), before);
        plane.remove();
    }

    /// Who asks, what for, and the same call with another argument.
    type Asked = (&'static str, &'static str, Args, Args);

    fn asked_twice(plane: &Plane, nth: usize) -> Asked {
        let branch = |name: &str| vec![("branch", text(name))];
        let number = |key, n| (key, JsonValue::Int(n));
        let carve = |n| vec![("agent", text("bob")), number("amount", n)];
        let settle = |n| vec![("res_id", text("r")), number("actual_usage", n)];
        let name = |name: &str| vec![head(plane), change(HOST, text(name))];
        let (who, method, same, other) = match nth {
            0 => ("bob", "budget.carve", carve(5), carve(6)),
            1 => ("ann", "undo", vec![], vec![("agent", text("bob"))]),
            2 => ("ann", "fork", branch("new"), branch("newer")),
            3 => ("ann", "fork.edit", on_branch("four"), on_branch("five")),
            4 => ("ann", "promote", branch("old"), branch("new")),
            5 => ("ann", "discard", branch("old"), branch("new")),
            6 => return (NET, "config.commit", name("one"), name("two")),
            7 => return (NET, "exposure.reconcile", settle(1), settle(0)),
            8 => {
                let back = |to| vec![number("target_revision", to)];
                return (NET, "config.rollback", back(0), back(1));
            }
            9 => {
                let secret = |name: &str| vec![("secret_id", text(name))];
                return ("op", "secret.revoke", secret("s"), secret("other"));
            }
            _ => return ("op", "identity.bind-agent", bind("m"), bind("other")),
        };
        let method = Method::named(&format!("workspace.{method}")).unwrap();
        (who, method.contract().name, same, other)
    }

    fn on_branch(content: &str) -> Args {
        vec![
            ("branch", text("old")),
            ("path", text("a")),
            ("content", text(content)),
        ]
    }

    fn bind(model: &str) -> Args {
        vec![
            ("delegated_key_id", text("k")),
            ("manifest_digest", text(&blake3_hex(b"m"))),
            ("declared_model", text(model)),
        ]
    }

    const PEOPLE: [(&str, &str); 7] = [
        ("enrollment_id", "e"),
        ("login_key_id", "l"),
        ("login_fp", "f1"),
        ("approval_key_id", "a"),
        ("approval_fp", "f2"),
        ("recovery_key_id", "r"),
        ("recovery_fp", "f3"),
    ];

    /// The server starts, and nobody has opened its vault.
    fn with_shut_vault(plane: &mut Plane) {
        let jail = ProfileJail::open(plane.state.jail.root()).unwrap();
        let ws = Some(plane.ws.clone());
        plane.state = HostedState::open_internal(jail, ws, Some("words")).unwrap();
    }

    /// A setting, a secret in the open vault, and the key of an agent.
    fn with_secret_and_key(plane: &mut Plane) {
        with_shut_vault(plane);
        let setting = vec![head(plane), change(HOST, text("zero"))];
        data(&plane.call(NET, "config.commit", setting));
        let secret = [("secret_id", "s"), ("value", "a-value-that-is-long-enough")];
        let key = [
            ("delegator_key_id", "l"),
            ("new_key_id", "k"),
            ("agent_principal", "ann"),
            ("pubkey_fp", "f4"),
        ];
        for (method, args) in [
            ("secret.unlock", &[("passphrase", "words")][..]),
            ("secret.add", &secret),
            ("identity.enroll", &PEOPLE),
            ("identity.delegate", &key),
        ] {
            let args = args.iter().map(|(key, value)| (*key, text(value)));
            data(&plane.call("op", method, args.collect()));
        }
    }

    /// `svc`, a process that `ann` started.
    fn with_service(plane: &mut Plane) {
        let child = Command::new("sleep").arg("600").spawn().unwrap();
        let service = LiveService {
            name: "svc".into(),
            started_by: "ann".into(),
            state: "ready".into(),
            region_id: 7,
            generation: 1,
            restarts: 0,
            pid: Some(child.id()),
            svc_sock: None,
            active_token: None,
            child: Some(child),
        };
        plane.state.services.insert("svc".into(), service);
    }

    fn svc_runs(plane: &mut Plane) -> bool {
        let service = plane.state.services.get_mut("svc");
        let child = service.and_then(|service| service.child.as_mut());
        child.is_some_and(|child| child.try_wait().unwrap().is_none())
    }

    /// All files except the logs, and whether `svc` runs.
    fn world(plane: &mut Plane) -> (BTreeMap<PathBuf, Vec<u8>>, bool) {
        let mut files = BTreeMap::new();
        let mut folders = vec![plane.root.clone(), plane.ws.clone()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else if path.extension().is_none_or(|kind| kind != "log") {
                    let content = fs::read(&path).unwrap();
                    files.insert(path, content);
                }
            }
        }
        (files, svc_runs(plane))
    }

    /// A plane where this call does something, who makes it, and its arguments.
    fn about_to(method: Method) -> (Plane, &'static str, Args) {
        let number = |key, n| (key, JsonValue::Int(n));
        let mut plane = Plane::new(&format!("first-{method:?}"));
        if method == Method::IdentityEnroll {
            return (plane, "op", words(&PEOPLE));
        }
        let amount = vec![("agent", text("ann")), number("amount", 90)];
        let edit = [("path", "a"), ("content", "one"), ("idempotency_key", "k")];
        for (method, args) in [
            ("workspace.budget.carve", amount),
            ("workspace.lease.acquire", words(&[("path", "a")])),
            ("workspace.edit", words(&edit)),
            ("workspace.fork", words(&[("branch", "old")])),
            ("workspace.fork.edit", on_branch("three")),
        ] {
            data(&plane.call("ann", method, args));
        }
        with_secret_and_key(&mut plane);
        let one = |plane: &Plane| vec![head(plane), change(HOST, text("one"))];
        let trial = |plane: &Plane| {
            let mut args = one(plane);
            args.extend([("trial_id", text("t")), number("window_ms", 60_000)]);
            args
        };
        let (who, args) = match method {
            Method::ApprovalVote => {
                let effect = JsonValue::obj(one(&plane)).to_canonical_string();
                let mut asks = words(&[
                    ("operation_id", "o"),
                    ("effect_method", "config.commit"),
                    ("effect_args", &effect),
                    ("compensation_summary", "undo"),
                    ("presence_nonce", "n"),
                ]);
                asks.push(number("ttl_ms", 3_600_000));
                let asked = data(&plane.call(NET, "approval.challenge", asks));
                let mut vote = words(&[
                    ("operation_id", "o"),
                    ("presented_compensation_summary", "undo"),
                    ("presence_nonce", "n"),
                ]);
                let digest = asked.get("canonical_digest").unwrap().clone();
                vote.push(("signed_challenge_digest", digest));
                vote.push(("approved", JsonValue::Bool(true)));
                ("bob", vote)
            }
            Method::ConfigCommit => (NET, one(&plane)),
            Method::ConfigRollback => (NET, vec![number("target_revision", 0)]),
            Method::ConfigTrialEval => {
                let args = trial(&plane);
                data(&plane.call(NET, "config.trial.start", args));
                (NET, vec![("health_credited", JsonValue::Bool(false))])
            }
            Method::ConfigTrialStart => (NET, trial(&plane)),
            Method::CrashUnlockVault => ("op", words(&[("vault_key", "a-key")])),
            Method::ExposureGrant => ("op", vec![number("amount", 100)]),
            Method::IdentityDelegate => {
                let key = [
                    ("delegator_key_id", "l"),
                    ("new_key_id", "k2"),
                    ("agent_principal", "bob"),
                    ("pubkey_fp", "f5"),
                ];
                ("op", words(&key))
            }
            Method::IdentityRevoke => ("op", words(&[("key_id", "k")])),
            Method::MailSend => {
                let mail = [
                    ("recipient", "bob"),
                    ("idempotency_key", "m"),
                    ("body", "b"),
                ];
                ("ann", words(&mail))
            }
            Method::SecretAdd => {
                let secret = [("secret_id", "t"), ("value", "another-value-that-is-long")];
                ("op", words(&secret))
            }
            Method::SecretIssueRef => {
                introduce(&mut plane, "ann", "d");
                let reference = [
                    ("ref_id", "r"),
                    ("client_id", "ann"),
                    ("secret_id", "s"),
                    ("allowed_destination", "https://api.example"),
                ];
                ("op", words(&reference))
            }
            Method::SecretRevoke => ("op", words(&[("secret_id", "s")])),
            Method::SecretRotate => {
                let secret = [("secret_id", "s"), ("value", "a-new-value-that-is-long")];
                let mut args = words(&secret);
                args.push(number("expected_version", 1));
                ("op", args)
            }
            Method::SecretUnlock => {
                with_shut_vault(&mut plane);
                ("op", words(&[("passphrase", "words")]))
            }
            Method::ServiceFault | Method::ServiceRestart | Method::ServiceStop => {
                ("ann", words(&[("name", "svc")]))
            }
            Method::WorkspaceDiscard | Method::WorkspacePromote => {
                ("ann", words(&[("branch", "old")]))
            }
            Method::WorkspaceEpochAdvance => ("ann", vec![number("epoch", 2)]),
            Method::WorkspaceIdemCompact => ("ann", vec![number("compact_through_seq", 1)]),
            Method::WorkspaceUndo => ("ann", vec![]),
            other => panic!("{other:?} has such an effect. Add a call of it here"),
        };
        with_service(&mut plane);
        (plane, who, args)
    }

    /// Each method with an effect of class R2 or R3, and the record that the log has
    /// before the effect: its kind, and what it is about.
    const FIRST: [(&str, &str); 24] = [
        ("approval.vote", "OpCommit approval.vote"),
        ("config.commit", "OpCommit config.commit"),
        ("config.rollback", "OpCommit config.rollback"),
        ("config.trial.eval", "OpCommit config.commit"),
        ("config.trial.start", "OpCommit config.commit"),
        ("crash.unlock-vault", "SessionEvent crash.vault_opened"),
        ("exposure.grant", "OpCommit exposure.grant"),
        (
            "identity.delegate",
            "OpCommit identity.register_delegated_key",
        ),
        (
            "identity.enroll",
            "OpCommit identity.enroll_first_authority",
        ),
        ("identity.revoke", "OpCommit identity.revoke_key"),
        ("mail.send", "OpIntent mail.send"),
        ("secret.add", "OpCommit secret.add"),
        ("secret.issue-ref", "OpCommit secret.issue_ref"),
        ("secret.revoke", "OpCommit secret.revoke"),
        ("secret.rotate", "OpCommit secret.rotate"),
        ("secret.unlock", "OpCommit secret.unlock"),
        ("service.fault", "OpIntent service.fault"),
        ("service.restart", "OpIntent service.restart"),
        ("service.stop", "OpIntent service.stop"),
        ("workspace.discard", "OpIntent workspace.discard"),
        (
            "workspace.epoch.advance",
            "SessionEvent workspace.epoch.advance",
        ),
        (
            "workspace.idem.compact",
            "SessionEvent workspace.idem.compact",
        ),
        ("workspace.promote", "OpIntent workspace.promote"),
        ("workspace.undo", "OpIntent workspace.undo"),
    ];

    /// The logs refuse every record. Then no method with an effect of class R2 or R3
    /// changes a file, ends a process or opens a vault, because its record comes first
    /// (DEC-66). Without the fault the same call works, so nothing else had refused it.
    #[test]
    fn fos_zckc7_20_no_effect_comes_before_its_record() {
        use crate::methods::Effect::{R2, R3};
        let far = CONTRACTS.iter().filter(|c| matches!(c.effect, R2 | R3));
        let far: Vec<_> = far.filter(|c| c.authority != Authority::Never).collect();
        let vaults = |plane: &Plane| {
            let crashes = plane.state.crashes.vault_is_unlocked();
            (plane.state.vault.is_open(), crashes)
        };
        // The vault and the identities have logs of their own, for their own changes.
        let ends = |plane: &Plane| {
            let own = [plane.state.vault.witness(), plane.state.identity.witness()];
            let [vault, identity] = own.map(|log| log.records().len());
            [vault, identity, plane.state.witness.records().len()]
        };
        let first_after = |plane: &Plane, ends: [usize; 3]| {
            let own = [plane.state.vault.witness(), plane.state.identity.witness()];
            let logs = own.into_iter().chain([&plane.state.witness]);
            let mut new = logs.zip(ends).map(|(log, end)| log.records().get(end));
            let rec = new.find_map(|rec| rec).expect("a record");
            let about = ["method", "event"].map(|key| rec.payload.get(key));
            let about = about.into_iter().flatten().find_map(JsonValue::as_str);
            let about = about.map(|about| format!(" {about}")).unwrap_or_default();
            format!("{:?}{about}", rec.kind)
        };
        let mut first = Vec::new();
        for contract in far {
            let name = contract.name;
            let (mut plane, who, args) = about_to(contract.method);
            let (before, open) = (world(&mut plane), vaults(&plane));
            fail(&[Write; 64]);
            let refused = plane.call(who, name, args.clone());
            fail(&[]);
            let at = format!("{name}: {refused:?}");
            assert_ne!(code(&refused), "ok", "{at}");
            let wrote = refused.get("error").and_then(|e| e.get("wrote"));
            assert_eq!(wrote, Some(&text("none")), "{at}");
            assert!(world(&mut plane) == before, "{at}");
            let now = vaults(&plane);
            assert!((open.0 || !now.0) && (open.1 || !now.1), "{at}: {now:?}");

            // One of the logs has missed a refusal, so no approval counts (`fos-zckc7.7`).
            if matches!(contract.authority, Authority::Always | Authority::Others) {
                fail(&[Write; 64]);
                let nobody = words(&[("username", "root")]);
                let missed = plane.call("eve", "identity.password-login", nobody);
                assert_eq!(code(&missed), "REMOTE_PASSWORD_AUTH_FORBIDDEN");
                let mut approved = args.clone();
                approved.push(("approval_op_id", text("none")));
                let refused = plane.call(who, name, approved);
                fail(&[]);
                assert_eq!(code(&refused), "CHANGES_REFUSED", "{name}: {refused:?}");
                data(&plane.call("ann", "atlas.query", vec![]));
            }

            let end = ends(&plane);
            let done = plane.call(who, name, args);
            first.push((name, first_after(&plane, end)));
            // No worker starts here, so a restart gets no further than the end of `svc`.
            let expected = match contract.method {
                Method::ServiceRestart => "OUTCOME_UNKNOWN",
                _ => "ok",
            };
            assert_eq!(code(&done), expected, "{name}: {done:?}");
            plane.remove();
        }
        first.sort_unstable();
        assert_eq!(first, FIRST.map(|(name, rec)| (name, rec.to_owned())));
    }

    /// Each sync of the restore drill fails in turn, and the drill says so. A longer log
    /// has no more syncs (`fos-zckc7.23`).
    #[test]
    fn fos_zckc7_23_a_restore_syncs_as_often_for_a_long_log() {
        let mut plane = Plane::new("restore");
        for n in 0..40 {
            let name = text(&format!("a{n}"));
            data(&plane.call("ann", "anchor.capture", vec![("anchor_id", name)]));
        }
        let end = plane.state.witness.head_seq();
        assert!(end >= 40);
        for step in [Sync, SyncDir] {
            let mut syncs = 0;
            let drill = loop {
                fail_after(syncs, &[step]);
                let drill = plane.call("ann", "anchor.export-verify", vec![]);
                let failed = all_failed();
                fail(&[]);
                if !failed {
                    break data(&drill);
                }
                assert_eq!(code(&drill), "RESTORE_ERROR", "{step:?} {syncs}: {drill:?}");
                syncs += 1;
            };
            assert_eq!(drill.get("prefix_seq"), Some(&JsonValue::Int(end as i64)));
            assert_eq!(
                drill.get("fresh_restore_matches"),
                Some(&JsonValue::Bool(true))
            );
            assert!(
                (2..8).contains(&syncs),
                "{step:?}: {syncs} for {end} records"
            );
        }
        plane.remove();
    }

    /// The log of the identities may have the record of a call, and nobody can cut it
    /// off. The refusal says so, the approval stays used up, and what the refusal names
    /// tells later what the log has. If the record is surely not there, nothing was
    /// written, and the approval can be used (`fos-a593e`).
    #[test]
    fn fos_a593e_a_call_that_the_log_may_have_says_so() {
        const LOG: &str = "identity-witness.log";
        const HOUR_MS: i64 = 3_600_000;
        let [unknown, agents, over] = [
            "UNKNOWN_KEY",
            "SELF_APPROVAL_FORBIDDEN",
            "KEY_REVOKED_AUTHORITATIVELY",
        ];
        let delegate = [
            ("delegator_key_id", "l"),
            ("new_key_id", "k2"),
            ("agent_principal", "bob"),
            ("pubkey_fp", "f5"),
        ];
        let key_of = |id: &str| words(&[("key_id", id)]);
        // The key that the refusal asks about, and the answers without and with the
        // record. The two calls without a key start a session and need no approval.
        let begun = "UnresolvedAfterDurableIntent";
        let calls: [(&str, Args, Option<&str>, [&str; 2]); 5] = [
            (
                "identity.enroll",
                words(&PEOPLE),
                Some("a"),
                [unknown, "ok"],
            ),
            (
                "identity.delegate",
                words(&delegate),
                Some("k2"),
                [unknown, agents],
            ),
            ("identity.revoke", key_of("k"), Some("k"), [agents, over]),
            (
                "identity.auth",
                key_of("l"),
                None,
                ["no session", "a session"],
            ),
            ("identity.bind-agent", bind("m"), None, ["NotFound", begun]),
        ];
        let wrote = |reply: &JsonValue| {
            let wrote = reply.get("error").and_then(|e| e.get("wrote")).cloned();
            wrote.and_then(|w| w.as_str().map(str::to_owned)).unwrap()
        };
        // Do what the refusal says, as somebody who reads only its last command.
        let answer = |plane: &mut Plane, command: &str| {
            let words_of: Vec<&str> = command.split(' ').collect();
            match words_of[..] {
                ["fos", "identity", "may-approve", id] => {
                    code(&plane.call(NET, "identity.may-approve", key_of(id))).to_owned()
                }
                ["fos", "op", "status", who, name] => {
                    let shown = plane.call(who, "op.reconcile", vec![("op_id", text(name))]);
                    let status = shown.get("data").and_then(|data| data.get("status"));
                    let status = status.and_then(JsonValue::as_str);
                    status.unwrap_or_else(|| code(&shown)).to_owned()
                }
                ["fos", "doctor", "--json"] => {
                    data(&plane.call(NET, "plane.doctor", vec![]));
                    let mut log = plane.state.identity.witness().records().iter();
                    let session = text("identity.authenticate");
                    match log.any(|r| r.payload.get("method") == Some(&session)) {
                        true => "a session".to_owned(),
                        false => "no session".to_owned(),
                    }
                }
                _ => panic!("{command}"),
            }
        };
        let mut replies = 0;
        for (method, args, key, [without, with]) in calls {
            let mut plane = Plane::new(&format!("doubt-{}", method.replace('.', "-")));
            if method != "identity.enroll" {
                with_secret_and_key(&mut plane);
            }
            let file = plane.root.join(LOG);
            // The use of an approval has a record before that of the call.
            let first = usize::from(key.is_some());
            for id in ["one", "two"] {
                let mut args = args.clone();
                if key.is_some() {
                    let asked = ask_for(&mut plane, id, id, HOUR_MS, method, args.clone());
                    assert_eq!(vote(&mut plane, "bob", &data(&asked), true), "ok");
                    args.push(("approval_op_id", text(id)));
                }
                let spent = |plane: &mut Plane, expected: &str, at: &str| {
                    if key.is_some() {
                        assert_eq!(status(plane, id), expected, "{method} {id}: {at}");
                    }
                };
                for step in [Write, Sync] {
                    fail_after(first, &[step]);
                    let reply = plane.call(NET, method, args.clone());
                    assert!(all_failed(), "{method}: {reply:?}");
                    assert_eq!(code(&reply), "WITNESS_ERROR", "{method}: {reply:?}");
                    assert_eq!(wrote(&reply), "none", "{method}: {reply:?}");
                    spent(&mut plane, "ready", "surely not recorded");
                    replies += 1;
                }

                let before = fs::read(&file).unwrap();
                fail_after(first, &[Sync, Cut]);
                let reply = plane.call(NET, method, args.clone());
                assert!(all_failed(), "{method}: {reply:?}");
                assert_eq!(code(&reply), "OUTCOME_UNKNOWN", "{method}: {reply:?}");
                assert_eq!(wrote(&reply), "unknown", "{method}: {reply:?}");
                replies += 1;
                let error = reply.get("error").unwrap();
                let fix = error.get("fix").and_then(JsonValue::as_array).unwrap();
                let says = fix[fix.len() - 1].get("rationale").unwrap();
                let says = says.as_str().unwrap();
                let fix = fix.iter().map(|step| step.get("command").unwrap());
                let fix: Vec<&str> = fix.map(|step| step.as_str().unwrap()).collect();
                assert_eq!(fix[0], "fos doctor --json", "{method}");
                let last = fix[fix.len() - 1];
                // What the last query answers as long as nobody can tell.
                let not_yet = match key {
                    Some(key) => {
                        assert_eq!(last, format!("fos identity may-approve {key}"));
                        // It says what each of the two answers means.
                        for meant in [without, with] {
                            assert!(says.contains(meant), "{method}: {meant}: {says}");
                        }
                        Some("AUTHORITY_UNAVAILABLE")
                    }
                    None if method == "identity.auth" => None,
                    None => {
                        let status = format!("fos op status {NET} op_");
                        assert!(last.starts_with(&status), "{fix:?}");
                        Some("REPORT_UNAVAILABLE")
                    }
                };
                let steps = 1 + usize::from(not_yet.is_some());
                assert_eq!(fix.len(), steps, "{method}: {fix:?}");
                let found = fs::read(&file).unwrap();
                assert!(found.starts_with(&before) && found.len() > before.len());

                // The disk still refuses, so nobody can tell yet.
                fail(&[Cut]);
                let doctor = data(&plane.call(NET, "plane.doctor", vec![]));
                assert!(all_failed(), "{method}");
                let logs = doctor.get("logs").and_then(|logs| logs.get("not_writable"));
                let logs = logs.and_then(JsonValue::as_array).unwrap();
                assert_eq!(logs.len(), 1, "{method}: {logs:?}");
                assert_eq!(logs[0].get("store"), Some(&text(LOG)), "{method}");
                if let Some(not_yet) = not_yet {
                    fail(&[Cut]);
                    assert_eq!(answer(&mut plane, last), not_yet, "{method}");
                    assert!(all_failed(), "{method}");
                }
                assert_eq!(fs::read(&file).unwrap(), found, "{method}");

                if id == "one" {
                    // The same server can cut the record off, so nothing happened.
                    assert_eq!(answer(&mut plane, last), without, "{method}");
                    let now = fs::read(&file).unwrap();
                    assert!(now.starts_with(&before) && !now.starts_with(&found));
                    spent(&mut plane, "spent", "cut off later");
                    continue;
                }
                // It stops before that. The next server finds the record, or not. As
                // long as its disk does not take that line either, a power cut can
                // still remove it. The other two logs are opened first. Then this one
                // and the view fail, both at the start and at the next request.
                if let Some(not_yet) = not_yet {
                    fail_after(2, &[Write; 4]);
                    plane.restart();
                    assert_eq!(answer(&mut plane, last), not_yet, "{method}");
                    assert!(all_failed(), "{method}");
                }
                plane.restart();
                assert_eq!(answer(&mut plane, last), with, "{method}");
                spent(&mut plane, "spent", "found by the next server");
                fs::write(&file, &before).unwrap();
                plane.restart();
                assert_eq!(answer(&mut plane, last), without, "{method}");
                spent(&mut plane, "spent", "not found by the next server");
            }
            data(&plane.call(NET, method, args));
            plane.remove();
        }
        println!("IDENTITY_IN_DOUBT|calls=5|replies={replies}");
        assert_eq!(replies, 5 * 2 * 3);

        // A refusal stands, whatever became of its own record. While the log is in
        // doubt, it takes no further line, so the second one is surely not there.
        let mut plane = Plane::new("doubt-refusal");
        with_secret_and_key(&mut plane);
        for (steps, recorded, warned) in [
            (&[Sync, Cut][..], JsonValue::Null, "REFUSAL_RECORD_UNKNOWN"),
            (&[Cut], JsonValue::Bool(false), "REFUSAL_NOT_RECORDED"),
        ] {
            fail(steps);
            let reply = plane.call(NET, "identity.auth", key_of("a"));
            assert!(all_failed(), "{reply:?}");
            assert_eq!(code(&reply), "KEY_ROLE_FORBIDDEN", "{reply:?}");
            assert_eq!(wrote(&reply), "none", "{reply:?}");
            let evidence = reply.get("error").and_then(|e| e.get("evidence"));
            let found = evidence.and_then(|e| e.get("recorded"));
            assert_eq!(found, Some(&recorded), "{reply:?}");
            let warnings = reply.get("warnings").and_then(JsonValue::as_array).unwrap();
            let codes = warnings.iter().filter_map(|warning| warning.get("code"));
            assert!(codes.eq([&text(warned)]), "{reply:?}");
        }
        plane.remove();

        // The record of a vote is also its answer. As long as a power cut can remove
        // that line, neither the query nor the same request again confirms the vote.
        let mut plane = Plane::new("doubt-vote");
        with_secret_and_key(&mut plane);
        let revoke = "identity.revoke";
        let asked = ask_for(&mut plane, "o", "n", HOUR_MS, revoke, key_of("k"));
        let asked = data(&asked);
        let copy = |key| asked.get(key).unwrap().clone();
        let ballot = vec![
            ("operation_id", copy("operation_id")),
            ("signed_challenge_digest", copy("canonical_digest")),
            (
                "presented_compensation_summary",
                copy("compensation_summary"),
            ),
            ("presence_nonce", copy("presence_nonce")),
            ("approved", JsonValue::Bool(true)),
        ];
        let query = format!("fos op status bob {}", reply::operation_ref("bob", "once"));
        for refused in [&[Sync, Cut][..], &[Write]] {
            fail(refused);
            let reply = send(&mut plane, "bob", "once", "approval.vote", ballot.clone());
            assert!(all_failed(), "{reply:?}");
            assert_eq!(code(&reply), "OUTCOME_UNKNOWN", "{reply:?}");
            assert_eq!(wrote(&reply), "unknown", "{reply:?}");
        }
        fail(&[Write]);
        assert_eq!(answer(&mut plane, &query), "REPORT_UNAVAILABLE");
        assert!(all_failed());
        // Now the disk takes the line, and the vote counts once.
        assert_eq!(answer(&mut plane, &query), "Committed");
        let again = data(&send(&mut plane, "bob", "once", "approval.vote", ballot));
        assert_eq!(again.get("replayed"), Some(&JsonValue::Bool(true)));
        plane.remove();
    }

    /// Another session of the sender may not read a message. It gets the answer for an
    /// operation that does not exist, also while nobody can tell how a log ends.
    #[test]
    fn fos_3a9uy_a_message_of_another_session_looks_like_no_message() {
        let mut plane = Plane::new("doubt-mail");
        let mail = |key: &str| {
            JsonValue::obj(words(&[
                ("recipient", "bob"),
                ("subject", "s"),
                ("body", "b"),
                ("idempotency_key", key),
            ]))
        };
        let send = |plane: &mut Plane, who: &Caller, key: &str| {
            data(&plane.call_as(who, "mail.send", &mail(key)));
            plane.state.witness.records().last().unwrap().op_id.clone()
        };
        // All that tells one answer from another, without the name that was asked for.
        let ask = |plane: &mut Plane, who: &Caller, id: &str| {
            let id = JsonValue::obj(words(&[("op_id", id)]));
            let reply = plane.call_as(who, "op.reconcile", &id);
            let of =
                |part: &str, key: &str| reply.get(part).and_then(|part| part.get(key)).cloned();
            let [status, message] = [of("data", "status"), of("error", "message")];
            (code(&reply).to_owned(), status, message)
        };
        let done = ("ok".to_owned(), Some(text("Committed")), None);
        let nothing = ("ok".to_owned(), Some(text("NotFound")), None);

        // `ann` has one session at a time.
        let first = introduce(&mut plane, "ann", "d1");
        let other = send(&mut plane, &first, "k");
        assert_eq!(ask(&mut plane, &first, &other), done);
        data(&plane.call_as(&first, "session.end", &JsonValue::obj(vec![])));
        let second = introduce(&mut plane, "ann", "d2");
        let own = send(&mut plane, &second, "l");
        assert_eq!(ask(&mut plane, &second, &own), done);
        for id in [&other, "no-such-operation"] {
            assert_eq!(ask(&mut plane, &second, id), nothing, "{id}");
        }

        // The next message is in doubt: the disk refuses its record and the cut.
        fail(&[Sync, Cut]);
        let reply = plane.call_as(&Caller::local("eve"), "mail.send", &mail("k"));
        assert!(all_failed(), "{reply:?}");
        assert_eq!(code(&reply), "OUTCOME_UNKNOWN", "{reply:?}");
        // It also refuses that line each time the server wants to make sure of it.
        let mut in_doubt = |id: &str| {
            fail(&[Write]);
            let answer = ask(&mut plane, &second, id);
            assert!(all_failed(), "{id}: {answer:?}");
            answer
        };
        assert_eq!(in_doubt(&own), done);
        let unknown = in_doubt("no-such-operation");
        assert_eq!(unknown.0, "REPORT_UNAVAILABLE", "{unknown:?}");
        assert_eq!(in_doubt(&other), unknown);
        plane.remove();
    }

    /// Mail 59004 part (b) #3 (`orders/lane2-seventh.md` item 6): `audit.checkpoint`,
    /// `audit.cert.use`, `audit.cert.non-use`, and `audit.record` must not tell another
    /// session (same principal or another principal) whether a session sent mail or to
    /// whom, including after an interrupted `mail.send` intent or restart.
    #[test]
    fn fos_59004_other_session_audit_methods_hide_mail_and_recipient() {
        let mail = |recipient: &str, key: &str| {
            JsonValue::obj(words(&[
                ("recipient", recipient),
                ("subject", "private"),
                ("body", "secret mail body"),
                ("idempotency_key", key),
            ]))
        };
        let non_use_args = |who: &str, place: &str| {
            JsonValue::obj(words(&[
                ("root_principal", who),
                ("protected_subtree", place),
            ]))
        };
        let without_echoed_subtree = |mut value: JsonValue| {
            if let JsonValue::Object(ref mut map) = value {
                map.remove("protected_subtree");
            }
            value
        };
        let setup_shared = |plane: &mut Plane| -> Caller {
            let s1 = introduce(plane, "ann", "d1");
            data(&plane.call_as(
                &s1,
                "workspace.lease.acquire",
                &JsonValue::obj(words(&[("path", "ann/note")])),
            ));
            data(&plane.call_as(
                &s1,
                "workspace.edit",
                &JsonValue::obj(words(&[("path", "ann/note"), ("content", "hello")])),
            ));
            s1
        };

        // Profile A has a committed mail to `bob` and an interrupted `mail.send` intent to `dave`.
        let mut with_mail = Plane::new("audit-mail-with");
        let s1_with = setup_shared(&mut with_mail);
        data(&with_mail.call_as(&s1_with, "mail.send", &mail("bob", "k1")));
        fail_after(1, &[Write]);
        let interrupted = with_mail.call_as(&s1_with, "mail.send", &mail("dave", "k2"));
        fail(&[]);
        assert_ne!(
            code(&interrupted),
            "ok",
            "interrupted mail send must fail after intent: {interrupted:?}"
        );

        // Positive control for the sending session itself: S1 sees its own mail to `bob`,
        // but must still withhold the unused recipient `carol` (never infer non-use across
        // sessions from redaction).
        let s1_bob = data(&with_mail.call_as(
            &s1_with,
            "audit.cert.non-use",
            &non_use_args("ann", "/mail/bob"),
        ));
        assert_eq!(s1_bob.get("verdict"), Some(&text("Refuted")), "{s1_bob:?}");
        let s1_carol = data(&with_mail.call_as(
            &s1_with,
            "audit.cert.non-use",
            &non_use_args("ann", "/mail/carol"),
        ));
        assert_eq!(
            s1_carol.get("verdict"),
            Some(&text("Withheld")),
            "{s1_carol:?}"
        );

        data(&with_mail.call_as(&s1_with, "session.end", &JsonValue::obj(vec![])));
        let s2_with = introduce(&mut with_mail, "ann", "d2");
        let eve_with = introduce(&mut with_mail, "eve", "d3");

        // Profile B is the exact control with zero mail.
        let mut without_mail = Plane::new("audit-mail-without");
        let s1_without = setup_shared(&mut without_mail);
        data(&without_mail.call_as(&s1_without, "session.end", &JsonValue::obj(vec![])));
        let s2_without = introduce(&mut without_mail, "ann", "d2");
        let eve_without = introduce(&mut without_mail, "eve", "d3");

        // Local profile owner retains full visibility of committed mail and open intent gap.
        let (local_bob, _) = certificate(&mut with_mail, "ann", "/mail/bob");
        let (local_dave, local_dave_why) = certificate(&mut with_mail, "ann", "/mail/dave");
        let (local_carol, _) = certificate(&mut with_mail, "ann", "/mail/carol");
        assert_eq!(local_bob, "Refuted");
        assert_eq!(local_dave, "Withheld");
        assert!(
            local_dave_why.starts_with("no_recorded_outcome:"),
            "{local_dave_why}"
        );
        assert_eq!(local_carol, "Verified");

        // Neither another session of `ann` (S2) nor another principal (`eve`) may observe
        // any difference between `with_mail` and `without_mail`, or between `bob`, `dave`,
        // and the unused control recipient `carol`, before or after a restart.
        for restarted in [false, true] {
            if restarted {
                with_mail.restart();
                without_mail.restart();
            }
            for (label, caller_with, caller_without) in [
                ("second-session", &s2_with, &s2_without),
                ("other-principal", &eve_with, &eve_without),
            ] {
                let ckpt_with = data(&with_mail.call_as(
                    caller_with,
                    "audit.checkpoint",
                    &JsonValue::obj(vec![]),
                ));
                let ckpt_without = data(&without_mail.call_as(
                    caller_without,
                    "audit.checkpoint",
                    &JsonValue::obj(vec![]),
                ));
                assert_eq!(
                    ckpt_with, ckpt_without,
                    "{label} (restarted={restarted}): audit.checkpoint leaked mail"
                );
                let ckpt_text = ckpt_with.to_canonical_string();
                assert!(
                    !ckpt_text.contains("bob") && !ckpt_text.contains("dave"),
                    "{label} (restarted={restarted}): checkpoint named recipient: {ckpt_text}"
                );

                let use_args = JsonValue::obj(words(&[("root_principal", "ann")]));
                let use_with = data(&with_mail.call_as(caller_with, "audit.cert.use", &use_args));
                let use_without =
                    data(&without_mail.call_as(caller_without, "audit.cert.use", &use_args));
                assert_eq!(
                    use_with, use_without,
                    "{label} (restarted={restarted}): audit.cert.use leaked mail"
                );

                let control_carol = without_echoed_subtree(data(&without_mail.call_as(
                    caller_without,
                    "audit.cert.non-use",
                    &non_use_args("ann", "/mail/carol"),
                )));
                assert_eq!(
                    control_carol.get("verdict"),
                    Some(&text("Withheld")),
                    "{label} (restarted={restarted}): unused mail recipient must be Withheld: {control_carol:?}"
                );
                for place in [
                    "/mail/bob",
                    "/mail/carol",
                    "/mail/dave",
                    "/mail",
                    "/x/../mail/bob",
                ] {
                    let ans_with = without_echoed_subtree(data(&with_mail.call_as(
                        caller_with,
                        "audit.cert.non-use",
                        &non_use_args("ann", place),
                    )));
                    let ans_without = without_echoed_subtree(data(&without_mail.call_as(
                        caller_without,
                        "audit.cert.non-use",
                        &non_use_args("ann", place),
                    )));
                    assert_eq!(
                        ans_with, control_carol,
                        "{label} (restarted={restarted}) {place}: with_mail diverged from unused control"
                    );
                    assert_eq!(
                        ans_without, control_carol,
                        "{label} (restarted={restarted}) {place}: without_mail diverged from unused control"
                    );
                }

                // Case-variant mail paths must also stay identical across profiles and recipients.
                let upper_bob = without_echoed_subtree(data(&with_mail.call_as(
                    caller_with,
                    "audit.cert.non-use",
                    &non_use_args("ann", "/MAIL/Bob"),
                )));
                let upper_carol = without_echoed_subtree(data(&without_mail.call_as(
                    caller_without,
                    "audit.cert.non-use",
                    &non_use_args("ann", "/MAIL/Carol"),
                )));
                assert_eq!(
                    upper_bob, upper_carol,
                    "{label} (restarted={restarted}): uppercase mail path leaked recipient"
                );
                assert_eq!(upper_bob.get("verdict"), Some(&text("Withheld")));

                // Covered non-mail subtrees remain verifiable and refutable despite the `/mail` gap.
                let ws_touched = data(&with_mail.call_as(
                    caller_with,
                    "audit.cert.non-use",
                    &non_use_args("ann", "/workspace/ann/note"),
                ));
                assert_eq!(ws_touched.get("verdict"), Some(&text("Refuted")));
                let ws_clean = data(&with_mail.call_as(
                    caller_with,
                    "audit.cert.non-use",
                    &non_use_args("ann", "/workspace/bob/other"),
                ));
                assert_eq!(ws_clean.get("verdict"), Some(&text("Verified")));
            }
        }
        with_mail.remove();
        without_mail.remove();

        // Mail-only profile vs empty profile: `/` must not flip from Withheld to Refuted,
        // and `audit.record` must not reveal hidden mail via `seq` or `merkle_root`.
        let mut mail_only = Plane::new("audit-mail-only");
        let s1_mo = introduce(&mut mail_only, "ann", "d1");
        data(&mail_only.call_as(&s1_mo, "mail.send", &mail("bob", "k1")));
        data(&mail_only.call_as(&s1_mo, "session.end", &JsonValue::obj(vec![])));
        let s2_mo = introduce(&mut mail_only, "ann", "d2");
        let eve_mo = introduce(&mut mail_only, "eve", "d3");

        let mut empty_ctrl = Plane::new("audit-mail-empty");
        let s1_ec = introduce(&mut empty_ctrl, "ann", "d1");
        data(&empty_ctrl.call_as(&s1_ec, "session.end", &JsonValue::obj(vec![])));
        let s2_ec = introduce(&mut empty_ctrl, "ann", "d2");
        let eve_ec = introduce(&mut empty_ctrl, "eve", "d3");

        for (label, c_mo, c_ec) in [
            ("second-session", &s2_mo, &s2_ec),
            ("other-principal", &eve_mo, &eve_ec),
        ] {
            let root_mo =
                data(&mail_only.call_as(c_mo, "audit.cert.non-use", &non_use_args("ann", "/")));
            let root_ec =
                data(&empty_ctrl.call_as(c_ec, "audit.cert.non-use", &non_use_args("ann", "/")));
            assert_eq!(
                root_mo, root_ec,
                "{label}: `/` non-use certificate leaked mail existence"
            );
            assert_eq!(root_mo.get("verdict"), Some(&text("Withheld")));
        }

        let rec_args = JsonValue::obj(words(&[
            ("handle_id", "h1"),
            ("subtree", "/workspace/ann/other"),
            ("kind", "read_subtree"),
        ]));
        let rec_mo = data(&mail_only.call_as(&s2_mo, "audit.record", &rec_args));
        let rec_ec = data(&empty_ctrl.call_as(&s2_ec, "audit.record", &rec_args));
        assert_eq!(
            rec_mo, rec_ec,
            "audit.record seq/merkle_root leaked hidden mail from another session"
        );
        mail_only.remove();
        empty_ctrl.remove();
    }

    /// The disk fails at each record of a request in turn. Once the log has anything
    /// of the request, the same one never does it a second time (`fos-3uuir`).
    #[test]
    fn fos_3uuir_a_repeated_request_acts_once() {
        let number = |key, n| (key, JsonValue::Int(n));
        for nth in 0..11 {
            let (mut unresolved, mut left) = (0, Vec::new());
            for passes in 0.. {
                let mut plane = Plane::new(&format!("once-{nth}-{passes}"));
                let edit = vec![
                    ("path", text("a")),
                    ("content", text("one")),
                    ("idempotency_key", text("k")),
                ];
                let amount = vec![("agent", text("ann")), number("amount", 90)];
                let hold = vec![("res_id", text("r")), number("max_exposure", 1)];
                for (who, method, args) in [
                    ("ann", "workspace.budget.carve", amount),
                    ("ann", "workspace.lease.acquire", vec![("path", text("a"))]),
                    ("ann", "workspace.edit", edit),
                    ("ann", "workspace.fork", vec![("branch", text("old"))]),
                    ("ann", "workspace.fork.edit", on_branch("three")),
                    (NET, "exposure.reserve", hold),
                ] {
                    data(&plane.call(who, method, args));
                }
                if nth > 7 {
                    with_secret_and_key(&mut plane);
                }

                let (who, method, same, other) = asked_twice(&plane, nth);
                let ends = plane.state.log_ends();
                fail_after(passes, &[Write]);
                let first = send(&mut plane, who, "once", method, same.clone());
                fail(&[]);
                let at = format!("{method} after {passes}: {first:?}");
                if plane.state.operation("once").is_none() {
                    // Nothing was done. A log says at most who asked and that it was refused.
                    // Depot can have the bytes for a branch already. They changed no file and
                    // cost nothing, so the budget after the repetition is the same.
                    assert_ne!(code(&first), "ok", "{at}");
                    for (log, end) in plane.state.logs().iter().zip(ends) {
                        let new = &log.records()[end as usize..];
                        let harmless = new.iter().all(|r| match r.kind {
                            WitnessKind::SessionEvent => true,
                            WitnessKind::DepotPublish => method == "workspace.fork.edit",
                            WitnessKind::SessionRegister => r.op_id != "once",
                            _ => false,
                        });
                        assert!(harmless, "{at}: {new:?}");
                    }
                    let done = data(&send(&mut plane, who, "once", method, same.clone()));
                    let again = data(&send(&mut plane, who, "once", method, same));
                    assert_eq!(again.get("receipt"), Some(&done), "{at}");
                    left.push(done.get("budget_available_after").cloned());
                    plane.remove();
                    continue;
                }
                let kept = plane.state.operation("once").and_then(|op| op.receipt);
                let warned = first.get("warnings").and_then(JsonValue::as_array);
                let warned = warned.unwrap().iter().map(|w| w.get("code").cloned());
                let warned: Vec<_> = warned.collect();
                let no_receipt = [Some(text("RECEIPT_NOT_RECORDED"))];
                assert!(warned.is_empty() || warned == no_receipt, "{at}: {first:?}");
                let warned = !warned.is_empty();
                assert_eq!(code(&first) == "ok" && !warned, kept.is_some(), "{at}");
                for restarted in [false, true] {
                    if restarted {
                        plane.restart();
                    }
                    let before = plane.state.log_ends();
                    let name = reply::operation_ref(who, "once");
                    let named = plane.state.operation_named(who, &name);
                    let named = named.map(|op| op.receipt.is_some());
                    assert_eq!(named, Some(kept.is_some()), "{at}");
                    let again = send(&mut plane, who, "once", method, same.clone());
                    if kept.is_some() {
                        let again = data(&again);
                        assert_eq!(again.get("receipt"), Some(&data(&first)), "{at}");
                        for key in ["replayed", "request_compared"] {
                            assert_eq!(again.get(key), Some(&JsonValue::Bool(true)), "{at}");
                        }
                    } else {
                        let expected = "UNRESOLVED_OP_REQUIRES_RECONCILE";
                        assert_eq!(code(&again), expected, "{at}, then {again:?}");
                    }
                    let refused = send(&mut plane, who, "once", method, other.clone());
                    assert_eq!(code(&refused), "IDEMPOTENCY_CONFLICT", "{at}: {refused:?}");
                    let refused = send(&mut plane, "eve", "once", method, same.clone());
                    assert_eq!(code(&refused), "OP_ID_CONFLICT", "{at}: {refused:?}");
                    assert_eq!(plane.state.log_ends(), before, "{at}");
                }
                plane.remove();
                if kept.is_some() {
                    left.push(data(&first).get("budget_available_after").cloned());
                    break;
                }
                unresolved += 1;
            }
            assert!(unresolved > 0, "call {nth} never lost its receipt");
            // Only `fork.edit` tells what is left of the budget.
            let same = left.windows(2).all(|two| two[0] == two[1]);
            assert!(same && left[0].is_some() == (nth == 3), "{nth}: {left:?}");
        }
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

    #[test]
    fn fos_644h7_crash_and_service_reads_warn_when_crash_flush_fails() {
        let mut plane = Plane::new("crash-list-flush");
        let spawn_exited = |code_val: i32| -> (Child, u32) {
            let child = Command::new("sh")
                .args(["-c", &format!("exit {code_val}")])
                .spawn()
                .expect("spawn exiting worker");
            let pid = child.id();
            thread::sleep(Duration::from_millis(50));
            (child, pid)
        };
        let has_report_warning = |reply: &JsonValue| -> bool {
            reply
                .get("warnings")
                .and_then(JsonValue::as_array)
                .is_some_and(|ws| {
                    ws.iter().any(|w| {
                        w.get("code").and_then(JsonValue::as_str) == Some("REPORT_UNAVAILABLE")
                    })
                })
        };

        // 1. Write failure during `crash.list` must surface a `REPORT_UNAVAILABLE` warning,
        //    and a follow-up `crash.view` while the disk is still failing must warn too.
        let (child, pid) = spawn_exited(7);
        plane.state.services.insert(
            "alpha".into(),
            LiveService {
                name: "alpha".into(),
                started_by: "operator".into(),
                state: "ready".into(),
                region_id: 11,
                generation: 1,
                restarts: 0,
                pid: Some(pid),
                svc_sock: None,
                active_token: None,
                child: Some(child),
            },
        );
        fail(&[Write, Write]);
        let list_before = plane.call("operator", "crash.list", vec![]);
        let crash_id = data(&list_before)
            .get("crashes")
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("crash_id"))
            .and_then(JsonValue::as_str)
            .expect("crash_id")
            .to_owned();
        let view_while_failing = plane.call(
            "operator",
            "crash.view",
            vec![("crash_id", JsonValue::str_val(&crash_id))],
        );
        fail(&[]);
        assert_eq!(code(&list_before), "ok", "{list_before:?}");
        let count_before = data(&list_before)
            .get("crashes")
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len)
            .unwrap_or(0);
        let warnings_before = list_before
            .get("warnings")
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len)
            .unwrap_or(0);
        assert_eq!(count_before, 1, "crash.list reported the crash");
        assert!(
            has_report_warning(&list_before),
            "crash.list must warn with REPORT_UNAVAILABLE when crash flush fails: {list_before:?}"
        );
        assert!(
            has_report_warning(&view_while_failing),
            "crash.view must warn with REPORT_UNAVAILABLE while crash metadata remains unsaved: {view_while_failing:?}"
        );

        // Restart while the flush had failed loses the unsaved record, which the warning disclosed.
        plane.restart();
        let list_after = plane.call("operator", "crash.list", vec![]);
        let count_after = data(&list_after)
            .get("crashes")
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len)
            .unwrap_or(0);
        assert!(
            count_after == 1 || warnings_before > 0,
            "crash.list confirmed 1 crash with {warnings_before} warnings after silently dropping flush error, and restart lost it (count_after={count_after})"
        );

        // 2. A `service.status` call reaping an exited worker during a Write failure must also
        //    emit `REPORT_UNAVAILABLE`, and once disk recovers the next read flushes cleanly.
        let (child2, pid2) = spawn_exited(9);
        plane.state.services.insert(
            "beta".into(),
            LiveService {
                name: "beta".into(),
                started_by: "operator".into(),
                state: "ready".into(),
                region_id: 12,
                generation: 1,
                restarts: 0,
                pid: Some(pid2),
                svc_sock: None,
                active_token: None,
                child: Some(child2),
            },
        );
        fail(&[Write]);
        let status_rep = plane.call(
            "operator",
            "service.status",
            vec![("name", JsonValue::str_val("beta"))],
        );
        fail(&[]);
        assert_eq!(code(&status_rep), "ok", "{status_rep:?}");
        assert!(
            has_report_warning(&status_rep),
            "service.status must warn with REPORT_UNAVAILABLE when crash flush fails: {status_rep:?}"
        );
        let healed_list = plane.call("operator", "crash.list", vec![]);
        assert!(!has_report_warning(&healed_list), "{healed_list:?}");
        plane.restart();
        let after_heal = plane.call("operator", "crash.list", vec![]);
        assert_eq!(
            data(&after_heal)
                .get("crashes")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(1),
            "flushed crash must survive restart"
        );
        plane.remove();

        // 3. `HostedServer::shutdown` must return Err instead of silently dropping a crash flush failure.
        let root = std::env::temp_dir().join(format!(
            "fos-shutdown-crash-flush-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let jail = ProfileJail::open(&root).expect("jail");
        let server = HostedServer::start(jail).expect("start server");
        let (child3, pid3) = spawn_exited(5);
        server.state().lock().unwrap().services.insert(
            "gamma".into(),
            LiveService {
                name: "gamma".into(),
                started_by: "operator".into(),
                state: "ready".into(),
                region_id: 13,
                generation: 1,
                restarts: 0,
                pid: Some(pid3),
                svc_sock: None,
                active_token: None,
                child: Some(child3),
            },
        );
        let nerve_sock = server.nerve_socket().to_path_buf();
        fail(&[Write]);
        let shut = server.shutdown();
        fail(&[]);
        assert!(
            matches!(shut, Err(PlaneError::Io(ref msg)) if msg.contains("local crash metadata could not be saved")),
            "HostedServer::shutdown must surface crash flush error, got {shut:?}"
        );
        assert!(
            !nerve_sock.exists(),
            "shutdown must still unlink sockets even when crash flush fails"
        );
        fs::remove_dir_all(&root).expect("clean shutdown test dir");

        // 4. `HostedServer::shutdown` must still unlink remaining sockets and release
        //    `server.lock` when unlinking an earlier socket fails.
        let root2 = std::env::temp_dir().join(format!(
            "fos-shutdown-unlink-err-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let jail2 = ProfileJail::open(&root2).expect("jail2");
        let server2 = HostedServer::start(jail2.clone()).expect("start server2");
        let nerve_sock2 = server2.nerve_socket().to_path_buf();
        let mcp_sock2 = server2.mcp_socket().to_path_buf();
        let oper_sock2 = server2.operator_socket().to_path_buf();
        // Skip the `save_view()` rename during shutdown so the failure hits the first
        // socket's `durable::remove(sock)` call.
        crate::witness::settle_tests::fail_after(1, &[crate::witness::DiskStep::Rename]);
        let shut2 = server2.shutdown();
        fail(&[]);
        assert!(shut2.is_err(), "simulated unlink failure must return Err");
        assert!(
            nerve_sock2.exists(),
            "first socket unlink should be the step that failed"
        );
        assert!(
            !mcp_sock2.exists() && !oper_sock2.exists(),
            "shutdown must continue unlinking remaining sockets after an earlier unlink error"
        );
        fs::remove_file(&nerve_sock2).expect("remove leftover first socket");
        // Re-starting proves `server.lock` was released despite the unlink error.
        let restarted = HostedServer::start(jail2)
            .expect("next server must start after shutdown released server.lock");
        assert!(restarted.shutdown().expect("clean restart shutdown"));
        fs::remove_dir_all(&root2).expect("clean shutdown unlink test dir");
    }

    #[test]
    fn fos_644h7_full_harvest_table_returns_harvest_history_full_and_never_blocks_seal_core() {
        let mut plane = Plane::new("full-harvest-seal-core");
        // Fill all 256 numbered prefix slots in `evicted_harvest_floors`.
        for i in 0..crate::crash::MAX_RETAINED_CRASH_RECORDS {
            let rec = CrashRecord::capture(
                &format!("p{i:03}-0001"),
                CrashKind::CoreFault,
                "fos-nucleus-mm",
                CrashOrigin::Boot(BootSlot::SlotB),
                "PAGE_FAULT",
                (i as u64) + 1,
                vec![],
                (i as u64) + 1,
                "secret",
                false,
            );
            let blob =
                crate::crash::SealedCrashBlob::seal(&rec, 0, "vault-key-1", &format!("seed-p-{i}"));
            plane
                .state
                .crashes
                .harvest_explicit_blob(BootSlot::SlotA, blob)
                .unwrap();
        }
        for i in 1..=crate::crash::MAX_RETAINED_CRASH_RECORDS {
            let rec = CrashRecord::capture(
                &format!("crash-svc-{i:04}"),
                CrashKind::CoreFault,
                "fos-nucleus-mm",
                CrashOrigin::Boot(BootSlot::SlotB),
                "PAGE_FAULT",
                (i as u64) + 1000,
                vec![],
                (i as u64) + 1000,
                "secret",
                false,
            );
            let blob =
                crate::crash::SealedCrashBlob::seal(&rec, 0, "vault-key-1", &format!("seed-s-{i}"));
            plane
                .state
                .crashes
                .harvest_explicit_blob(BootSlot::SlotA, blob)
                .unwrap();
        }

        // Record two local worker crashes past seq 256.
        let status = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 7"])
            .status()
            .unwrap();
        plane
            .state
            .crashes
            .store_local_crash_durable(CrashRecord::worker(
                "crash-svc-0257",
                CrashKind::ServiceCrash,
                "service.one",
                status,
                1,
                1,
                "diag-1",
            ))
            .unwrap();
        plane
            .state
            .crashes
            .store_local_crash_durable(CrashRecord::worker(
                "crash-svc-0258",
                CrashKind::ServiceCrash,
                "service.two",
                status,
                2,
                2,
                "diag-2",
            ))
            .unwrap();

        // 1. Sealing the first crash succeeds even when the harvest table is full.
        let seal1 = plane.call(
            "operator",
            "crash.seal-core",
            vec![
                ("crash_id", JsonValue::str_val("crash-svc-0257")),
                ("vault_key", JsonValue::str_val("vault-key-1")),
            ],
        );
        assert_eq!(code(&seal1), "ok", "{seal1:?}");

        // 2. Harvesting returns dedicated code `HARVEST_HISTORY_FULL` with recovery instructions.
        let harv = plane.call(
            "operator",
            "crash.harvest",
            vec![("active_slot", JsonValue::str_val("slot-a"))],
        );
        assert_eq!(code(&harv), "HARVEST_HISTORY_FULL", "{harv:?}");
        let msg = harv
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        assert!(
            msg.contains("fresh profile") && msg.contains("crash.list"),
            "HARVEST_HISTORY_FULL message must tell operator what to do: {msg}"
        );

        // 3. A subsequent `crash.seal-core` is NEVER wedged by the full harvest table.
        let seal2 = plane.call(
            "operator",
            "crash.seal-core",
            vec![
                ("crash_id", JsonValue::str_val("crash-svc-0258")),
                ("vault_key", JsonValue::str_val("vault-key-1")),
            ],
        );
        assert_eq!(code(&seal2), "ok", "{seal2:?}");
        let has_warn = seal2
            .get("warnings")
            .and_then(JsonValue::as_array)
            .is_some_and(|w| {
                w.iter().any(|item| {
                    item.get("code").and_then(JsonValue::as_str) == Some("HARVEST_HISTORY_FULL")
                })
            });
        assert!(
            has_warn,
            "replacing unharvestable pending partition must emit HARVEST_HISTORY_FULL warning: {seal2:?}"
        );
        plane.remove();
    }

    #[test]
    fn fos_9is0m_1_session_register_records_issued_at_ms_and_replays_boundaries() {
        let mut plane = Plane::new("session-issued-at");
        let secret = format!("fos-session-{}", "1a".repeat(32));
        let frame = JsonValue::obj(vec![("session", JsonValue::str_val(&secret))]);
        let newcomer = session::newcomer(&frame, "alice", false, Peer::default()).unwrap();

        let before = now_ms();
        let rep = plane.call_as(&newcomer, "session.register", &JsonValue::obj(vec![]));
        let after = now_ms();
        assert_eq!(code(&rep), "ok", "{rep:?}");
        let session_id = data(&rep)
            .get("session_id")
            .and_then(JsonValue::as_str)
            .expect("session_id in reply")
            .to_owned();

        // 1. Read the `SessionRegister` record back from the log and pin `issued_at_ms` & `expires_ms`.
        let reg = plane
            .state
            .witness
            .records()
            .iter()
            .find(|r| {
                r.kind == WitnessKind::SessionRegister
                    && r.payload.get("session_id").and_then(JsonValue::as_str)
                        == Some(session_id.as_str())
            })
            .expect("SessionRegister record in witness log");
        let issued = reg
            .payload
            .get("issued_at_ms")
            .and_then(JsonValue::as_u64)
            .expect("issued_at_ms recorded in SessionRegister");
        let expires = reg
            .payload
            .get("expires_ms")
            .and_then(JsonValue::as_u64)
            .expect("expires_ms recorded in SessionRegister");
        assert!(
            (before..=after).contains(&issued),
            "issued_at_ms {issued} outside [{before}, {after}]"
        );
        assert_eq!(expires, issued + session::LIFETIME_MS);

        // 2. Reopen the plane and verify validity at `issued - 1`, `issued`, and `expires`.
        plane.restart();
        assert_eq!(
            plane
                .state
                .sessions
                .caller(Some(&secret), "alice", false, Peer::default(), issued - 1)
                .unwrap_err()
                .code,
            "SESSION_EXPIRED"
        );
        assert!(
            plane
                .state
                .sessions
                .caller(Some(&secret), "alice", false, Peer::default(), issued)
                .is_ok()
        );
        assert_eq!(
            plane
                .state
                .sessions
                .caller(Some(&secret), "alice", false, Peer::default(), expires)
                .unwrap_err()
                .code,
            "SESSION_EXPIRED"
        );

        // 3. A legacy `main` SessionRegister record without `issued_at_ms` still opens on
        //    reopen and invents no start time from `expires_ms`.
        let legacy_secret = format!("fos-session-{}", "2b".repeat(32));
        let legacy_digest =
            depotd::blake3_hex(format!("fos-session-digest-v1\0{legacy_secret}").as_bytes());
        let legacy_expires = issued + session::LIFETIME_MS;
        plane
            .state
            .witness
            .append(
                "op-legacy-sess",
                "bob",
                WitnessKind::SessionRegister,
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val("sess_legacy")),
                    ("alias", JsonValue::str_val("bob")),
                    ("zone_id", JsonValue::str_val("hosted_zone_legacy")),
                    ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                    ("secret_digest", JsonValue::str_val(&legacy_digest)),
                    ("channel", JsonValue::str_val("agent")),
                    ("expires_ms", JsonValue::from(legacy_expires)),
                ]),
            )
            .expect("append legacy session record");
        plane.restart();
        let legacy = plane
            .state
            .sessions
            .get("sess_legacy")
            .expect("legacy session opened");
        assert_eq!(legacy.issued_ms, None);
        assert!(
            plane
                .state
                .sessions
                .caller(Some(&legacy_secret), "bob", false, Peer::default(), 0)
                .is_ok(),
            "legacy session without issued_at_ms must not invent a start time from expires_ms"
        );
        plane.remove();
    }

    /// `orders/lane1-sixth.md` Part 1: repeating an identical request under the same
    /// caller `op_id` for `config.views` (with `zone`), `anchor.capture`, `audit.record`,
    /// `exposure.reserve` and `exposure.cancel` must replay the stored receipt without
    /// appending new log records, mutating budget, or refusing a repeat after the first
    /// succeeded — both live and after a restart — and changed arguments must fail with
    /// `IDEMPOTENCY_CONFLICT`.

    #[test]
    fn lane1_sixth_p1_five_unkeyed_methods_must_not_run_twice() {
        let mut plane = Plane::new("sixth-p1-repeat");
        fs::create_dir_all(plane.ws.join("zones/z1")).unwrap();
        fs::create_dir_all(plane.ws.join("zones/z2")).unwrap();
        data(&plane.call(
            "op",
            "exposure.reserve",
            vec![
                ("res_id", text("e-cancel")),
                ("max_exposure", JsonValue::Int(10)),
            ],
        ));
        data(&plane.call(
            "op",
            "exposure.reserve",
            vec![
                ("res_id", text("e-other")),
                ("max_exposure", JsonValue::Int(10)),
            ],
        ));

        let mut failures: Vec<String> = Vec::new();
        let mut check_repeat =
            |plane: &mut Plane,
             who: &str,
             op_id: &str,
             method: &str,
             args: Args,
             changed: Args,
             reconcile_after_first: Option<&str>| {
                let first = plane.call_op(who, op_id, method, args.clone());
                assert_eq!(code(&first), "ok", "{method} first call: {first:?}");
                let first_data = first.get("data").unwrap().clone();
                let logs_1 = plane.state.log_ends();
                let avail_1 = plane.state.recorded.budget.available();

                // Live identical repeat under same op_id.
                let second_live = plane.call_op(who, op_id, method, args.clone());
                let logs_live = plane.state.log_ends();
                let avail_live = plane.state.recorded.budget.available();
                if code(&second_live) != "ok" {
                    failures.push(format!(
                        "{method} live repeat refused with {} although first succeeded",
                        code(&second_live)
                    ));
                } else {
                    let d = second_live.get("data").unwrap();
                    if logs_live != logs_1 {
                        failures.push(format!(
                            "{method} live repeat appended log records: {logs_1:?} -> {logs_live:?}"
                        ));
                    }
                    if avail_live != avail_1 {
                        failures.push(format!(
                        "{method} live repeat changed available budget: {avail_1} -> {avail_live}"
                    ));
                    }
                    if d.get("replayed") != Some(&JsonValue::Bool(true))
                        || d.get("request_compared") != Some(&JsonValue::Bool(true))
                        || d.get("receipt") != Some(&first_data)
                    {
                        failures.push(format!(
                        "{method} live repeat did not replay stored receipt: replayed={:?} compared={:?}",
                        d.get("replayed"),
                        d.get("request_compared")
                    ));
                    }
                }

                if let Some(res_id) = reconcile_after_first {
                    data(&plane.call(
                        who,
                        "exposure.reconcile",
                        vec![
                            ("res_id", text(res_id)),
                            ("actual_usage", JsonValue::Int(1)),
                        ],
                    ));
                    let logs_pre = plane.state.log_ends();
                    let after_reconcile = plane.call_op(who, op_id, method, args.clone());
                    let logs_post = plane.state.log_ends();
                    if code(&after_reconcile) != "ok" {
                        failures.push(format!(
                        "{method} live repeat after reconcile refused with {} although first succeeded",
                        code(&after_reconcile)
                    ));
                    } else if logs_post != logs_pre {
                        failures.push(format!(
                        "{method} live repeat after reconcile wrote logs: {logs_pre:?} -> {logs_post:?}"
                    ));
                    }
                }

                // Restart and repeat identical request under same op_id.
                plane.restart();
                let logs_pre_restart = plane.state.log_ends();
                let avail_pre_restart = plane.state.recorded.budget.available();
                let second_restart = plane.call_op(who, op_id, method, args.clone());
                let logs_post_restart = plane.state.log_ends();
                let avail_post_restart = plane.state.recorded.budget.available();
                if code(&second_restart) != "ok" {
                    failures.push(format!(
                        "{method} post-restart repeat refused with {} although first succeeded",
                        code(&second_restart)
                    ));
                } else {
                    let d = second_restart.get("data").unwrap();
                    if logs_post_restart != logs_pre_restart {
                        failures.push(format!(
                        "{method} post-restart repeat appended log records: {logs_pre_restart:?} -> {logs_post_restart:?}"
                    ));
                    }
                    if avail_post_restart != avail_pre_restart {
                        failures.push(format!(
                        "{method} post-restart repeat changed budget: {avail_pre_restart} -> {avail_post_restart}"
                    ));
                    }
                    if d.get("replayed") != Some(&JsonValue::Bool(true))
                        || d.get("request_compared") != Some(&JsonValue::Bool(true))
                        || d.get("receipt") != Some(&first_data)
                    {
                        failures.push(format!(
                        "{method} post-restart repeat did not replay stored receipt: replayed={:?} compared={:?}",
                        d.get("replayed"),
                        d.get("request_compared")
                    ));
                    }
                }

                // Changed arguments under the same op_id must be refused with IDEMPOTENCY_CONFLICT.
                let logs_pre_conflict = plane.state.log_ends();
                let conflict = plane.call_op(who, op_id, method, changed);
                let logs_post_conflict = plane.state.log_ends();
                if code(&conflict) != "IDEMPOTENCY_CONFLICT"
                    || logs_post_conflict != logs_pre_conflict
                {
                    failures.push(format!(
                    "{method} changed args under same op_id gave {} (logs {logs_pre_conflict:?} -> {logs_post_conflict:?}), expected IDEMPOTENCY_CONFLICT",
                    code(&conflict)
                ));
                }
            };
        check_repeat(
            &mut plane,
            "op",
            "op-cfg-views-1",
            "config.views",
            vec![("zone", text("z1"))],
            vec![("zone", text("z2"))],
            None,
        );
        check_repeat(
            &mut plane,
            "op",
            "op-anchor-cap-1",
            "anchor.capture",
            vec![("anchor_id", text("a1")), ("table", text("leases"))],
            vec![("anchor_id", text("a2")), ("table", text("leases"))],
            None,
        );
        check_repeat(
            &mut plane,
            "ann",
            "op-audit-rec-1",
            "audit.record",
            vec![
                ("handle_id", text("h1")),
                ("subtree", text("/tmp/s")),
                ("kind", text("read_subtree")),
                ("sink", text("s1")),
            ],
            vec![
                ("handle_id", text("h2")),
                ("subtree", text("/tmp/s")),
                ("kind", text("read_subtree")),
                ("sink", text("s1")),
            ],
            None,
        );
        check_repeat(
            &mut plane,
            "op",
            "op-exp-res-1",
            "exposure.reserve",
            vec![
                ("res_id", text("e-new")),
                ("max_exposure", JsonValue::Int(20)),
            ],
            vec![
                ("res_id", text("e-new")),
                ("max_exposure", JsonValue::Int(25)),
            ],
            None,
        );
        check_repeat(
            &mut plane,
            "op",
            "op-exp-can-1",
            "exposure.cancel",
            vec![("res_id", text("e-cancel"))],
            vec![("res_id", text("e-other"))],
            Some("e-cancel"),
        );

        plane.remove();
        assert!(
            failures.is_empty(),
            "repeated requests broke idempotency:\n{}",
            failures.join("\n")
        );
    }

    /// `orders/lane1-sixth.md` Part 1: run every method in `CONTRACTS` through the
    /// dispatcher, observe empirically which methods advance any of the three logs,
    /// and assert every log writer either declares `idempotency key` or stands in a
    /// short justified list (with no stale entries).
    #[test]
    fn lane1_sixth_p1_every_log_writer_in_table_has_key_or_reason() {
        /// Methods that write to one of the three logs without `idempotency key`, each
        /// with the reason why a request digest / receipt replay does not apply.
        const EXEMPT_UNKEYED_WRITERS: &[(&str, &str)] = &[
            (
                "config.trial.eval",
                "guarded by OP_ID_CONFLICT; consumes active trial once",
            ),
            (
                "config.trial.start",
                "CAS on expected_head and unique trial_id once per profile",
            ),
            (
                "crash.unlock-vault",
                "takes SecretText (no request digest in log, fos-zckc7.18)",
            ),
            (
                "identity.auth",
                "mints a fresh session event per authentication",
            ),
            (
                "identity.delegate",
                "new_key_id is unique; repeat refuses without duplicating key",
            ),
            (
                "identity.enroll",
                "enrollment_id is single-use; repeat refuses ENROLLMENT_ALREADY_CONSUMED",
            ),
            (
                "identity.password-login",
                "Authority::Never and takes SecretText; only records refusal",
            ),
            (
                "identity.revoke",
                "revoking a key is naturally idempotent by key_id",
            ),
            (
                "secret.add",
                "takes SecretText (no request digest in log, fos-zckc7.18)",
            ),
            (
                "secret.export-raw",
                "Authority::Never; only records refusal",
            ),
            (
                "secret.issue-ref",
                "ref_id is unique per issued credential reference",
            ),
            (
                "secret.rotate",
                "takes SecretText and CAS on expected_version",
            ),
            (
                "secret.sign",
                "log keeps no signature to replay; each call consumes one use",
            ),
            (
                "secret.unlock",
                "takes SecretText (no request digest in log, fos-zckc7.18)",
            ),
            (
                "session.end",
                "guarded by OP_ID_CONFLICT; ending an ended session is NotFound",
            ),
            (
                "session.register",
                "takes session secret beside arguments; guarded by OP_ID_CONFLICT",
            ),
            (
                "workspace.epoch.advance",
                "monotonic epoch CAS; repeat with same epoch refuses stale",
            ),
            (
                "workspace.idem.compact",
                "naturally idempotent through compact_through_seq",
            ),
            (
                "workspace.lease.acquire",
                "naturally reentrant for caller's own path",
            ),
            (
                "workspace.lease.release",
                "releasing a released lease is NotFound",
            ),
            (
                "workspace.lease.renew",
                "naturally idempotent extension of caller's own lease",
            ),
        ];

        let mut plane = Plane::new("sixth-p1-table");
        with_shut_vault(&mut plane);
        fs::write(plane.ws.join("a"), "one").unwrap();

        // Deterministic 1-file USTAR tar layer for `oci.import`.
        let mut tar = vec![0u8; 2048];
        tar[0..9].copy_from_slice(b"hello.txt");
        tar[100..108].copy_from_slice(b"0000644\0");
        tar[108..116].copy_from_slice(b"0000000\0");
        tar[116..124].copy_from_slice(b"0000000\0");
        tar[124..136].copy_from_slice(b"00000000002\0");
        tar[136..148].copy_from_slice(b"00000000000\0");
        tar[148..156].copy_from_slice(b"007601\0 ");
        tar[156] = b'0';
        tar[257..263].copy_from_slice(b"ustar\0");
        tar[263..265].copy_from_slice(b"00");
        tar[512..514].copy_from_slice(b"hi");
        fs::write(plane.ws.join("layer.tar"), &tar).unwrap();
        const LAYER_SHA: &str = "1e600f3d3e3db420446e699611bc8d8f09e33ea96c34468aa675e7b66a37b4f8";
        let dummy_hash = format!("blake3:{}", "a".repeat(64));

        // Minimal mock worker so every `service.*` method executes its real path.
        let mock_dir = plane.root.with_extension("mockw");
        fs::create_dir(&mock_dir).unwrap();
        let mock_worker = mock_dir.join("worker.py");
        fs::write(
            &mock_worker,
            r#"#!/usr/bin/env python3
import json, os, socket, sys
args = sys.argv[1:]
name = args[args.index("--name") + 1]
sock_path = args[args.index("--sock") + 1]
region = int(args[args.index("--region") + 1])
gen = int(args[args.index("--gen") + 1])
if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(4)
print(json.dumps({"ready": True, "service": name, "pid": os.getpid(), "region": region, "gen": gen, "sock": sock_path}), flush=True)
while True:
    conn, _ = srv.accept()
    raw = conn.recv(4096).decode()
    op = json.loads(raw).get("op") if raw.strip() else ""
    if op == "shutdown":
        conn.sendall((json.dumps({"ok": True, "stopping": True, "pid": os.getpid()}) + "\n").encode())
        conn.close()
        break
    conn.sendall((json.dumps({"ok": True, "service": name, "pid": os.getpid(), "region": region, "gen": gen, "token_digest": "ok"}) + "\n").encode())
    conn.close()
"#,
        )
        .unwrap();
        fs::set_permissions(&mock_worker, fs::Permissions::from_mode(0o755)).unwrap();
        plane.state.faults.service_worker_bin = Some(mock_worker);
        plane.state.faults.service_worker_limit = Some(Duration::from_secs(10));

        let seen = RefCell::new(BTreeSet::<&'static str>::new());
        let writers = RefCell::new(BTreeSet::<&'static str>::new());

        let run_as = |plane: &mut Plane,
                      caller: &Caller,
                      method: &'static str,
                      args: JsonValue,
                      expect_code: &str|
         -> JsonValue {
            let before = plane.state.log_ends();
            let reply = plane.call_as(caller, method, &args);
            let after = plane.state.log_ends();
            assert_eq!(code(&reply), expect_code, "{method}: {reply:?}");
            seen.borrow_mut().insert(method);
            if after != before {
                writers.borrow_mut().insert(method);
            }
            reply
        };
        let run = |plane: &mut Plane,
                   who: &str,
                   method: &'static str,
                   args: Args,
                   expect_code: &str|
         -> JsonValue {
            run_as(
                plane,
                &Caller::local(who),
                method,
                JsonValue::obj(args),
                expect_code,
            )
        };

        // 1. Sessions
        let ann_intro = Caller {
            operator: false,
            introduces: Some(("d-ann".into(), None)),
            ..Caller::local("ann")
        };
        let reg = run_as(
            &mut plane,
            &ann_intro,
            "session.register",
            JsonValue::obj(vec![("alias", text("ann"))]),
            "ok",
        );
        let ann_session = Caller {
            session: Some(
                reg.get("data")
                    .and_then(|d| d.get("session_id"))
                    .and_then(JsonValue::as_str)
                    .unwrap()
                    .to_string(),
            ),
            introduces: None,
            ..ann_intro
        };
        let gus_caller = introduce(&mut plane, "gus", "d-gus");
        run_as(
            &mut plane,
            &gus_caller,
            "session.end",
            JsonValue::obj(vec![]),
            "ok",
        );
        run_as(
            &mut plane,
            &ann_session,
            "session.replay",
            JsonValue::obj(vec![("name", text("ann"))]),
            "ok",
        );

        // 2. Depot, lease, mail, op, OCI
        run(
            &mut plane,
            "ann",
            "depot.publish",
            words(&[("domain", "d"), ("root_name", "r"), ("content", "c")]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "lease.acquire",
            words(&[("path", "x")]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "mail.send",
            words(&[
                ("recipient", "bob"),
                ("idempotency_key", "m1"),
                ("subject", "s"),
                ("body", "b"),
            ]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "op.reconcile",
            words(&[("op_id", "ann-1")]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "oci.import",
            vec![
                ("image", text("i:1")),
                ("domain", text("d")),
                (
                    "layers",
                    JsonValue::Array(vec![JsonValue::obj(vec![
                        ("path", text("layer.tar")),
                        ("sha256", text(LAYER_SHA)),
                    ])]),
                ),
            ],
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "oci.list",
            words(&[("domain", "d")]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "oci.materialize",
            words(&[("image", "i:1"), ("domain", "d"), ("zone", "zone-0")]),
            "ok",
        );

        // 3. Supervised services
        run(&mut plane, "op", "service.list", vec![], "ok");
        run(
            &mut plane,
            "op",
            "service.start",
            words(&[("name", "example")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "service.status",
            words(&[("name", "example")]),
            "ok",
        );
        let tok_reply = run(
            &mut plane,
            "op",
            "service.token",
            words(&[("name", "example")]),
            "ok",
        );
        let svc_token = tok_reply
            .get("data")
            .and_then(|d| d.get("token"))
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_string();
        run(
            &mut plane,
            "op",
            "service.check-auth",
            vec![("name", text("example")), ("token", text(&svc_token))],
            "ok",
        );
        run(
            &mut plane,
            "op",
            "service.ping",
            words(&[("name", "example")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "service.restart",
            words(&[("name", "example")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "service.stop",
            words(&[("name", "example")]),
            "ok",
        );
        data(&plane.call("op", "service.start", words(&[("name", "example")])));
        run(
            &mut plane,
            "op",
            "service.fault",
            words(&[("name", "example")]),
            "ok",
        );

        // 4. Crashes
        let crashes = run(&mut plane, "op", "crash.list", vec![], "ok");
        let crash_id = crashes
            .get("data")
            .and_then(|d| d.get("crashes"))
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("crash_id"))
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_string();
        let vault_key = "k".repeat(64);
        run(
            &mut plane,
            "op",
            "crash.unlock-vault",
            vec![("vault_key", text(&vault_key))],
            "ok",
        );
        run(
            &mut plane,
            "op",
            "crash.view",
            vec![
                ("crash_id", text(&crash_id)),
                ("clearance", text("operator")),
            ],
            "ok",
        );
        run(
            &mut plane,
            "op",
            "crash.seal-core",
            vec![
                ("crash_id", text(&crash_id)),
                ("vault_key", text(&vault_key)),
            ],
            "ok",
        );
        let harvested = run(
            &mut plane,
            "op",
            "crash.harvest",
            vec![
                ("active_slot", text("slot-b")),
                ("replay_last", JsonValue::Bool(true)),
            ],
            "ok",
        );
        let kept_crash = harvested
            .get("data")
            .and_then(|d| d.get("crash_id"))
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_string();
        run(
            &mut plane,
            "op",
            "crash.open-harvest",
            vec![
                ("crash_id", text(&kept_crash)),
                ("clearance", text("private_secret")),
                ("key", text(&vault_key)),
            ],
            "ok",
        );

        // 5. Secrets
        run(
            &mut plane,
            "op",
            "secret.unlock",
            words(&[("passphrase", "words")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "secret.add",
            words(&[("secret_id", "s1"), ("value", "value-long-enough-one-1234")]),
            "ok",
        );
        run(&mut plane, "op", "secret.list", vec![], "ok");
        run(
            &mut plane,
            "op",
            "secret.issue-ref",
            vec![
                ("ref_id", text("r1")),
                ("client_id", text("ann")),
                ("secret_id", text("s1")),
                ("allowed_destination", text("https://api.example")),
                ("adapter", text("hmac")),
                ("ops", JsonValue::Array(vec![text("sign_request")])),
            ],
            "ok",
        );
        run_as(
            &mut plane,
            &ann_session,
            "secret.sign",
            JsonValue::obj(vec![
                ("ref_id", text("r1")),
                ("destination", text("https://api.example")),
                ("payload_digest", text(&dummy_hash)),
            ]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "secret.rotate",
            vec![
                ("secret_id", text("s1")),
                ("value", text("value-long-enough-two-5678")),
                ("expected_version", JsonValue::Int(1)),
            ],
            "ok",
        );
        run(
            &mut plane,
            "op",
            "secret.revoke",
            words(&[("secret_id", "s1")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "secret.export-raw",
            words(&[("secret_id", "s1")]),
            "RAW_BYTES_FORBIDDEN_OUTSIDE_CUSTODY",
        );

        // 6. Plane & config
        run(&mut plane, "op", "plane.doctor", vec![], "ok");
        run(&mut plane, "op", "plane.confinement", vec![], "ok");
        run(
            &mut plane,
            "op",
            "config.get",
            words(&[("key", HOST)]),
            "ok",
        );
        let commit_args = vec![head(&plane), change(HOST, text("n"))];
        run(&mut plane, NET, "config.commit", commit_args, "ok");
        let trial_args = vec![
            head(&plane),
            change(HOST, text("m")),
            ("trial_id", text("t1")),
            ("window_ms", JsonValue::Int(60_000)),
        ];
        run(&mut plane, NET, "config.trial.start", trial_args, "ok");
        run(
            &mut plane,
            NET,
            "config.trial.eval",
            vec![("health_credited", JsonValue::Bool(true))],
            "ok",
        );
        run(
            &mut plane,
            NET,
            "config.rollback",
            vec![("target_revision", JsonValue::Int(0))],
            "ok",
        );
        run(
            &mut plane,
            "op",
            "config.views",
            words(&[("zone", "zone-0")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "config.import-view",
            words(&[("view", "/etc/hostname"), ("contents", "x")]),
            "GENERATED_VIEW_READ_ONLY",
        );

        // 7. Audit & graph
        run(
            &mut plane,
            "ann",
            "audit.record",
            words(&[
                ("handle_id", "h1"),
                ("subtree", "/"),
                ("kind", "read_subtree"),
                ("sink", "s"),
            ]),
            "ok",
        );
        run(&mut plane, "op", "audit.checkpoint", vec![], "ok");
        run(
            &mut plane,
            "op",
            "audit.cert.use",
            words(&[("root_principal", "ann")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "audit.cert.non-use",
            words(&[("root_principal", "ann"), ("protected_subtree", "/p")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "graph.add-node",
            words(&[("id", "n1"), ("scope", "public"), ("label", "l")]),
            "ok",
        );
        data(&plane.call(
            "op",
            "graph.add-node",
            words(&[("id", "n2"), ("scope", "public"), ("label", "l")]),
        ));
        run(
            &mut plane,
            "op",
            "graph.add-edge",
            words(&[
                ("from", "n1"),
                ("to", "n2"),
                ("kind", "delegates"),
                ("scope", "public"),
            ]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "graph.query",
            vec![
                ("root", text("n1")),
                ("scopes", JsonValue::Array(vec![text("public")])),
            ],
            "ok",
        );

        // 8. Identity
        run(&mut plane, "op", "identity.enroll", words(&PEOPLE), "ok");
        run(
            &mut plane,
            "op",
            "identity.auth",
            words(&[("key_id", "l"), ("transport", "local-console")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "identity.may-approve",
            words(&[("key_id", "a")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "identity.delegate",
            words(&[
                ("delegator_key_id", "l"),
                ("new_key_id", "k2"),
                ("agent_principal", "ann"),
                ("pubkey_fp", "f5"),
            ]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "identity.bind-agent",
            vec![
                ("delegated_key_id", text("k2")),
                ("manifest_digest", text(&dummy_hash)),
                ("declared_model", text("m")),
                ("broker_model", text("m")),
            ],
            "ok",
        );
        run(
            &mut plane,
            "op",
            "identity.revoke",
            words(&[("key_id", "k2")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "identity.password-login",
            words(&[("username", "u"), ("password", "p")]),
            "REMOTE_PASSWORD_AUTH_FORBIDDEN",
        );

        // 9. Anchors, exposure, capsule
        run(
            &mut plane,
            "op",
            "anchor.capture",
            words(&[("anchor_id", "a1"), ("table", "leases")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "anchor.as-of",
            vec![("cut_seq", JsonValue::Int(1)), ("table", text("leases"))],
            "ok",
        );
        run(
            &mut plane,
            "op",
            "anchor.verify",
            words(&[("anchor_id", "a1")]),
            "ok",
        );
        run(&mut plane, "op", "anchor.export-verify", vec![], "ok");
        run(&mut plane, "op", "exposure.status", vec![], "ok");
        run(
            &mut plane,
            "op",
            "exposure.grant",
            vec![("amount", JsonValue::Int(100))],
            "ok",
        );
        run(
            &mut plane,
            "op",
            "exposure.reserve",
            vec![("res_id", text("e1")), ("max_exposure", JsonValue::Int(1))],
            "ok",
        );
        run(
            &mut plane,
            "op",
            "exposure.reconcile",
            vec![("res_id", text("e1")), ("actual_usage", JsonValue::Int(1))],
            "ok",
        );
        data(&plane.call(
            "op",
            "exposure.reserve",
            vec![("res_id", text("e2")), ("max_exposure", JsonValue::Int(1))],
        ));
        run(
            &mut plane,
            "op",
            "exposure.cancel",
            words(&[("res_id", "e2")]),
            "ok",
        );
        run(
            &mut plane,
            "op",
            "capsule.assemble",
            words(&[("clearance", "public")]),
            "ok",
        );

        // 10. Workspace, approvals, atlas
        run(&mut plane, "ann", "workspace.situation", vec![], "ok");
        run(
            &mut plane,
            "ann",
            "workspace.atlas",
            words(&[("agent", "ann")]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.budget.carve",
            vec![("agent", text("ann")), ("amount", JsonValue::Int(90))],
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.lease.acquire",
            vec![
                ("path", text("a")),
                ("reason", text("r")),
                ("ttl_ms", JsonValue::Int(600_000)),
            ],
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.lease.renew",
            vec![
                ("path", text("a")),
                ("reason", text("r")),
                ("ttl_ms", JsonValue::Int(900_000)),
            ],
            "ok",
        );
        run(&mut plane, "ann", "workspace.lease.list", vec![], "ok");
        run(
            &mut plane,
            "ann",
            "workspace.edit",
            vec![
                ("path", text("a")),
                ("content", text("two")),
                ("idempotency_key", text("k1")),
                ("cost", JsonValue::Int(1)),
            ],
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.edit.status",
            words(&[("idempotency_key", "k1")]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.undo",
            words(&[("agent", "ann")]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.fork",
            words(&[("branch", "b1")]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.fork.edit",
            words(&[("branch", "b1"), ("path", "a"), ("content", "three")]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.compare",
            vec![("branches", JsonValue::Array(vec![text("b1")]))],
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.promote",
            words(&[("branch", "b1")]),
            "ok",
        );
        data(&plane.call("ann", "workspace.fork", words(&[("branch", "b2")])));
        run(
            &mut plane,
            "ann",
            "workspace.discard",
            words(&[("branch", "b2")]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.swarm.run",
            vec![("run_id", text("run1")), ("agents", JsonValue::Int(2))],
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.swarm.status",
            words(&[("run_id", "run1")]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.lease.release",
            words(&[("path", "a")]),
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.epoch.advance",
            vec![("epoch", JsonValue::Int(2))],
            "ok",
        );
        run(
            &mut plane,
            "ann",
            "workspace.idem.compact",
            vec![("compact_through_seq", JsonValue::Int(1))],
            "ok",
        );

        let effect_args =
            JsonValue::obj(vec![head(&plane), change(HOST, text("q"))]).to_canonical_string();
        let challenge = run(
            &mut plane,
            NET,
            "approval.challenge",
            vec![
                ("operation_id", text("o1")),
                ("effect_method", text("config.commit")),
                ("effect_args", text(&effect_args)),
                ("compensation_summary", text("c")),
                ("presence_nonce", text("n")),
                ("ttl_ms", JsonValue::Int(3_600_000)),
            ],
            "ok",
        );
        let challenge_digest = challenge
            .get("data")
            .and_then(|d| d.get("canonical_digest"))
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_string();
        run(&mut plane, "op", "approval.list", vec![], "ok");
        run(
            &mut plane,
            "op",
            "approval.status",
            words(&[("operation_id", "o1")]),
            "ok",
        );
        run(
            &mut plane,
            "bob",
            "approval.vote",
            vec![
                ("operation_id", text("o1")),
                ("signed_challenge_digest", text(&challenge_digest)),
                ("presented_compensation_summary", text("c")),
                ("presence_nonce", text("n")),
                ("approved", JsonValue::Bool(true)),
            ],
            "ok",
        );
        run(&mut plane, "ann", "atlas.query", vec![], "ok");
        run(
            &mut plane,
            "op",
            "atlas.rebuild",
            vec![("through_seq", JsonValue::Int(1))],
            "ok",
        );

        plane.remove();
        fs::remove_dir_all(&mock_dir).unwrap();

        let seen = seen.into_inner();
        let writers = writers.into_inner();
        let all_methods: BTreeSet<&str> = CONTRACTS.iter().map(|c| c.name).collect();
        assert_eq!(
            seen, all_methods,
            "every method in CONTRACTS must be exercised"
        );

        let exempt_map: BTreeMap<&str, &str> = EXEMPT_UNKEYED_WRITERS.iter().copied().collect();
        let mut unkeyed_unexempt = Vec::new();
        for &method in &writers {
            let contract = Method::named(method).unwrap().contract();
            if !contract.keyed && !exempt_map.contains_key(method) {
                unkeyed_unexempt.push(method);
            }
        }
        assert!(
            unkeyed_unexempt.is_empty(),
            "methods observed writing to a log without `idempotency key` or an exemption: {unkeyed_unexempt:?}"
        );

        // No dead or keyed entries in the exemption list.
        for (&method, &reason) in &exempt_map {
            assert!(!reason.trim().is_empty(), "{method} must state a reason");
            let contract = Method::named(method).unwrap().contract();
            assert!(
                !contract.keyed,
                "keyed method `{method}` must not be in EXEMPT_UNKEYED_WRITERS"
            );
            assert!(
                writers.contains(method),
                "exempt method `{method}` did not write to any log when run"
            );
        }
    }

    /// `orders/lane1-sixth.md` Part 2: `u64` values above `i64::MAX` in `bus.rs`
    /// replies and error evidence (such as `config.rollback` `UnknownRevision` and
    /// `config.trial.start` `started_ms`/`deadline_ms`) must stay positive via
    /// `JsonValue::from`, never wrap negative via `as i64`.
    #[test]
    fn lane1_sixth_p2_wide_u64_numbers_never_turn_negative_in_bus() {
        let mut plane = Plane::new("sixth-p2-wide");
        let reply = plane.call(
            NET,
            "config.rollback",
            vec![("target_revision", JsonValue::from(u64::MAX))],
        );
        assert_eq!(code(&reply), "UNKNOWN_REVISION", "{reply:?}");
        let rev = reply
            .get("error")
            .and_then(|e| e.get("evidence"))
            .and_then(|ev| ev.get("revision"));
        assert_eq!(
            rev,
            Some(&JsonValue::Wide(u64::MAX)),
            "UnknownRevision evidence must preserve u64::MAX, not wrap negative: {reply:?}"
        );

        let wide_region = i64::MAX as u64 + 42;
        plane.state.services.insert(
            "wide-svc".into(),
            LiveService {
                name: "wide-svc".into(),
                started_by: "op".into(),
                state: "ready".into(),
                region_id: wide_region,
                generation: 1,
                restarts: 0,
                pid: Some(12345),
                svc_sock: None,
                active_token: None,
                child: None,
            },
        );
        let status = data(&plane.call("op", "service.status", words(&[("name", "wide-svc")])));
        assert_eq!(
            status.get("region_id"),
            Some(&JsonValue::Wide(wide_region)),
            "service.status region_id must not wrap negative: {status:?}"
        );
        plane.remove();
    }

    /// `orders/lane1-sixth.md` Part 3: `graph.add-node` and `graph.add-edge` must
    /// report the caller's scope-local `cut_generation`, so mutations in a hidden
    /// scope leave the answer unchanged.
    #[test]
    fn lane1_sixth_p3_graph_mutations_return_scope_local_cut_generation() {
        let mut plane = Plane::new("sixth-p3-graph");
        // `HostedState::open_with_workspace` seeds `init.supervisor` in scope `public`.
        // Adding a node in a fresh scope `alpha` must report `1`, not leak `public`.
        let n1 = data(&plane.call(
            "op",
            "graph.add-node",
            words(&[("id", "n1"), ("scope", "alpha"), ("label", "one")]),
        ));
        let gen1 = n1
            .get("cut_generation")
            .and_then(JsonValue::as_u64)
            .unwrap();
        assert_eq!(gen1, 1);

        // Mutate a hidden scope three times (two nodes + one edge).
        data(&plane.call(
            "op",
            "graph.add-node",
            words(&[("id", "h1"), ("scope", "secret"), ("label", "hidden")]),
        ));
        data(&plane.call(
            "op",
            "graph.add-node",
            words(&[("id", "h2"), ("scope", "secret"), ("label", "hidden")]),
        ));
        data(&plane.call(
            "op",
            "graph.add-edge",
            words(&[
                ("from", "h1"),
                ("to", "h2"),
                ("kind", "delegates"),
                ("scope", "secret"),
            ]),
        ));

        // Next mutation in `alpha` must advance `alpha`'s counter by 1, not reveal `secret`.
        let n2 = data(&plane.call(
            "op",
            "graph.add-node",
            words(&[("id", "n2"), ("scope", "alpha"), ("label", "two")]),
        ));
        assert_eq!(
            n2.get("cut_generation").and_then(JsonValue::as_u64),
            Some(gen1 + 1),
            "graph.add-node leaked hidden-scope mutations: {n2:?}"
        );

        // Mutate hidden scope again before adding an edge in `alpha`.
        data(&plane.call(
            "op",
            "graph.add-node",
            words(&[("id", "h3"), ("scope", "secret"), ("label", "hidden")]),
        ));
        let e1 = data(&plane.call(
            "op",
            "graph.add-edge",
            words(&[
                ("from", "n1"),
                ("to", "n2"),
                ("kind", "delegates"),
                ("scope", "alpha"),
            ]),
        ));
        assert_eq!(
            e1.get("cut_generation").and_then(JsonValue::as_u64),
            Some(gen1 + 2),
            "graph.add-edge leaked hidden-scope mutations: {e1:?}"
        );

        // Duplicate edge in `alpha` leaves `alpha`'s counter unchanged.
        let dup = data(&plane.call(
            "op",
            "graph.add-edge",
            words(&[
                ("from", "n1"),
                ("to", "n2"),
                ("kind", "delegates"),
                ("scope", "alpha"),
            ]),
        ));
        assert_eq!(
            dup.get("cut_generation").and_then(JsonValue::as_u64),
            Some(gen1 + 2),
            "duplicate graph.add-edge should keep scope generation unchanged: {dup:?}"
        );
        plane.remove();
    }

    /// `orders/lane1-sixth.md` Part 3: `identity.password-login` is `Authority::Never`,
    /// so `offered()` / `fos_catalogue_search` does not advertise it, while calling it
    /// directly still refuses with `REMOTE_PASSWORD_AUTH_FORBIDDEN`.
    #[test]
    fn lane1_sixth_p3_password_login_is_not_offered_in_catalogue() {
        let mut plane = Plane::new("sixth-p3-pw");
        let offered: Vec<&str> = plane.state.offered().map(|c| c.name).collect();
        assert!(
            !offered.contains(&"identity.password-login"),
            "always-refused identity.password-login must not be offered in catalogue"
        );
        let refused = plane.call(
            "eve",
            "identity.password-login",
            words(&[("username", "u")]),
        );
        assert_eq!(code(&refused), "REMOTE_PASSWORD_AUTH_FORBIDDEN");
        plane.remove();
    }
}

#[cfg(test)]
mod supervised_exit_tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    /// `cat` ends by itself when its input closes, as a worker does.
    #[test]
    fn fos_zckc7_14_the_input_stays_open_until_the_child_has_ended() {
        let cat = || {
            Command::new("cat")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap()
        };
        // `wait` closes the input first.
        assert_eq!(cat().wait().unwrap().code(), Some(0));

        // The same with a signal that comes late, as on a busy computer.
        let mut child = cat();
        let status = with_open_input(&mut child, |child| {
            drop(child.stdin.take());
            thread::sleep(Duration::from_millis(500));
            child.kill().unwrap();
            child.wait().unwrap()
        });
        assert_eq!(status.signal(), Some(9), "{status:?}");
        assert!(child.stdin.is_some());
    }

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
            // Only signal the direct child whose handle the supervisor owns. `cat` waits
            // for input that never comes, however late the signal is on a busy computer.
            let child = if field == "signal" {
                Command::new("cat").stdin(Stdio::piped()).spawn().unwrap()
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
                    started_by: "a".into(),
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
                    start.elapsed() < Duration::from_secs(3600),
                    "{name} not reaped"
                );
                assert_eq!(state.reap_if_exited(&name), None);
                thread::yield_now();
            }
            assert_eq!(state.reap_if_exited(&name), None);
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

    #[test]
    fn spontaneous_worker_crash_survives_clean_server_shutdown() {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let root = PathBuf::from(format!(
            "/tmp/fos-l3-c1-{}-{}",
            std::process::id(),
            unique.subsec_nanos()
        ));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir_all(&root).unwrap();
        let jail = ProfileJail::open(&root).unwrap();

        // Boot 1: supervised worker exits spontaneously with code 7.
        let server = HostedServer::start(jail.clone()).unwrap();
        let child = Command::new("sh").args(["-c", "exit 7"]).spawn().unwrap();
        let pid = child.id();
        server.state().lock().unwrap().services.insert(
            "worker-a".into(),
            LiveService {
                name: "worker-a".into(),
                started_by: "operator".into(),
                state: "ready".into(),
                region_id: 17,
                generation: 1,
                restarts: 0,
                pid: Some(pid),
                svc_sock: None,
                active_token: None,
                child: Some(child),
            },
        );

        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut tries = 0u64;
        let mut observed_id = None;
        while Instant::now() < deadline {
            tries += 1;
            let listed = fos
                .call(
                    "operator",
                    true,
                    &format!("op-list-boot1-{tries}"),
                    "crash.list",
                    JsonValue::obj(vec![]),
                )
                .unwrap();
            if listed
                .get("data")
                .and_then(|d| d.get("count"))
                .and_then(JsonValue::as_u64)
                == Some(1)
            {
                observed_id = listed
                    .get("data")
                    .and_then(|d| d.get("crashes"))
                    .and_then(JsonValue::as_array)
                    .and_then(|a| a.first())
                    .and_then(|c| c.get("crash_id"))
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned);
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(observed_id.as_deref(), Some("crash-svc-0001"));

        // Cleanly shut down, then reopen the same profile.
        assert!(server.shutdown().unwrap());

        let server = HostedServer::start(jail).unwrap();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let listed = fos
            .call(
                "operator",
                true,
                "op-list-boot2",
                "crash.list",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(
            listed
                .get("data")
                .and_then(|d| d.get("count"))
                .and_then(JsonValue::as_u64),
            Some(1),
            "spontaneous ServiceCrash vanished across clean shutdown: {listed:?}"
        );
        assert!(server.shutdown().unwrap());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn legacy_main_partition_replaced_by_crash_seal_core_warns_caller() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "fos-bus-legacy-seal-{}-{nanos}",
            std::process::id()
        ));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir_all(&root).unwrap();
        let jail = ProfileJail::open(&root).unwrap();
        let part_path = jail
            .resolve_rel(crate::crash::CRASH_PARTITION_FILE)
            .unwrap();
        let legacy_rec = CrashRecord::capture(
            "crash-old-0001",
            CrashKind::CoreFault,
            "fos-nucleus-mm",
            CrashOrigin::Boot(BootSlot::SlotB),
            "PAGE_FAULT",
            3,
            vec![],
            9,
            "secret",
            false,
        );
        let legacy_blob = SealedCrashBlob::seal(&legacy_rec, 0, "k-old", "seed-old");
        let legacy_bytes = legacy_blob.ciphertext_hex.as_bytes().to_vec();
        fs::write(&part_path, &legacy_bytes).unwrap();

        let server = HostedServer::start(jail).unwrap();
        let child = Command::new("/bin/sh")
            .args(["-c", "exit 9"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn short-lived worker");
        let pid = child.id();
        server.state().lock().unwrap().services.insert(
            "worker-leg".into(),
            LiveService {
                name: "worker-leg".into(),
                started_by: "operator".into(),
                state: "ready".into(),
                region_id: 21,
                generation: 1,
                restarts: 0,
                pid: Some(pid),
                svc_sock: None,
                active_token: None,
                child: Some(child),
            },
        );

        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut tries = 0u64;
        let mut cid = None;
        while Instant::now() < deadline {
            tries += 1;
            let listed = fos
                .call(
                    "operator",
                    true,
                    &format!("op-leg-poll-{tries}"),
                    "crash.list",
                    JsonValue::obj(vec![]),
                )
                .unwrap();
            if listed
                .get("data")
                .and_then(|d| d.get("count"))
                .and_then(JsonValue::as_u64)
                == Some(1)
            {
                cid = listed
                    .get("data")
                    .and_then(|d| d.get("crashes"))
                    .and_then(JsonValue::as_array)
                    .and_then(|a| a.first())
                    .and_then(|c| c.get("crash_id"))
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned);
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let cid = cid.expect("worker exit recorded");
        let sealed = fos
            .call(
                "operator",
                true,
                "op-leg-seal",
                "crash.seal-core",
                JsonValue::obj(vec![
                    ("crash_id", JsonValue::str_val(&cid)),
                    ("vault_key", JsonValue::str_val("vault-key-new")),
                ]),
            )
            .unwrap();
        assert_eq!(sealed.get("ok").and_then(JsonValue::as_bool), Some(true));
        let warnings = sealed
            .get("warnings")
            .and_then(JsonValue::as_array)
            .expect("warnings");
        assert!(
            warnings.iter().any(|w| {
                let s = w.to_canonical_string().to_ascii_lowercase();
                s.contains("earlier version") && s.contains("replaced")
            }),
            "crash.seal-core must report replacing an earlier-version core: {sealed:?}"
        );
        assert_ne!(fs::read(&part_path).unwrap(), legacy_bytes);

        let harvested = fos
            .call(
                "operator",
                true,
                "op-leg-harv",
                "crash.harvest",
                JsonValue::obj(vec![("active_slot", JsonValue::str_val("slot-a"))]),
            )
            .unwrap();
        assert_eq!(harvested.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert!(server.shutdown().unwrap());
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod deadlock_audit_tests {
    use super::*;
    use crate::witness::settle_tests::profile;

    fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !cond() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::yield_now();
        }
    }

    /// Finding P1-1a: a client on `nerve.sock` that requests a large reply (> kernel
    /// Unix socket send buffer, < MAX_REPLY_FRAME_BYTES) and never reads must NOT
    /// stall `HostedServer::shutdown()` for the 30-second write timeout.
    #[test]
    fn p1_shutdown_does_not_stall_on_non_reading_nerve_client() {
        let (root, _) = profile("p1-nerve-noread");
        let server = HostedServer::start(ProfileJail::open(&root).unwrap()).unwrap();
        let fos = FosUnixClient::new(server.nerve_socket().to_owned());
        fos.introduce("ann").unwrap();
        let secret = fos.secret_of("ann").unwrap();

        // Populate ~800 KiB of reachable graph nodes (< 1 MiB reply cap, > Linux Unix socket buffer).
        {
            let mut st = server.state().lock().unwrap();
            let pad = "x".repeat(240);
            for i in 0..1_400 {
                let node = format!("n-{i:04}-{pad}");
                st.graph.add_node(&node, "public", "lbl");
                st.graph
                    .add_edge("init.supervisor", &node, EdgeKind::Delegates, "public");
            }
        }

        let before = server.handled_requests();
        let mut client = UnixStream::connect(server.nerve_socket()).unwrap();
        let req = JsonValue::obj(vec![
            ("request_id", JsonValue::str_val("big-nerve")),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val("ann")),
            ("session", JsonValue::str_val(&secret)),
            ("tool_participating", JsonValue::Bool(true)),
            ("op_id", JsonValue::str_val("op-big-nerve")),
            ("method", JsonValue::str_val("graph.query")),
            (
                "args",
                JsonValue::obj(vec![
                    ("root", JsonValue::str_val("init.supervisor")),
                    (
                        "scopes",
                        JsonValue::Array(vec![JsonValue::str_val("public")]),
                    ),
                ]),
            ),
        ]);
        let mut wire = req.to_canonical_string();
        wire.push('\n');
        client.write_all(wire.as_bytes()).unwrap();
        client.flush().unwrap();

        // `handled_requests()` increments immediately before `write_reply_bounded`.
        wait_until("nerve worker entered reply write", || {
            server.handled_requests() > before
        });

        let (tx, rx) = mpsc::channel();
        let shutdown_thread = thread::spawn(move || {
            let res = server.shutdown();
            drop(tx.send(res));
        });

        match rx.recv_timeout(Duration::from_secs(3)) {
            Ok(res) => {
                drop(client);
                shutdown_thread.join().unwrap();
                assert!(res.unwrap(), "shutdown must clean sockets");
                fs::remove_dir_all(&root).unwrap();
            }
            Err(_) => {
                // Close client so the blocked `write_all` unblocks with EPIPE before panicking.
                drop(client);
                drop(shutdown_thread.join());
                drop(fs::remove_dir_all(&root));
                panic!("HostedServer::shutdown stood still > 3s on non-reading nerve.sock client");
            }
        }
    }

    /// Finding P1-3: dropping `HostedServer` without calling `shutdown()` must stop
    /// its listener threads, unlink sockets, and release `server.lock` so a new
    /// server can immediately start on the same profile.
    #[test]
    fn p1_dropping_server_without_shutdown_releases_lock_and_stops_listeners() {
        let (root, _) = profile("p1-drop-server");
        {
            let server = HostedServer::start(ProfileJail::open(&root).unwrap()).unwrap();
            let mut fos = FosUnixClient::new(server.nerve_socket().to_owned());
            let reply = fos
                .call(
                    "ann",
                    true,
                    "op-ping",
                    "atlas.query",
                    JsonValue::obj(vec![]),
                )
                .unwrap();
            assert_eq!(reply.get("ok"), Some(&JsonValue::Bool(true)));
            // Drop `server` without calling `.shutdown()`.
        }

        let restarted = HostedServer::start(ProfileJail::open(&root).unwrap());
        match restarted {
            Ok(fresh) => {
                assert!(fresh.shutdown().unwrap());
                fs::remove_dir_all(&root).unwrap();
            }
            Err(e) => {
                drop(fs::remove_dir_all(&root));
                panic!("dropping HostedServer without shutdown leaked server.lock/listeners: {e}");
            }
        }
    }

    /// Part 1 end checks: `shutdown` while half-line clients sit open on all three
    /// sockets (`nerve.sock`, `oper.sock`, `mcp.sock`), while a supervised worker
    /// explicitly ignores `SIGTERM` and `SIGINT`, and when `teardown` runs twice
    /// in a row (plus `Drop` afterwards).
    #[test]
    fn p1_shutdown_half_line_clients_sigterm_ignoring_worker_and_double_teardown() {
        let (root, _) = profile("p1-ends-check");
        let script_dir = root.with_extension("sigign");
        fs::create_dir(&script_dir).unwrap();
        let script = script_dir.join("sigign_worker.py");
        fs::write(
            &script,
            r#"#!/usr/bin/env python3
import json, os, signal, socket, sys

signal.signal(signal.SIGTERM, signal.SIG_IGN)
signal.signal(signal.SIGINT, signal.SIG_IGN)

args = sys.argv[1:]
name = args[args.index("--name") + 1]
sock_path = args[args.index("--sock") + 1]
region = int(args[args.index("--region") + 1])
gen = int(args[args.index("--gen") + 1])
if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(4)
print(json.dumps({"ready": True, "service": name, "pid": os.getpid(), "region": region, "gen": gen, "sock": sock_path}), flush=True)
while True:
    conn, _ = srv.accept()
    data = conn.recv(4096)
    if data:
        reply = {"ok": True, "service": name, "pid": os.getpid(), "region": region, "gen": gen, "token_digest": "ok"}
        conn.sendall((json.dumps(reply) + "\n").encode())
    conn.close()
"#,
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut server = HostedServer::start(ProfileJail::open(&root).unwrap()).unwrap();
        {
            let mut st = server.state().lock().unwrap();
            st.faults.service_worker_bin = Some(script);
            st.faults.service_worker_limit = Some(Duration::from_secs(10));
        }
        let mut fos = FosUnixClient::new(server.nerve_socket().to_owned());
        let started = fos
            .call(
                "ann",
                true,
                "op-start-sigign",
                "service.start",
                JsonValue::obj(vec![("name", JsonValue::str_val("stubborn"))]),
            )
            .unwrap();
        assert_eq!(
            started.get("ok"),
            Some(&JsonValue::Bool(true)),
            "{started:?}"
        );
        let worker_pid = started
            .get("data")
            .and_then(|d| d.get("pid"))
            .and_then(JsonValue::as_u64)
            .unwrap();

        // Open half-line clients on all three sockets.
        let mut half_nerve = UnixStream::connect(server.nerve_socket()).unwrap();
        half_nerve.write_all(b"{\"method\":").unwrap();
        let mut half_oper = UnixStream::connect(server.operator_socket()).unwrap();
        half_oper.write_all(b"{\"method\":").unwrap();
        let mut half_mcp = UnixStream::connect(server.mcp_socket()).unwrap();
        half_mcp.write_all(b"{\"jsonrpc\":").unwrap();

        let (tx, rx) = mpsc::channel();
        let t = thread::spawn(move || {
            let first = server.teardown();
            let second = server.teardown();
            // `Drop` runs a third time here when `server` leaves scope.
            drop(tx.send((first, second)));
        });
        let (first, second) = rx.recv_timeout(Duration::from_secs(5)).expect(
            "teardown must finish promptly with half-line clients and SIGTERM-ignoring worker",
        );
        t.join().unwrap();
        drop((half_nerve, half_oper, half_mcp));
        assert!(first.unwrap(), "first teardown must unlink all sockets");
        assert!(second.unwrap(), "second teardown must be idempotent");

        // Confirm the SIGTERM-ignoring worker was actually reaped (SIGKILL).
        let alive = Command::new("kill")
            .args(["-0", &worker_pid.to_string()])
            .status()
            .unwrap()
            .success();
        assert!(
            !alive,
            "SIGTERM-ignoring worker {worker_pid} must be killed and reaped"
        );
        fs::remove_dir_all(&script_dir).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    /// Part 1 panic check: when one handler panics inside `state.lock()`, it poisons
    /// the mutex, receives `OUTCOME_UNKNOWN`, every waiting and later caller across
    /// `nerve.sock` and `mcp.sock` receives `SERVER_STOPPING` (`handler_panic`), and
    /// `shutdown()` recovers cleanly without double-panicking.
    #[test]
    fn p1_handler_panic_poisons_state_and_reports_cleanly_across_surfaces() {
        let (root, _) = profile("p1-panic-poison");
        let server = HostedServer::start(ProfileJail::open(&root).unwrap()).unwrap();
        let fos = FosUnixClient::new(server.nerve_socket().to_owned());
        fos.introduce("ann").unwrap();
        let secret = fos.secret_of("ann").unwrap();

        server.state().lock().unwrap().faults_mut().panic_next_op = Some("op-boom".into());
        let mut client = FosUnixClient::new(server.nerve_socket().to_owned());
        let boom = client
            .call(
                "ann",
                true,
                "op-boom",
                "atlas.query",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(
            boom.get("error").and_then(|e| e.get("code")),
            Some(&JsonValue::str_val("OUTCOME_UNKNOWN")),
            "{boom:?}"
        );
        assert!(
            server.state().is_poisoned(),
            "panic inside handler must poison state mutex"
        );
        assert!(server.is_broken());

        // Subsequent nerve.sock caller gets SERVER_STOPPING with cause=handler_panic.
        let after_nerve = client
            .call(
                "ann",
                true,
                "op-after-nerve",
                "atlas.query",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(
            after_nerve.get("error").and_then(|e| e.get("code")),
            Some(&JsonValue::str_val("SERVER_STOPPING")),
            "{after_nerve:?}"
        );
        assert_eq!(
            after_nerve
                .get("error")
                .and_then(|e| e.get("evidence"))
                .and_then(|d| d.get("cause")),
            Some(&JsonValue::str_val("handler_panic")),
            "{after_nerve:?}"
        );

        // Subsequent mcp.sock handshake also refuses cleanly instead of hanging/panicking.
        let init = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::str_val("2.0")),
            ("id", JsonValue::Int(1)),
            ("method", JsonValue::str_val("initialize")),
            (
                "params",
                JsonValue::obj(vec![
                    ("protocolVersion", JsonValue::str_val("2024-11-05")),
                    ("capabilities", JsonValue::obj(vec![])),
                    (
                        "clientInfo",
                        JsonValue::obj(vec![
                            ("name", JsonValue::str_val("t")),
                            ("version", JsonValue::str_val("1")),
                        ]),
                    ),
                    (
                        "_meta",
                        JsonValue::obj(vec![(
                            "fos/session",
                            JsonValue::obj(vec![
                                ("principal", JsonValue::str_val("ann")),
                                ("secret", JsonValue::str_val(&secret)),
                                ("participating", JsonValue::Bool(true)),
                            ]),
                        )]),
                    ),
                ]),
            ),
        ]);
        let mut mcp_stream = UnixStream::connect(server.mcp_socket()).unwrap();
        mcp_stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        writeln!(mcp_stream, "{}", init.to_canonical_string()).unwrap();
        mcp_stream.flush().unwrap();
        let mut line = String::new();
        BufReader::new(&mcp_stream).read_line(&mut line).unwrap();
        let mcp_reply = parse_json(line.trim_end()).unwrap();
        let mcp_msg = mcp_reply
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        assert!(
            mcp_msg.contains("earlier request panicked"),
            "expected handler panic refusal on mcp.sock, got: {mcp_reply:?}"
        );
        drop(mcp_stream);

        // Shutdown recovers the poisoned mutex cleanly without double-panicking.
        assert!(server.shutdown().unwrap());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Finding 59140 #8: when a committed mutating call produces a reply larger than
    /// `MAX_REPLY_FRAME_BYTES`, both `nerve.sock` and `mcp.sock` MUST tell the caller
    /// `wrote: "complete"` (never `"none"` and never `OUTCOME_UNKNOWN`), name `op_id`,
    /// and point to `fos op status`, which itself must succeed for that operation.
    /// A read-only oversized reply (`graph.query`) must still say `wrote: "none"`.
    #[test]
    fn audit_59140_8_committed_oversized_reply_says_complete_on_nerve_and_mcp() {
        let (root, jail) = profile("audit-59140-8");
        let ws = root.with_extension("ws");
        fs::create_dir_all(&ws).unwrap();

        // Build one valid uncompressed USTAR OCI layer with a parent directory entry plus
        // 6,000 64-byte ELF entries (~186-byte paths) so `oci.import`'s committed
        // `elf_entries` receipt exceeds `MAX_REPLY_FRAME_BYTES` (1 MiB) on both sockets.
        const COUNT: usize = 6_000;
        let prefix = "p".repeat(95);
        let pad = "x".repeat(80);
        let mut tar = vec![0u8; (1 + COUNT * 2 + 2) * 512];
        // Entry 0: directory entry for `prefix/` so `depotd::oci` accepts children under it.
        {
            let hdr = &mut tar[0..512];
            hdr[..prefix.len()].copy_from_slice(prefix.as_bytes());
            hdr[100..108].copy_from_slice(b"0000755\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            hdr[124..136].copy_from_slice(b"00000000000\0");
            hdr[136..148].copy_from_slice(b"00000000000\0");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = b'5';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
            let cksum = format!("{sum:06o}\0 ");
            hdr[148..156].copy_from_slice(cksum.as_bytes());
        }
        for i in 0..COUNT {
            let hdr_off = 512 + i * 1024;
            let hdr = &mut tar[hdr_off..hdr_off + 512];
            let name = format!("elf_{i:05}_{pad}");
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            hdr[100..108].copy_from_slice(b"0000755\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            hdr[124..136].copy_from_slice(b"00000000100\0"); // 64 bytes
            hdr[136..148].copy_from_slice(b"00000000000\0");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
            let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
            let cksum = format!("{sum:06o}\0 ");
            hdr[148..156].copy_from_slice(cksum.as_bytes());
            tar[hdr_off + 512..hdr_off + 516].copy_from_slice(b"\x7fELF");
        }
        let sha_hex: String = fos_kernel_crypto::sha256::sha256(&tar)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        fs::write(ws.join("big.tar"), &tar).unwrap();

        let server = HostedServer::start_with_workspace(jail, ws.clone()).unwrap();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_owned());
        fos.introduce("ann").unwrap();
        let secret = fos.secret_of("ann").unwrap();

        let layer_arg = JsonValue::Array(vec![JsonValue::obj(vec![
            ("path", JsonValue::str_val("big.tar")),
            ("sha256", JsonValue::str_val(&sha_hex)),
        ])]);

        // 1. Committed oversized reply on `nerve.sock`.
        let op_nerve = "op-oversized-nerve";
        let nerve_rep = fos
            .call(
                "ann",
                true,
                op_nerve,
                "oci.import",
                JsonValue::obj(vec![
                    ("image", JsonValue::str_val("big-nerve:1")),
                    ("domain", JsonValue::str_val("d")),
                    ("layers", layer_arg.clone()),
                ]),
            )
            .unwrap();
        assert_eq!(nerve_rep.get("ok"), Some(&JsonValue::Bool(false)));
        let nerve_err = nerve_rep.get("error").expect("nerve error object");
        assert_eq!(
            nerve_err.get("code").and_then(JsonValue::as_str),
            Some("RESPONSE_TOO_LARGE"),
            "nerve oversized committed reply must not be OUTCOME_UNKNOWN: {nerve_rep:?}"
        );
        assert_eq!(
            nerve_err.get("wrote").and_then(JsonValue::as_str),
            Some("complete"),
            "nerve oversized committed reply must report wrote=complete: {nerve_rep:?}"
        );
        assert_eq!(
            nerve_err.get("retryable").and_then(JsonValue::as_bool),
            Some(false),
            "{nerve_rep:?}"
        );
        assert_eq!(
            nerve_err
                .get("evidence")
                .and_then(|e| e.get("op_id"))
                .and_then(JsonValue::as_str),
            Some(op_nerve),
            "nerve reply must name op_id: {nerve_rep:?}"
        );
        let op_ref_nerve = reply::operation_ref("ann", op_nerve);
        let expected_cmd_nerve = format!("fos op status ann {op_ref_nerve}");
        assert_eq!(
            nerve_err
                .get("fix")
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get("command"))
                .and_then(JsonValue::as_str),
            Some(expected_cmd_nerve.as_str()),
            "nerve reply must name fos op status command: {nerve_rep:?}"
        );

        // Following `fos op status` (`op.reconcile`) must actually succeed and confirm Committed.
        let rec_nerve = fos
            .call(
                "ann",
                true,
                "op-reconcile-nerve",
                "op.reconcile",
                JsonValue::obj(vec![("op_id", JsonValue::str_val(&op_ref_nerve))]),
            )
            .unwrap();
        assert_eq!(
            rec_nerve.get("ok"),
            Some(&JsonValue::Bool(true)),
            "op.reconcile for oversized committed receipt must succeed: {rec_nerve:?}"
        );
        assert_eq!(
            rec_nerve
                .get("data")
                .and_then(|d| d.get("status"))
                .and_then(JsonValue::as_str),
            Some("Committed"),
            "{rec_nerve:?}"
        );

        // 2. Committed oversized reply on `mcp.sock`.
        let op_mcp = "op-oversized-mcp";
        let mut mcp_stream = UnixStream::connect(server.mcp_socket()).unwrap();
        mcp_stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut mcp_reader = BufReader::new(mcp_stream.try_clone().unwrap());
        let send_mcp = |w: &mut UnixStream, r: &mut BufReader<UnixStream>, msg: &JsonValue| {
            writeln!(w, "{}", msg.to_canonical_string()).unwrap();
            w.flush().unwrap();
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            parse_json(line.trim_end()).unwrap()
        };
        let init = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::str_val("2.0")),
            ("id", JsonValue::Int(1)),
            ("method", JsonValue::str_val("initialize")),
            (
                "params",
                JsonValue::obj(vec![
                    ("protocolVersion", JsonValue::str_val("2024-11-05")),
                    ("capabilities", JsonValue::obj(vec![])),
                    (
                        "clientInfo",
                        JsonValue::obj(vec![
                            ("name", JsonValue::str_val("t")),
                            ("version", JsonValue::str_val("1")),
                        ]),
                    ),
                    (
                        "_meta",
                        JsonValue::obj(vec![(
                            "fos/session",
                            JsonValue::obj(vec![
                                ("principal", JsonValue::str_val("ann")),
                                ("secret", JsonValue::str_val(&secret)),
                                ("participating", JsonValue::Bool(true)),
                            ]),
                        )]),
                    ),
                ]),
            ),
        ]);
        let init_rep = send_mcp(&mut mcp_stream, &mut mcp_reader, &init);
        assert!(init_rep.get("result").is_some(), "{init_rep:?}");
        let initialized = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::str_val("2.0")),
            ("method", JsonValue::str_val("notifications/initialized")),
        ]);
        writeln!(mcp_stream, "{}", initialized.to_canonical_string()).unwrap();
        mcp_stream.flush().unwrap();

        let call_mcp = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::str_val("2.0")),
            ("id", JsonValue::Int(2)),
            ("method", JsonValue::str_val("tools/call")),
            (
                "params",
                JsonValue::obj(vec![
                    ("name", JsonValue::str_val("fos_catalogue_invoke")),
                    (
                        "arguments",
                        JsonValue::obj(vec![
                            ("name", JsonValue::str_val("oci.import")),
                            (
                                "arguments",
                                JsonValue::obj(vec![
                                    ("image", JsonValue::str_val("big-mcp:1")),
                                    ("domain", JsonValue::str_val("d")),
                                    ("layers", layer_arg),
                                ]),
                            ),
                        ]),
                    ),
                    (
                        "_meta",
                        JsonValue::obj(vec![("fos/op_id", JsonValue::str_val(op_mcp))]),
                    ),
                ]),
            ),
        ]);
        let mcp_rep = send_mcp(&mut mcp_stream, &mut mcp_reader, &call_mcp);
        let mcp_res = mcp_rep.get("result").unwrap_or_else(|| {
            panic!(
                "mcp oversized committed reply must be a structured tool result, got: {mcp_rep:?}"
            )
        });
        assert_eq!(mcp_res.get("isError"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            mcp_res
                .get("_meta")
                .and_then(|m| m.get("fos/op_id"))
                .and_then(JsonValue::as_str),
            Some(op_mcp),
            "{mcp_rep:?}"
        );
        let mcp_env = mcp_res
            .get("structuredContent")
            .expect("mcp structuredContent");
        let mcp_err = mcp_env.get("error").expect("mcp structuredContent.error");
        assert_eq!(
            mcp_err.get("code").and_then(JsonValue::as_str),
            Some("RESPONSE_TOO_LARGE"),
            "{mcp_rep:?}"
        );
        assert_eq!(
            mcp_err.get("wrote").and_then(JsonValue::as_str),
            Some("complete"),
            "mcp oversized committed reply must report wrote=complete: {mcp_rep:?}"
        );
        assert_eq!(
            mcp_err
                .get("evidence")
                .and_then(|e| e.get("op_id"))
                .and_then(JsonValue::as_str),
            Some(op_mcp),
            "{mcp_rep:?}"
        );
        let op_ref_mcp = reply::operation_ref("ann", op_mcp);
        let expected_cmd_mcp = format!("fos op status ann {op_ref_mcp}");
        assert_eq!(
            mcp_err
                .get("fix")
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get("command"))
                .and_then(JsonValue::as_str),
            Some(expected_cmd_mcp.as_str()),
            "{mcp_rep:?}"
        );
        // Reconcile the MCP operation via `fos_op_reconcile` on `mcp.sock` as well.
        let rec_mcp = send_mcp(
            &mut mcp_stream,
            &mut mcp_reader,
            &JsonValue::obj(vec![
                ("jsonrpc", JsonValue::str_val("2.0")),
                ("id", JsonValue::Int(3)),
                ("method", JsonValue::str_val("tools/call")),
                (
                    "params",
                    JsonValue::obj(vec![
                        ("name", JsonValue::str_val("fos_op_reconcile")),
                        (
                            "arguments",
                            JsonValue::obj(vec![("op_id", JsonValue::str_val(&op_ref_mcp))]),
                        ),
                    ]),
                ),
            ]),
        );
        assert_eq!(
            rec_mcp
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|e| e.get("data"))
                .and_then(|d| d.get("status"))
                .and_then(JsonValue::as_str),
            Some("Committed"),
            "MCP op.reconcile for oversized committed receipt must succeed: {rec_mcp:?}"
        );
        drop(mcp_reader);
        drop(mcp_stream);

        // 3. A read-only oversized reply (`graph.query`) must still say `wrote: "none"`.
        {
            let mut st = server.state().lock().unwrap();
            let gpad = "g".repeat(240);
            for i in 0..3_000 {
                let node = format!("ro-{i:04}-{gpad}");
                st.graph.add_node(&node, "public", "lbl");
                st.graph
                    .add_edge("init.supervisor", &node, EdgeKind::Delegates, "public");
            }
        }
        let ro_rep = fos
            .call(
                "ann",
                true,
                "op-oversized-ro",
                "graph.query",
                JsonValue::obj(vec![
                    ("root", JsonValue::str_val("init.supervisor")),
                    (
                        "scopes",
                        JsonValue::Array(vec![JsonValue::str_val("public")]),
                    ),
                ]),
            )
            .unwrap();
        assert_eq!(
            ro_rep
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("RESPONSE_TOO_LARGE"),
            "{ro_rep:?}"
        );
        assert_eq!(
            ro_rep
                .get("error")
                .and_then(|e| e.get("wrote"))
                .and_then(JsonValue::as_str),
            Some("none"),
            "read-only oversized reply must keep wrote=none: {ro_rep:?}"
        );

        assert!(server.shutdown().unwrap());
        fs::remove_dir_all(&ws).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    /// Finding 59140 #1: a trickle-reading client draining 1 byte faster than `LOOK_EVERY`
    /// (50ms) must NOT bypass `write_reply_bounded`'s `overall` limit or `shutdown()`'s
    /// `STOP_FLUSH_GRACE`.
    #[test]
    fn audit_59140_1_trickle_reader_bounded_on_shutdown_and_limit() {
        use std::sync::mpsc;

        // 1a. Direct `write_reply_bounded` `overall` limit on a real UnixStream pair.
        // Drain 32 KiB every 25ms (< 50ms SO_SNDTIMEO) so each `sk_buff` frees in time
        // and `stream.write` returns `Ok(n)` on every turn without hitting `is_pause`.
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        let payload = vec![b'z'; 8 * 1024 * 1024];
        let stop = Arc::new(AtomicBool::new(false));
        let drain_direct = Arc::new(AtomicBool::new(false));
        let drain_direct_r = Arc::clone(&drain_direct);
        let reader_thread = thread::spawn(move || {
            drop(reader.set_read_timeout(Some(Duration::from_secs(2))));
            let mut trickle_buf = vec![0u8; 32 * 1024];
            let mut bulk = [0u8; 65_536];
            loop {
                if drain_direct_r.load(Ordering::SeqCst) {
                    match reader.read(&mut bulk) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => continue,
                    }
                }
                match reader.read(&mut trickle_buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => thread::sleep(Duration::from_millis(25)),
                }
            }
        });
        let (tx1, rx1) = mpsc::channel();
        let stop_w = Arc::clone(&stop);
        let writer_thread = thread::spawn(move || {
            let res =
                write_reply_bounded(&mut writer, &payload, &stop_w, Duration::from_millis(150));
            drop(tx1.send(res));
        });
        let direct_res = match rx1.recv_timeout(Duration::from_millis(1_200)) {
            Ok(res) => {
                drain_direct.store(true, Ordering::SeqCst);
                writer_thread.join().unwrap();
                reader_thread.join().unwrap();
                res
            }
            Err(_) => {
                drain_direct.store(true, Ordering::SeqCst);
                drop(writer_thread.join());
                drop(reader_thread.join());
                panic!(
                    "write_reply_bounded bypassed 150ms overall limit for >1.2s against trickle reader"
                );
            }
        };
        assert!(
            matches!(direct_res, Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut),
            "expected TimedOut from write_reply_bounded, got: {direct_res:?}"
        );

        // 1b. Real `HostedServer::shutdown()` against a trickle-reading `nerve.sock` client.
        let (root, jail) = profile("audit-59140-1-srv");
        let server = HostedServer::start(jail).unwrap();
        let fos = FosUnixClient::new(server.nerve_socket().to_owned());
        fos.introduce("ann").unwrap();
        let secret = fos.secret_of("ann").unwrap();
        {
            let mut st = server.state().lock().unwrap();
            let pad = "t".repeat(240);
            for i in 0..1_400 {
                let node = format!("tr-{i:04}-{pad}");
                st.graph.add_node(&node, "public", "lbl");
                st.graph
                    .add_edge("init.supervisor", &node, EdgeKind::Delegates, "public");
            }
        }
        let before = server.handled_requests();
        let mut client = UnixStream::connect(server.nerve_socket()).unwrap();
        let req = JsonValue::obj(vec![
            ("request_id", JsonValue::str_val("trickle-nerve")),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val("ann")),
            ("session", JsonValue::str_val(&secret)),
            ("tool_participating", JsonValue::Bool(true)),
            ("op_id", JsonValue::str_val("op-trickle-nerve")),
            ("method", JsonValue::str_val("graph.query")),
            (
                "args",
                JsonValue::obj(vec![
                    ("root", JsonValue::str_val("init.supervisor")),
                    (
                        "scopes",
                        JsonValue::Array(vec![JsonValue::str_val("public")]),
                    ),
                ]),
            ),
        ]);
        writeln!(client, "{}", req.to_canonical_string()).unwrap();
        client.flush().unwrap();
        wait_until("server began sending large reply", || {
            server.handled_requests() > before
        });

        let drain_srv = Arc::new(AtomicBool::new(false));
        let drain_srv_r = Arc::clone(&drain_srv);
        let trickle = thread::spawn(move || {
            drop(client.set_read_timeout(Some(Duration::from_secs(2))));
            let mut trickle_buf = vec![0u8; 16 * 1024];
            let mut bulk = [0u8; 65_536];
            loop {
                if drain_srv_r.load(Ordering::SeqCst) {
                    match client.read(&mut bulk) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => continue,
                    }
                }
                match client.read(&mut trickle_buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => thread::sleep(Duration::from_millis(35)),
                }
            }
        });
        let (tx2, rx2) = mpsc::channel();
        let shutting = thread::spawn(move || {
            drop(tx2.send(server.shutdown()));
        });
        match rx2.recv_timeout(Duration::from_millis(1_200)) {
            Ok(res) => {
                drain_srv.store(true, Ordering::SeqCst);
                shutting.join().unwrap();
                trickle.join().unwrap();
                assert!(res.unwrap(), "shutdown must report clean socket teardown");
            }
            Err(_) => {
                drain_srv.store(true, Ordering::SeqCst);
                drop(shutting.join());
                drop(trickle.join());
                fs::remove_dir_all(&root).unwrap();
                panic!("HostedServer::shutdown stalled >1.2s on trickle-reading nerve client");
            }
        }
        fs::remove_dir_all(&root).unwrap();
    }

    /// Finding 59140 #2: unlinking `oper.sock` while running must NOT deadlock
    /// `HostedServer::shutdown()`; listeners wake on `stop` without `connect(sock)`.
    #[test]
    fn audit_59140_2_shutdown_finishes_promptly_after_unlinking_oper_sock() {
        use std::sync::mpsc;

        let (root, jail) = profile("audit-59140-2");
        let server = HostedServer::start(jail).unwrap();
        fs::remove_file(server.operator_socket()).unwrap();
        assert!(!server.operator_socket().exists());

        let (tx, rx) = mpsc::channel();
        let started = Instant::now();
        let handle = thread::spawn(move || {
            drop(tx.send(server.shutdown()));
        });
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(res) => {
                handle.join().unwrap();
                assert!(res.unwrap(), "shutdown must clean remaining sockets");
                assert!(
                    started.elapsed() < Duration::from_secs(2),
                    "shutdown took {:?}",
                    started.elapsed()
                );
                fs::remove_dir_all(&root).unwrap();
            }
            Err(_) => {
                panic!("HostedServer::shutdown deadlocked >2s after unlinking oper.sock");
            }
        }
    }

    /// Finding 59140 #3: `oci.import` must open layer files atomically via
    /// `workflow::open_regular_file` (`O_NONBLOCK | O_NOFOLLOW` + `fstat`), never
    /// deadlocking on a TOCTOU FIFO swap or following a TOCTOU symlink escape.
    #[test]
    fn audit_59140_3_oci_import_does_not_deadlock_on_toctou_fifo_or_follow_symlink() {
        use std::os::unix::fs::symlink;
        use std::sync::mpsc;

        let (root, jail) = profile("audit-59140-3");
        let ws = root.with_extension("ws");
        let outside = root.with_extension("outside");
        fs::create_dir_all(&ws).unwrap();
        fs::write(&outside, b"outside-secret-payload").unwrap();

        let server = HostedServer::start_with_workspace(jail, ws.clone()).unwrap();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_owned());
        fos.introduce("ann").unwrap();

        // 3a. TOCTOU FIFO swap right before opening `layer.tar` must NOT deadlock.
        let layer_path = ws.join("layer.tar");
        let fifo_path = ws.join("swap.fifo");
        fs::write(&layer_path, b"regular-before-open").unwrap();
        let mk = Command::new("mkfifo").arg(&fifo_path).status().unwrap();
        assert!(mk.success(), "mkfifo failed");
        server.state().lock().unwrap().faults_mut().swap_oci_path = Some(fifo_path);

        let nerve_sock = server.nerve_socket().to_owned();
        let secret = fos.secret_of("ann").unwrap();
        let (tx, rx) = mpsc::channel();
        let caller = thread::spawn(move || {
            let mut stream = UnixStream::connect(&nerve_sock).unwrap();
            drop(stream.set_read_timeout(Some(Duration::from_secs(5))));
            let req = JsonValue::obj(vec![
                ("request_id", JsonValue::str_val("oci-fifo")),
                ("surface", JsonValue::str_val("fos")),
                ("principal", JsonValue::str_val("ann")),
                ("session", JsonValue::str_val(&secret)),
                ("tool_participating", JsonValue::Bool(true)),
                ("op_id", JsonValue::str_val("op-oci-fifo")),
                ("method", JsonValue::str_val("oci.import")),
                (
                    "args",
                    JsonValue::obj(vec![
                        ("image", JsonValue::str_val("fifo:1")),
                        ("domain", JsonValue::str_val("d")),
                        (
                            "layers",
                            JsonValue::Array(vec![JsonValue::obj(vec![
                                ("path", JsonValue::str_val("layer.tar")),
                                ("sha256", JsonValue::str_val("0".repeat(64))),
                            ])]),
                        ),
                    ]),
                ),
            ]);
            writeln!(stream, "{}", req.to_canonical_string()).unwrap();
            stream.flush().unwrap();
            let mut line = String::new();
            drop(BufReader::new(&stream).read_line(&mut line));
            drop(tx.send(line));
        });
        let fifo_line = match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(line) => {
                caller.join().unwrap();
                line
            }
            Err(_) => {
                // Unblock the FIFO reader so the server can shut down cleanly before panicking.
                drop(OpenOptions::new().write(true).open(&layer_path));
                drop(caller.join());
                drop(server.shutdown());
                drop(fs::remove_dir_all(&ws));
                drop(fs::remove_file(&outside));
                drop(fs::remove_dir_all(&root));
                panic!("oci.import deadlocked >2s on TOCTOU FIFO swap while holding state.lock()");
            }
        };
        let fifo_rep = parse_json(fifo_line.trim_end()).unwrap();
        assert_eq!(
            fifo_rep
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("INVALID_LAYER"),
            "FIFO swap must be refused as INVALID_LAYER: {fifo_rep:?}"
        );

        // 3b. TOCTOU symlink swap right before opening `layer2.tar` must refuse PERMISSION_DENIED.
        let layer2_path = ws.join("layer2.tar");
        let link_path = ws.join("swap.link");
        fs::write(&layer2_path, b"regular-before-open").unwrap();
        symlink(&outside, &link_path).unwrap();
        server.state().lock().unwrap().faults_mut().swap_oci_path = Some(link_path);
        let link_rep = fos
            .call(
                "ann",
                true,
                "op-oci-symlink",
                "oci.import",
                JsonValue::obj(vec![
                    ("image", JsonValue::str_val("link:1")),
                    ("domain", JsonValue::str_val("d")),
                    (
                        "layers",
                        JsonValue::Array(vec![JsonValue::obj(vec![
                            ("path", JsonValue::str_val("layer2.tar")),
                            ("sha256", JsonValue::str_val("0".repeat(64))),
                        ])]),
                    ),
                ]),
            )
            .unwrap();
        assert_eq!(
            link_rep
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("PERMISSION_DENIED"),
            "symlink swap must be refused as PERMISSION_DENIED (O_NOFOLLOW): {link_rep:?}"
        );

        assert!(server.shutdown().unwrap());
        fs::remove_dir_all(&ws).unwrap();
        fs::remove_file(&outside).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    /// Finding 59140 #4: when client connections fill the server's connection budget,
    /// an extra client connection must immediately receive a typed retryable refusal
    /// (`wrote: "none"`) without stalling accept, AND `oper.sock` must still have
    /// reserved capacity to serve an operator request immediately.
    #[test]
    fn audit_59140_4_full_queue_refuses_excess_and_keeps_operator_slots() {
        let (root, jail) = profile("audit-59140-4");
        let server = HostedServer::start(jail).unwrap();
        let fos = FosUnixClient::new(server.nerve_socket().to_owned());
        fos.introduce("ann").unwrap();
        let secret = fos.secret_of("ann").unwrap();

        let connect_retry = |sock: &Path| -> UnixStream {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match UnixStream::connect(sock) {
                    Ok(s) => return s,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::yield_now();
                    }
                    Err(e) => panic!("connect {} failed: {e}", sock.display()),
                }
            }
        };

        // Hold 256 partial-line connections on `nerve.sock` (fills both old 256 limit and
        // new 240 client pool; any excess connections beyond 240 get refused immediately).
        let mut held = Vec::with_capacity(256);
        for _ in 0..256 {
            let mut s = connect_retry(server.nerve_socket());
            drop(s.write_all(b"{"));
            drop(s.flush());
            held.push(s);
        }

        // Extra client connection #257 on `nerve.sock` must get an immediate typed refusal
        // (`wrote: "none"`, `retryable: true`) instead of stalling silently.
        let mut extra = connect_retry(server.nerve_socket());
        extra
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        extra
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let req = JsonValue::obj(vec![
            ("request_id", JsonValue::str_val("overflow-nerve")),
            ("surface", JsonValue::str_val("fos")),
            ("principal", JsonValue::str_val("ann")),
            ("session", JsonValue::str_val(&secret)),
            ("tool_participating", JsonValue::Bool(true)),
            ("op_id", JsonValue::str_val("op-overflow-nerve")),
            ("method", JsonValue::str_val("atlas.query")),
            ("args", JsonValue::obj(vec![])),
        ]);
        drop(writeln!(extra, "{}", req.to_canonical_string()));
        drop(extra.flush());
        let mut line = String::new();
        let read_res = BufReader::new(&extra).read_line(&mut line);
        assert!(
            matches!(read_res, Ok(n) if n > 0),
            "excess nerve connection must receive an immediate typed refusal, got: {read_res:?}"
        );
        let rep = parse_json(line.trim_end()).unwrap();
        assert_eq!(rep.get("ok"), Some(&JsonValue::Bool(false)), "{rep:?}");
        let err = rep.get("error").expect("error object");
        assert_eq!(
            err.get("wrote").and_then(JsonValue::as_str),
            Some("none"),
            "{rep:?}"
        );
        assert_eq!(
            err.get("retryable").and_then(JsonValue::as_bool),
            Some(true),
            "{rep:?}"
        );

        // Extra client connection on `mcp.sock` while client slots are full must also
        // receive a typed retryable refusal (`wrote: "none"`).
        let extra_mcp = connect_retry(server.mcp_socket());
        extra_mcp
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut mcp_line = String::new();
        let mcp_read = BufReader::new(&extra_mcp).read_line(&mut mcp_line);
        assert!(
            matches!(mcp_read, Ok(n) if n > 0),
            "excess mcp connection must receive an immediate typed refusal, got: {mcp_read:?}"
        );
        let mcp_rep = parse_json(mcp_line.trim_end()).unwrap();
        let mcp_data = mcp_rep
            .get("error")
            .and_then(|e| e.get("data"))
            .expect("mcp error.data");
        assert_eq!(
            mcp_data.get("wrote").and_then(JsonValue::as_str),
            Some("none"),
            "{mcp_rep:?}"
        );
        assert_eq!(
            mcp_data.get("retryable").and_then(JsonValue::as_bool),
            Some(true),
            "{mcp_rep:?}"
        );

        // Meanwhile, an operator on `oper.sock` must STILL get in immediately using reserved slots.
        let mut oper = FosUnixClient::new(server.operator_socket().to_owned());
        let op_rep = oper
            .call(
                "operator",
                true,
                "op-oper-reserved",
                "approval.list",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(
            op_rep.get("ok"),
            Some(&JsonValue::Bool(true)),
            "operator on oper.sock must succeed while client slots are full: {op_rep:?}"
        );

        drop(extra);
        drop(extra_mcp);
        drop(held);
        assert!(server.shutdown().unwrap());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Mail #59242: on Linux an idle server must block in `accept(2)` and make zero
    /// loop rounds across all three listeners over 300 ms (instead of polling ~6+ times).
    #[test]
    fn audit_59242_idle_listeners_do_not_poll_on_linux() {
        let (root, jail) = profile("audit-59242-idle");
        let server = HostedServer::start(jail).unwrap();
        // Let all three listener threads enter their first `accept(2)` call.
        thread::sleep(Duration::from_millis(60));
        let before = server.accept_rounds();
        thread::sleep(Duration::from_millis(300));
        let after = server.accept_rounds();
        let deltas = [
            after[0].saturating_sub(before[0]),
            after[1].saturating_sub(before[1]),
            after[2].saturating_sub(before[2]),
        ];
        assert!(server.shutdown().unwrap());
        fs::remove_dir_all(&root).unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(
            deltas,
            [0, 0, 0],
            "idle listeners must not poll on Linux (rounds in 300 ms: nerve={}, mcp={}, operator={})",
            deltas[0],
            deltas[1],
            deltas[2]
        );
        #[cfg(not(target_os = "linux"))]
        let _ = deltas;
    }
}
