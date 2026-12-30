//! `SEC.03 G1` (`fos-s85xr`: `fos-5uid`, `fos-1jj0`, `fos-vnws`, `fos-bzti`,
//! `fos-vtzj`, `fos-pcbw`, `fos-ps5e`):
//! Pure Warden Decision Engine, Permit Protocol, and Hosted Policy Adapter
//! (`§22.5`, `§D.7`, `§D.8`, `DEC-17`, `DEC-44`, `DEC-63`, `FOS-INV-13`,
//! `FOS-INV-29`, `FOS-INV-39`):
//! - Canonical domain-separated BLAKE3-256 `identity_hash`, `proposal_hash`, and
//!   `dispatch_hash` over resolved frozen objects, never symbolic names (`fos-5uid`).
//! - Grant scope, session, authority/policy generation, full-coverage, and approval
//!   binding with constitutional ban on `control.admin` standing grants (`fos-1jj0`,
//!   `FOS-INV-29`, `FOS-INV-39`).
//! - Strict intent-before-effect ordering requiring covering Witness Sync BEFORE
//!   any external release (`fos-vnws`, `FOS-INV-13`).
//! - Crash uncertainty (`Unknown` -> resolving receipt or `IrrecoverablyUnknown`),
//!   competing identical retry spend-once idempotency, and conflicting retry refusal
//!   without replenishing ambiguous debits (`fos-bzti`).
//! - Bit-for-bit deterministic pure decision replay WITHOUT permit/dispatch IDs and
//!   non-leaking `simulate` preserving sampling state untouched (`fos-vtzj`, `DEC-44`).
//! - Hosted policy adapter failing closed when stopped before authorization while
//!   an independent receiver observes ZERO dispatches and posture stays strictly
//!   `Hosted` (`fos-pcbw`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use crate::bootfs::blake3_hash;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// Domain separation strings from Appendix D.7 / D.8.
const DOMAIN_IDENTITY: &[u8] = b"fos.effect.identity.v1\0";
const DOMAIN_PROPOSAL: &[u8] = b"fos.effect.proposal.v1\0";
const DOMAIN_DISPATCH: &[u8] = b"fos.effect.dispatch.v1\0";
const DOMAIN_DECISION: &[u8] = b"fos.decision.replay.v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WardenError {
    OutOfMemory,
    InvalidConfig,
    InvalidDecision,
    InvalidGrant,
    InvalidPermit,
    InvalidIntent,
    ControlAdminStandingForbidden,
    SessionMismatch,
    IdentityHashMismatch,
    ScopeSubstitutionDenied,
    IncompleteExecutionCoverage,
    StaleAuthorityGeneration,
    GrantAllowanceExhausted,
    MissingCompensationForR2,
    UnmatchedEffectDenied,
    ApprovalRequired,
    IntentNotDurable,
    PermitAlreadySpent,
    PermitExpiredOrRevoked,
    BrokerMismatch,
    ConflictingRetry,
    AtMostOneFinalReceipt,
    PolicyAdapterUnavailable,
    /// `FOS-INV-33`: no new R2 or R3 permit while the kernel reports `audit-degraded`.
    AuditDegraded,
    /// The four reasons why no new R2 or R3 permit can be backed by a durable intent
    /// (`FOS-INV-13`, §20.9), one for each `IntentLog` that is not ready.
    AuditVolatile,
    WitnessUnavailable,
    WitnessReserveFull,
    WitnessRecovering,
    /// The witness service has restarted since it took the intent.
    StaleWitnessEpoch,
    /// An acknowledgement names another dispatch than the intent does.
    AckMismatch,
    InvariantViolation(&'static str),
}

/// §22.5 Effect families (`D.7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EffectFamily {
    NetEgress = 1,
    RepoPublish = 2,
    FsPromote = 3,
    SecretUse = 4,
    PkgInstall = 5,
    DeviceAccess = 6,
    MsgExternal = 7,
    ConfigChange = 8,
    LabelDeclassify = 9,
    ControlAdmin = 10,
}

/// Reversibility class R0–R3 (`C11`, `§22.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum EffectClass {
    R0 = 0,
    R1 = 1,
    R2 = 2,
    R3 = 3,
}

/// Where the intents of an engine go, as its witness service last reported (§20.9).
/// An R2 or R3 effect may leave only when its intent would survive a restart
/// (`FOS-INV-13`), so every state but `Durable` refuses a new one, each by its own name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IntentLog {
    /// Memory only. Every engine starts here, and the guest stays here until `STA.12`.
    #[default]
    Volatile,
    /// The service appends and syncs. It has set aside room for `room` more intents,
    /// each with its receipt.
    Durable { epoch: u64, room: u64 },
    /// The service of `epoch` does not answer.
    Unavailable { epoch: u64 },
    /// The service of `epoch` is back from a restart and still asks how intents of before
    /// it ended. Until all have an outcome, no new one starts.
    Recovering { epoch: u64 },
}

impl IntentLog {
    /// Each start of the service has a higher one. `Volatile` has none.
    pub const fn epoch(self) -> u64 {
        match self {
            Self::Volatile => 0,
            Self::Durable { epoch, .. }
            | Self::Unavailable { epoch }
            | Self::Recovering { epoch } => epoch,
        }
    }

    /// The posture's fixed public name (§20.9, §31.5).
    pub const fn posture(self) -> &'static str {
        match self {
            Self::Volatile => "audit-volatile",
            Self::Durable { .. } => "audit-durable",
            Self::Unavailable { .. } => "audit-unavailable",
            Self::Recovering { .. } => "audit-recovering",
        }
    }

    /// Whether a new R2 or R3 effect can get a durable intent now.
    const fn admits(self) -> Result<(), WardenError> {
        match self {
            Self::Volatile => Err(WardenError::AuditVolatile),
            Self::Unavailable { .. } => Err(WardenError::WitnessUnavailable),
            Self::Recovering { .. } => Err(WardenError::WitnessRecovering),
            Self::Durable { room: 0, .. } => Err(WardenError::WitnessReserveFull),
            Self::Durable { .. } => Ok(()),
        }
    }
}

/// What a witness service says when an intent is on stable storage. It is bound to the
/// dispatch and to the service's start, so an old or a foreign one covers nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentAck {
    pub epoch: u64,
    pub intent_id: u64,
    pub dispatch_hash: [u8; 32],
}

/// What has to be known of an intent before its effect may leave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntentDurability {
    /// R0 or R1: nothing that a restart could lose has to be known afterwards.
    NotRequired,
    /// Due from the service of `epoch`, which has not answered.
    Awaited { epoch: u64 },
    /// The service of `epoch` has it on stable storage.
    Acknowledged { epoch: u64 },
}

/// Repository reference scope (`§22.5`: staging-only grant MUST refuse main branch!).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RepoRefScope {
    Staging = 1,
    MainBranch = 2,
    ProtectedTag = 3,
}

/// Execution provenance (`§D.7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExecutionProvenance {
    pub principal_generation: u64,
    pub manifest_digest: [u8; 32],
    pub execution_generation: u64,
    pub full_coverage: bool,
}

/// Resolved, frozen target — NEVER symbolic names (`fos-5uid`, `§22.5`, `§D.7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResolvedTarget {
    FsInode {
        mount_id: u64,
        inode_id: u64,
        inode_gen: u64,
        /// Display path hash for operator context only — inode identity ALWAYS participates in hash!
        display_path_hash: u64,
    },
    RepoRef {
        repo_id: u64,
        ref_scope: RepoRefScope,
        ref_name_hash: u64,
        expected_old_oid: u64,
        target_new_oid: u64,
    },
    NetEndpoint {
        pinned_addr: [u8; 16],
        port: u16,
        verified_host_hash: u64,
    },
    AdminAction {
        action_code: u32,
        target_id: u64,
    },
}

/// Commitment variant (`§D.7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EffectCommitment {
    FrozenEffect {
        payload_digest: [u8; 32],
        payload_size: u64,
    },
    StreamAdmission {
        admission_nonce: u64,
        max_units: u64,
        max_bytes: u64,
        max_cost: u64,
        expiry_ns: u64,
        revocation_gen: u64,
    },
}

/// Effect Identity (`DEC-63`, `§D.7`): hashed into `identity_hash` (excludes dispatch/context).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EffectIdentity {
    pub family: EffectFamily,
    pub class: EffectClass,
    pub session_principal: u64,
    pub session_id: u64,
    pub zone_id: u64,
    pub execution: ExecutionProvenance,
    pub target: ResolvedTarget,
    pub commitment: EffectCommitment,
    pub broker_id: u64,
    pub contract_version: u32,
}

/// Decision Context (`DEC-63`, `§D.7`): hashed with `identity_hash` into `proposal_hash`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecisionContext {
    pub region_id: u64,
    pub trace_id: u64,
    pub effective_label_conf: u64,
    pub effective_label_taint: u32,
    pub qty_bytes: u64,
    pub qty_calls: u64,
    pub qty_cost: u64,
    pub operation_key: [u8; 32],
    pub has_compensation: bool,
    pub deadline_ns: u64,
    pub policy_epoch: u64,
    pub decision_snapshot_seq: u64,
}

/// Complete canonical proposal submitted to Warden (`§D.7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectProposal {
    pub identity: EffectIdentity,
    pub context: DecisionContext,
}

fn push_u8(buf: &mut [u8], pos: &mut usize, v: u8) {
    if *pos < buf.len() {
        buf[*pos] = v;
        *pos += 1;
    }
}

fn push_u16(buf: &mut [u8], pos: &mut usize, v: u16) {
    push_bytes(buf, pos, &v.to_le_bytes());
}

fn push_u32(buf: &mut [u8], pos: &mut usize, v: u32) {
    push_bytes(buf, pos, &v.to_le_bytes());
}

fn push_u64(buf: &mut [u8], pos: &mut usize, v: u64) {
    push_bytes(buf, pos, &v.to_le_bytes());
}

fn push_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let end = pos.saturating_add(src.len()).min(buf.len());
    let n = end - *pos;
    buf[*pos..end].copy_from_slice(&src[..n]);
    *pos = end;
}

/// Compute canonical domain-separated BLAKE3-256 `identity_hash` (`fos-5uid`, `§D.7`).
/// Changing ANY resolved target field (such as inode_id behind an unchanged display path) MUST
/// produce a distinct digest!
pub fn compute_identity_hash(id: &EffectIdentity) -> [u8; 32] {
    let mut buf = [0u8; 256];
    let mut p = 0usize;
    push_bytes(&mut buf, &mut p, DOMAIN_IDENTITY);
    push_u8(&mut buf, &mut p, id.family as u8);
    push_u8(&mut buf, &mut p, id.class as u8);
    push_u64(&mut buf, &mut p, id.session_principal);
    push_u64(&mut buf, &mut p, id.session_id);
    push_u64(&mut buf, &mut p, id.zone_id);
    push_u64(&mut buf, &mut p, id.execution.principal_generation);
    push_bytes(&mut buf, &mut p, &id.execution.manifest_digest);
    push_u64(&mut buf, &mut p, id.execution.execution_generation);
    push_u8(&mut buf, &mut p, u8::from(id.execution.full_coverage));
    match id.target {
        ResolvedTarget::FsInode {
            mount_id,
            inode_id,
            inode_gen,
            display_path_hash,
        } => {
            push_u8(&mut buf, &mut p, 1);
            push_u64(&mut buf, &mut p, mount_id);
            push_u64(&mut buf, &mut p, inode_id);
            push_u64(&mut buf, &mut p, inode_gen);
            push_u64(&mut buf, &mut p, display_path_hash);
        }
        ResolvedTarget::RepoRef {
            repo_id,
            ref_scope,
            ref_name_hash,
            expected_old_oid,
            target_new_oid,
        } => {
            push_u8(&mut buf, &mut p, 2);
            push_u64(&mut buf, &mut p, repo_id);
            push_u8(&mut buf, &mut p, ref_scope as u8);
            push_u64(&mut buf, &mut p, ref_name_hash);
            push_u64(&mut buf, &mut p, expected_old_oid);
            push_u64(&mut buf, &mut p, target_new_oid);
        }
        ResolvedTarget::NetEndpoint {
            pinned_addr,
            port,
            verified_host_hash,
        } => {
            push_u8(&mut buf, &mut p, 3);
            push_bytes(&mut buf, &mut p, &pinned_addr);
            push_u16(&mut buf, &mut p, port);
            push_u64(&mut buf, &mut p, verified_host_hash);
        }
        ResolvedTarget::AdminAction {
            action_code,
            target_id,
        } => {
            push_u8(&mut buf, &mut p, 4);
            push_u32(&mut buf, &mut p, action_code);
            push_u64(&mut buf, &mut p, target_id);
        }
    }
    match id.commitment {
        EffectCommitment::FrozenEffect {
            payload_digest,
            payload_size,
        } => {
            push_u8(&mut buf, &mut p, 1);
            push_bytes(&mut buf, &mut p, &payload_digest);
            push_u64(&mut buf, &mut p, payload_size);
        }
        EffectCommitment::StreamAdmission {
            admission_nonce,
            max_units,
            max_bytes,
            max_cost,
            expiry_ns,
            revocation_gen,
        } => {
            push_u8(&mut buf, &mut p, 2);
            push_u64(&mut buf, &mut p, admission_nonce);
            push_u64(&mut buf, &mut p, max_units);
            push_u64(&mut buf, &mut p, max_bytes);
            push_u64(&mut buf, &mut p, max_cost);
            push_u64(&mut buf, &mut p, expiry_ns);
            push_u64(&mut buf, &mut p, revocation_gen);
        }
    }
    push_u64(&mut buf, &mut p, id.broker_id);
    push_u32(&mut buf, &mut p, id.contract_version);
    blake3_hash(&buf[..p])
}

/// Compute canonical domain-separated BLAKE3-256 `proposal_hash` (`§D.7`).
pub fn compute_proposal_hash(identity_hash: &[u8; 32], ctx: &DecisionContext) -> [u8; 32] {
    let mut buf = [0u8; 256];
    let mut p = 0usize;
    push_bytes(&mut buf, &mut p, DOMAIN_PROPOSAL);
    push_bytes(&mut buf, &mut p, identity_hash);
    push_u64(&mut buf, &mut p, ctx.region_id);
    push_u64(&mut buf, &mut p, ctx.trace_id);
    push_u64(&mut buf, &mut p, ctx.effective_label_conf);
    push_u32(&mut buf, &mut p, ctx.effective_label_taint);
    push_u64(&mut buf, &mut p, ctx.qty_bytes);
    push_u64(&mut buf, &mut p, ctx.qty_calls);
    push_u64(&mut buf, &mut p, ctx.qty_cost);
    push_bytes(&mut buf, &mut p, &ctx.operation_key);
    push_u8(&mut buf, &mut p, u8::from(ctx.has_compensation));
    push_u64(&mut buf, &mut p, ctx.deadline_ns);
    push_u64(&mut buf, &mut p, ctx.policy_epoch);
    push_u64(&mut buf, &mut p, ctx.decision_snapshot_seq);
    blake3_hash(&buf[..p])
}

/// Compute canonical domain-separated BLAKE3-256 `dispatch_hash` (`§D.7`).
pub fn compute_dispatch_hash(
    proposal_hash: &[u8; 32],
    grant_id: Option<u64>,
    decision_id: u64,
    broker_id: u64,
    permit_id: u64,
    intent_id: u64,
) -> [u8; 32] {
    let mut buf = [0u8; 128];
    let mut p = 0usize;
    push_bytes(&mut buf, &mut p, DOMAIN_DISPATCH);
    push_bytes(&mut buf, &mut p, proposal_hash);
    match grant_id {
        Some(gid) => {
            push_u8(&mut buf, &mut p, 1);
            push_u64(&mut buf, &mut p, gid);
        }
        None => push_u8(&mut buf, &mut p, 0),
    }
    push_u64(&mut buf, &mut p, decision_id);
    push_u64(&mut buf, &mut p, broker_id);
    push_u64(&mut buf, &mut p, permit_id);
    push_u64(&mut buf, &mut p, intent_id);
    blake3_hash(&buf[..p])
}

/// Standing grant delegating bounded uses/quantities to one broker (`§22.5`, `FOS-INV-29`).
/// NEVER valid for `EffectFamily::ControlAdmin` (`FOS-INV-39`)!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StandingGrant {
    pub grant_id: u64,
    pub family: EffectFamily,
    pub broker_id: u64,
    pub session_principal: u64,
    pub session_id: u64,
    pub zone_id: u64,
    pub repo_scope_filter: Option<RepoRefScope>,
    pub max_conf: u64,
    pub forbidden_taint: u32,
    pub policy_epoch: u64,
    pub principal_generation: u64,
    pub requires_full_coverage: bool,
    pub max_uses: u64,
    pub uses_remaining: u64,
    pub max_bytes: u64,
    pub bytes_remaining: u64,
    pub max_cost: u64,
    pub cost_remaining: u64,
    pub expires_ns: u64,
    pub revoked: bool,
}

/// Signed approval grant bound to ONE exact `identity_hash` & session (`DEC-63`, `fos-1jj0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalGrant {
    pub grant_id: u64,
    pub approval_id: u64,
    pub identity_hash: [u8; 32],
    pub session_principal: u64,
    pub session_id: u64,
    pub zone_id: u64,
    pub broker_id: u64,
    pub policy_epoch: u64,
    pub principal_generation: u64,
    pub execution_generation: u64,
    pub max_uses: u64,
    pub uses_remaining: u64,
    pub max_bytes: u64,
    pub bytes_remaining: u64,
    pub max_cost: u64,
    pub cost_remaining: u64,
    pub expires_ns: u64,
    pub human_signed_display_verified: bool,
    pub revoked: bool,
}

/// Decision outcome (`§D.8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DecisionOutcome {
    Allow = 1,
    RequireApproval = 2,
    Deny = 3,
}

/// Reason code recorded on every pure decision (`§D.8`, `fos-vtzj`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum DecisionReason {
    AllowedByApprovalGrant = 1,
    AllowedByStandingGrant = 2,
    AllowedR0R1Bounded = 3,
    DeniedControlAdminRequiresHumanApproval = 10,
    DeniedSessionMismatch = 11,
    DeniedIdentityHashMismatch = 12,
    DeniedScopeSubstitution = 13,
    DeniedIncompleteCoverage = 14,
    DeniedStaleAuthority = 15,
    DeniedAllowanceExhausted = 16,
    DeniedLabelClearance = 17,
    DeniedMissingCompensation = 18,
    DeniedExpiredDeadline = 19,
    DeniedUnmatchedR2R3 = 20,
}

/// Immutable pure policy snapshot (`DEC-44`, `fos-vtzj`): sufficient to replay EVERY decision
/// bit-for-bit WITHOUT any permit ID, intent ID, or dispatch metadata!
pub struct PolicySnapshot {
    pub snapshot_seq: u64,
    pub policy_epoch: u64,
    pub current_principal_gen: u64,
    pub standing_grants: FallibleVec<StandingGrant>,
    pub approval_grants: FallibleVec<ApprovalGrant>,
}

impl PolicySnapshot {
    pub fn new(snapshot_seq: u64, policy_epoch: u64, current_principal_gen: u64) -> Self {
        Self {
            snapshot_seq,
            policy_epoch,
            current_principal_gen,
            standing_grants: FallibleVec::new(),
            approval_grants: FallibleVec::new(),
        }
    }

    pub fn try_clone(&self, budget: &mut AllocBudget) -> Result<Self, WardenError> {
        let mut sg = FallibleVec::try_with_capacity(self.standing_grants.len(), budget)
            .map_err(|_| WardenError::OutOfMemory)?;
        for &g in self.standing_grants.as_slice() {
            sg.try_push(g, budget)
                .map_err(|_| WardenError::OutOfMemory)?;
        }
        let mut ag = FallibleVec::try_with_capacity(self.approval_grants.len(), budget)
            .map_err(|_| WardenError::OutOfMemory)?;
        for &g in self.approval_grants.as_slice() {
            ag.try_push(g, budget)
                .map_err(|_| WardenError::OutOfMemory)?;
        }
        Ok(Self {
            snapshot_seq: self.snapshot_seq,
            policy_epoch: self.policy_epoch,
            current_principal_gen: self.current_principal_gen,
            standing_grants: sg,
            approval_grants: ag,
        })
    }
}

/// Bit-for-bit replayable pure decision output (`§D.8`, `fos-vtzj`).
/// Contains ZERO permit IDs, intent IDs, or dispatch metadata!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PureDecision {
    pub identity_hash: [u8; 32],
    pub proposal_hash: [u8; 32],
    pub policy_epoch: u64,
    pub decision_snapshot_seq: u64,
    pub outcome: DecisionOutcome,
    pub reason: DecisionReason,
    pub matched_grant_id: Option<u64>,
    pub matched_approval_id: Option<u64>,
    pub decision_digest: [u8; 32],
}

#[allow(clippy::too_many_arguments)]
fn finalize_pure_decision(
    identity_hash: [u8; 32],
    proposal_hash: [u8; 32],
    policy_epoch: u64,
    decision_snapshot_seq: u64,
    outcome: DecisionOutcome,
    reason: DecisionReason,
    matched_grant_id: Option<u64>,
    matched_approval_id: Option<u64>,
) -> PureDecision {
    let mut buf = [0u8; 160];
    let mut p = 0usize;
    push_bytes(&mut buf, &mut p, DOMAIN_DECISION);
    push_bytes(&mut buf, &mut p, &identity_hash);
    push_bytes(&mut buf, &mut p, &proposal_hash);
    push_u64(&mut buf, &mut p, policy_epoch);
    push_u64(&mut buf, &mut p, decision_snapshot_seq);
    push_u8(&mut buf, &mut p, outcome as u8);
    push_u16(&mut buf, &mut p, reason as u16);
    match matched_grant_id {
        Some(g) => {
            push_u8(&mut buf, &mut p, 1);
            push_u64(&mut buf, &mut p, g);
        }
        None => push_u8(&mut buf, &mut p, 0),
    }
    match matched_approval_id {
        Some(a) => {
            push_u8(&mut buf, &mut p, 1);
            push_u64(&mut buf, &mut p, a);
        }
        None => push_u8(&mut buf, &mut p, 0),
    }
    let decision_digest = blake3_hash(&buf[..p]);
    PureDecision {
        identity_hash,
        proposal_hash,
        policy_epoch,
        decision_snapshot_seq,
        outcome,
        reason,
        matched_grant_id,
        matched_approval_id,
        decision_digest,
    }
}

/// Pure, side-effect-free Warden decision function (`DEC-44`, `fos-vtzj`, `fos-1jj0`):
/// - Takes ONLY an immutable `&PolicySnapshot`, `&EffectProposal`, and `now_ns`.
/// - Mutates ZERO runtime or sampling state -> `simulate` reveals NO sampling outcome!
/// - Replaying any allowed OR denied proposal from its recorded snapshot produces bit-identical
///   output WITHOUT any future permit ID or dispatch metadata!
fn required_commitment_allowance(
    commitment: EffectCommitment,
    ctx: &DecisionContext,
) -> (u64, u64) {
    match commitment {
        EffectCommitment::FrozenEffect { payload_size, .. } => {
            (ctx.qty_bytes.max(payload_size), ctx.qty_cost)
        }
        EffectCommitment::StreamAdmission {
            max_bytes,
            max_cost,
            ..
        } => (ctx.qty_bytes.max(max_bytes), ctx.qty_cost.max(max_cost)),
    }
}

pub fn pure_decide(
    snapshot: &PolicySnapshot,
    proposal: &EffectProposal,
    now_ns: u64,
) -> PureDecision {
    let id = &proposal.identity;
    let ctx = &proposal.context;
    let id_hash = compute_identity_hash(id);
    let prop_hash = compute_proposal_hash(&id_hash, ctx);

    let make = |outcome, reason, gid, aid| {
        finalize_pure_decision(
            id_hash,
            prop_hash,
            snapshot.policy_epoch,
            snapshot.snapshot_seq,
            outcome,
            reason,
            gid,
            aid,
        )
    };

    if now_ns > ctx.deadline_ns {
        return make(
            DecisionOutcome::Deny,
            DecisionReason::DeniedExpiredDeadline,
            None,
            None,
        );
    }
    if let EffectCommitment::StreamAdmission {
        max_units,
        max_bytes,
        max_cost,
        expiry_ns,
        ..
    } = id.commitment
    {
        if now_ns > expiry_ns {
            return make(
                DecisionOutcome::Deny,
                DecisionReason::DeniedExpiredDeadline,
                None,
                None,
            );
        }
        if max_units == 0
            || max_bytes == 0
            || ctx.qty_calls > max_units
            || ctx.qty_bytes > max_bytes
            || ctx.qty_cost > max_cost
        {
            return make(
                DecisionOutcome::Deny,
                DecisionReason::DeniedAllowanceExhausted,
                None,
                None,
            );
        }
    }
    if ctx.policy_epoch != snapshot.policy_epoch
        || id.execution.principal_generation != snapshot.current_principal_gen
    {
        return make(
            DecisionOutcome::Deny,
            DecisionReason::DeniedStaleAuthority,
            None,
            None,
        );
    }
    if id.class == EffectClass::R2 && !ctx.has_compensation {
        return make(
            DecisionOutcome::Deny,
            DecisionReason::DeniedMissingCompensation,
            None,
            None,
        );
    }
    if matches!(id.class, EffectClass::R0 | EffectClass::R1)
        && id.family != EffectFamily::ControlAdmin
    {
        return make(
            DecisionOutcome::Allow,
            DecisionReason::AllowedR0R1Bounded,
            None,
            None,
        );
    }

    // 1. Check exact signed ApprovalGrants first (`DEC-63`, `fos-1jj0`, `fos-5uid`).
    let (req_bytes, req_cost) = required_commitment_allowance(id.commitment, ctx);
    let mut saw_session_mismatch = false;
    let mut saw_identity_mismatch = false;
    let mut saw_exhausted = false;
    for ag in snapshot.approval_grants.as_slice() {
        if ag.revoked || now_ns > ag.expires_ns || ag.broker_id != id.broker_id {
            continue;
        }
        if ag.policy_epoch != snapshot.policy_epoch
            || ag.principal_generation != id.execution.principal_generation
            || ag.execution_generation != id.execution.execution_generation
        {
            continue;
        }
        // If approval matches the principal/zone/broker:
        if ag.session_principal == id.session_principal && ag.zone_id == id.zone_id {
            if ag.identity_hash == id_hash {
                // Identical proposal identity under a SIBLING session -> REJECT session mismatch!
                if ag.session_id != id.session_id {
                    saw_session_mismatch = true;
                    continue;
                }
                if id.family == EffectFamily::ControlAdmin && !ag.human_signed_display_verified {
                    continue;
                }
                if ag.uses_remaining == 0
                    || req_bytes > ag.bytes_remaining
                    || req_cost > ag.cost_remaining
                {
                    saw_exhausted = true;
                    continue;
                }
                return make(
                    DecisionOutcome::Allow,
                    DecisionReason::AllowedByApprovalGrant,
                    Some(ag.grant_id),
                    Some(ag.approval_id),
                );
            } else if ag.session_id == id.session_id {
                saw_identity_mismatch = true;
            }
        }
    }

    // `FOS-INV-39`: `control.admin` NEVER matches ANY standing envelope!
    if id.family == EffectFamily::ControlAdmin {
        let reason = if saw_session_mismatch {
            DecisionReason::DeniedSessionMismatch
        } else if saw_identity_mismatch {
            DecisionReason::DeniedIdentityHashMismatch
        } else {
            DecisionReason::DeniedControlAdminRequiresHumanApproval
        };
        return make(DecisionOutcome::Deny, reason, None, None);
    }

    // 2. Check StandingGrants (strictly scoped by family, broker, session, scope, coverage, labels!).
    let mut saw_scope_sub = false;
    let mut saw_incomplete_cov = false;
    let mut saw_label_denied = false;
    for sg in snapshot.standing_grants.as_slice() {
        if sg.revoked
            || now_ns > sg.expires_ns
            || sg.family != id.family
            || sg.family == EffectFamily::ControlAdmin
            || sg.broker_id != id.broker_id
            || sg.session_principal != id.session_principal
            || sg.zone_id != id.zone_id
        {
            continue;
        }
        if sg.policy_epoch != snapshot.policy_epoch
            || sg.principal_generation != id.execution.principal_generation
        {
            continue;
        }
        if sg.session_id != id.session_id {
            saw_session_mismatch = true;
            continue;
        }
        if sg.requires_full_coverage && !id.execution.full_coverage {
            saw_incomplete_cov = true;
            continue;
        }
        if (ctx.effective_label_conf & !sg.max_conf) != 0
            || (ctx.effective_label_taint & sg.forbidden_taint) != 0
        {
            saw_label_denied = true;
            continue;
        }
        if let Some(allowed_scope) = sg.repo_scope_filter {
            match id.target {
                ResolvedTarget::RepoRef { ref_scope, .. } if ref_scope == allowed_scope => {}
                _ => {
                    saw_scope_sub = true;
                    continue;
                }
            }
        }
        if sg.uses_remaining == 0 || req_bytes > sg.bytes_remaining || req_cost > sg.cost_remaining
        {
            saw_exhausted = true;
            continue;
        }
        return make(
            DecisionOutcome::Allow,
            DecisionReason::AllowedByStandingGrant,
            Some(sg.grant_id),
            None,
        );
    }

    // Fail-closed: unmatched R2/R3 ALWAYS denied/require-approval with specific reason!
    let (outcome, reason) = if saw_session_mismatch {
        (DecisionOutcome::Deny, DecisionReason::DeniedSessionMismatch)
    } else if saw_scope_sub {
        (
            DecisionOutcome::Deny,
            DecisionReason::DeniedScopeSubstitution,
        )
    } else if saw_identity_mismatch {
        (
            DecisionOutcome::Deny,
            DecisionReason::DeniedIdentityHashMismatch,
        )
    } else if saw_incomplete_cov {
        (
            DecisionOutcome::Deny,
            DecisionReason::DeniedIncompleteCoverage,
        )
    } else if saw_label_denied {
        (DecisionOutcome::Deny, DecisionReason::DeniedLabelClearance)
    } else if saw_exhausted {
        (
            DecisionOutcome::Deny,
            DecisionReason::DeniedAllowanceExhausted,
        )
    } else {
        (DecisionOutcome::Deny, DecisionReason::DeniedUnmatchedR2R3)
    };
    make(outcome, reason, None, None)
}

/// How many places a signed policy can name for a program's data.
pub const MAX_DECLARED_SINKS: usize = 8;

/// The places that the signed policy names and the labels cleared for them (§22.6, `DEC-65`).
/// What goes there under such a label is R1: permitted, metered and recorded, with no permit
/// that needs a durable intent. Everything else that leaves the machine is R3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclaredSinks {
    places: [([u8; 16], u16); MAX_DECLARED_SINKS],
    len: usize,
    max_conf: u64,
    uses_left: u64,
    bytes_left: u64,
}

impl DeclaredSinks {
    /// No place yet. All of them together get `uses` and `bytes`.
    pub const fn new(max_conf: u64, uses: u64, bytes: u64) -> Self {
        Self {
            places: [([0; 16], 0); MAX_DECLARED_SINKS],
            len: 0,
            max_conf,
            uses_left: uses,
            bytes_left: bytes,
        }
    }

    /// Name one more place. A policy that names too many has not been understood, and the
    /// ones that do not fit get nothing.
    pub fn declare(&mut self, addr: [u8; 16], port: u16) -> Result<(), WardenError> {
        if port == 0 {
            return Err(WardenError::InvalidConfig);
        }
        if self.places().contains(&(addr, port)) {
            return Ok(());
        }
        let place = self
            .places
            .get_mut(self.len)
            .ok_or(WardenError::InvalidConfig)?;
        *place = (addr, port);
        self.len += 1;
        Ok(())
    }

    pub fn places(&self) -> &[([u8; 16], u16)] {
        &self.places[..self.len]
    }

    pub const fn uses_left(&self) -> u64 {
        self.uses_left
    }

    /// The class of data under `conf` that goes to `target`. It does not depend on what is
    /// left: a used-up allowance is a refusal and makes nothing R3.
    pub fn class(&self, target: &ResolvedTarget, conf: u64) -> EffectClass {
        match target {
            ResolvedTarget::NetEndpoint {
                pinned_addr, port, ..
            } if conf & !self.max_conf == 0 && self.places().contains(&(*pinned_addr, *port)) => {
                EffectClass::R1
            }
            _ => EffectClass::R3,
        }
    }

    /// Pay for `uses` more connections or datagrams and `bytes` more, or for none of it.
    pub fn take(&mut self, uses: u64, bytes: u64) -> Result<(), WardenError> {
        match (
            self.uses_left.checked_sub(uses),
            self.bytes_left.checked_sub(bytes),
        ) {
            (Some(uses_left), Some(bytes_left)) => {
                self.uses_left = uses_left;
                self.bytes_left = bytes_left;
                Ok(())
            }
            _ => Err(WardenError::GrantAllowanceExhausted),
        }
    }
}

/// Recorded decision audit receipt (`§D.8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecisionRecord {
    pub decision_id: u64,
    pub pure: PureDecision,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermitState {
    Live,
    Spent,
    Expired,
    Revoked,
    Aborted,
}

/// Concrete one-shot dispatch permit (`§D.8`, `FOS-INV-29`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConcretePermit {
    pub permit_id: u64,
    pub intent_id: u64,
    pub decision_id: u64,
    pub grant_id: Option<u64>,
    pub identity_hash: [u8; 32],
    pub proposal_hash: [u8; 32],
    pub dispatch_hash: [u8; 32],
    pub broker_id: u64,
    pub owner_region: u64,
    pub policy_epoch: u64,
    pub principal_generation: u64,
    pub expires_ns: u64,
    pub state: PermitState,
}

/// R2, R3 and every control-plane effect need a durable intent before they are dispatched.
pub const fn needs_durable_intent(class: EffectClass, family: EffectFamily) -> bool {
    matches!(class, EffectClass::R2 | EffectClass::R3)
        || matches!(family, EffectFamily::ControlAdmin)
}

/// Intent record (`§D.8`, `FOS-INV-13`). `durability` says what still has to happen before dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentRecord {
    pub intent_id: u64,
    pub permit_id: u64,
    pub decision_id: u64,
    pub grant_id: Option<u64>,
    pub identity_hash: [u8; 32],
    pub proposal_hash: [u8; 32],
    pub dispatch_hash: [u8; 32],
    pub broker_id: u64,
    pub broker_sequence: u64,
    pub session_principal: u64,
    pub session_id: u64,
    pub operation_key: [u8; 32],
    pub class: EffectClass,
    pub family: EffectFamily,
    pub commitment: EffectCommitment,
    pub durability: IntentDurability,
    pub dispatched_externally: bool,
    pub mediation: MediationPosture,
}

impl IntentRecord {
    /// What the witness service of `epoch` answers once this record is on stable storage.
    pub const fn acknowledged_by(&self, epoch: u64) -> IntentAck {
        IntentAck {
            epoch,
            intent_id: self.intent_id,
            dispatch_hash: self.dispatch_hash,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptOutcome {
    Confirmed,
    ConfirmedNotExecuted,
    Unknown,
    IrrecoverablyUnknown,
}

impl ReceiptOutcome {
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// Effect execution receipt (`§D.8`, `FOS-INV-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectReceipt {
    pub receipt_id: u64,
    pub intent_id: u64,
    pub outcome: ReceiptOutcome,
    pub result_digest: [u8; 32],
    pub probe_deadline_ns: u64,
    pub resolves_receipt_id: Option<u64>,
}

/// Mediation posture recorded in Witness (`docs/spec/security.md`, `fos-pcbw`).
/// Note: `Hosted` NEVER claims `AttestedProfile`!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediationPosture {
    HostedObserveOnly,
    HostedCooperativeGate,
    HostedBrokeredEffects,
    NativeBrokeredEffects,
}

impl MediationPosture {
    pub const fn is_hosted(self) -> bool {
        matches!(
            self,
            Self::HostedObserveOnly | Self::HostedCooperativeGate | Self::HostedBrokeredEffects
        )
    }
}

/// Independently observed external effect at a protected receiver/sink (`fos-pcbw`, `fos-vnws`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedDispatch {
    pub intent_id: u64,
    pub permit_id: u64,
    pub broker_id: u64,
    pub identity_hash: [u8; 32],
    pub dispatch_hash: [u8; 32],
    /// What was permitted, for a receiver that compares it with what it gets.
    pub commitment: EffectCommitment,
    pub mediation: MediationPosture,
}

/// Leave for one effect: its permit is spent and its receipt has a place. Only
/// `WardenEngine::begin_dispatch` makes one and nothing copies it, so code that takes a
/// ticket cannot run before the decision, and one decision cannot pay for two effects.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "the receipt says `Unknown` until `finish_dispatch`"]
pub struct DispatchTicket {
    seen: ObservedDispatch,
    receipt_id: u64,
}

impl DispatchTicket {
    /// What the receiver of this effect sees of its authority.
    pub const fn observed(&self) -> ObservedDispatch {
        self.seen
    }
}

/// Independent observing sink outside Warden & the broker (`fos-pcbw`, `fos-vnws`).
pub struct IndependentReceiver {
    dispatches: FallibleVec<ObservedDispatch>,
    /// How many it has seen that `WardenEngine::retire_settled` dropped.
    retired: u64,
}

impl IndependentReceiver {
    pub const fn new() -> Self {
        Self {
            dispatches: FallibleVec::new(),
            retired: 0,
        }
    }

    pub fn observe(
        &mut self,
        d: ObservedDispatch,
        budget: &mut AllocBudget,
    ) -> Result<(), WardenError> {
        self.dispatches
            .try_push(d, budget)
            .map_err(|_| WardenError::OutOfMemory)
    }

    pub fn dispatches(&self) -> &[ObservedDispatch] {
        self.dispatches.as_slice()
    }

    /// How many dispatches it has seen, with those that are dropped.
    pub fn total(&self) -> u64 {
        self.retired + self.dispatches.len() as u64
    }
}

impl Default for IndependentReceiver {
    fn default() -> Self {
        Self::new()
    }
}

/// How many records of each kind an engine has made, with those that
/// `WardenEngine::retire_settled` dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EffectTotals {
    pub decisions: u64,
    pub permits: u64,
    pub intents: u64,
    pub receipts: u64,
}

/// Outcome of an idempotent operation-key retry lookup (`fos-bzti`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryResolution {
    FreshReservation {
        permit_id: u64,
        intent_id: u64,
    },
    ExistingIntent {
        intent_id: u64,
        receipt: Option<ReceiptOutcome>,
    },
}

/// `SEC.03 G1` Warden Engine + Broker Permit/Intent/Receipt State Machine (`FOS-INV-13`, `FOS-INV-29`, `FOS-INV-39`).
pub struct WardenEngine {
    snapshot: PolicySnapshot,
    mediation: MediationPosture,
    next_decision_id: u64,
    next_permit_id: u64,
    next_intent_id: u64,
    next_receipt_id: u64,
    next_broker_seq: u64,
    /// Diagnostic sampling state (`fos-vtzj`): `simulate` MUST NEVER touch this!
    sampling_counter: u64,
    /// The kernel's sticky `audit-degraded` state as last observed (`FOS-INV-33`, `§7.10`).
    audit_degraded: bool,
    intent_log: IntentLog,
    /// The last start of the witness service that has been `Durable`.
    durable_epoch: Option<u64>,
    decisions: FallibleVec<DecisionRecord>,
    permits: FallibleVec<ConcretePermit>,
    intents: FallibleVec<IntentRecord>,
    receipts: FallibleVec<EffectReceipt>,
}

impl WardenEngine {
    pub fn new(policy_epoch: u64, current_principal_gen: u64, mediation: MediationPosture) -> Self {
        Self {
            snapshot: PolicySnapshot::new(1, policy_epoch, current_principal_gen),
            mediation,
            next_decision_id: 1,
            next_permit_id: 1,
            next_intent_id: 1,
            next_receipt_id: 1,
            next_broker_seq: 1,
            sampling_counter: 0,
            audit_degraded: false,
            intent_log: IntentLog::Volatile,
            durable_epoch: None,
            decisions: FallibleVec::new(),
            permits: FallibleVec::new(),
            intents: FallibleVec::new(),
            receipts: FallibleVec::new(),
        }
    }

    pub const fn mediation(&self) -> MediationPosture {
        self.mediation
    }

    /// Record the kernel's evidence-ring state before the next permit (`FOS-INV-33`). While it
    /// is degraded, `reserve_permit_and_intent` mints no new R2 or R3 permit; it clears only
    /// when `witnessd` has recorded the gap and the kernel reports the state again.
    pub fn observe_audit_degraded(&mut self, degraded: bool) {
        self.audit_degraded = degraded;
    }

    pub const fn audit_degraded(&self) -> bool {
        self.audit_degraded
    }

    /// Take over what the witness service says of itself. A report from before its last
    /// known start is refused, and so is a way back to `Volatile`: a service that is gone
    /// is `Unavailable`. It recovers once in each start, before it is `Durable`. After that
    /// nobody could tell which of its acknowledgements still hold.
    pub fn report_intent_log(&mut self, log: IntentLog) -> Result<(), WardenError> {
        if !matches!(log, IntentLog::Volatile) && log.epoch() == 0 {
            return Err(WardenError::StaleWitnessEpoch);
        }
        let was_durable = self.durable_epoch == Some(log.epoch());
        if log.epoch() < self.intent_log.epoch()
            || (was_durable && matches!(log, IntentLog::Recovering { .. }))
        {
            return Err(WardenError::StaleWitnessEpoch);
        }
        if let IntentLog::Durable { epoch, .. } = log {
            self.durable_epoch = Some(epoch);
        }
        self.intent_log = log;
        Ok(())
    }

    pub const fn intent_log(&self) -> IntentLog {
        self.intent_log
    }

    pub const fn sampling_counter(&self) -> u64 {
        self.sampling_counter
    }

    pub fn permits(&self) -> &[ConcretePermit] {
        self.permits.as_slice()
    }

    pub fn intents(&self) -> &[IntentRecord] {
        self.intents.as_slice()
    }

    pub fn receipts(&self) -> &[EffectReceipt] {
        self.receipts.as_slice()
    }

    pub fn decisions(&self) -> &[DecisionRecord] {
        self.decisions.as_slice()
    }

    pub const fn totals(&self) -> EffectTotals {
        EffectTotals {
            decisions: self.next_decision_id - 1,
            permits: self.next_permit_id - 1,
            intents: self.next_intent_id - 1,
            receipts: self.next_receipt_id - 1,
        }
    }

    /// Drop the records of effects that are settled, so that what the engine
    /// keeps does not grow with the number of effects. An intent that has its
    /// final receipt or an aborted permit goes, and with it its permit, its
    /// receipts, the decision behind it and what `receiver` saw of it. So does a
    /// decision that led to no intent. What is under way or `Unknown` stays, and
    /// `totals` still counts what is gone.
    ///
    /// The engine forgets the operation key of a dropped intent and would take
    /// it for a new one. Call this only if no key is ever used again.
    pub fn retire_settled(&mut self, receiver: &mut IndependentReceiver) {
        let (receipts, permits) = (self.receipts.as_slice(), self.permits.as_slice());
        self.intents.retain(|intent| {
            let id = intent.intent_id;
            let mut ends = receipts.iter();
            let mut given_up = permits.iter();
            !ends.any(|r| r.intent_id == id && r.outcome.is_final())
                && !given_up.any(|p| p.intent_id == id && p.state == PermitState::Aborted)
        });
        let open = self.intents.as_slice();
        let is_open = |id: u64| open.iter().any(|intent| intent.intent_id == id);
        self.permits.retain(|p| is_open(p.intent_id));
        self.receipts.retain(|r| is_open(r.intent_id));
        self.decisions.retain(|d| {
            open.iter()
                .any(|intent| intent.decision_id == d.decision_id)
        });
        let seen = receiver.dispatches.len();
        receiver.dispatches.retain(|d| is_open(d.intent_id));
        receiver.retired += (seen - receiver.dispatches.len()) as u64;
    }

    /// Make room for the records of `effects` more: the decision, permit, intent and receipt of
    /// each, and what `receiver` sees of it. As many can then be let go without any memory.
    /// [`Self::retire_settled`] keeps the room. Whoever must not be refused an effect for want of
    /// memory asks for it while there is some (`fos-hs0yo.2`).
    pub fn try_reserve_effects(
        &mut self,
        receiver: &mut IndependentReceiver,
        effects: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), WardenError> {
        self.decisions
            .try_reserve_exact(effects, budget)
            .and_then(|()| self.permits.try_reserve_exact(effects, budget))
            .and_then(|()| self.intents.try_reserve_exact(effects, budget))
            .and_then(|()| self.receipts.try_reserve_exact(effects, budget))
            .and_then(|()| receiver.dispatches.try_reserve_exact(effects, budget))
            .map_err(|_| WardenError::OutOfMemory)
    }

    /// Capture an immutable snapshot of current policy inputs for pure decision replay (`fos-vtzj`).
    pub fn capture_snapshot(
        &self,
        budget: &mut AllocBudget,
    ) -> Result<PolicySnapshot, WardenError> {
        self.snapshot.try_clone(budget)
    }

    /// Register a standing grant — UNCONDITIONALLY REFUSES `EffectFamily::ControlAdmin` (`FOS-INV-39`)!
    pub fn register_standing_grant(
        &mut self,
        grant: StandingGrant,
        budget: &mut AllocBudget,
    ) -> Result<(), WardenError> {
        if grant.family == EffectFamily::ControlAdmin {
            return Err(WardenError::ControlAdminStandingForbidden);
        }
        if grant.uses_remaining > grant.max_uses
            || grant.bytes_remaining > grant.max_bytes
            || grant.cost_remaining > grant.max_cost
            || self
                .snapshot
                .standing_grants
                .as_slice()
                .iter()
                .any(|g| g.grant_id == grant.grant_id)
            || self
                .snapshot
                .approval_grants
                .as_slice()
                .iter()
                .any(|g| g.grant_id == grant.grant_id)
        {
            return Err(WardenError::InvalidGrant);
        }
        self.snapshot
            .standing_grants
            .try_push(grant, budget)
            .map_err(|_| WardenError::OutOfMemory)?;
        self.snapshot.snapshot_seq += 1;
        Ok(())
    }

    /// Register a signed approval grant bound to an exact `identity_hash` & session (`DEC-63`, `fos-1jj0`).
    pub fn register_approval_grant(
        &mut self,
        grant: ApprovalGrant,
        budget: &mut AllocBudget,
    ) -> Result<(), WardenError> {
        if grant.uses_remaining > grant.max_uses
            || grant.bytes_remaining > grant.max_bytes
            || grant.cost_remaining > grant.max_cost
            || self
                .snapshot
                .approval_grants
                .as_slice()
                .iter()
                .any(|g| g.grant_id == grant.grant_id)
            || self
                .snapshot
                .standing_grants
                .as_slice()
                .iter()
                .any(|g| g.grant_id == grant.grant_id)
        {
            return Err(WardenError::InvalidGrant);
        }
        self.snapshot
            .approval_grants
            .try_push(grant, budget)
            .map_err(|_| WardenError::OutOfMemory)?;
        self.snapshot.snapshot_seq += 1;
        Ok(())
    }

    /// `fos-vtzj`: Non-mutating `simulate` — reveals NO sampling outcome and mutates ZERO state!
    pub fn simulate(&self, proposal: &EffectProposal, now_ns: u64) -> PureDecision {
        pure_decide(&self.snapshot, proposal, now_ns)
    }

    /// Evaluate a live proposal, persisting a `DecisionRecord` (for allowed AND denied proposals!).
    pub fn evaluate(
        &mut self,
        proposal: &EffectProposal,
        now_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<DecisionRecord, WardenError> {
        let pure = pure_decide(&self.snapshot, proposal, now_ns);
        let did = self.next_decision_id;
        let rec = DecisionRecord {
            decision_id: did,
            pure,
        };
        self.decisions
            .try_push(rec, budget)
            .map_err(|_| WardenError::OutOfMemory)?;
        self.next_decision_id += 1;
        self.sampling_counter += 1;
        Ok(rec)
    }

    fn latest_receipt_for_intent(&self, intent_id: u64) -> Option<ReceiptOutcome> {
        self.receipts
            .as_slice()
            .iter()
            .rev()
            .find(|r| r.intent_id == intent_id)
            .map(|r| r.outcome)
    }

    /// `fos-1jj0` + `fos-bzti` (`FOS-INV-29`): Reserve at most ONE concrete permit & intent for
    /// `(session_principal, session_id, operation_key)`:
    /// - If an intent already exists for that `operation_key`:
    ///   - If `identity_hash` differs (conflicting retry!) -> `Err(WardenError::ConflictingRetry)`!
    ///   - If identical -> returns `ExistingIntent` WITHOUT debiting or minting a second permit!
    /// - Otherwise evaluates `pure_decide`, checks allowance, atomically debits grant limits, and
    ///   creates ONE `Live` permit + ONE `IntentRecord`. That of an R2 or R3 effect takes one
    ///   place in the witness service's reserve and still awaits its acknowledgement.
    pub fn reserve_permit_and_intent(
        &mut self,
        proposal: &EffectProposal,
        now_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<RetryResolution, WardenError> {
        let id_hash = compute_identity_hash(&proposal.identity);
        // 1. Check idempotency key FIRST (`§D.2`, `fos-bzti`, `FOS-INV-29`)!
        if let Some(existing) = self.intents.as_slice().iter().find(|it| {
            it.session_principal == proposal.identity.session_principal
                && it.session_id == proposal.identity.session_id
                && it.operation_key == proposal.context.operation_key
        }) {
            if existing.identity_hash != id_hash {
                return Err(WardenError::ConflictingRetry);
            }
            let receipt = self.latest_receipt_for_intent(existing.intent_id);
            return Ok(RetryResolution::ExistingIntent {
                intent_id: existing.intent_id,
                receipt,
            });
        }

        // `FOS-INV-33` (`§7.10` rule 3) and `FOS-INV-13` (§20.9): while audit is degraded, or
        // no durable intent can be had, refuse a new R2, R3, or ControlAdmin permit before any
        // decision, permit or intent exists. Bounded R0/R1 proceed, and the retry above still
        // returns what an existing intent holds.
        let needs_durable = needs_durable_intent(proposal.identity.class, proposal.identity.family);
        if needs_durable {
            if self.audit_degraded {
                return Err(WardenError::AuditDegraded);
            }
            self.intent_log.admits()?;
        }

        // 2. Evaluate policy and refuse BEFORE creating any permit or intent on non-Allow!
        let rec = self.evaluate(proposal, now_ns, budget)?;
        if rec.pure.outcome != DecisionOutcome::Allow {
            return Err(match rec.pure.reason {
                DecisionReason::DeniedSessionMismatch => WardenError::SessionMismatch,
                DecisionReason::DeniedIdentityHashMismatch => WardenError::IdentityHashMismatch,
                DecisionReason::DeniedScopeSubstitution => WardenError::ScopeSubstitutionDenied,
                DecisionReason::DeniedIncompleteCoverage => {
                    WardenError::IncompleteExecutionCoverage
                }
                DecisionReason::DeniedStaleAuthority => WardenError::StaleAuthorityGeneration,
                DecisionReason::DeniedAllowanceExhausted => WardenError::GrantAllowanceExhausted,
                DecisionReason::DeniedMissingCompensation => WardenError::MissingCompensationForR2,
                DecisionReason::DeniedControlAdminRequiresHumanApproval => {
                    WardenError::ControlAdminStandingForbidden
                }
                _ => WardenError::UnmatchedEffectDenied,
            });
        }

        // 3. Validate grant allowance BEFORE pushing permit/intent, and debit ONLY after both
        //    pushes succeed so OOM never leaks grant allowance!
        let mut permit_expires = match proposal.identity.commitment {
            EffectCommitment::StreamAdmission { expiry_ns, .. } => {
                proposal.context.deadline_ns.min(expiry_ns)
            }
            EffectCommitment::FrozenEffect { .. } => proposal.context.deadline_ns,
        };
        let (req_bytes, req_cost) =
            required_commitment_allowance(proposal.identity.commitment, &proposal.context);
        let debit_target: Option<(bool, usize)> = if let Some(gid) = rec.pure.matched_grant_id {
            if let Some(apos) = self
                .snapshot
                .approval_grants
                .as_slice()
                .iter()
                .position(|g| g.grant_id == gid)
            {
                let g = self.snapshot.approval_grants.as_slice()[apos];
                if g.uses_remaining == 0
                    || req_bytes > g.bytes_remaining
                    || req_cost > g.cost_remaining
                {
                    return Err(WardenError::GrantAllowanceExhausted);
                }
                permit_expires = permit_expires.min(g.expires_ns);
                Some((true, apos))
            } else if let Some(spos) = self
                .snapshot
                .standing_grants
                .as_slice()
                .iter()
                .position(|g| g.grant_id == gid)
            {
                let g = self.snapshot.standing_grants.as_slice()[spos];
                if g.uses_remaining == 0
                    || req_bytes > g.bytes_remaining
                    || req_cost > g.cost_remaining
                {
                    return Err(WardenError::GrantAllowanceExhausted);
                }
                permit_expires = permit_expires.min(g.expires_ns);
                Some((false, spos))
            } else {
                return Err(WardenError::InvalidGrant);
            }
        } else {
            None
        };

        let permit_id = self.next_permit_id;
        let intent_id = self.next_intent_id;
        let broker_seq = self.next_broker_seq;
        let dispatch_hash = compute_dispatch_hash(
            &rec.pure.proposal_hash,
            rec.pure.matched_grant_id,
            rec.decision_id,
            proposal.identity.broker_id,
            permit_id,
            intent_id,
        );
        self.permits
            .try_push(
                ConcretePermit {
                    permit_id,
                    intent_id,
                    decision_id: rec.decision_id,
                    grant_id: rec.pure.matched_grant_id,
                    identity_hash: rec.pure.identity_hash,
                    proposal_hash: rec.pure.proposal_hash,
                    dispatch_hash,
                    broker_id: proposal.identity.broker_id,
                    owner_region: proposal.context.region_id,
                    policy_epoch: rec.pure.policy_epoch,
                    principal_generation: proposal.identity.execution.principal_generation,
                    expires_ns: permit_expires,
                    state: PermitState::Live,
                },
                budget,
            )
            .map_err(|_| WardenError::OutOfMemory)?;
        if self
            .intents
            .try_push(
                IntentRecord {
                    intent_id,
                    permit_id,
                    decision_id: rec.decision_id,
                    grant_id: rec.pure.matched_grant_id,
                    identity_hash: rec.pure.identity_hash,
                    proposal_hash: rec.pure.proposal_hash,
                    dispatch_hash,
                    broker_id: proposal.identity.broker_id,
                    broker_sequence: broker_seq,
                    session_principal: proposal.identity.session_principal,
                    session_id: proposal.identity.session_id,
                    operation_key: proposal.context.operation_key,
                    class: proposal.identity.class,
                    family: proposal.identity.family,
                    commitment: proposal.identity.commitment,
                    durability: if needs_durable {
                        IntentDurability::Awaited {
                            epoch: self.intent_log.epoch(),
                        }
                    } else {
                        IntentDurability::NotRequired
                    },
                    dispatched_externally: false,
                    mediation: self.mediation,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.permits.pop();
            return Err(WardenError::OutOfMemory);
        }
        if let Some((is_approval, idx)) = debit_target {
            if is_approval {
                if let Some(gm) = self.snapshot.approval_grants.get_mut(idx) {
                    gm.uses_remaining -= 1;
                    gm.bytes_remaining -= req_bytes;
                    gm.cost_remaining -= req_cost;
                }
            } else if let Some(gm) = self.snapshot.standing_grants.get_mut(idx) {
                gm.uses_remaining -= 1;
                gm.bytes_remaining -= req_bytes;
                gm.cost_remaining -= req_cost;
            }
            self.snapshot.snapshot_seq += 1;
        }
        if needs_durable && let IntentLog::Durable { room, .. } = &mut self.intent_log {
            *room -= 1;
        }
        self.next_permit_id += 1;
        self.next_intent_id += 1;
        self.next_broker_seq += 1;
        Ok(RetryResolution::FreshReservation {
            permit_id,
            intent_id,
        })
    }

    /// `fos-vnws` (`FOS-INV-13`): the witness service has the intent on stable storage. Only
    /// the service that took it can say so, and only for this dispatch. A second time is no
    /// error, because an answer can be sent again.
    pub fn acknowledge_intent(&mut self, ack: IntentAck) -> Result<(), WardenError> {
        let pos = self
            .intents
            .as_slice()
            .iter()
            .position(|it| it.intent_id == ack.intent_id)
            .ok_or(WardenError::InvalidIntent)?;
        let intent = self.intents.as_slice()[pos];
        if intent.dispatch_hash != ack.dispatch_hash {
            return Err(WardenError::AckMismatch);
        }
        match intent.durability {
            IntentDurability::NotRequired => return Err(WardenError::InvalidIntent),
            IntentDurability::Awaited { epoch } | IntentDurability::Acknowledged { epoch }
                if epoch != ack.epoch || epoch != self.intent_log.epoch() =>
            {
                return Err(WardenError::StaleWitnessEpoch);
            }
            _ => {}
        }
        if let Some(im) = self.intents.get_mut(pos) {
            im.durability = IntentDurability::Acknowledged { epoch: ack.epoch };
        }
        Ok(())
    }

    /// Whether what has to be known of `intent` is known, and still holds.
    fn may_leave(&self, intent: &IntentRecord) -> Result<(), WardenError> {
        if !needs_durable_intent(intent.class, intent.family) {
            return Ok(());
        }
        if self.audit_degraded {
            return Err(WardenError::AuditDegraded);
        }
        match (intent.durability, self.intent_log) {
            (IntentDurability::Acknowledged { epoch }, IntentLog::Durable { epoch: now, .. }) => {
                if epoch == now {
                    Ok(())
                } else {
                    Err(WardenError::StaleWitnessEpoch)
                }
            }
            (IntentDurability::Acknowledged { .. }, IntentLog::Unavailable { .. }) => {
                Err(WardenError::WitnessUnavailable)
            }
            (IntentDurability::Acknowledged { .. }, IntentLog::Recovering { .. }) => {
                Err(WardenError::WitnessRecovering)
            }
            _ => Err(WardenError::IntentNotDurable),
        }
    }

    /// `fos-vnws` + `fos-bzti` (`FOS-INV-13`, `FOS-INV-29`, §22.5 step 5): spend `permit_id`, the
    /// last thing before the effect.
    /// - REFUSES if the intent has to be durable and is not (`may_leave`).
    /// - REFUSES if `now_ns > permit.expires_ns` (marks permit `Expired`!).
    /// - REFUSES if permit already spent, revoked, or broker mismatches (`FOS-INV-29`).
    ///
    /// The receipt is written here and says `Unknown`: once the permit is spent, whoever asks
    /// before `finish_dispatch`, or after a restart instead of it, cannot know more.
    pub fn begin_dispatch(
        &mut self,
        permit_id: u64,
        broker_id: u64,
        now_ns: u64,
        probe_deadline_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<DispatchTicket, WardenError> {
        let ppos = self
            .permits
            .as_slice()
            .iter()
            .position(|p| p.permit_id == permit_id)
            .ok_or(WardenError::InvalidPermit)?;
        let permit = self.permits.as_slice()[ppos];
        if permit.broker_id != broker_id {
            return Err(WardenError::BrokerMismatch);
        }
        match permit.state {
            PermitState::Spent => return Err(WardenError::PermitAlreadySpent),
            PermitState::Expired | PermitState::Revoked | PermitState::Aborted => {
                return Err(WardenError::PermitExpiredOrRevoked);
            }
            PermitState::Live => {}
        }
        if now_ns > permit.expires_ns {
            if let Some(pm) = self.permits.get_mut(ppos) {
                pm.state = PermitState::Expired;
            }
            return Err(WardenError::PermitExpiredOrRevoked);
        }
        if permit.policy_epoch != self.snapshot.policy_epoch
            || permit.principal_generation != self.snapshot.current_principal_gen
        {
            if let Some(pm) = self.permits.get_mut(ppos) {
                pm.state = PermitState::Revoked;
            }
            return Err(WardenError::StaleAuthorityGeneration);
        }

        let ipos = self
            .intents
            .as_slice()
            .iter()
            .position(|it| it.intent_id == permit.intent_id)
            .ok_or(WardenError::InvalidIntent)?;
        let intent = self.intents.as_slice()[ipos];
        // HARD FOS-INV-13 GATE: nothing leaves before its intent would survive a restart.
        self.may_leave(&intent)?;

        let receipt_id = self.next_receipt_id;
        // Without a place for the receipt nothing leaves, so no effect can lack one.
        self.receipts
            .try_push(
                EffectReceipt {
                    receipt_id,
                    intent_id: intent.intent_id,
                    outcome: ReceiptOutcome::Unknown,
                    result_digest: permit.dispatch_hash,
                    probe_deadline_ns,
                    resolves_receipt_id: None,
                },
                budget,
            )
            .map_err(|_| WardenError::OutOfMemory)?;
        self.next_receipt_id += 1;
        if let Some(pm) = self.permits.get_mut(ppos) {
            pm.state = PermitState::Spent;
        }
        if let Some(im) = self.intents.get_mut(ipos) {
            im.dispatched_externally = true;
        }
        Ok(DispatchTicket {
            seen: ObservedDispatch {
                intent_id: intent.intent_id,
                permit_id: permit.permit_id,
                broker_id,
                identity_hash: permit.identity_hash,
                dispatch_hash: permit.dispatch_hash,
                commitment: intent.commitment,
                mediation: self.mediation,
            },
            receipt_id,
        })
    }

    /// Give up a permit that has not been spent, so that it never can be. What it took from a
    /// grant stays taken.
    pub fn abort_permit(&mut self, permit_id: u64) -> Result<(), WardenError> {
        let mut permits = self.permits.as_slice().iter();
        let at = permits
            .position(|p| p.permit_id == permit_id)
            .ok_or(WardenError::InvalidPermit)?;
        let permit = self.permits.get_mut(at).ok_or(WardenError::InvalidPermit)?;
        match permit.state {
            PermitState::Live => {
                permit.state = PermitState::Aborted;
                Ok(())
            }
            PermitState::Spent => Err(WardenError::PermitAlreadySpent),
            _ => Err(WardenError::PermitExpiredOrRevoked),
        }
    }

    /// Say in the receipt how the effect came out. `Unknown` leaves it as it is, for
    /// `resolve_unknown_receipt`. If that has given the intent its final receipt already, this
    /// is no second one. It takes no memory, so it cannot fail for want of it.
    pub fn finish_dispatch(
        &mut self,
        ticket: DispatchTicket,
        outcome: ReceiptOutcome,
    ) -> Result<EffectReceipt, WardenError> {
        let pos = self
            .receipts
            .as_slice()
            .iter()
            .position(|r| {
                r.receipt_id == ticket.receipt_id
                    && r.intent_id == ticket.seen.intent_id
                    && r.result_digest == ticket.seen.dispatch_hash
            })
            .ok_or(WardenError::InvalidIntent)?;
        let intent_id = ticket.seen.intent_id;
        let ended = |r: &EffectReceipt| r.intent_id == intent_id && r.outcome.is_final();
        if self.receipts.as_slice().iter().any(ended) {
            return Err(WardenError::AtMostOneFinalReceipt);
        }
        let receipt = self
            .receipts
            .get_mut(pos)
            .ok_or(WardenError::InvalidIntent)?;
        receipt.outcome = outcome;
        Ok(*receipt)
    }

    /// `begin_dispatch`, the effect at `receiver`, `finish_dispatch`: for a sink that takes the
    /// effect in one step. With `simulate_lost_reply` nobody hears how it came out, the receipt
    /// stays `Unknown`, and the debited allowance stays spent.
    #[allow(clippy::too_many_arguments)]
    pub fn broker_dispatch(
        &mut self,
        permit_id: u64,
        broker_id: u64,
        now_ns: u64,
        simulate_lost_reply: bool,
        probe_deadline_ns: u64,
        receiver: &mut IndependentReceiver,
        budget: &mut AllocBudget,
    ) -> Result<EffectReceipt, WardenError> {
        let ticket =
            self.begin_dispatch(permit_id, broker_id, now_ns, probe_deadline_ns, budget)?;
        let seen = receiver.observe(ticket.observed(), budget);
        let outcome = match (&seen, simulate_lost_reply) {
            // The sink had no memory for it and says so: it did not happen.
            (Err(_), _) => ReceiptOutcome::ConfirmedNotExecuted,
            (Ok(()), true) => ReceiptOutcome::Unknown,
            (Ok(()), false) => ReceiptOutcome::Confirmed,
        };
        let receipt = self.finish_dispatch(ticket, outcome)?;
        seen.map(|()| receipt)
    }

    /// `fos-bzti` (`§D.8`): Resolve a prior `Unknown` receipt into a final outcome (or escalate to
    /// `IrrecoverablyUnknown` past `probe_deadline_ns`). Refuses a second final receipt!
    pub fn resolve_unknown_receipt(
        &mut self,
        intent_id: u64,
        resolved_outcome: ReceiptOutcome,
        now_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<EffectReceipt, WardenError> {
        if !resolved_outcome.is_final() {
            return Err(WardenError::InvalidConfig);
        }
        let mut unknown_rec: Option<EffectReceipt> = None;
        for r in self.receipts.as_slice() {
            if r.intent_id == intent_id {
                if r.outcome.is_final() {
                    return Err(WardenError::AtMostOneFinalReceipt);
                }
                unknown_rec = Some(*r);
            }
        }
        let prev = unknown_rec.ok_or(WardenError::InvalidIntent)?;
        let final_outcome = if now_ns > prev.probe_deadline_ns {
            ReceiptOutcome::IrrecoverablyUnknown
        } else {
            resolved_outcome
        };
        let rid = self.next_receipt_id;
        let receipt = EffectReceipt {
            receipt_id: rid,
            intent_id,
            outcome: final_outcome,
            result_digest: prev.result_digest,
            probe_deadline_ns: prev.probe_deadline_ns,
            resolves_receipt_id: Some(prev.receipt_id),
        };
        self.receipts
            .try_push(receipt, budget)
            .map_err(|_| WardenError::OutOfMemory)?;
        self.next_receipt_id += 1;
        Ok(receipt)
    }

    /// Independent `FOS-INV-13`, `FOS-INV-29` & `FOS-INV-39` oracle:
    /// - ZERO standing grants covering `ControlAdmin` (`FOS-INV-39`).
    /// - Every observed external dispatch on `receiver` has an intent, acknowledged as durable if
    ///   its class needs that, AND a `Spent` permit with matching `dispatch_hash` (`FOS-INV-13`,
    ///   `FOS-INV-29`).
    /// - Every intent has AT MOST ONE final receipt (`§D.8`).
    /// - Every permit is spent at most once (unique `permit_id` across observed dispatches!).
    pub fn verify_invariants(&self, receiver: &IndependentReceiver) -> Result<(), WardenError> {
        for sg in self.snapshot.standing_grants.as_slice() {
            if sg.family == EffectFamily::ControlAdmin {
                return Err(WardenError::InvariantViolation(
                    "standing grant covers control.admin (FOS-INV-39)",
                ));
            }
            if sg.uses_remaining > sg.max_uses
                || sg.bytes_remaining > sg.max_bytes
                || sg.cost_remaining > sg.max_cost
            {
                return Err(WardenError::InvariantViolation(
                    "standing grant remaining exceeds max (FOS-INV-29)",
                ));
            }
        }
        for obs in receiver.dispatches() {
            let Some(intent) = self
                .intents
                .as_slice()
                .iter()
                .find(|it| it.intent_id == obs.intent_id)
            else {
                return Err(WardenError::InvariantViolation(
                    "external dispatch occurred without intent record (FOS-INV-13)",
                ));
            };
            if needs_durable_intent(intent.class, intent.family)
                && !matches!(intent.durability, IntentDurability::Acknowledged { .. })
            {
                return Err(WardenError::InvariantViolation(
                    "external dispatch occurred before durable Witness Sync (FOS-INV-13)",
                ));
            }
            let Some(permit) = self
                .permits
                .as_slice()
                .iter()
                .find(|p| p.permit_id == obs.permit_id)
            else {
                return Err(WardenError::InvariantViolation(
                    "external dispatch lacked concrete permit (FOS-INV-29)",
                ));
            };
            if permit.state != PermitState::Spent || permit.dispatch_hash != obs.dispatch_hash {
                return Err(WardenError::InvariantViolation(
                    "external dispatch permit state or dispatch_hash invalid (FOS-INV-29)",
                ));
            }
        }
        // Unique permit_id across all observed dispatches (at-most-once spend!).
        let ds = receiver.dispatches();
        for (i, a) in ds.iter().enumerate() {
            for b in &ds[(i + 1)..] {
                if a.permit_id == b.permit_id {
                    return Err(WardenError::InvariantViolation(
                        "concrete permit spent more than once (FOS-INV-29)",
                    ));
                }
            }
        }
        // At most one final receipt per intent (`§D.8`).
        for it in self.intents.as_slice() {
            let finals = self
                .receipts
                .as_slice()
                .iter()
                .filter(|r| r.intent_id == it.intent_id && r.outcome.is_final())
                .count();
            if finals > 1 {
                return Err(WardenError::InvariantViolation(
                    "intent recorded more than one final receipt (§D.8)",
                ));
            }
        }
        Ok(())
    }
}

/// `fos-pcbw`: Hosted policy adapter wrapping `WardenEngine` — ALWAYS reports strictly `Hosted`
/// mediation posture and fails closed (`PolicyAdapterUnavailable`) with ZERO receiver dispatches
/// when stopped before authorization!
pub struct HostedPolicyAdapter {
    running: bool,
    pub engine: WardenEngine,
}

impl HostedPolicyAdapter {
    pub fn new(
        policy_epoch: u64,
        current_principal_gen: u64,
        posture: MediationPosture,
    ) -> Result<Self, WardenError> {
        if !posture.is_hosted() {
            return Err(WardenError::InvalidConfig);
        }
        Ok(Self {
            running: true,
            engine: WardenEngine::new(policy_epoch, current_principal_gen, posture),
        })
    }

    pub const fn is_running(&self) -> bool {
        self.running
    }

    pub const fn posture(&self) -> MediationPosture {
        self.engine.mediation()
    }

    pub fn stop(&mut self) {
        self.running = false;
    }

    /// Hosted broker path: checks adapter liveness BEFORE authorization; if stopped, fails closed
    /// with `PolicyAdapterUnavailable` and NEVER touches `receiver`! `witness` gets an intent that
    /// has to survive a restart and returns the service's answer. Without one nothing leaves, and
    /// the same proposal can come again: it keeps its permit and takes nothing more of a grant.
    pub fn authorize_and_dispatch(
        &mut self,
        proposal: &EffectProposal,
        now_ns: u64,
        witness: impl FnOnce(&IntentRecord) -> Option<IntentAck>,
        receiver: &mut IndependentReceiver,
        budget: &mut AllocBudget,
    ) -> Result<EffectReceipt, WardenError> {
        if !self.running {
            return Err(WardenError::PolicyAdapterUnavailable);
        }
        let (permit_id, intent_id) = match self
            .engine
            .reserve_permit_and_intent(proposal, now_ns, budget)?
        {
            RetryResolution::FreshReservation {
                permit_id,
                intent_id,
            } => (permit_id, intent_id),
            // Each dispatch writes its receipt first, so nothing has left for this one.
            RetryResolution::ExistingIntent {
                intent_id,
                receipt: None,
            } => {
                let mut permits = self.engine.permits().iter();
                let permit = permits
                    .find(|p| p.intent_id == intent_id)
                    .ok_or(WardenError::InvalidPermit)?;
                (permit.permit_id, intent_id)
            }
            RetryResolution::ExistingIntent { .. } => return Err(WardenError::PermitAlreadySpent),
        };
        let mut intents = self.engine.intents().iter();
        let answer = intents
            .find(|it| it.intent_id == intent_id)
            .filter(|it| needs_durable_intent(it.class, it.family))
            .and_then(witness);
        if let Some(answer) = answer {
            self.engine.acknowledge_intent(answer)?;
        }
        self.engine.broker_dispatch(
            permit_id,
            proposal.identity.broker_id,
            now_ns,
            false,
            now_ns.saturating_add(10_000),
            receiver,
            budget,
        )
    }
}
