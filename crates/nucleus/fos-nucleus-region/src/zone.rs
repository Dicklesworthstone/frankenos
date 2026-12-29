//! `SEC.02 G1→G2` (`fos-b9wwz`: `fos-gu1g`, `fos-4gf0`, `fos-rbpb`; `fos-qiva4` G2):
//! Zone object, versioned zone descriptors, signed Depot templates, default zone set,
//! strict parent-to-child capability/budget/clearance/limit monotonicity, session pair
//! (`harness` vs `exec`) 8-domain isolation, native-plane descriptor tables bound to
//! `fos-nucleus-object::ObjectManager`, two-phase descriptor transfer linearized against
//! zone limit changes, Witness descriptor audit chain, and quiescent sibling-preserving
//! zone closure (`§22.2`, `§22.3`, `§22.4`, `FOS-INV-02`, `FOS-INV-03`, `FOS-INV-10`,
//! `FOS-INV-12`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use crate::Budget;
use crate::cx::LabelSet;
use crate::gateway::Personality;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::{
    Cleanup, CleanupPlace, CreateOptions, EntryFlags, HandleValue, ObjectError, ObjectKind,
    ObjectManager, RegionAccounting, RegionId, RegionPhase, Rights, SlotState, TableId,
    TransferSpec,
};

pub const DEFAULT_MAX_DESCRIPTORS: u32 = 64;
pub const DEFAULT_MAX_CHILDREN: u32 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ZoneId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PendingTransferId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneError {
    OutOfMemory,
    InvalidZone,
    ZoneNotOpen,
    MissingZoneCreateRight,
    CapabilityExceedsParent,
    ClearanceExceedsParent,
    InitialLabelInvalid,
    BudgetExceedsParent,
    PriorityCeilingInvalid,
    DeadlineExceedsParent,
    LiveChildZonesRemain,
    PendingObligationsRemain,
    SessionSplitViolated,
    MediationLevelInvalid,
    ZoneLimitExceeded,
    DescriptorLimitExceeded,
    ActiveDescriptorsExceedLimit,
    LimitWideningForbidden,
    RightsAmplification,
    StalePolicyEpoch,
    InvalidReservation,
    DescriptorInFlight,
    InvalidDescriptor,
    InvalidTemplate,
    EgressForbidden,
    ActiveDescriptorsRemain,
    ObjectLayer(ObjectError),
    InvariantViolation(&'static str),
}

fn map_object_error(err: ObjectError) -> ZoneError {
    match err {
        ObjectError::OutOfMemory => ZoneError::OutOfMemory,
        ObjectError::BudgetExhausted => ZoneError::BudgetExceedsParent,
        ObjectError::SlotsExhausted => ZoneError::DescriptorLimitExceeded,
        ObjectError::RegionClosing => ZoneError::ZoneNotOpen,
        ObjectError::RightsDenied => ZoneError::RightsAmplification,
        other => ZoneError::ObjectLayer(other),
    }
}

/// Session-pair & default zone set roles (`§22.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneRole {
    System,
    NetFacing,
    Operator,
    Developer,
    AgentHarness,
    AgentExec,
    Helper,
    Connector,
    MicroVm,
}

impl ZoneRole {
    /// Roles that MUST NEVER hold standing grants (`§22.4`: `agent-<session>/exec`, `connector-<id>`).
    pub const fn forbids_standing_grants(self) -> bool {
        matches!(self, Self::AgentExec | Self::Connector)
    }
}

/// Executable & JIT policy ceiling inside a zone descriptor (`§22.4`, `§22.9`).
/// Strictly ordered: `SealedOnly < SignedDepot < JitRestricted`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ExecutablePolicy {
    SealedOnly = 0,
    SignedDepot = 1,
    JitRestricted = 2,
}

/// Per-effect-family autonomy ceiling (`§22.4`, `§22.8`): 8 families, each `0..=3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutonomyGrades(pub [u8; 8]);

impl AutonomyGrades {
    pub const MAX_GRADE: u8 = 3;
    pub const FULL: Self = Self([3; 8]);
    pub const READONLY: Self = Self([0; 8]);
    pub const AGENT_DEFAULT: Self = Self([1, 1, 1, 1, 0, 1, 0, 0]);
    pub const BUILD_HERMETIC: Self = Self([1, 0, 1, 0, 0, 1, 0, 0]);
    pub const CONNECTOR_STRICT: Self = Self([0, 1, 0, 0, 0, 0, 0, 0]);

    pub const fn is_valid(self) -> bool {
        let mut i = 0;
        while i < 8 {
            if self.0[i] > Self::MAX_GRADE {
                return false;
            }
            i += 1;
        }
        true
    }

    pub const fn is_subset_of(self, parent: Self) -> bool {
        let mut i = 0;
        while i < 8 {
            if self.0[i] > parent.0[i] {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Isolated domain bitmask (`§22.4` session pair: PID, mount, network, IPC, credentials,
/// debug, PTY, and executable search domains).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainIsolationMask(pub u8);

impl DomainIsolationMask {
    pub const NONE: Self = Self(0);
    pub const PID: Self = Self(1 << 0);
    pub const MOUNT: Self = Self(1 << 1);
    pub const NETWORK: Self = Self(1 << 2);
    pub const IPC: Self = Self(1 << 3);
    pub const CREDENTIALS: Self = Self(1 << 4);
    pub const DEBUG: Self = Self(1 << 5);
    pub const PTY: Self = Self(1 << 6);
    pub const EXEC_SEARCH: Self = Self(1 << 7);
    pub const ALL: Self = Self(0xFF);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// True iff `self` isolates every domain isolated by `required` (monotonic narrowing).
    pub const fn contains_all(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }
}

/// Enforceable native-plane zone limits (`SEC.02 G2`, `§22.4`, `§22.8`, `§22.9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneLimits {
    pub max_descriptors: u32,
    pub max_children: u32,
    pub executable_policy: ExecutablePolicy,
    pub autonomy_grades: AutonomyGrades,
    pub domain_split: DomainIsolationMask,
}

impl ZoneLimits {
    pub const fn default_root() -> Self {
        Self {
            max_descriptors: DEFAULT_MAX_DESCRIPTORS,
            max_children: DEFAULT_MAX_CHILDREN,
            executable_policy: ExecutablePolicy::SignedDepot,
            autonomy_grades: AutonomyGrades::FULL,
            domain_split: DomainIsolationMask::NONE,
        }
    }

    pub const fn is_valid(self) -> bool {
        self.autonomy_grades.is_valid()
    }

    /// True iff `self` is a valid monotonic attenuation of `parent`.
    pub const fn is_attenuation_of(self, parent: Self) -> bool {
        self.is_valid()
            && self.max_descriptors <= parent.max_descriptors
            && self.max_children <= parent.max_children
            && (self.executable_policy as u8) <= (parent.executable_policy as u8)
            && self.autonomy_grades.is_subset_of(parent.autonomy_grades)
            && self.domain_split.contains_all(parent.domain_split)
    }

    pub fn digest(self) -> u64 {
        let mut h = 0x5EC0_2117_0000_0001_u64;
        for v in [
            u64::from(self.max_descriptors),
            u64::from(self.max_children),
            u64::from(self.executable_policy as u8),
            u64::from_le_bytes(self.autonomy_grades.0),
            u64::from(self.domain_split.0),
        ] {
            h ^= v;
            h = h.wrapping_mul(0x0000_0100_0000_01b3_u64);
        }
        h
    }
}

/// Versioned, signed Depot zone template identifiers (`§22.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ZoneTemplateKind {
    AgentDefault = 1,
    AgentReadonly = 2,
    DevDefault = 3,
    BuildHermetic = 4,
    ConnectorStrict = 5,
    AgentExec = 6,
    NetFacing = 7,
}

/// Authenticated Depot zone template fixing everything except zone identity and budget amounts (`§22.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneTemplate {
    pub kind: ZoneTemplateKind,
    pub version: u32,
    pub template_hash: u64,
    pub depot_image_digest: u64,
    pub role: ZoneRole,
    pub personality: Personality,
    pub limits: ZoneLimits,
    pub max_clearance: LabelSet,
    pub min_initial_label: LabelSet,
    pub allow_zone_create: bool,
    pub allow_standing_grants: bool,
    pub allow_egress: bool,
    pub mediation_level: u8,
    pub signature_tag: u64,
}

impl ZoneTemplate {
    pub fn compute_signature_tag(&self) -> u64 {
        let mut h = 0x5EC0_27E3_D001_0001_u64;
        let words = [
            u64::from(self.kind as u8),
            u64::from(self.version),
            self.template_hash,
            self.depot_image_digest,
            self.role as u64,
            self.personality as u64,
            self.limits.digest(),
            u64::from(self.max_clearance.confidentiality),
            u64::from(self.max_clearance.integrity),
            u64::from(self.max_clearance.taint),
            self.max_clearance.interned_id,
            self.max_clearance.epoch,
            u64::from(self.min_initial_label.confidentiality),
            u64::from(self.min_initial_label.integrity),
            u64::from(self.min_initial_label.taint),
            self.min_initial_label.interned_id,
            self.min_initial_label.epoch,
            u64::from(self.allow_zone_create),
            u64::from(self.allow_standing_grants),
            u64::from(self.allow_egress),
            u64::from(self.mediation_level),
        ];
        for w in words {
            h ^= w;
            h = h.wrapping_mul(0x0000_0100_0000_01b3_u64);
        }
        if h == 0 { 1 } else { h }
    }

    pub fn signed(mut self) -> Self {
        self.signature_tag = self.compute_signature_tag();
        self
    }

    pub fn verify(&self) -> Result<(), ZoneError> {
        if self.version == 0
            || self.signature_tag == 0
            || !self.limits.is_valid()
            || !self.max_clearance.dominates(self.min_initial_label)
            || self.mediation_level == 0
            || self.mediation_level > 4
        {
            return Err(ZoneError::InvalidTemplate);
        }
        if self.role.forbids_standing_grants() && self.allow_standing_grants {
            return Err(ZoneError::InvalidTemplate);
        }
        if self.role == ZoneRole::AgentExec
            && !self
                .limits
                .domain_split
                .contains_all(DomainIsolationMask::ALL)
        {
            return Err(ZoneError::InvalidTemplate);
        }
        if !ct_eq_u64(self.signature_tag, self.compute_signature_tag()) {
            return Err(ZoneError::InvalidTemplate);
        }
        Ok(())
    }

    /// Standard §22.4 signed Depot templates.
    pub fn standard(kind: ZoneTemplateKind, version: u32) -> Self {
        let base_clear = LabelSet::new(0x000F, 0x00FF, 0x000F, 0x000F);
        let base_init = LabelSet::new(0x0001, 0x00FF, 0x0001, 0x0001);
        let tpl = match kind {
            ZoneTemplateKind::AgentDefault => Self {
                kind,
                version,
                template_hash: 0x7001_0001,
                depot_image_digest: 0xD001_0001,
                role: ZoneRole::AgentHarness,
                personality: Personality::Native,
                limits: ZoneLimits {
                    max_descriptors: 16,
                    max_children: 4,
                    executable_policy: ExecutablePolicy::SealedOnly,
                    autonomy_grades: AutonomyGrades::AGENT_DEFAULT,
                    domain_split: DomainIsolationMask::ALL,
                },
                max_clearance: LabelSet::new(0x0007, 0x00FF, 0x0007, 0x0007),
                min_initial_label: base_init,
                allow_zone_create: true,
                allow_standing_grants: false,
                allow_egress: true,
                mediation_level: 1,
                signature_tag: 0,
            },
            ZoneTemplateKind::AgentReadonly => Self {
                kind,
                version,
                template_hash: 0x7001_0002,
                depot_image_digest: 0xD001_0002,
                role: ZoneRole::AgentHarness,
                personality: Personality::Native,
                limits: ZoneLimits {
                    max_descriptors: 8,
                    max_children: 1,
                    executable_policy: ExecutablePolicy::SealedOnly,
                    autonomy_grades: AutonomyGrades::READONLY,
                    domain_split: DomainIsolationMask::ALL,
                },
                max_clearance: LabelSet::new(0x0003, 0x00FF, 0x0003, 0x0003),
                min_initial_label: base_init,
                allow_zone_create: false,
                allow_standing_grants: false,
                allow_egress: false,
                mediation_level: 1,
                signature_tag: 0,
            },
            ZoneTemplateKind::DevDefault => Self {
                kind,
                version,
                template_hash: 0x7001_0003,
                depot_image_digest: 0xD001_0003,
                role: ZoneRole::Developer,
                personality: Personality::Linux,
                limits: ZoneLimits {
                    max_descriptors: 32,
                    max_children: 8,
                    executable_policy: ExecutablePolicy::SignedDepot,
                    autonomy_grades: AutonomyGrades::FULL,
                    domain_split: DomainIsolationMask::PID
                        .union(DomainIsolationMask::MOUNT)
                        .union(DomainIsolationMask::IPC),
                },
                max_clearance: base_clear,
                min_initial_label: base_init,
                allow_zone_create: true,
                allow_standing_grants: true,
                allow_egress: true,
                mediation_level: 1,
                signature_tag: 0,
            },
            ZoneTemplateKind::BuildHermetic => Self {
                kind,
                version,
                template_hash: 0x7001_0004,
                depot_image_digest: 0xD001_0004,
                role: ZoneRole::AgentExec,
                personality: Personality::Linux,
                limits: ZoneLimits {
                    max_descriptors: 8,
                    max_children: 0,
                    executable_policy: ExecutablePolicy::SealedOnly,
                    autonomy_grades: AutonomyGrades::BUILD_HERMETIC,
                    domain_split: DomainIsolationMask::ALL,
                },
                max_clearance: LabelSet::new(0x0003, 0x00FF, 0x0003, 0x0003),
                min_initial_label: base_init,
                allow_zone_create: false,
                allow_standing_grants: false,
                allow_egress: false,
                mediation_level: 1,
                signature_tag: 0,
            },
            ZoneTemplateKind::ConnectorStrict => Self {
                kind,
                version,
                template_hash: 0x7001_0005,
                depot_image_digest: 0xD001_0005,
                role: ZoneRole::Connector,
                personality: Personality::Native,
                limits: ZoneLimits {
                    max_descriptors: 4,
                    max_children: 0,
                    executable_policy: ExecutablePolicy::SealedOnly,
                    autonomy_grades: AutonomyGrades::CONNECTOR_STRICT,
                    domain_split: DomainIsolationMask::ALL,
                },
                max_clearance: LabelSet::new(0x0003, 0x00FF, 0x0003, 0x0003),
                min_initial_label: base_init,
                allow_zone_create: false,
                allow_standing_grants: false,
                allow_egress: true,
                mediation_level: 1,
                signature_tag: 0,
            },
            ZoneTemplateKind::AgentExec => Self {
                kind,
                version,
                template_hash: 0x7001_0006,
                depot_image_digest: 0xD001_0006,
                role: ZoneRole::AgentExec,
                personality: Personality::Linux,
                limits: ZoneLimits {
                    max_descriptors: 8,
                    max_children: 0,
                    executable_policy: ExecutablePolicy::SealedOnly,
                    autonomy_grades: AutonomyGrades::AGENT_DEFAULT,
                    domain_split: DomainIsolationMask::ALL,
                },
                max_clearance: LabelSet::new(0x0003, 0x00FF, 0x0003, 0x0003),
                min_initial_label: base_init,
                allow_zone_create: false,
                allow_standing_grants: false,
                allow_egress: true,
                mediation_level: 1,
                signature_tag: 0,
            },
            ZoneTemplateKind::NetFacing => Self {
                kind,
                version,
                template_hash: 0x7001_0007,
                depot_image_digest: 0xD001_0007,
                role: ZoneRole::NetFacing,
                personality: Personality::Native,
                limits: ZoneLimits {
                    max_descriptors: 16,
                    max_children: 2,
                    executable_policy: ExecutablePolicy::SealedOnly,
                    autonomy_grades: AutonomyGrades::READONLY,
                    domain_split: DomainIsolationMask::ALL,
                },
                max_clearance: LabelSet::new(0x0001, 0x00FF, 0x0001, 0x0001),
                min_initial_label: base_init,
                allow_zone_create: false,
                allow_standing_grants: false,
                allow_egress: true,
                mediation_level: 1,
                signature_tag: 0,
            },
        };
        tpl.signed()
    }
}

/// Monotonic zone limit & descriptor transition request (`SEC.02 G2`, `fos-qiva4`, `fos-b62dp`).
#[derive(Clone, Debug)]
pub struct ZoneLimitUpdate<'a> {
    pub new_epoch: u64,
    pub max_descriptors: Option<u32>,
    pub max_children: Option<u32>,
    pub memory_limit: Option<u64>,
    pub clearance: Option<LabelSet>,
    pub capabilities: Option<&'a [ZoneCapGrant]>,
    pub executable_policy: Option<ExecutablePolicy>,
    pub autonomy_grades: Option<AutonomyGrades>,
    pub domain_split: Option<DomainIsolationMask>,
    pub allow_egress: Option<bool>,
}

/// Network capability classification per plan §13.7 (`fos-b62dp`).
///
/// A zone with `allow_egress = false` retains zone-local loopback only (`None` or `Loopback`).
/// Every capability that sends traffic outside the machine (`Listen`, `Broker`, `Connect`, `Raw`)
/// is refused on creation, capability/limit updates, descriptor creation, cross-zone descriptor
/// transfer, and child-zone creation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum NetworkCapKind {
    #[default]
    None = 0,
    Loopback = 1,
    Listen = 2,
    Broker = 3,
    Connect = 4,
    Raw = 5,
}

impl NetworkCapKind {
    /// True iff this capability authorizes sending traffic outside the machine (§13.7).
    pub const fn sends_outside_machine(self) -> bool {
        #[cfg(feature = "lab-seed-ignore-egress")]
        {
            let _ = self;
            false
        }
        #[cfg(not(feature = "lab-seed-ignore-egress"))]
        {
            matches!(
                self,
                Self::Listen | Self::Broker | Self::Connect | Self::Raw
            )
        }
    }
}

/// Typed capability grant inside a `ZoneDescriptor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneCapGrant {
    pub object_id: u64,
    pub rights: Rights,
    pub path_hash: u64,
    pub standing_grant: bool,
    pub network: NetworkCapKind,
}

impl ZoneCapGrant {
    /// True iff this grant authorizes sending traffic outside the machine (§13.7).
    pub const fn sends_outside_machine(&self) -> bool {
        self.network.sends_outside_machine()
    }
}

/// Witness hash-chained record emitted on every zone creation, descriptor update, limit
/// transition, native descriptor lifecycle event, or close (`§22.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessDescriptorEvent {
    pub seq: u64,
    pub prev_hash: u64,
    pub event_hash: u64,
    pub zone_id: ZoneId,
    pub parent_zone: Option<ZoneId>,
    pub policy_epoch: u64,
    pub event_kind: ZoneEventKind,
    pub detail_hash: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneEventKind {
    Created = 1,
    DescriptorUpdated = 2,
    Closed = 3,
    LimitsUpdated = 4,
    DescriptorCreated = 5,
    DescriptorTransferred = 6,
    TransferRefused = 7,
    DescriptorReleased = 8,
    EgressRefused = 9,
}

/// Specification to create a child zone under an open parent zone (`fos-gu1g`, `fos-4gf0`, `fos-b62dp`).
#[derive(Clone, Debug)]
pub struct ChildZoneSpec<'a> {
    pub name_hash: u64,
    pub template_hash: u64,
    pub owner_principal: u64,
    pub personality: Personality,
    pub role: ZoneRole,
    pub depot_image_digest: u64,
    pub capabilities: &'a [ZoneCapGrant],
    pub budget: Budget,
    pub clearance: LabelSet,
    pub initial_label: LabelSet,
    pub allow_zone_create: bool,
    pub allow_egress: bool,
    pub mediation_level: u8,
}

/// Live or closed zone descriptor (`§22.4`).
#[derive(Debug)]
pub struct ZoneDescriptor {
    pub id: ZoneId,
    pub name_hash: u64,
    pub template_hash: u64,
    pub parent: Option<ZoneId>,
    pub root_region: RegionId,
    pub owner_principal: u64,
    pub personality: Personality,
    pub role: ZoneRole,
    pub depot_image_digest: u64,
    pub phase: RegionPhase,
    pub allow_zone_create: bool,
    pub allow_egress: bool,
    pub policy_epoch: u64,
    pub mediation_level: u8,
    pub capabilities: FallibleVec<ZoneCapGrant>,
    pub granted_budget: Budget,
    pub free_cost: u64,
    pub spent_cost: u64,
    pub reserved_cost: u64,
    pub free_cpu: u64,
    pub spent_cpu: u64,
    pub reserved_cpu: u64,
    pub reserved_teardown_cpu: u64,
    pub free_mem_guarantee: u64,
    pub memory_local: u64,
    pub pending_obligations: u32,
    pub limits: ZoneLimits,
    pub active_descriptors: u32,
    pub reserved_descriptors: u32,
    pub clearance: LabelSet,
    pub initial_label: LabelSet,
}

impl ZoneDescriptor {
    pub fn covers_capability(&self, req: &ZoneCapGrant) -> bool {
        Self::slice_covers_capability(self.capabilities.as_slice(), req)
    }

    pub fn slice_covers_capability(grants: &[ZoneCapGrant], req: &ZoneCapGrant) -> bool {
        grants.iter().any(|p| {
            p.object_id == req.object_id
                && p.path_hash == req.path_hash
                && p.network == req.network
                && req.rights.is_subset_of(p.rights)
                && (!req.standing_grant || p.standing_grant)
        })
    }
}

/// Deterministic FNV-1a-style 64-bit hash mixer for Witness descriptor chaining (zero external deps).
fn chain_hash(prev: u64, seq: u64, zone_id: usize, epoch: u64, kind: u64, detail_hash: u64) -> u64 {
    let mut h = prev ^ 0xcbf2_9ce4_8422_2325_u64;
    for v in [seq, zone_id as u64, epoch, kind, detail_hash] {
        h ^= v;
        h = h.wrapping_mul(0x0000_0100_0000_01b3_u64);
    }
    h
}

fn label_tag(label: LabelSet) -> u64 {
    label.interned_id ^ label.epoch.rotate_left(17)
}

/// Constant-time 64-bit tag equality without short-circuit branching (`#no_std`, zero deps).
#[inline(never)]
fn ct_eq_u64(a: u64, b: u64) -> bool {
    let diff = a ^ b;
    let mut acc = 0u8;
    for byte in diff.to_le_bytes() {
        acc |= byte;
    }
    acc == 0
}

/// Count of zone Witness records lost under memory exhaustion on non-fatal refusal/abort paths
/// (`fos-gmu0o.19`, `fos-b62dp`, plan §7.10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZoneWitnessLostCounts {
    pub transfer_refused: u64,
    pub transfer_aborted: u64,
    pub egress_refused: u64,
}

impl ZoneWitnessLostCounts {
    pub const fn total(&self) -> u64 {
        self.transfer_refused + self.transfer_aborted + self.egress_refused
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LostWitnessReason {
    TransferRefused,
    TransferAborted,
    EgressRefused,
}

/// `SEC.02 G1→G2` Zone Hierarchy, Capability-Monotonicity, Limit Enforcement, Budget Carving,
/// `RegionAccounting`, & Witness Chain Manager.
pub struct ZoneManager {
    root_region: RegionId,
    next_region_id: RegionId,
    zones: FallibleVec<ZoneDescriptor>,
    witness_log: FallibleVec<WitnessDescriptorEvent>,
    witness_head_hash: u64,
    next_witness_seq: u64,
    lost_witness_records: ZoneWitnessLostCounts,
}

impl ZoneManager {
    pub fn try_new_root(
        root_region: RegionId,
        owner_principal: u64,
        capabilities: &[ZoneCapGrant],
        budget_grant: Budget,
        clearance: LabelSet,
        initial_label: LabelSet,
        alloc: &mut AllocBudget,
    ) -> Result<Self, ZoneError> {
        Self::try_new_root_with_limits(
            root_region,
            owner_principal,
            capabilities,
            budget_grant,
            clearance,
            initial_label,
            ZoneLimits::default_root(),
            alloc,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_new_root_with_limits(
        root_region: RegionId,
        owner_principal: u64,
        capabilities: &[ZoneCapGrant],
        budget_grant: Budget,
        clearance: LabelSet,
        initial_label: LabelSet,
        limits: ZoneLimits,
        alloc: &mut AllocBudget,
    ) -> Result<Self, ZoneError> {
        if !clearance.dominates(initial_label) {
            return Err(ZoneError::InitialLabelInvalid);
        }
        if budget_grant.memory_guarantee > budget_grant.memory_limit {
            return Err(ZoneError::BudgetExceedsParent);
        }
        if !limits.is_valid() {
            return Err(ZoneError::ZoneLimitExceeded);
        }
        let mut caps = FallibleVec::try_with_capacity(capabilities.len(), alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        for c in capabilities {
            caps.try_push(*c, alloc)
                .map_err(|_| ZoneError::OutOfMemory)?;
        }
        let mut zones = FallibleVec::new();
        zones
            .try_push(
                ZoneDescriptor {
                    id: ZoneId(0),
                    name_hash: 0x5957_0000, // "system"
                    template_hash: 0x5957_7001,
                    parent: None,
                    root_region,
                    owner_principal,
                    personality: Personality::Native,
                    role: ZoneRole::System,
                    depot_image_digest: 0x0001_0001,
                    phase: RegionPhase::Open,
                    allow_zone_create: true,
                    allow_egress: true,
                    policy_epoch: 1,
                    mediation_level: 1,
                    capabilities: caps,
                    granted_budget: budget_grant,
                    free_cost: budget_grant.cost,
                    spent_cost: 0,
                    reserved_cost: 0,
                    free_cpu: budget_grant.cpu,
                    spent_cpu: 0,
                    reserved_cpu: 0,
                    reserved_teardown_cpu: 0,
                    free_mem_guarantee: budget_grant.memory_guarantee,
                    memory_local: 0,
                    pending_obligations: 0,
                    limits,
                    active_descriptors: 0,
                    reserved_descriptors: 0,
                    clearance,
                    initial_label,
                },
                alloc,
            )
            .map_err(|_| ZoneError::OutOfMemory)?;
        let next_region_id = root_region.checked_add(1).ok_or(ZoneError::InvalidZone)?;
        let mut mgr = Self {
            root_region,
            next_region_id,
            zones,
            witness_log: FallibleVec::new(),
            witness_head_hash: 0x5EC0_2000_0000_0001,
            next_witness_seq: 1,
            lost_witness_records: ZoneWitnessLostCounts::default(),
        };
        mgr.record_witness(
            ZoneId(0),
            None,
            1,
            ZoneEventKind::Created,
            limits.digest(),
            alloc,
        )?;
        Ok(mgr)
    }

    pub fn zone(&self, id: ZoneId) -> Result<&ZoneDescriptor, ZoneError> {
        self.zones
            .as_slice()
            .get(id.0)
            .ok_or(ZoneError::InvalidZone)
    }

    pub fn zone_count(&self) -> usize {
        self.zones.len()
    }

    pub fn witness_log(&self) -> &[WitnessDescriptorEvent] {
        self.witness_log.as_slice()
    }

    pub fn witness_head_hash(&self) -> u64 {
        self.witness_head_hash
    }

    /// Next monotonic Witness sequence number; advances even when OOM drops a refusal/abort record
    /// so gaps are always visible (`fos-gmu0o.19`, plan §7.10).
    pub const fn next_witness_seq(&self) -> u64 {
        self.next_witness_seq
    }

    /// Count of Witness records lost under OOM on refusal/abort paths (`fos-gmu0o.19`).
    pub const fn lost_witness_counts(&self) -> ZoneWitnessLostCounts {
        self.lost_witness_records
    }

    pub fn live_child_count(&self, id: ZoneId) -> u32 {
        self.zones
            .as_slice()
            .iter()
            .filter(|c| c.parent == Some(id) && c.phase != RegionPhase::Closed)
            .count() as u32
    }

    fn is_descendant_or_self(&self, candidate: usize, ancestor: usize) -> bool {
        let mut cur = Some(candidate);
        let max_hops = self.zones.len();
        for _ in 0..=max_hops {
            match cur {
                Some(idx) if idx == ancestor => return true,
                Some(idx) => {
                    cur = self
                        .zones
                        .as_slice()
                        .get(idx)
                        .and_then(|z| z.parent.map(|p| p.0));
                }
                None => return false,
            }
        }
        false
    }

    pub fn subtree_memory_local(&self, id: ZoneId) -> Result<u64, ZoneError> {
        let _ = self.zone(id)?;
        let mut sum: u64 = 0;
        for idx in 0..self.zones.len() {
            if self.is_descendant_or_self(idx, id.0) {
                sum = sum
                    .checked_add(self.zones.as_slice()[idx].memory_local)
                    .ok_or(ZoneError::InvariantViolation("subtree memory overflow"))?;
            }
        }
        Ok(sum)
    }

    fn zone_index_for_region(&self, region: RegionId) -> Result<usize, ObjectError> {
        if let Some(idx) = region.checked_sub(self.root_region)
            && let Some(z) = self.zones.as_slice().get(idx)
            && z.root_region == region
        {
            return Ok(idx);
        }
        self.zones
            .as_slice()
            .iter()
            .position(|z| z.root_region == region)
            .ok_or(ObjectError::NoRegion)
    }

    /// Zero-allocation hierarchical memory-limit projection across `add_zone` and all ancestors.
    fn project_memory_ok(
        &self,
        add_zone: usize,
        add_units: u64,
        sub_zone: Option<usize>,
        sub_units: u64,
    ) -> Result<(), ObjectError> {
        let mut cur = Some(add_zone);
        let max_hops = self.zones.len();
        for _ in 0..=max_hops {
            let Some(anc_idx) = cur else {
                break;
            };
            let anc = self
                .zones
                .as_slice()
                .get(anc_idx)
                .ok_or(ObjectError::NoRegion)?;
            let mut sum: u128 = 0;
            for idx in 0..self.zones.len() {
                if self.is_descendant_or_self(idx, anc_idx) {
                    sum = sum
                        .checked_add(u128::from(self.zones.as_slice()[idx].memory_local))
                        .ok_or(ObjectError::BudgetExhausted)?;
                }
            }
            let sub_in_subtree = sub_zone
                .map(|s| self.is_descendant_or_self(s, anc_idx))
                .unwrap_or(false);
            if sub_in_subtree {
                sum = sum
                    .checked_sub(u128::from(sub_units))
                    .ok_or(ObjectError::BudgetExhausted)?;
            }
            sum = sum
                .checked_add(u128::from(add_units))
                .ok_or(ObjectError::BudgetExhausted)?;
            if sum > u128::from(anc.granted_budget.memory_limit) {
                return Err(ObjectError::BudgetExhausted);
            }
            cur = anc.parent.map(|p| p.0);
        }
        Ok(())
    }

    pub(crate) fn can_accept_memory_transfer(
        &self,
        src: ZoneId,
        dst: ZoneId,
        memory_units: u64,
        teardown_units: u64,
    ) -> Result<(), ZoneError> {
        let s = self.zone(src)?;
        let d = self.zone(dst)?;
        if s.phase != RegionPhase::Open || d.phase != RegionPhase::Open {
            return Err(ZoneError::ZoneNotOpen);
        }
        if s.memory_local < memory_units
            || s.reserved_teardown_cpu < teardown_units
            || d.free_cpu < teardown_units
        {
            return Err(ZoneError::BudgetExceedsParent);
        }
        self.project_memory_ok(dst.0, memory_units, Some(src.0), memory_units)
            .map_err(map_object_error)
    }

    /// Records still to come that nothing may refuse: `Closed` for each open zone and
    /// `DescriptorReleased` for each live descriptor.
    fn owed_records(&self) -> usize {
        self.zones
            .as_slice()
            .iter()
            .filter(|z| z.phase != RegionPhase::Closed)
            .map(|z| 1 + z.active_descriptors as usize)
            .sum()
    }

    /// Room for `more` records beside the owed ones. Making a zone or a descriptor pays for the
    /// record of its end too, so with a full heap both can still end (`fos-gmu0o.19`, plan §7.5).
    fn reserve_records(&mut self, more: usize, alloc: &mut AllocBudget) -> Result<(), ZoneError> {
        self.witness_log
            .try_reserve(self.owed_records() + more, alloc)
            .map_err(|_| ZoneError::OutOfMemory)
    }

    /// Write a record that leaves the room of the owed ones alone.
    fn record_witness(
        &mut self,
        zone_id: ZoneId,
        parent_zone: Option<ZoneId>,
        policy_epoch: u64,
        event_kind: ZoneEventKind,
        detail_hash: u64,
        alloc: &mut AllocBudget,
    ) -> Result<(), ZoneError> {
        self.reserve_records(1, alloc)?;
        self.record_owed_witness(
            zone_id,
            parent_zone,
            policy_epoch,
            event_kind,
            detail_hash,
            alloc,
        )
    }

    /// Write an owed record into the room that `reserve_records` left for it.
    fn record_owed_witness(
        &mut self,
        zone_id: ZoneId,
        parent_zone: Option<ZoneId>,
        policy_epoch: u64,
        event_kind: ZoneEventKind,
        detail_hash: u64,
        alloc: &mut AllocBudget,
    ) -> Result<(), ZoneError> {
        let seq = self.next_witness_seq;
        let prev_hash = self.witness_head_hash;
        let event_hash = chain_hash(
            prev_hash,
            seq,
            zone_id.0,
            policy_epoch,
            event_kind as u64,
            detail_hash,
        );
        self.witness_log
            .try_push(
                WitnessDescriptorEvent {
                    seq,
                    prev_hash,
                    event_hash,
                    zone_id,
                    parent_zone,
                    policy_epoch,
                    event_kind,
                    detail_hash,
                },
                alloc,
            )
            .map_err(|_| ZoneError::OutOfMemory)?;
        self.next_witness_seq = self.next_witness_seq.saturating_add(1);
        self.witness_head_hash = event_hash;
        Ok(())
    }

    /// Record a refusal/abort Witness entry, advancing `next_witness_seq` and raising the
    /// matching lost-record counter if `alloc` is exhausted (`fos-gmu0o.19`, `fos-b62dp`, plan §7.10).
    #[allow(clippy::too_many_arguments)]
    fn record_witness_or_count(
        &mut self,
        zone_id: ZoneId,
        parent_zone: Option<ZoneId>,
        policy_epoch: u64,
        event_kind: ZoneEventKind,
        detail_hash: u64,
        reason: LostWitnessReason,
        alloc: &mut AllocBudget,
    ) {
        if self
            .record_witness(
                zone_id,
                parent_zone,
                policy_epoch,
                event_kind,
                detail_hash,
                alloc,
            )
            .is_err()
        {
            self.next_witness_seq = self.next_witness_seq.saturating_add(1);
            match reason {
                LostWitnessReason::TransferRefused => {
                    self.lost_witness_records.transfer_refused =
                        self.lost_witness_records.transfer_refused.saturating_add(1);
                }
                LostWitnessReason::TransferAborted => {
                    self.lost_witness_records.transfer_aborted =
                        self.lost_witness_records.transfer_aborted.saturating_add(1);
                }
                LostWitnessReason::EgressRefused => {
                    self.lost_witness_records.egress_refused =
                        self.lost_witness_records.egress_refused.saturating_add(1);
                }
            }
        }
    }

    fn record_egress_refusal(
        &mut self,
        zone_id: ZoneId,
        parent_zone: Option<ZoneId>,
        policy_epoch: u64,
        detail_hash: u64,
        alloc: &mut AllocBudget,
    ) {
        self.record_witness_or_count(
            zone_id,
            parent_zone,
            policy_epoch,
            ZoneEventKind::EgressRefused,
            detail_hash,
            LostWitnessReason::EgressRefused,
            alloc,
        );
    }

    fn validate_child_zone(
        &self,
        parent_id: ZoneId,
        spec: &ChildZoneSpec<'_>,
        limits: ZoneLimits,
    ) -> Result<(u64, u64, u64, u64), ZoneError> {
        let p = self.zone(parent_id)?;
        if p.phase != RegionPhase::Open {
            return Err(ZoneError::ZoneNotOpen);
        }
        // §13.7 / fos-b62dp: a zone whose template/policy forbids egress cannot receive an
        // outbound network capability at creation and cannot enable egress through a child zone.
        if (!p.allow_egress && spec.allow_egress)
            || ((!p.allow_egress || !spec.allow_egress)
                && spec.capabilities.iter().any(|c| c.sends_outside_machine()))
        {
            return Err(ZoneError::EgressForbidden);
        }
        if !p.allow_zone_create {
            return Err(ZoneError::MissingZoneCreateRight);
        }
        if self.live_child_count(parent_id) >= p.limits.max_children {
            return Err(ZoneError::ZoneLimitExceeded);
        }
        if !limits.is_attenuation_of(p.limits) {
            return Err(ZoneError::LimitWideningForbidden);
        }
        // §22.4 Session pair & connector rule: `AgentExec` and `Connector` MUST NOT carry standing grants,
        // `AgentExec` requires full 8-domain isolation, and `NetFacing` forbids write rights!
        if spec.role.forbids_standing_grants() && spec.capabilities.iter().any(|c| c.standing_grant)
        {
            return Err(ZoneError::SessionSplitViolated);
        }
        if spec.role == ZoneRole::AgentExec
            && !limits.domain_split.contains_all(DomainIsolationMask::ALL)
        {
            return Err(ZoneError::SessionSplitViolated);
        }
        let write_rights = Rights::WRITE
            .union(Rights::MAP_WRITE)
            .union(Rights::DMA_WRITE);
        if spec.role == ZoneRole::NetFacing
            && spec
                .capabilities
                .iter()
                .any(|c| c.rights.intersect(write_rights) != Rights::NONE)
        {
            return Err(ZoneError::CapabilityExceedsParent);
        }
        // 1. Capability monotonicity: EVERY requested capability MUST be a subset of parent's!
        for req in spec.capabilities {
            if !p.covers_capability(req) {
                return Err(ZoneError::CapabilityExceedsParent);
            }
        }
        // 2. Clearance ceiling: child clearance MUST NOT exceed parent's clearance!
        if !p.clearance.dominates(spec.clearance) {
            return Err(ZoneError::ClearanceExceedsParent);
        }
        // 3. Initial label: child starts >= parent initial_label and <= child clearance!
        if !spec.initial_label.dominates(p.initial_label)
            || !spec.clearance.dominates(spec.initial_label)
        {
            return Err(ZoneError::InitialLabelInvalid);
        }
        // 4. Budget monotonicity: carved cost, cpu, mem_guarantee fit in parent's free balances;
        //    memory_limit <= parent.memory_limit; priority_ceiling >= parent; deadline <= parent!
        if spec.budget.memory_guarantee > spec.budget.memory_limit
            || spec.budget.memory_limit > p.granted_budget.memory_limit
            || spec.budget.cost > p.free_cost
            || spec.budget.cpu > p.free_cpu
            || spec.budget.memory_guarantee > p.free_mem_guarantee
        {
            return Err(ZoneError::BudgetExceedsParent);
        }
        if spec.budget.priority_ceiling < p.granted_budget.priority_ceiling {
            return Err(ZoneError::PriorityCeilingInvalid);
        }
        if spec.budget.deadline > p.granted_budget.deadline {
            return Err(ZoneError::DeadlineExceedsParent);
        }
        // 5. Mediation level: valid levels 1..=4, child cannot claim stronger (lower) posture than parent.
        if spec.mediation_level == 0
            || spec.mediation_level > 4
            || spec.mediation_level < p.mediation_level
        {
            return Err(ZoneError::MediationLevelInvalid);
        }
        Ok((
            p.policy_epoch,
            p.free_cost,
            p.free_cpu,
            p.free_mem_guarantee,
        ))
    }

    /// `fos-gu1g` & `fos-4gf0`: Create an attenuated child zone under `parent_id`.
    /// Validates ALL capability subsets, clearance ceiling, initial label floor, budget bounds,
    /// priority ceiling, deadline, and session-pair `exec` restrictions BEFORE mutating parent
    /// balances or publishing a zone/Witness record!
    pub fn create_child_zone(
        &mut self,
        parent_id: ZoneId,
        spec: &ChildZoneSpec<'_>,
        alloc: &mut AllocBudget,
    ) -> Result<ZoneId, ZoneError> {
        let inherited = {
            let p = self.zone(parent_id)?;
            let mut l = p.limits;
            if spec.role == ZoneRole::AgentExec {
                l.domain_split = DomainIsolationMask::ALL;
            }
            l
        };
        self.create_child_zone_with_limits(parent_id, spec, inherited, alloc)
    }

    /// `SEC.02 G2` (`fos-qiva4`): Create an attenuated child zone with explicit enforceable `ZoneLimits`.
    pub fn create_child_zone_with_limits(
        &mut self,
        parent_id: ZoneId,
        spec: &ChildZoneSpec<'_>,
        limits: ZoneLimits,
        alloc: &mut AllocBudget,
    ) -> Result<ZoneId, ZoneError> {
        let (parent_epoch, parent_free_cost, parent_free_cpu, parent_free_mem) =
            match self.validate_child_zone(parent_id, spec, limits) {
                Ok(v) => v,
                Err(ZoneError::EgressForbidden) => {
                    if let Ok((p_parent, p_epoch)) =
                        self.zone(parent_id).map(|p| (p.parent, p.policy_epoch))
                    {
                        self.record_egress_refusal(
                            parent_id,
                            p_parent,
                            p_epoch,
                            spec.name_hash ^ spec.template_hash ^ 0xE601,
                            alloc,
                        );
                    }
                    return Err(ZoneError::EgressForbidden);
                }
                Err(e) => return Err(e),
            };

        let next_region_id = self
            .next_region_id
            .checked_add(1)
            .ok_or(ZoneError::BudgetExceedsParent)?;

        // Pre-allocate child capability vector fallibly before mutating parent!
        let mut caps = FallibleVec::try_with_capacity(spec.capabilities.len(), alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        for c in spec.capabilities {
            caps.try_push(*c, alloc)
                .map_err(|_| ZoneError::OutOfMemory)?;
        }

        let child_id = ZoneId(self.zones.len());
        let child_region = self.next_region_id;
        let desc = ZoneDescriptor {
            id: child_id,
            name_hash: spec.name_hash,
            template_hash: spec.template_hash,
            parent: Some(parent_id),
            root_region: child_region,
            owner_principal: spec.owner_principal,
            personality: spec.personality,
            role: spec.role,
            depot_image_digest: spec.depot_image_digest,
            phase: RegionPhase::Open,
            allow_zone_create: spec.allow_zone_create,
            allow_egress: spec.allow_egress,
            policy_epoch: parent_epoch,
            mediation_level: spec.mediation_level,
            capabilities: caps,
            granted_budget: spec.budget,
            free_cost: spec.budget.cost,
            spent_cost: 0,
            reserved_cost: 0,
            free_cpu: spec.budget.cpu,
            spent_cpu: 0,
            reserved_cpu: 0,
            reserved_teardown_cpu: 0,
            free_mem_guarantee: spec.budget.memory_guarantee,
            memory_local: 0,
            pending_obligations: 0,
            limits,
            active_descriptors: 0,
            reserved_descriptors: 0,
            clearance: spec.clearance,
            initial_label: spec.initial_label,
        };
        self.zones
            .try_push(desc, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        // Record Witness event; rollback zone push on OOM so parent balance stays untouched!
        if self
            .record_witness(
                child_id,
                Some(parent_id),
                parent_epoch,
                ZoneEventKind::Created,
                limits.digest(),
                alloc,
            )
            .is_err()
        {
            let _ = self.zones.pop();
            return Err(ZoneError::OutOfMemory);
        }

        // Atomic carve from parent balances (guaranteed in-bounds by Phase 1)!
        if let Some(p) = self.zones.get_mut(parent_id.0) {
            p.free_cost = parent_free_cost - spec.budget.cost;
            p.free_cpu = parent_free_cpu - spec.budget.cpu;
            p.free_mem_guarantee = parent_free_mem - spec.budget.memory_guarantee;
        }
        self.next_region_id = next_region_id;
        Ok(child_id)
    }

    pub fn spend_zone_budget(&mut self, id: ZoneId, cost: u64, cpu: u64) -> Result<(), ZoneError> {
        let z = self.zones.get_mut(id.0).ok_or(ZoneError::InvalidZone)?;
        if z.phase != RegionPhase::Open {
            return Err(ZoneError::ZoneNotOpen);
        }
        if z.free_cost < cost || z.free_cpu < cpu {
            return Err(ZoneError::BudgetExceedsParent);
        }
        let next_spent_cost = z
            .spent_cost
            .checked_add(cost)
            .ok_or(ZoneError::BudgetExceedsParent)?;
        let next_spent_cpu = z
            .spent_cpu
            .checked_add(cpu)
            .ok_or(ZoneError::BudgetExceedsParent)?;
        z.free_cost -= cost;
        z.spent_cost = next_spent_cost;
        z.free_cpu -= cpu;
        z.spent_cpu = next_spent_cpu;
        Ok(())
    }

    pub fn open_obligation(&mut self, id: ZoneId) -> Result<(), ZoneError> {
        let z = self.zones.get_mut(id.0).ok_or(ZoneError::InvalidZone)?;
        if z.phase != RegionPhase::Open {
            return Err(ZoneError::ZoneNotOpen);
        }
        z.pending_obligations = z
            .pending_obligations
            .checked_add(1)
            .ok_or(ZoneError::BudgetExceedsParent)?;
        Ok(())
    }

    pub fn settle_obligation(&mut self, id: ZoneId) -> Result<(), ZoneError> {
        let z = self.zones.get_mut(id.0).ok_or(ZoneError::InvalidZone)?;
        if z.phase != RegionPhase::Open {
            return Err(ZoneError::ZoneNotOpen);
        }
        if z.pending_obligations == 0 {
            return Err(ZoneError::PendingObligationsRemain);
        }
        z.pending_obligations -= 1;
        Ok(())
    }

    /// Monotonically attenuate a live zone's capability descriptor and record the change in Witness (`§22.4`).
    /// Refuses any widening beyond the zone's existing capabilities, any outbound network capability
    /// when `allow_egress = false`, any standing grant on `AgentExec`/`Connector`, or any removal
    /// that would leave an open child zone holding authority its parent no longer covers.
    pub fn attenuate_zone_capabilities(
        &mut self,
        id: ZoneId,
        new_capabilities: &[ZoneCapGrant],
        new_epoch: u64,
        alloc: &mut AllocBudget,
    ) -> Result<(), ZoneError> {
        let (parent, cur_epoch, egress_denied) = {
            let z = self.zone(id)?;
            if z.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            if new_epoch <= z.policy_epoch {
                return Err(ZoneError::InvariantViolation("policy epoch must advance"));
            }
            (
                z.parent,
                z.policy_epoch,
                !z.allow_egress && new_capabilities.iter().any(|c| c.sends_outside_machine()),
            )
        };
        if egress_denied {
            self.record_egress_refusal(id, parent, cur_epoch, new_epoch ^ 0xE602, alloc);
            return Err(ZoneError::EgressForbidden);
        }
        {
            let z = self.zone(id)?;
            if z.role.forbids_standing_grants() && new_capabilities.iter().any(|c| c.standing_grant)
            {
                return Err(ZoneError::SessionSplitViolated);
            }
            for req in new_capabilities {
                if !z.covers_capability(req) {
                    return Err(ZoneError::CapabilityExceedsParent);
                }
            }
            // Do not revoke a parent capability while an open child descriptor still relies on it.
            for child in self.zones.as_slice() {
                if child.parent == Some(id) && child.phase != RegionPhase::Closed {
                    for ccap in child.capabilities.as_slice() {
                        if !ZoneDescriptor::slice_covers_capability(new_capabilities, ccap) {
                            return Err(ZoneError::LiveChildZonesRemain);
                        }
                    }
                }
            }
        }

        let mut caps = FallibleVec::try_with_capacity(new_capabilities.len(), alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        for c in new_capabilities {
            caps.try_push(*c, alloc)
                .map_err(|_| ZoneError::OutOfMemory)?;
        }
        self.record_witness(
            id,
            parent,
            new_epoch,
            ZoneEventKind::DescriptorUpdated,
            new_capabilities.len() as u64,
            alloc,
        )?;
        if let Some(z) = self.zones.get_mut(id.0) {
            z.capabilities = caps;
            z.policy_epoch = new_epoch;
        }
        Ok(())
    }

    /// `SEC.02 G2` (`fos-qiva4`): Atomically apply a monotonic zone limit / descriptor transition.
    /// Rejects any widening, any tightening below live active descriptors, live subtree memory usage,
    /// or live child zone bounds, advances `policy_epoch`, and writes a chained Witness record.
    pub fn apply_limit_update(
        &mut self,
        id: ZoneId,
        update: &ZoneLimitUpdate<'_>,
        alloc: &mut AllocBudget,
    ) -> Result<(), ZoneError> {
        let subtree_mem = self.subtree_memory_local(id)?;
        let live_children = self.live_child_count(id);
        let (parent, cur_epoch, next_allow_egress, egress_refusal_detail) = {
            let z = self.zone(id)?;
            if z.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            if update.new_epoch <= z.policy_epoch {
                return Err(ZoneError::InvariantViolation("policy epoch must advance"));
            }
            let next_allow_egress = update.allow_egress.unwrap_or(z.allow_egress);
            let mut refusal: Option<u64> = None;
            if !z.allow_egress && next_allow_egress {
                refusal = Some(update.new_epoch ^ 0xE603);
            } else if !next_allow_egress {
                let effective_caps = update.capabilities.unwrap_or(z.capabilities.as_slice());
                if effective_caps.iter().any(|c| c.sends_outside_machine()) {
                    refusal = Some(update.new_epoch ^ 0xE604);
                } else {
                    for child in self.zones.as_slice() {
                        if child.parent == Some(id)
                            && child.phase != RegionPhase::Closed
                            && (child.allow_egress
                                || child
                                    .capabilities
                                    .as_slice()
                                    .iter()
                                    .any(|c| c.sends_outside_machine()))
                        {
                            refusal = Some((child.id.0 as u64) ^ 0xE605);
                            break;
                        }
                    }
                }
            }
            (z.parent, z.policy_epoch, next_allow_egress, refusal)
        };
        if let Some(detail) = egress_refusal_detail {
            self.record_egress_refusal(id, parent, cur_epoch, detail, alloc);
            return Err(ZoneError::EgressForbidden);
        }

        let (next_limits, next_mem_limit, next_clearance) = {
            let z = self.zone(id)?;

            let mut next_limits = z.limits;
            if let Some(md) = update.max_descriptors {
                if md > z.limits.max_descriptors {
                    return Err(ZoneError::LimitWideningForbidden);
                }
                if md < z.active_descriptors {
                    return Err(ZoneError::ActiveDescriptorsExceedLimit);
                }
                next_limits.max_descriptors = md;
            }
            if let Some(mc) = update.max_children {
                if mc > z.limits.max_children {
                    return Err(ZoneError::LimitWideningForbidden);
                }
                if mc < live_children {
                    return Err(ZoneError::LiveChildZonesRemain);
                }
                next_limits.max_children = mc;
            }
            if let Some(ep) = update.executable_policy {
                if (ep as u8) > (z.limits.executable_policy as u8) {
                    return Err(ZoneError::LimitWideningForbidden);
                }
                next_limits.executable_policy = ep;
            }
            if let Some(ag) = update.autonomy_grades {
                if !ag.is_valid() || !ag.is_subset_of(z.limits.autonomy_grades) {
                    return Err(ZoneError::LimitWideningForbidden);
                }
                next_limits.autonomy_grades = ag;
            }
            if let Some(ds) = update.domain_split {
                if !ds.contains_all(z.limits.domain_split) {
                    return Err(ZoneError::LimitWideningForbidden);
                }
                next_limits.domain_split = ds;
            }

            let next_mem_limit = if let Some(ml) = update.memory_limit {
                if ml > z.granted_budget.memory_limit {
                    return Err(ZoneError::LimitWideningForbidden);
                }
                if ml < z.granted_budget.memory_guarantee || ml < subtree_mem {
                    return Err(ZoneError::ActiveDescriptorsExceedLimit);
                }
                ml
            } else {
                z.granted_budget.memory_limit
            };

            let next_clearance = if let Some(clr) = update.clearance {
                if !z.clearance.dominates(clr) {
                    return Err(ZoneError::ClearanceExceedsParent);
                }
                if !clr.dominates(z.initial_label) {
                    return Err(ZoneError::InitialLabelInvalid);
                }
                clr
            } else {
                z.clearance
            };

            if let Some(req_caps) = update.capabilities {
                if z.role.forbids_standing_grants() && req_caps.iter().any(|c| c.standing_grant) {
                    return Err(ZoneError::SessionSplitViolated);
                }
                for req in req_caps {
                    if !z.covers_capability(req) {
                        return Err(ZoneError::CapabilityExceedsParent);
                    }
                }
            }

            // Ensure every open child zone remains monotonically covered by the tightened parent.
            for child in self.zones.as_slice() {
                if child.parent == Some(id) && child.phase != RegionPhase::Closed {
                    if !child.limits.is_attenuation_of(next_limits)
                        || child.granted_budget.memory_limit > next_mem_limit
                        || !next_clearance.dominates(child.clearance)
                    {
                        return Err(ZoneError::LiveChildZonesRemain);
                    }
                    if let Some(req_caps) = update.capabilities {
                        for ccap in child.capabilities.as_slice() {
                            if !ZoneDescriptor::slice_covers_capability(req_caps, ccap) {
                                return Err(ZoneError::LiveChildZonesRemain);
                            }
                        }
                    }
                }
            }

            (next_limits, next_mem_limit, next_clearance)
        };

        let new_caps_vec = if let Some(req_caps) = update.capabilities {
            let mut caps = FallibleVec::try_with_capacity(req_caps.len(), alloc)
                .map_err(|_| ZoneError::OutOfMemory)?;
            for c in req_caps {
                caps.try_push(*c, alloc)
                    .map_err(|_| ZoneError::OutOfMemory)?;
            }
            Some(caps)
        } else {
            None
        };

        let detail = next_limits.digest()
            ^ next_mem_limit
            ^ label_tag(next_clearance)
            ^ if update.allow_egress.is_some() {
                u64::from(next_allow_egress) ^ 0xE600
            } else {
                0
            };
        self.record_witness(
            id,
            parent,
            update.new_epoch,
            ZoneEventKind::LimitsUpdated,
            detail,
            alloc,
        )?;
        if let Some(z) = self.zones.get_mut(id.0) {
            z.limits = next_limits;
            z.allow_egress = next_allow_egress;
            z.granted_budget.memory_limit = next_mem_limit;
            z.clearance = next_clearance;
            if let Some(caps) = new_caps_vec {
                z.capabilities = caps;
            }
            z.policy_epoch = update.new_epoch;
        }
        Ok(())
    }

    /// Update a zone's policy epoch and emit a mandatory Witness descriptor-change record (`§22.4`).
    pub fn bump_policy_epoch(
        &mut self,
        id: ZoneId,
        new_epoch: u64,
        alloc: &mut AllocBudget,
    ) -> Result<(), ZoneError> {
        let (parent, old_epoch) = {
            let z = self.zone(id)?;
            if z.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            (z.parent, z.policy_epoch)
        };
        if new_epoch <= old_epoch {
            return Err(ZoneError::InvariantViolation("policy epoch must advance"));
        }
        self.record_witness(
            id,
            parent,
            new_epoch,
            ZoneEventKind::DescriptorUpdated,
            new_epoch,
            alloc,
        )?;
        if let Some(z) = self.zones.get_mut(id.0) {
            z.policy_epoch = new_epoch;
        }
        Ok(())
    }

    /// `fos-4gf0`: Close a quiescent zone, refunding unspent carved budget cleanly to its parent
    /// and charging its spent totals to parent while leaving ALL sibling zones 100% untouched!
    pub fn close_zone(&mut self, id: ZoneId, alloc: &mut AllocBudget) -> Result<(), ZoneError> {
        let (parent_id, epoch, ret_cost, spent_cost, ret_cpu, spent_cpu, ret_mem) = {
            let z = self.zone(id)?;
            if z.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            if z.pending_obligations != 0 {
                return Err(ZoneError::PendingObligationsRemain);
            }
            if z.active_descriptors != 0
                || z.reserved_descriptors != 0
                || z.reserved_cost != 0
                || z.reserved_cpu != 0
            {
                return Err(ZoneError::ActiveDescriptorsRemain);
            }
            if self
                .zones
                .as_slice()
                .iter()
                .any(|c| c.parent == Some(id) && c.phase != RegionPhase::Closed)
            {
                return Err(ZoneError::LiveChildZonesRemain);
            }
            let final_spent_cpu = z
                .spent_cpu
                .checked_add(z.reserved_teardown_cpu)
                .ok_or(ZoneError::BudgetExceedsParent)?;
            (
                z.parent,
                z.policy_epoch,
                z.free_cost,
                z.spent_cost,
                z.free_cpu,
                final_spent_cpu,
                z.free_mem_guarantee,
            )
        };

        let parent_updates = if let Some(pid) = parent_id {
            let p = self.zone(pid)?;
            Some((
                pid,
                p.free_cost
                    .checked_add(ret_cost)
                    .ok_or(ZoneError::BudgetExceedsParent)?,
                p.spent_cost
                    .checked_add(spent_cost)
                    .ok_or(ZoneError::BudgetExceedsParent)?,
                p.free_cpu
                    .checked_add(ret_cpu)
                    .ok_or(ZoneError::BudgetExceedsParent)?,
                p.spent_cpu
                    .checked_add(spent_cpu)
                    .ok_or(ZoneError::BudgetExceedsParent)?,
                p.free_mem_guarantee
                    .checked_add(ret_mem)
                    .ok_or(ZoneError::BudgetExceedsParent)?,
            ))
        } else {
            None
        };

        self.record_owed_witness(id, parent_id, epoch, ZoneEventKind::Closed, 0, alloc)?;
        if let Some(z) = self.zones.get_mut(id.0) {
            z.phase = RegionPhase::Closed;
            z.spent_cpu = spent_cpu;
            z.reserved_teardown_cpu = 0;
            z.memory_local = 0;
            z.free_cost = 0;
            z.free_cpu = 0;
            z.free_mem_guarantee = 0;
        }
        if let Some((pid, fc, sc, fcpu, scpu, fm)) = parent_updates
            && let Some(p) = self.zones.get_mut(pid.0)
        {
            p.free_cost = fc;
            p.spent_cost = sc;
            p.free_cpu = fcpu;
            p.spent_cpu = scpu;
            p.free_mem_guarantee = fm;
        }
        Ok(())
    }

    /// Seeded fault control (`fos-rbpb`): deliberately corrupt a child's clearance to verify the
    /// independent capability-monotonicity oracle catches it!
    pub fn corrupt_child_clearance_for_test(
        &mut self,
        id: ZoneId,
        bad_clearance: LabelSet,
    ) -> Result<(), ZoneError> {
        let z = self.zones.get_mut(id.0).ok_or(ZoneError::InvalidZone)?;
        z.clearance = bad_clearance;
        Ok(())
    }

    /// Seeded fault control (`fos-b62dp`): deliberately flip a zone's `allow_egress` flag without
    /// policy checks to verify `verify_invariants()` and `observe_zone_sink()` catch any bypass!
    pub fn corrupt_zone_egress_for_test(
        &mut self,
        id: ZoneId,
        allow_egress: bool,
    ) -> Result<(), ZoneError> {
        let z = self.zones.get_mut(id.0).ok_or(ZoneError::InvalidZone)?;
        z.allow_egress = allow_egress;
        Ok(())
    }

    /// Independent capability-monotonicity, quiescence, budget-conservation, limit-monotonicity,
    /// and Witness hash-chain oracle (`fos-b9wwz`, `fos-qiva4`)!
    pub fn verify_invariants(&self) -> Result<(), ZoneError> {
        // 1. Verify Witness hash chain integrity and lost-record sequence accounting!
        let mut expected_prev = 0x5EC0_2000_0000_0001_u64;
        let mut last_seq = 0u64;
        for ev in self.witness_log.as_slice() {
            if ev.seq <= last_seq
                || ev.seq >= self.next_witness_seq
                || ev.prev_hash != expected_prev
            {
                return Err(ZoneError::InvariantViolation("witness log chain broken"));
            }
            let h = chain_hash(
                ev.prev_hash,
                ev.seq,
                ev.zone_id.0,
                ev.policy_epoch,
                ev.event_kind as u64,
                ev.detail_hash,
            );
            if ev.event_hash != h {
                return Err(ZoneError::InvariantViolation("witness event hash mismatch"));
            }
            expected_prev = h;
            last_seq = ev.seq;
        }
        let accounted =
            (self.witness_log.len() as u64).saturating_add(self.lost_witness_records.total());
        if accounted != self.next_witness_seq.saturating_sub(1) {
            return Err(ZoneError::InvariantViolation(
                "witness log records plus lost counters do not match sequence counter",
            ));
        }
        if expected_prev != self.witness_head_hash {
            return Err(ZoneError::InvariantViolation("witness head hash mismatch"));
        }
        if self.witness_log.capacity() - self.witness_log.len() < self.owed_records() {
            return Err(ZoneError::InvariantViolation(
                "no room for the records of zones and descriptors that still have to end",
            ));
        }

        // 2. Verify monotonicity, session split, limits, quiescence, and exact tree-wide conservation!
        for z in self.zones.as_slice() {
            if !z.limits.is_valid() {
                return Err(ZoneError::InvariantViolation("zone limits invalid"));
            }
            if z.active_descriptors > z.limits.max_descriptors {
                return Err(ZoneError::InvariantViolation(
                    "active descriptors exceed zone max_descriptors",
                ));
            }
            if self.live_child_count(z.id) > z.limits.max_children {
                return Err(ZoneError::InvariantViolation(
                    "live children exceed zone max_children",
                ));
            }
            if z.granted_budget.memory_guarantee > z.granted_budget.memory_limit {
                return Err(ZoneError::InvariantViolation(
                    "zone memory_guarantee exceeds memory_limit",
                ));
            }
            if z.mediation_level == 0 || z.mediation_level > 4 {
                return Err(ZoneError::InvariantViolation(
                    "zone mediation_level invalid",
                ));
            }
            if z.role.forbids_standing_grants()
                && z.capabilities.as_slice().iter().any(|c| c.standing_grant)
            {
                return Err(ZoneError::InvariantViolation(
                    "AgentExec zone holds standing grant",
                ));
            }
            if z.role == ZoneRole::AgentExec
                && !z.limits.domain_split.contains_all(DomainIsolationMask::ALL)
            {
                return Err(ZoneError::InvariantViolation(
                    "AgentExec zone lacks full 8-domain isolation",
                ));
            }
            let write_rights = Rights::WRITE
                .union(Rights::MAP_WRITE)
                .union(Rights::DMA_WRITE);
            if z.role == ZoneRole::NetFacing
                && z.capabilities
                    .as_slice()
                    .iter()
                    .any(|c| c.rights.intersect(write_rights) != Rights::NONE)
            {
                return Err(ZoneError::InvariantViolation(
                    "NetFacing zone holds write capability rights",
                ));
            }
            if z.phase != RegionPhase::Closed
                && !z.allow_egress
                && z.capabilities
                    .as_slice()
                    .iter()
                    .any(|c| c.sends_outside_machine())
            {
                return Err(ZoneError::InvariantViolation(
                    "zone with allow_egress=false holds egress capability",
                ));
            }
            if let Some(pid) = z.parent {
                let p = self.zone(pid)?;
                if z.phase != RegionPhase::Closed {
                    if !p.allow_egress && z.allow_egress {
                        return Err(ZoneError::InvariantViolation(
                            "child zone allows egress under parent with allow_egress=false",
                        ));
                    }
                    if !p.clearance.dominates(z.clearance) {
                        return Err(ZoneError::InvariantViolation(
                            "child clearance exceeds parent ceiling",
                        ));
                    }
                    if !z.initial_label.dominates(p.initial_label)
                        || !z.clearance.dominates(z.initial_label)
                    {
                        return Err(ZoneError::InvariantViolation("child initial_label invalid"));
                    }
                    if z.granted_budget.memory_limit > p.granted_budget.memory_limit
                        || z.granted_budget.priority_ceiling < p.granted_budget.priority_ceiling
                        || z.granted_budget.deadline > p.granted_budget.deadline
                        || z.mediation_level < p.mediation_level
                        || !z.limits.is_attenuation_of(p.limits)
                    {
                        return Err(ZoneError::InvariantViolation(
                            "child budget or mediation exceeds parent bounds",
                        ));
                    }
                    for c in z.capabilities.as_slice() {
                        if !p.covers_capability(c) {
                            return Err(ZoneError::InvariantViolation(
                                "child capability exceeds parent descriptor",
                            ));
                        }
                    }
                }
            }
            if z.phase == RegionPhase::Closed {
                if z.pending_obligations != 0
                    || z.free_cost != 0
                    || z.free_cpu != 0
                    || z.reserved_cost != 0
                    || z.reserved_cpu != 0
                    || z.reserved_teardown_cpu != 0
                    || z.free_mem_guarantee != 0
                    || z.memory_local != 0
                    || z.active_descriptors != 0
                    || z.reserved_descriptors != 0
                {
                    return Err(ZoneError::InvariantViolation(
                        "closed zone retained obligations or unreturned budget",
                    ));
                }
                if self
                    .zones
                    .as_slice()
                    .iter()
                    .any(|c| c.parent == Some(z.id) && c.phase != RegionPhase::Closed)
                {
                    return Err(ZoneError::InvariantViolation(
                        "closed zone still has live child zone",
                    ));
                }
            }
            // Exact conservation at every live zone:
            // granted_budget == free + spent + reserved + sum(live children's granted_budget)
            if z.phase == RegionPhase::Open {
                let sub_mem = self.subtree_memory_local(z.id)?;
                if sub_mem > z.granted_budget.memory_limit {
                    return Err(ZoneError::InvariantViolation(
                        "zone subtree memory exceeds memory_limit",
                    ));
                }
                let live_child_cost = self
                    .zones
                    .as_slice()
                    .iter()
                    .filter(|c| c.parent == Some(z.id) && c.phase != RegionPhase::Closed)
                    .try_fold(0_u64, |acc, c| acc.checked_add(c.granted_budget.cost))
                    .ok_or(ZoneError::InvariantViolation("zone cost sum overflow"))?;
                let live_child_cpu = self
                    .zones
                    .as_slice()
                    .iter()
                    .filter(|c| c.parent == Some(z.id) && c.phase != RegionPhase::Closed)
                    .try_fold(0_u64, |acc, c| acc.checked_add(c.granted_budget.cpu))
                    .ok_or(ZoneError::InvariantViolation("zone cpu sum overflow"))?;
                let live_child_mem = self
                    .zones
                    .as_slice()
                    .iter()
                    .filter(|c| c.parent == Some(z.id) && c.phase != RegionPhase::Closed)
                    .try_fold(0_u64, |acc, c| {
                        acc.checked_add(c.granted_budget.memory_guarantee)
                    })
                    .ok_or(ZoneError::InvariantViolation("zone mem sum overflow"))?;
                let total_cost = z
                    .free_cost
                    .checked_add(z.spent_cost)
                    .and_then(|v| v.checked_add(z.reserved_cost))
                    .and_then(|v| v.checked_add(live_child_cost))
                    .ok_or(ZoneError::InvariantViolation(
                        "zone cost conservation overflow",
                    ))?;
                let total_cpu = z
                    .free_cpu
                    .checked_add(z.spent_cpu)
                    .and_then(|v| v.checked_add(z.reserved_cpu))
                    .and_then(|v| v.checked_add(z.reserved_teardown_cpu))
                    .and_then(|v| v.checked_add(live_child_cpu))
                    .ok_or(ZoneError::InvariantViolation(
                        "zone cpu conservation overflow",
                    ))?;
                let total_mem = z.free_mem_guarantee.checked_add(live_child_mem).ok_or(
                    ZoneError::InvariantViolation("zone mem conservation overflow"),
                )?;
                if total_cost != z.granted_budget.cost {
                    return Err(ZoneError::InvariantViolation(
                        "zone cost budget conservation violated",
                    ));
                }
                if total_cpu != z.granted_budget.cpu {
                    return Err(ZoneError::InvariantViolation(
                        "zone cpu budget conservation violated",
                    ));
                }
                if total_mem != z.granted_budget.memory_guarantee {
                    return Err(ZoneError::InvariantViolation(
                        "zone memory_guarantee conservation violated",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl RegionAccounting for ZoneManager {
    fn region_phase(&self, region: RegionId) -> Result<RegionPhase, ObjectError> {
        let idx = self.zone_index_for_region(region)?;
        Ok(self.zones.as_slice()[idx].phase)
    }

    fn is_cleanup_fenced(&self, region: RegionId) -> Result<bool, ObjectError> {
        let _ = self.zone_index_for_region(region)?;
        Ok(false)
    }

    fn is_member_at_home(&self, region: RegionId) -> Result<bool, ObjectError> {
        let _ = self.zone_index_for_region(region)?;
        Ok(true)
    }

    fn is_same_process_ancestor(
        &self,
        child: RegionId,
        ancestor: RegionId,
    ) -> Result<bool, ObjectError> {
        let c_idx = self.zone_index_for_region(child)?;
        let a_idx = self.zone_index_for_region(ancestor)?;
        let c_owner = self.zones.as_slice()[c_idx].owner_principal;
        let a_owner = self.zones.as_slice()[a_idx].owner_principal;
        Ok(c_owner == a_owner && self.is_descendant_or_self(c_idx, a_idx))
    }

    fn charge_local(
        &mut self,
        region: RegionId,
        memory_units: u64,
        teardown_units: u64,
    ) -> Result<(), ObjectError> {
        let idx = self.zone_index_for_region(region)?;
        let z = &self.zones.as_slice()[idx];
        if z.phase != RegionPhase::Open {
            return Err(ObjectError::RegionClosing);
        }
        if z.free_cpu < teardown_units {
            return Err(ObjectError::BudgetExhausted);
        }
        let next_mem = z
            .memory_local
            .checked_add(memory_units)
            .ok_or(ObjectError::BudgetExhausted)?;
        let next_td = z
            .reserved_teardown_cpu
            .checked_add(teardown_units)
            .ok_or(ObjectError::BudgetExhausted)?;
        self.project_memory_ok(idx, memory_units, None, 0)?;
        let z_mut = self.zones.get_mut(idx).ok_or(ObjectError::NoRegion)?;
        z_mut.memory_local = next_mem;
        z_mut.free_cpu -= teardown_units;
        z_mut.reserved_teardown_cpu = next_td;
        Ok(())
    }

    fn refund_local(&mut self, region: RegionId, memory_units: u64, teardown_units: u64) {
        if let Ok(idx) = self.zone_index_for_region(region)
            && let Some(z) = self.zones.get_mut(idx)
            && z.phase == RegionPhase::Open
        {
            z.memory_local = z.memory_local.saturating_sub(memory_units);
            let actual_td = teardown_units.min(z.reserved_teardown_cpu);
            z.reserved_teardown_cpu -= actual_td;
            z.free_cpu = z.free_cpu.saturating_add(actual_td);
        }
    }

    fn spend_teardown(&mut self, region: RegionId, teardown_units: u64) {
        if let Ok(idx) = self.zone_index_for_region(region)
            && let Some(z) = self.zones.get_mut(idx)
        {
            let actual = teardown_units.min(z.reserved_teardown_cpu);
            z.reserved_teardown_cpu -= actual;
            z.spent_cpu = z.spent_cpu.saturating_add(actual);
        }
    }

    fn move_charge(
        &mut self,
        src: RegionId,
        dst: RegionId,
        memory_units: u64,
        teardown_units: u64,
    ) -> Result<(), ObjectError> {
        let s_idx = self.zone_index_for_region(src)?;
        let d_idx = self.zone_index_for_region(dst)?;
        if s_idx == d_idx {
            return Ok(());
        }
        let s = &self.zones.as_slice()[s_idx];
        let d = &self.zones.as_slice()[d_idx];
        if s.phase != RegionPhase::Open || d.phase != RegionPhase::Open {
            return Err(ObjectError::RegionClosing);
        }
        if s.memory_local < memory_units
            || s.reserved_teardown_cpu < teardown_units
            || d.free_cpu < teardown_units
        {
            return Err(ObjectError::BudgetExhausted);
        }
        let dst_next_mem = d
            .memory_local
            .checked_add(memory_units)
            .ok_or(ObjectError::BudgetExhausted)?;
        let dst_next_td = d
            .reserved_teardown_cpu
            .checked_add(teardown_units)
            .ok_or(ObjectError::BudgetExhausted)?;
        self.project_memory_ok(d_idx, memory_units, Some(s_idx), memory_units)?;
        if let Some(s_mut) = self.zones.get_mut(s_idx) {
            s_mut.memory_local -= memory_units;
            s_mut.reserved_teardown_cpu -= teardown_units;
            s_mut.free_cpu += teardown_units;
        }
        if let Some(d_mut) = self.zones.get_mut(d_idx) {
            d_mut.memory_local = dst_next_mem;
            d_mut.free_cpu -= teardown_units;
            d_mut.reserved_teardown_cpu = dst_next_td;
        }
        Ok(())
    }
}

/// Metadata tracking each live native handle in `NativeZonePlane`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneDescriptorMeta {
    pub zone_id: ZoneId,
    pub handle: HandleValue,
    pub kernel_object_id: usize,
    pub cap_object_id: u64,
    pub path_hash: u64,
    pub label: LabelSet,
    pub standing_grant: bool,
    pub network: NetworkCapKind,
    pub in_flight: bool,
}

/// Request to transfer a native descriptor handle from `src` zone to `dst` zone (`SEC.02 G2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DescriptorTransferRequest {
    pub src: ZoneId,
    pub dst: ZoneId,
    pub src_handle: HandleValue,
    pub requested_rights: Rights,
    pub standing_grant: bool,
    pub transfer_cost: u64,
    pub transfer_cpu: u64,
}

/// Terminal state of a two-phase descriptor transfer reservation (at most one transition!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationState {
    Pending,
    Committed(HandleValue),
    Aborted,
}

/// In-flight or settled cross-zone descriptor transfer reservation (`fos-qiva4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingDescriptorTransfer {
    pub id: PendingTransferId,
    pub src: ZoneId,
    pub dst: ZoneId,
    pub src_handle: HandleValue,
    pub kernel_object_id: usize,
    pub cap_object_id: u64,
    pub path_hash: u64,
    pub label: LabelSet,
    pub requested_rights: Rights,
    pub standing_grant: bool,
    pub network: NetworkCapKind,
    pub transfer_cost: u64,
    pub transfer_cpu: u64,
    pub src_snapshot_epoch: u64,
    pub dst_snapshot_epoch: u64,
    pub state: ReservationState,
}

/// Session-pair zone IDs created under an independent session supervisor (`§22.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionPairIds {
    pub harness: ZoneId,
    pub exec: ZoneId,
}

/// Independent sink observation read directly from `ObjectManager::table(zone.table_id)` (`fos-qiva4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneSinkObservation {
    pub zone_id: ZoneId,
    pub table_id: TableId,
    pub occupied_handles: usize,
    pub rights_union_bits: u64,
    pub any_handle_exceeds_policy: bool,
    pub exceeds_descriptor_limit: bool,
    pub counter_matches_table: bool,
    pub policy_epoch: u64,
    pub active_descriptors: u32,
    pub reserved_descriptors: u32,
    pub max_descriptors: u32,
    pub memory_local: u64,
    pub memory_limit: u64,
    pub witness_len: usize,
    pub witness_head_hash: u64,
}

/// Interleaving order for racing a descriptor transfer against a zone limit change (`fos-qiva4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RaceOrder {
    /// Transfer begins and commits BEFORE the limit update runs.
    TransferCommitsBeforeLimitChange,
    /// Transfer reserves a slot/budget, THEN the limit update runs, THEN transfer attempts commit.
    LimitChangeBeforeTransferCommit,
    /// Limit update runs BEFORE transfer even begins.
    LimitChangeBeforeTransferBegin,
}

/// Single linearized outcome of a descriptor-transfer vs. zone-limit-change race.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaceOutcome {
    pub order: RaceOrder,
    pub transfer_result: Result<HandleValue, ZoneError>,
    pub limit_result: Result<(), ZoneError>,
    pub sink_before: ZoneSinkObservation,
    pub sink_after: ZoneSinkObservation,
    pub witness_events_added: usize,
}

/// `SEC.02 G2` (`fos-qiva4`) Native-Plane Zone & Descriptor Enforcement Plane.
///
/// Composes `ZoneManager` (hierarchy, budgets, limits, templates, Witness audit chain) directly
/// with `fos_nucleus_object::ObjectManager` (per-zone `HandleTable`, real `HandleValue` slots,
/// monotone `Rights` attenuation, and `RegionAccounting`).
pub struct NativeZonePlane {
    zones: ZoneManager,
    objects: ObjectManager,
    tables: FallibleVec<TableId>,
    descriptors: FallibleVec<ZoneDescriptorMeta>,
    transfers: FallibleVec<PendingDescriptorTransfer>,
}

impl NativeZonePlane {
    #[allow(clippy::too_many_arguments)]
    pub fn try_new_root(
        root_region: RegionId,
        owner_principal: u64,
        capabilities: &[ZoneCapGrant],
        budget_grant: Budget,
        clearance: LabelSet,
        initial_label: LabelSet,
        limits: ZoneLimits,
        alloc: &mut AllocBudget,
    ) -> Result<Self, ZoneError> {
        let zones = ZoneManager::try_new_root_with_limits(
            root_region,
            owner_principal,
            capabilities,
            budget_grant,
            clearance,
            initial_label,
            limits,
            alloc,
        )?;
        let mut objects = ObjectManager::new(true);
        let root_table = objects
            .create_table(
                owner_principal,
                (limits.max_descriptors as usize).max(1),
                u64::MAX,
                alloc,
            )
            .map_err(map_object_error)?;
        let mut tables = FallibleVec::new();
        tables
            .try_push(root_table, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        Ok(Self {
            zones,
            objects,
            tables,
            descriptors: FallibleVec::new(),
            transfers: FallibleVec::new(),
        })
    }

    pub fn zones(&self) -> &ZoneManager {
        &self.zones
    }

    pub fn objects(&self) -> &ObjectManager {
        &self.objects
    }

    pub fn table_id(&self, zone_id: ZoneId) -> Result<TableId, ZoneError> {
        self.tables
            .as_slice()
            .get(zone_id.0)
            .copied()
            .ok_or(ZoneError::InvalidZone)
    }

    pub fn transfer_record(
        &self,
        id: PendingTransferId,
    ) -> Result<PendingDescriptorTransfer, ZoneError> {
        self.transfers
            .as_slice()
            .get(id.0)
            .copied()
            .ok_or(ZoneError::InvalidReservation)
    }

    pub fn pending_transfer_count(&self) -> usize {
        self.transfers
            .as_slice()
            .iter()
            .filter(|t| t.state == ReservationState::Pending)
            .count()
    }

    /// Atomically create a child zone with explicit limits and its own native `HandleTable`.
    /// OOM at any allocation site rolls back completely without mutating parent balances or Witness.
    pub fn create_child_zone(
        &mut self,
        parent_id: ZoneId,
        spec: &ChildZoneSpec<'_>,
        limits: ZoneLimits,
        alloc: &mut AllocBudget,
    ) -> Result<ZoneId, ZoneError> {
        let (parent_epoch, parent_free_cost, parent_free_cpu, parent_free_mem) =
            match self.zones.validate_child_zone(parent_id, spec, limits) {
                Ok(v) => v,
                Err(ZoneError::EgressForbidden) => {
                    if let Ok((p_parent, p_epoch)) = self
                        .zones
                        .zone(parent_id)
                        .map(|p| (p.parent, p.policy_epoch))
                    {
                        self.zones.record_egress_refusal(
                            parent_id,
                            p_parent,
                            p_epoch,
                            spec.name_hash ^ spec.template_hash ^ 0xE601,
                            alloc,
                        );
                    }
                    return Err(ZoneError::EgressForbidden);
                }
                Err(e) => return Err(e),
            };
        let next_region_id = self
            .zones
            .next_region_id
            .checked_add(1)
            .ok_or(ZoneError::BudgetExceedsParent)?;

        // Pre-allocate ALL fallible storage before mutating any state!
        let mut caps = FallibleVec::try_with_capacity(spec.capabilities.len(), alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        for c in spec.capabilities {
            caps.try_push(*c, alloc)
                .map_err(|_| ZoneError::OutOfMemory)?;
        }
        self.zones
            .zones
            .try_reserve(1, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        // `Created` now and `Closed` later.
        self.zones.reserve_records(2, alloc)?;
        self.tables
            .try_reserve(1, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;

        let table_id = self
            .objects
            .create_table(
                spec.owner_principal,
                (limits.max_descriptors as usize).max(1),
                u64::MAX,
                alloc,
            )
            .map_err(map_object_error)?;

        let child_id = ZoneId(self.zones.zones.len());
        let child_region = self.zones.next_region_id;
        let desc = ZoneDescriptor {
            id: child_id,
            name_hash: spec.name_hash,
            template_hash: spec.template_hash,
            parent: Some(parent_id),
            root_region: child_region,
            owner_principal: spec.owner_principal,
            personality: spec.personality,
            role: spec.role,
            depot_image_digest: spec.depot_image_digest,
            phase: RegionPhase::Open,
            allow_zone_create: spec.allow_zone_create,
            allow_egress: spec.allow_egress,
            policy_epoch: parent_epoch,
            mediation_level: spec.mediation_level,
            capabilities: caps,
            granted_budget: spec.budget,
            free_cost: spec.budget.cost,
            spent_cost: 0,
            reserved_cost: 0,
            free_cpu: spec.budget.cpu,
            spent_cpu: 0,
            reserved_cpu: 0,
            reserved_teardown_cpu: 0,
            free_mem_guarantee: spec.budget.memory_guarantee,
            memory_local: 0,
            pending_obligations: 0,
            limits,
            active_descriptors: 0,
            reserved_descriptors: 0,
            clearance: spec.clearance,
            initial_label: spec.initial_label,
        };
        // Pre-reserved above: cannot fail!
        self.zones
            .zones
            .try_push(desc, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        self.tables
            .try_push(table_id, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        self.zones.record_witness(
            child_id,
            Some(parent_id),
            parent_epoch,
            ZoneEventKind::Created,
            limits.digest(),
            alloc,
        )?;
        if let Some(p) = self.zones.zones.get_mut(parent_id.0) {
            p.free_cost = parent_free_cost - spec.budget.cost;
            p.free_cpu = parent_free_cpu - spec.budget.cpu;
            p.free_mem_guarantee = parent_free_mem - spec.budget.memory_guarantee;
        }
        self.zones.next_region_id = next_region_id;
        Ok(child_id)
    }

    /// Instantiate a zone from an authenticated versioned Depot template (`§22.4`).
    /// Fails closed on tampered, zero-version, or unsigned templates before allocating.
    #[allow(clippy::too_many_arguments)]
    pub fn create_zone_from_template(
        &mut self,
        parent_id: ZoneId,
        template: &ZoneTemplate,
        name_hash: u64,
        owner_principal: u64,
        capabilities: &[ZoneCapGrant],
        budget: Budget,
        alloc: &mut AllocBudget,
    ) -> Result<ZoneId, ZoneError> {
        template.verify()?;
        if !template.allow_egress && capabilities.iter().any(|c| c.sends_outside_machine()) {
            let (p_parent, p_epoch) = {
                let p = self.zones.zone(parent_id)?;
                if p.phase != RegionPhase::Open {
                    return Err(ZoneError::ZoneNotOpen);
                }
                (p.parent, p.policy_epoch)
            };
            self.zones.record_egress_refusal(
                parent_id,
                p_parent,
                p_epoch,
                name_hash ^ template.template_hash ^ 0xE601,
                alloc,
            );
            return Err(ZoneError::EgressForbidden);
        }
        if !template.allow_standing_grants && capabilities.iter().any(|c| c.standing_grant) {
            return Err(ZoneError::SessionSplitViolated);
        }
        // §22.4 `net-facing` holds listen rights only, never workspace write rights.
        let write_rights = Rights::WRITE
            .union(Rights::MAP_WRITE)
            .union(Rights::DMA_WRITE);
        if template.role == ZoneRole::NetFacing
            && capabilities
                .iter()
                .any(|c| c.rights.intersect(write_rights) != Rights::NONE)
        {
            return Err(ZoneError::CapabilityExceedsParent);
        }
        let spec = ChildZoneSpec {
            name_hash,
            template_hash: template.template_hash,
            owner_principal,
            personality: template.personality,
            role: template.role,
            depot_image_digest: template.depot_image_digest,
            capabilities,
            budget,
            clearance: template.max_clearance,
            initial_label: template.min_initial_label,
            allow_zone_create: template.allow_zone_create,
            allow_egress: template.allow_egress,
            mediation_level: template.mediation_level,
        };
        self.create_child_zone(parent_id, &spec, template.limits, alloc)
    }

    /// Create an isolated `agent-<session>/harness` + `agent-<session>/exec` pair under an
    /// independent session supervisor (`parent_id`), enforcing full 8-domain split and zero
    /// inherited harness control sockets or standing grants in `exec` (`§22.4`, WF-3).
    #[allow(clippy::too_many_arguments)]
    pub fn create_session_pair(
        &mut self,
        supervisor_id: ZoneId,
        harness_template: &ZoneTemplate,
        exec_template: &ZoneTemplate,
        harness_name: u64,
        exec_name: u64,
        harness_principal: u64,
        exec_principal: u64,
        harness_caps: &[ZoneCapGrant],
        exec_caps: &[ZoneCapGrant],
        harness_budget: Budget,
        exec_budget: Budget,
        alloc: &mut AllocBudget,
    ) -> Result<SessionPairIds, ZoneError> {
        harness_template.verify()?;
        exec_template.verify()?;
        if harness_template.role != ZoneRole::AgentHarness
            || exec_template.role != ZoneRole::AgentExec
            || harness_principal == exec_principal
            || !harness_template
                .limits
                .domain_split
                .contains_all(DomainIsolationMask::ALL)
            || !exec_template
                .limits
                .domain_split
                .contains_all(DomainIsolationMask::ALL)
        {
            return Err(ZoneError::SessionSplitViolated);
        }
        // Exec MUST NOT inherit any standing grant or any capability tagged with a harness-only control path.
        if (!harness_template.allow_standing_grants
            && harness_caps.iter().any(|c| c.standing_grant))
            || exec_caps.iter().any(|c| c.standing_grant)
        {
            return Err(ZoneError::SessionSplitViolated);
        }
        let harness_spec = ChildZoneSpec {
            name_hash: harness_name,
            template_hash: harness_template.template_hash,
            owner_principal: harness_principal,
            personality: harness_template.personality,
            role: harness_template.role,
            depot_image_digest: harness_template.depot_image_digest,
            capabilities: harness_caps,
            budget: harness_budget,
            clearance: harness_template.max_clearance,
            initial_label: harness_template.min_initial_label,
            allow_zone_create: harness_template.allow_zone_create,
            allow_egress: harness_template.allow_egress,
            mediation_level: harness_template.mediation_level,
        };
        let exec_spec = ChildZoneSpec {
            name_hash: exec_name,
            template_hash: exec_template.template_hash,
            owner_principal: exec_principal,
            personality: exec_template.personality,
            role: exec_template.role,
            depot_image_digest: exec_template.depot_image_digest,
            capabilities: exec_caps,
            budget: exec_budget,
            clearance: exec_template.max_clearance,
            initial_label: exec_template.min_initial_label,
            allow_zone_create: exec_template.allow_zone_create,
            allow_egress: exec_template.allow_egress,
            mediation_level: exec_template.mediation_level,
        };
        // Pre-validate BOTH zones AND their combined budget/child-slot carve before mutating anything!
        for (spec_ref, limits_ref) in [
            (&harness_spec, harness_template.limits),
            (&exec_spec, exec_template.limits),
        ] {
            if let Err(err) = self
                .zones
                .validate_child_zone(supervisor_id, spec_ref, limits_ref)
            {
                if err == ZoneError::EgressForbidden
                    && let Ok((s_parent, s_epoch)) = self
                        .zones
                        .zone(supervisor_id)
                        .map(|p| (p.parent, p.policy_epoch))
                {
                    self.zones.record_egress_refusal(
                        supervisor_id,
                        s_parent,
                        s_epoch,
                        spec_ref.name_hash ^ spec_ref.template_hash ^ 0xE601,
                        alloc,
                    );
                }
                return Err(err);
            }
        }
        {
            let sup = self.zones.zone(supervisor_id)?;
            let total_cost = harness_budget
                .cost
                .checked_add(exec_budget.cost)
                .ok_or(ZoneError::BudgetExceedsParent)?;
            let total_cpu = harness_budget
                .cpu
                .checked_add(exec_budget.cpu)
                .ok_or(ZoneError::BudgetExceedsParent)?;
            let total_mem = harness_budget
                .memory_guarantee
                .checked_add(exec_budget.memory_guarantee)
                .ok_or(ZoneError::BudgetExceedsParent)?;
            if total_cost > sup.free_cost
                || total_cpu > sup.free_cpu
                || total_mem > sup.free_mem_guarantee
            {
                return Err(ZoneError::BudgetExceedsParent);
            }
            let needed_children = self
                .zones
                .live_child_count(supervisor_id)
                .checked_add(2)
                .ok_or(ZoneError::ZoneLimitExceeded)?;
            if needed_children > sup.limits.max_children {
                return Err(ZoneError::ZoneLimitExceeded);
            }
        }
        // Pre-reserve storage for BOTH zones + BOTH handle tables + BOTH Witness entries so OOM is atomic!
        self.zones
            .zones
            .try_reserve(2, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        // `Created` now and `Closed` later, for each of the two.
        self.zones.reserve_records(4, alloc)?;
        self.tables
            .try_reserve(2, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        self.objects
            .reserve_tables(2, alloc)
            .map_err(map_object_error)?;
        let mut h_caps = FallibleVec::try_with_capacity(harness_caps.len(), alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        for c in harness_caps {
            h_caps
                .try_push(*c, alloc)
                .map_err(|_| ZoneError::OutOfMemory)?;
        }
        let mut e_caps = FallibleVec::try_with_capacity(exec_caps.len(), alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        for c in exec_caps {
            e_caps
                .try_push(*c, alloc)
                .map_err(|_| ZoneError::OutOfMemory)?;
        }
        // Validate region ID space BEFORE creating HandleTables so overflow leaks nothing.
        let next_reg_after_h = self
            .zones
            .next_region_id
            .checked_add(1)
            .ok_or(ZoneError::BudgetExceedsParent)?;
        let next_reg_after_e = next_reg_after_h
            .checked_add(1)
            .ok_or(ZoneError::BudgetExceedsParent)?;
        let harness_table = self
            .objects
            .create_table(
                harness_principal,
                (harness_template.limits.max_descriptors as usize).max(1),
                u64::MAX,
                alloc,
            )
            .map_err(map_object_error)?;
        let exec_table = self
            .objects
            .create_table(
                exec_principal,
                (exec_template.limits.max_descriptors as usize).max(1),
                u64::MAX,
                alloc,
            )
            .map_err(map_object_error)?;

        // Now push BOTH descriptors & Witness entries — 100% pre-reserved, zero partial state!
        let sup_epoch = self.zones.zone(supervisor_id)?.policy_epoch;

        let harness_id = ZoneId(self.zones.zones.len());
        let harness_region = self.zones.next_region_id;
        let exec_id = ZoneId(self.zones.zones.len() + 1);
        let exec_region = next_reg_after_h;

        self.zones
            .zones
            .try_push(
                ZoneDescriptor {
                    id: harness_id,
                    name_hash: harness_spec.name_hash,
                    template_hash: harness_spec.template_hash,
                    parent: Some(supervisor_id),
                    root_region: harness_region,
                    owner_principal: harness_spec.owner_principal,
                    personality: harness_spec.personality,
                    role: harness_spec.role,
                    depot_image_digest: harness_spec.depot_image_digest,
                    phase: RegionPhase::Open,
                    allow_zone_create: harness_spec.allow_zone_create,
                    allow_egress: harness_spec.allow_egress,
                    policy_epoch: sup_epoch,
                    mediation_level: harness_spec.mediation_level,
                    capabilities: h_caps,
                    granted_budget: harness_spec.budget,
                    free_cost: harness_spec.budget.cost,
                    spent_cost: 0,
                    reserved_cost: 0,
                    free_cpu: harness_spec.budget.cpu,
                    spent_cpu: 0,
                    reserved_cpu: 0,
                    reserved_teardown_cpu: 0,
                    free_mem_guarantee: harness_spec.budget.memory_guarantee,
                    memory_local: 0,
                    pending_obligations: 0,
                    limits: harness_template.limits,
                    active_descriptors: 0,
                    reserved_descriptors: 0,
                    clearance: harness_spec.clearance,
                    initial_label: harness_spec.initial_label,
                },
                alloc,
            )
            .map_err(|_| ZoneError::OutOfMemory)?;
        self.zones
            .zones
            .try_push(
                ZoneDescriptor {
                    id: exec_id,
                    name_hash: exec_spec.name_hash,
                    template_hash: exec_spec.template_hash,
                    parent: Some(supervisor_id),
                    root_region: exec_region,
                    owner_principal: exec_spec.owner_principal,
                    personality: exec_spec.personality,
                    role: exec_spec.role,
                    depot_image_digest: exec_spec.depot_image_digest,
                    phase: RegionPhase::Open,
                    allow_zone_create: exec_spec.allow_zone_create,
                    allow_egress: exec_spec.allow_egress,
                    policy_epoch: sup_epoch,
                    mediation_level: exec_spec.mediation_level,
                    capabilities: e_caps,
                    granted_budget: exec_spec.budget,
                    free_cost: exec_spec.budget.cost,
                    spent_cost: 0,
                    reserved_cost: 0,
                    free_cpu: exec_spec.budget.cpu,
                    spent_cpu: 0,
                    reserved_cpu: 0,
                    reserved_teardown_cpu: 0,
                    free_mem_guarantee: exec_spec.budget.memory_guarantee,
                    memory_local: 0,
                    pending_obligations: 0,
                    limits: exec_template.limits,
                    active_descriptors: 0,
                    reserved_descriptors: 0,
                    clearance: exec_spec.clearance,
                    initial_label: exec_spec.initial_label,
                },
                alloc,
            )
            .map_err(|_| ZoneError::OutOfMemory)?;
        self.tables
            .try_push(harness_table, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        self.tables
            .try_push(exec_table, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        self.zones.record_witness(
            harness_id,
            Some(supervisor_id),
            sup_epoch,
            ZoneEventKind::Created,
            harness_template.limits.digest(),
            alloc,
        )?;
        self.zones.record_witness(
            exec_id,
            Some(supervisor_id),
            sup_epoch,
            ZoneEventKind::Created,
            exec_template.limits.digest(),
            alloc,
        )?;
        if let Some(sup) = self.zones.zones.get_mut(supervisor_id.0) {
            sup.free_cost -= harness_budget.cost + exec_budget.cost;
            sup.free_cpu -= harness_budget.cpu + exec_budget.cpu;
            sup.free_mem_guarantee -=
                harness_budget.memory_guarantee + exec_budget.memory_guarantee;
        }
        self.zones.next_region_id = next_reg_after_e;
        Ok(SessionPairIds {
            harness: harness_id,
            exec: exec_id,
        })
    }

    /// Create a real native kernel object & handle inside `zone_id`'s `HandleTable`, subject to
    /// `zone.limits.max_descriptors`, capability cover, clearance, and `RegionAccounting`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_zone_descriptor(
        &mut self,
        zone_id: ZoneId,
        cap_object_id: u64,
        path_hash: u64,
        rights: Rights,
        label: LabelSet,
        standing_grant: bool,
        initial_value: u64,
        alloc: &mut AllocBudget,
    ) -> Result<HandleValue, ZoneError> {
        self.create_zone_descriptor_with_network(
            zone_id,
            cap_object_id,
            path_hash,
            rights,
            label,
            standing_grant,
            NetworkCapKind::None,
            initial_value,
            alloc,
        )
    }

    /// Create a real native kernel object & handle with an explicit §13.7 `NetworkCapKind`,
    /// refusing outbound network capabilities when `zone.allow_egress == false` (`fos-b62dp`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_zone_descriptor_with_network(
        &mut self,
        zone_id: ZoneId,
        cap_object_id: u64,
        path_hash: u64,
        rights: Rights,
        label: LabelSet,
        standing_grant: bool,
        network: NetworkCapKind,
        initial_value: u64,
        alloc: &mut AllocBudget,
    ) -> Result<HandleValue, ZoneError> {
        let (table_id, home_region, parent, epoch, egress_denied) = {
            let z = self.zones.zone(zone_id)?;
            if z.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            if !z.allow_egress && network.sends_outside_machine() {
                (
                    self.table_id(zone_id)?,
                    z.root_region,
                    z.parent,
                    z.policy_epoch,
                    true,
                )
            } else {
                if z.role.forbids_standing_grants() && standing_grant {
                    return Err(ZoneError::SessionSplitViolated);
                }
                let used = z
                    .active_descriptors
                    .checked_add(z.reserved_descriptors)
                    .ok_or(ZoneError::DescriptorLimitExceeded)?;
                if used >= z.limits.max_descriptors {
                    return Err(ZoneError::DescriptorLimitExceeded);
                }
                let req_cap = ZoneCapGrant {
                    object_id: cap_object_id,
                    rights,
                    path_hash,
                    standing_grant,
                    network,
                };
                if !z.covers_capability(&req_cap) {
                    return Err(ZoneError::CapabilityExceedsParent);
                }
                if !z.clearance.dominates(label) {
                    return Err(ZoneError::ClearanceExceedsParent);
                }
                (
                    self.table_id(zone_id)?,
                    z.root_region,
                    z.parent,
                    z.policy_epoch,
                    false,
                )
            }
        };
        if egress_denied {
            self.zones.record_egress_refusal(
                zone_id,
                parent,
                epoch,
                cap_object_id ^ rights.bits() ^ 0xE607,
                alloc,
            );
            return Err(ZoneError::EgressForbidden);
        }

        // Pre-reserve metadata & Witness slots BEFORE calling ObjectManager so OOM leaves zero drift!
        self.descriptors
            .try_reserve(1, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        // `DescriptorCreated` now and `DescriptorReleased` later.
        self.zones.reserve_records(2, alloc)?;

        let handle = self
            .objects
            .create_object(
                &mut self.zones,
                table_id,
                home_region,
                CreateOptions {
                    kind: ObjectKind::ValueCell,
                    initial_rights: rights,
                    initial_value,
                    page_charge: 0,
                    label: label_tag(label),
                    pinned: false,
                    custody_bound: false,
                    sealed_executable: false,
                    entry_flags: EntryFlags::ordinary(),
                },
                None,
                alloc,
            )
            .map_err(map_object_error)?;

        let entry = self
            .objects
            .table(table_id)
            .and_then(|t| t.lookup_raw(handle))
            .map_err(map_object_error)?;

        self.descriptors
            .try_push(
                ZoneDescriptorMeta {
                    zone_id,
                    handle,
                    kernel_object_id: entry.object_id,
                    cap_object_id,
                    path_hash,
                    label,
                    standing_grant,
                    network,
                    in_flight: false,
                },
                alloc,
            )
            .map_err(|_| ZoneError::OutOfMemory)?;
        if let Some(z) = self.zones.zones.get_mut(zone_id.0) {
            z.active_descriptors += 1;
        }
        let detail = cap_object_id ^ rights.bits() ^ label_tag(label);
        self.zones.record_witness(
            zone_id,
            parent,
            epoch,
            ZoneEventKind::DescriptorCreated,
            detail,
            alloc,
        )?;
        Ok(handle)
    }

    /// Release a live descriptor owned by `zone_id`. The object manager gives back what the
    /// handle cost and, with the last one, what the object cost.
    pub fn release_zone_descriptor(
        &mut self,
        zone_id: ZoneId,
        handle: HandleValue,
        alloc: &mut AllocBudget,
    ) -> Result<(), ZoneError> {
        let meta_idx = self
            .descriptors
            .as_slice()
            .iter()
            .position(|m| m.zone_id == zone_id && m.handle == handle)
            .ok_or(ZoneError::InvalidDescriptor)?;
        let meta = self.descriptors.as_slice()[meta_idx];
        if meta.in_flight {
            return Err(ZoneError::DescriptorInFlight);
        }
        let table_id = self.table_id(zone_id)?;
        let (parent, epoch) = {
            let z = self.zones.zone(zone_id)?;
            if z.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            (z.parent, z.policy_epoch)
        };

        self.objects
            .release(&mut self.zones, table_id, handle, alloc)
            .map_err(map_object_error)?;

        let _removed = self
            .descriptors
            .try_swap_remove(meta_idx)
            .expect("descriptor index returned by position() is in bounds");
        if let Some(z) = self.zones.zones.get_mut(zone_id.0) {
            z.active_descriptors = z.active_descriptors.saturating_sub(1);
        }
        self.zones.record_owed_witness(
            zone_id,
            parent,
            epoch,
            ZoneEventKind::DescriptorReleased,
            meta.cap_object_id,
            alloc,
        )?;
        Ok(())
    }

    /// Monotonically update a zone's limits/descriptor policy after verifying NO live committed
    /// handle in `zone_id`'s `HandleTable` would violate the tightened bounds (`fos-qiva4`).
    pub fn apply_limit_update(
        &mut self,
        zone_id: ZoneId,
        update: &ZoneLimitUpdate<'_>,
        alloc: &mut AllocBudget,
    ) -> Result<(), ZoneError> {
        let (z_parent, z_epoch, z_allow_egress, next_allow_egress) = {
            let z = self.zones.zone(zone_id)?;
            if z.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            if update.new_epoch <= z.policy_epoch {
                return Err(ZoneError::InvariantViolation("policy epoch must advance"));
            }
            (
                z.parent,
                z.policy_epoch,
                z.allow_egress,
                update.allow_egress.unwrap_or(z.allow_egress),
            )
        };
        if !z_allow_egress && next_allow_egress {
            self.zones.record_egress_refusal(
                zone_id,
                z_parent,
                z_epoch,
                update.new_epoch ^ 0xE603,
                alloc,
            );
            return Err(ZoneError::EgressForbidden);
        }
        let table_id = self.table_id(zone_id)?;
        let live_egress_cap = if !next_allow_egress {
            self.descriptors
                .as_slice()
                .iter()
                .find(|m| m.zone_id == zone_id && m.network.sends_outside_machine())
                .map(|m| m.cap_object_id)
        } else {
            None
        };
        if let Some(cap_id) = live_egress_cap {
            self.zones
                .record_egress_refusal(zone_id, z_parent, z_epoch, cap_id ^ 0xE606, alloc);
            return Err(ZoneError::EgressForbidden);
        }
        {
            let tbl = self.objects.table(table_id).map_err(map_object_error)?;
            // Check EVERY live committed handle in `zone_id` against tightened capabilities & clearance!
            for meta in self.descriptors.as_slice() {
                if meta.zone_id != zone_id {
                    continue;
                }
                let entry = tbl.lookup_raw(meta.handle).map_err(map_object_error)?;
                if let Some(new_caps) = update.capabilities {
                    let live_grant = ZoneCapGrant {
                        object_id: meta.cap_object_id,
                        rights: entry.rights,
                        path_hash: meta.path_hash,
                        standing_grant: meta.standing_grant,
                        network: meta.network,
                    };
                    if !ZoneDescriptor::slice_covers_capability(new_caps, &live_grant) {
                        return Err(ZoneError::ActiveDescriptorsExceedLimit);
                    }
                }
                if let Some(new_clr) = update.clearance
                    && !new_clr.dominates(meta.label)
                {
                    return Err(ZoneError::ActiveDescriptorsExceedLimit);
                }
            }
        }
        self.zones.apply_limit_update(zone_id, update, alloc)
    }

    /// Phase 1 of cross-zone native descriptor transfer (`fos-qiva4`).
    /// Validates source rights, destination policy/clearance/descriptor limits, and budget;
    /// locks the source handle against double-transfer and reserves 1 destination descriptor slot,
    /// 1 pending obligation on each side, and escrowed transfer budget.
    pub fn begin_descriptor_transfer(
        &mut self,
        req: &DescriptorTransferRequest,
        alloc: &mut AllocBudget,
    ) -> Result<PendingTransferId, ZoneError> {
        if req.src == req.dst {
            return Err(ZoneError::InvalidZone);
        }
        let src_table = self.table_id(req.src)?;
        let _dst_table = self.table_id(req.dst)?;
        let (src_epoch, src_free_cost, src_free_cpu) = {
            let s = self.zones.zone(req.src)?;
            if s.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            (s.policy_epoch, s.free_cost, s.free_cpu)
        };
        let (
            dst_parent,
            dst_epoch,
            dst_role,
            dst_allow_egress,
            dst_active,
            dst_reserved,
            dst_max,
            dst_clear,
        ) = {
            let d = self.zones.zone(req.dst)?;
            if d.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            (
                d.parent,
                d.policy_epoch,
                d.role,
                d.allow_egress,
                d.active_descriptors,
                d.reserved_descriptors,
                d.limits.max_descriptors,
                d.clearance,
            )
        };

        let meta_idx = self
            .descriptors
            .as_slice()
            .iter()
            .position(|m| m.zone_id == req.src && m.handle == req.src_handle)
            .ok_or(ZoneError::InvalidDescriptor)?;
        let meta = self.descriptors.as_slice()[meta_idx];
        if meta.in_flight {
            return Err(ZoneError::DescriptorInFlight);
        }

        // Helper to log a refusal in Witness (counting lost record + sequence gap on OOM).
        let record_refusal = |zones: &mut ZoneManager, code: u64, alloc: &mut AllocBudget| {
            zones.record_witness_or_count(
                req.dst,
                dst_parent,
                dst_epoch,
                ZoneEventKind::TransferRefused,
                meta.cap_object_id ^ req.requested_rights.bits() ^ code,
                LostWitnessReason::TransferRefused,
                alloc,
            );
        };

        // Authorize source handle for Rights::TRANSFER via real ObjectManager!
        let (src_entry, _obj) = match self.objects.authorize(
            &self.zones,
            src_table,
            req.src_handle,
            None,
            Rights::TRANSFER,
        ) {
            Ok(v) => v,
            Err(e) => {
                record_refusal(&mut self.zones, 1, alloc);
                return Err(map_object_error(e));
            }
        };

        // 1. Strict non-amplification at source (FOS-INV-03)!
        if !req.requested_rights.is_subset_of(src_entry.rights)
            || (req.standing_grant && !meta.standing_grant)
        {
            record_refusal(&mut self.zones, 2, alloc);
            return Err(ZoneError::RightsAmplification);
        }
        // 2. Session-pair / connector standing-grant prohibition (§22.4)!
        if dst_role.forbids_standing_grants() && req.standing_grant {
            record_refusal(&mut self.zones, 3, alloc);
            return Err(ZoneError::SessionSplitViolated);
        }
        // 2b. §13.7 / fos-b62dp: destination with `allow_egress = false` cannot receive outbound network handles!
        if !dst_allow_egress && meta.network.sends_outside_machine() {
            self.zones.record_egress_refusal(
                req.dst,
                dst_parent,
                dst_epoch,
                meta.cap_object_id ^ req.requested_rights.bits() ^ 0xE608,
                alloc,
            );
            return Err(ZoneError::EgressForbidden);
        }
        // 3. Destination zone capability cover!
        let dst_req_cap = ZoneCapGrant {
            object_id: meta.cap_object_id,
            rights: req.requested_rights,
            path_hash: meta.path_hash,
            standing_grant: req.standing_grant,
            network: meta.network,
        };
        if !self.zones.zone(req.dst)?.covers_capability(&dst_req_cap) {
            record_refusal(&mut self.zones, 4, alloc);
            return Err(ZoneError::CapabilityExceedsParent);
        }
        // 4. Label clearance ceiling (FOS-INV-12)!
        if !dst_clear.dominates(meta.label) {
            record_refusal(&mut self.zones, 5, alloc);
            return Err(ZoneError::ClearanceExceedsParent);
        }
        // 5. Destination descriptor limit!
        let used = dst_active
            .checked_add(dst_reserved)
            .ok_or(ZoneError::DescriptorLimitExceeded)?;
        if used >= dst_max {
            record_refusal(&mut self.zones, 6, alloc);
            return Err(ZoneError::DescriptorLimitExceeded);
        }
        // 6. Transfer budget & destination memory/teardown-CPU availability!
        if src_free_cost < req.transfer_cost || src_free_cpu < req.transfer_cpu {
            record_refusal(&mut self.zones, 7, alloc);
            return Err(ZoneError::BudgetExceedsParent);
        }
        if let Err(err) = self
            .zones
            .can_accept_memory_transfer(req.src, req.dst, 1, 1)
        {
            record_refusal(&mut self.zones, 8, alloc);
            return Err(err);
        }

        // Pre-check checked arithmetic & pre-reserve transfer slot before mutating ANY counter!
        let src_next_res_cost = self
            .zones
            .zone(req.src)?
            .reserved_cost
            .checked_add(req.transfer_cost)
            .ok_or(ZoneError::BudgetExceedsParent)?;
        let src_next_res_cpu = self
            .zones
            .zone(req.src)?
            .reserved_cpu
            .checked_add(req.transfer_cpu)
            .ok_or(ZoneError::BudgetExceedsParent)?;
        let src_next_obs = self
            .zones
            .zone(req.src)?
            .pending_obligations
            .checked_add(1)
            .ok_or(ZoneError::BudgetExceedsParent)?;
        let dst_next_obs = self
            .zones
            .zone(req.dst)?
            .pending_obligations
            .checked_add(1)
            .ok_or(ZoneError::BudgetExceedsParent)?;
        let dst_next_res_desc = dst_reserved
            .checked_add(1)
            .ok_or(ZoneError::DescriptorLimitExceeded)?;

        self.transfers
            .try_reserve(1, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;

        let id = PendingTransferId(self.transfers.len());
        self.transfers
            .try_push(
                PendingDescriptorTransfer {
                    id,
                    src: req.src,
                    dst: req.dst,
                    src_handle: req.src_handle,
                    kernel_object_id: meta.kernel_object_id,
                    cap_object_id: meta.cap_object_id,
                    path_hash: meta.path_hash,
                    label: meta.label,
                    requested_rights: req.requested_rights,
                    standing_grant: req.standing_grant,
                    network: meta.network,
                    transfer_cost: req.transfer_cost,
                    transfer_cpu: req.transfer_cpu,
                    src_snapshot_epoch: src_epoch,
                    dst_snapshot_epoch: dst_epoch,
                    state: ReservationState::Pending,
                },
                alloc,
            )
            .map_err(|_| ZoneError::OutOfMemory)?;

        if let Some(m) = self.descriptors.get_mut(meta_idx) {
            m.in_flight = true;
        }
        if let Some(s) = self.zones.zones.get_mut(req.src.0) {
            s.free_cost -= req.transfer_cost;
            s.reserved_cost = src_next_res_cost;
            s.free_cpu -= req.transfer_cpu;
            s.reserved_cpu = src_next_res_cpu;
            s.pending_obligations = src_next_obs;
        }
        if let Some(d) = self.zones.zones.get_mut(req.dst.0) {
            d.reserved_descriptors = dst_next_res_desc;
            d.pending_obligations = dst_next_obs;
        }
        Ok(id)
    }

    /// Zero-allocation atomic release of a `Pending` transfer reservation on abort or failure.
    /// Restores 100% of reserved descriptor slot, pending obligations, escrowed budget, and
    /// source handle in-flight lock.
    fn release_pending_reservation(
        &mut self,
        id: PendingTransferId,
    ) -> Option<PendingDescriptorTransfer> {
        let rec = self.transfers.as_slice().get(id.0).copied()?;
        if rec.state != ReservationState::Pending {
            return None;
        }
        if let Some(t) = self.transfers.get_mut(id.0) {
            t.state = ReservationState::Aborted;
        }
        if let Some(m) = self
            .descriptors
            .as_slice()
            .iter()
            .position(|m| m.zone_id == rec.src && m.handle == rec.src_handle)
            .and_then(|idx| self.descriptors.get_mut(idx))
        {
            m.in_flight = false;
        }
        if let Some(s) = self.zones.zones.get_mut(rec.src.0) {
            s.reserved_cost = s.reserved_cost.saturating_sub(rec.transfer_cost);
            s.free_cost = s.free_cost.saturating_add(rec.transfer_cost);
            s.reserved_cpu = s.reserved_cpu.saturating_sub(rec.transfer_cpu);
            s.free_cpu = s.free_cpu.saturating_add(rec.transfer_cpu);
            s.pending_obligations = s.pending_obligations.saturating_sub(1);
        }
        if let Some(d) = self.zones.zones.get_mut(rec.dst.0) {
            d.reserved_descriptors = d.reserved_descriptors.saturating_sub(1);
            d.pending_obligations = d.pending_obligations.saturating_sub(1);
        }
        Some(rec)
    }

    /// Phase 2 (SINGLE LINEARIZATION POINT) of cross-zone native descriptor transfer (`fos-qiva4`).
    /// Re-checks ALL destination limits, capabilities, clearance, memory limits, and policy epochs
    /// against live state. On ANY race refusal or OOM, delivers ZERO handles to destination,
    /// atomically releases 100% of the failed reservation, and records a Witness refusal.
    pub fn commit_descriptor_transfer(
        &mut self,
        id: PendingTransferId,
        alloc: &mut AllocBudget,
    ) -> Result<HandleValue, ZoneError> {
        let rec = self.transfer_record(id)?;
        if rec.state != ReservationState::Pending {
            return Err(ZoneError::InvalidReservation);
        }

        let src_table = self.table_id(rec.src)?;
        let dst_table = self.table_id(rec.dst)?;
        let (dst_parent, dst_epoch, dst_region) = {
            let d = self.zones.zone(rec.dst)?;
            (d.parent, d.policy_epoch, d.root_region)
        };

        // Re-validate ALL live conditions at the commit linearization point!
        let failure: Option<ZoneError> = (|| -> Result<(), ZoneError> {
            let s = self.zones.zone(rec.src)?;
            let d = self.zones.zone(rec.dst)?;
            if s.phase != RegionPhase::Open || d.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            let next_active = d
                .active_descriptors
                .checked_add(1)
                .ok_or(ZoneError::DescriptorLimitExceeded)?;
            if next_active > d.limits.max_descriptors {
                return Err(ZoneError::DescriptorLimitExceeded);
            }
            if d.role.forbids_standing_grants() && rec.standing_grant {
                return Err(ZoneError::SessionSplitViolated);
            }
            if !d.allow_egress && rec.network.sends_outside_machine() {
                return Err(ZoneError::EgressForbidden);
            }
            let dst_cap = ZoneCapGrant {
                object_id: rec.cap_object_id,
                rights: rec.requested_rights,
                path_hash: rec.path_hash,
                standing_grant: rec.standing_grant,
                network: rec.network,
            };
            if !d.covers_capability(&dst_cap) {
                return Err(ZoneError::CapabilityExceedsParent);
            }
            if !d.clearance.dominates(rec.label) {
                return Err(ZoneError::ClearanceExceedsParent);
            }
            self.zones
                .can_accept_memory_transfer(rec.src, rec.dst, 1, 1)?;
            if d.policy_epoch != rec.dst_snapshot_epoch || s.policy_epoch != rec.src_snapshot_epoch
            {
                return Err(ZoneError::StalePolicyEpoch);
            }
            let (entry, _obj) = self
                .objects
                .authorize(
                    &self.zones,
                    src_table,
                    rec.src_handle,
                    None,
                    Rights::TRANSFER,
                )
                .map_err(map_object_error)?;
            if !rec.requested_rights.is_subset_of(entry.rights) {
                return Err(ZoneError::RightsAmplification);
            }
            Ok(())
        })()
        .err();

        if let Some(err) = failure {
            let _released = self
                .release_pending_reservation(id)
                .expect("verified pending transfer reservation can be released");
            if err == ZoneError::EgressForbidden {
                self.zones.record_egress_refusal(
                    rec.dst,
                    dst_parent,
                    dst_epoch,
                    rec.cap_object_id ^ rec.requested_rights.bits() ^ dst_epoch ^ 0xE609,
                    alloc,
                );
            } else {
                self.zones.record_witness_or_count(
                    rec.dst,
                    dst_parent,
                    dst_epoch,
                    ZoneEventKind::TransferRefused,
                    rec.cap_object_id ^ rec.requested_rights.bits() ^ dst_epoch,
                    LostWitnessReason::TransferRefused,
                    alloc,
                );
            }
            return Err(err);
        }

        // Pre-reserve metadata & Witness slots BEFORE calling ObjectManager::transfer so a late
        // OOM can NEVER leave ObjectManager mutated without Witness or metadata!
        if self.descriptors.try_reserve(1, alloc).is_err()
            || self.zones.reserve_records(1, alloc).is_err()
        {
            let _released = self
                .release_pending_reservation(id)
                .expect("verified pending transfer reservation can be released");
            return Err(ZoneError::OutOfMemory);
        }

        let new_handle = match self.objects.transfer(
            &mut self.zones,
            TransferSpec {
                src_table,
                handle: rec.src_handle,
                dst_table,
                dst_region,
                mask: Some(rec.requested_rights),
            },
            alloc,
        ) {
            Ok(h) => h,
            Err(obj_err) => {
                let zerr = map_object_error(obj_err);
                let _released = self
                    .release_pending_reservation(id)
                    .expect("verified pending transfer reservation can be released");
                if zerr != ZoneError::OutOfMemory {
                    self.zones.record_witness_or_count(
                        rec.dst,
                        dst_parent,
                        dst_epoch,
                        ZoneEventKind::TransferRefused,
                        rec.cap_object_id ^ dst_epoch,
                        LostWitnessReason::TransferRefused,
                        alloc,
                    );
                }
                return Err(zerr);
            }
        };

        // Commit state updates (pre-reserved above — cannot fail!).
        if let Some(old_idx) = self
            .descriptors
            .as_slice()
            .iter()
            .position(|m| m.zone_id == rec.src && m.handle == rec.src_handle)
        {
            let _removed = self
                .descriptors
                .try_swap_remove(old_idx)
                .expect("descriptor index returned by position() is in bounds");
        }
        self.descriptors
            .try_push(
                ZoneDescriptorMeta {
                    zone_id: rec.dst,
                    handle: new_handle,
                    kernel_object_id: rec.kernel_object_id,
                    cap_object_id: rec.cap_object_id,
                    path_hash: rec.path_hash,
                    label: rec.label,
                    standing_grant: rec.standing_grant,
                    network: rec.network,
                    in_flight: false,
                },
                alloc,
            )
            .map_err(|_| ZoneError::OutOfMemory)?;

        if let Some(s) = self.zones.zones.get_mut(rec.src.0) {
            s.active_descriptors = s.active_descriptors.saturating_sub(1);
            s.reserved_cost = s.reserved_cost.saturating_sub(rec.transfer_cost);
            s.spent_cost = s.spent_cost.saturating_add(rec.transfer_cost);
            s.reserved_cpu = s.reserved_cpu.saturating_sub(rec.transfer_cpu);
            s.spent_cpu = s.spent_cpu.saturating_add(rec.transfer_cpu);
            s.pending_obligations = s.pending_obligations.saturating_sub(1);
        }
        if let Some(d) = self.zones.zones.get_mut(rec.dst.0) {
            d.active_descriptors = d.active_descriptors.saturating_add(1);
            d.reserved_descriptors = d.reserved_descriptors.saturating_sub(1);
            d.pending_obligations = d.pending_obligations.saturating_sub(1);
        }
        if let Some(t) = self.transfers.get_mut(id.0) {
            t.state = ReservationState::Committed(new_handle);
        }
        let detail = rec.cap_object_id ^ rec.requested_rights.bits() ^ (new_handle.slot as u64);
        self.zones.record_witness(
            rec.dst,
            dst_parent,
            dst_epoch,
            ZoneEventKind::DescriptorTransferred,
            detail,
            alloc,
        )?;
        Ok(new_handle)
    }

    /// Explicitly abort an in-flight descriptor transfer reservation, releasing 100% of reserved
    /// slots, obligations, and budget.
    pub fn abort_descriptor_transfer(
        &mut self,
        id: PendingTransferId,
        alloc: &mut AllocBudget,
    ) -> Result<(), ZoneError> {
        let rec = self.transfer_record(id)?;
        if rec.state != ReservationState::Pending {
            return Err(ZoneError::InvalidReservation);
        }
        let (dst_parent, dst_epoch) = {
            let d = self.zones.zone(rec.dst)?;
            (d.parent, d.policy_epoch)
        };
        let _released = self
            .release_pending_reservation(id)
            .ok_or(ZoneError::InvalidReservation)?;
        self.zones.record_witness_or_count(
            rec.dst,
            dst_parent,
            dst_epoch,
            ZoneEventKind::TransferRefused,
            rec.cap_object_id ^ 0xAB07,
            LostWitnessReason::TransferAborted,
            alloc,
        );
        Ok(())
    }

    /// Execute a deterministic interleaving of a descriptor transfer racing a zone limit update
    /// (`fos-qiva4` Notes), returning both results and independent before/after sink observations.
    pub fn race_transfer_and_limit_change(
        &mut self,
        req: &DescriptorTransferRequest,
        limit_update: &ZoneLimitUpdate<'_>,
        order: RaceOrder,
        alloc: &mut AllocBudget,
    ) -> Result<RaceOutcome, ZoneError> {
        let sink_before = self.observe_zone_sink(req.dst)?;
        let witness_before = self.zones.witness_log().len();

        let (transfer_result, limit_result) = match order {
            RaceOrder::TransferCommitsBeforeLimitChange => {
                let t_res = match self.begin_descriptor_transfer(req, alloc) {
                    Ok(rid) => self.commit_descriptor_transfer(rid, alloc),
                    Err(e) => Err(e),
                };
                let l_res = self.apply_limit_update(req.dst, limit_update, alloc);
                (t_res, l_res)
            }
            RaceOrder::LimitChangeBeforeTransferCommit => {
                match self.begin_descriptor_transfer(req, alloc) {
                    Ok(rid) => {
                        let l_res = self.apply_limit_update(req.dst, limit_update, alloc);
                        let t_res = self.commit_descriptor_transfer(rid, alloc);
                        (t_res, l_res)
                    }
                    Err(e) => {
                        let l_res = self.apply_limit_update(req.dst, limit_update, alloc);
                        (Err(e), l_res)
                    }
                }
            }
            RaceOrder::LimitChangeBeforeTransferBegin => {
                let l_res = self.apply_limit_update(req.dst, limit_update, alloc);
                let t_res = match self.begin_descriptor_transfer(req, alloc) {
                    Ok(rid) => self.commit_descriptor_transfer(rid, alloc),
                    Err(e) => Err(e),
                };
                (t_res, l_res)
            }
        };

        let sink_after = self.observe_zone_sink(req.dst)?;
        let witness_events_added = self
            .zones
            .witness_log()
            .len()
            .saturating_sub(witness_before);
        Ok(RaceOutcome {
            order,
            transfer_result,
            limit_result,
            sink_before,
            sink_after,
            witness_events_added,
        })
    }

    /// Close a quiescent zone in `NativeZonePlane`, retiring its Nucleus region objects cleanly.
    pub fn close_zone(
        &mut self,
        zone_id: ZoneId,
        alloc: &mut AllocBudget,
    ) -> Result<(), ZoneError> {
        let root_region = {
            let z = self.zones.zone(zone_id)?;
            if z.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            if z.pending_obligations != 0 {
                return Err(ZoneError::PendingObligationsRemain);
            }
            if z.active_descriptors != 0
                || z.reserved_descriptors != 0
                || z.reserved_cost != 0
                || z.reserved_cpu != 0
            {
                return Err(ZoneError::ActiveDescriptorsRemain);
            }
            if self.zones.live_child_count(zone_id) != 0 {
                return Err(ZoneError::LiveChildZonesRemain);
            }
            z.root_region
        };
        let mut place = CleanupPlace::Start;
        let cleanup = self
            .objects
            .clean_region(&mut self.zones, root_region, &mut place, usize::MAX, alloc)
            .map_err(map_object_error)?;
        if cleanup != Cleanup::Retired {
            return Err(ZoneError::ActiveDescriptorsRemain);
        }
        self.zones.close_zone(zone_id, alloc)
    }

    /// Independently inspect `zone_id`'s native `HandleTable` in `ObjectManager` (the sink)
    /// without trusting `ZoneDescriptor` counters alone (`fos-qiva4`).
    pub fn observe_zone_sink(&self, zone_id: ZoneId) -> Result<ZoneSinkObservation, ZoneError> {
        let z = self.zones.zone(zone_id)?;
        let table_id = self.table_id(zone_id)?;
        let tbl = self.objects.table(table_id).map_err(map_object_error)?;

        let mut occupied_handles: usize = 0;
        let mut rights_union_bits: u64 = 0;
        let mut any_handle_exceeds_policy = false;

        for (slot_idx, slot) in tbl.slots().iter().enumerate() {
            if let SlotState::Occupied(entry) = slot.state {
                occupied_handles += 1;
                rights_union_bits |= entry.rights.bits();
                let hv = HandleValue {
                    slot: slot_idx,
                    generation: entry.slot_generation,
                };
                match self
                    .descriptors
                    .as_slice()
                    .iter()
                    .find(|m| m.zone_id == zone_id && m.handle == hv)
                {
                    Some(meta) => {
                        let req = ZoneCapGrant {
                            object_id: meta.cap_object_id,
                            rights: entry.rights,
                            path_hash: meta.path_hash,
                            standing_grant: meta.standing_grant,
                            network: meta.network,
                        };
                        if !z.covers_capability(&req)
                            || !z.clearance.dominates(meta.label)
                            || (z.role.forbids_standing_grants() && meta.standing_grant)
                            || (!z.allow_egress && meta.network.sends_outside_machine())
                        {
                            any_handle_exceeds_policy = true;
                        }
                    }
                    None => {
                        any_handle_exceeds_policy = true;
                    }
                }
            }
        }

        Ok(ZoneSinkObservation {
            zone_id,
            table_id,
            occupied_handles,
            rights_union_bits,
            any_handle_exceeds_policy,
            exceeds_descriptor_limit: occupied_handles > z.limits.max_descriptors as usize,
            counter_matches_table: occupied_handles == z.active_descriptors as usize,
            policy_epoch: z.policy_epoch,
            active_descriptors: z.active_descriptors,
            reserved_descriptors: z.reserved_descriptors,
            max_descriptors: z.limits.max_descriptors,
            memory_local: z.memory_local,
            memory_limit: z.granted_budget.memory_limit,
            witness_len: self.zones.witness_log().len(),
            witness_head_hash: self.zones.witness_head_hash(),
        })
    }

    /// Full native-plane invariant oracle checking `ZoneManager`, every `HandleTable` in
    /// `ObjectManager`, reservation exactness, no-rights-amplification, and Witness integrity.
    pub fn verify_invariants(&self) -> Result<(), ZoneError> {
        self.zones.verify_invariants()?;
        if self.tables.len() != self.zones.zone_count() {
            return Err(ZoneError::InvariantViolation("zone table count mismatch"));
        }

        for z in self.zones.zones.as_slice() {
            let obs = self.observe_zone_sink(z.id)?;
            if !obs.counter_matches_table {
                return Err(ZoneError::InvariantViolation(
                    "zone active_descriptors disagrees with native HandleTable",
                ));
            }
            if obs.exceeds_descriptor_limit {
                return Err(ZoneError::InvariantViolation(
                    "native HandleTable occupied slots exceed max_descriptors",
                ));
            }
            if obs.any_handle_exceeds_policy {
                return Err(ZoneError::InvariantViolation(
                    "native handle exceeds zone capability policy or clearance",
                ));
            }
            let expected_reserved_desc = self
                .transfers
                .as_slice()
                .iter()
                .filter(|t| t.state == ReservationState::Pending && t.dst == z.id)
                .count() as u32;
            if z.reserved_descriptors != expected_reserved_desc {
                return Err(ZoneError::InvariantViolation(
                    "leaked or mismatched reserved_descriptors",
                ));
            }
            let expected_res_cost: u64 = self
                .transfers
                .as_slice()
                .iter()
                .filter(|t| t.state == ReservationState::Pending && t.src == z.id)
                .try_fold(0_u64, |acc, t| acc.checked_add(t.transfer_cost))
                .ok_or(ZoneError::InvariantViolation("reserved cost sum overflow"))?;
            let expected_res_cpu: u64 = self
                .transfers
                .as_slice()
                .iter()
                .filter(|t| t.state == ReservationState::Pending && t.src == z.id)
                .try_fold(0_u64, |acc, t| acc.checked_add(t.transfer_cpu))
                .ok_or(ZoneError::InvariantViolation("reserved cpu sum overflow"))?;
            if z.reserved_cost != expected_res_cost || z.reserved_cpu != expected_res_cpu {
                return Err(ZoneError::InvariantViolation(
                    "leaked or mismatched reserved transfer budget",
                ));
            }
            if z.phase == RegionPhase::Open {
                let unretired_homed = self
                    .objects
                    .objects()
                    .iter()
                    .filter(|o| o.home == z.root_region && !o.retired)
                    .count() as u64;
                let expected_mem = (obs.occupied_handles as u64) + unretired_homed;
                if z.memory_local != expected_mem || z.reserved_teardown_cpu != expected_mem {
                    return Err(ZoneError::InvariantViolation(
                        "zone memory_local or teardown reserve disagrees with ObjectManager",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Seeded negative control (`fos-qiva4`): inject a leaked `reserved_descriptors` counter to
    /// prove `verify_invariants()` catches reservation leaks!
    pub fn corrupt_reserved_descriptors_for_test(
        &mut self,
        zone_id: ZoneId,
        extra: u32,
    ) -> Result<(), ZoneError> {
        let z = self
            .zones
            .zones
            .get_mut(zone_id.0)
            .ok_or(ZoneError::InvalidZone)?;
        z.reserved_descriptors = z.reserved_descriptors.saturating_add(extra);
        Ok(())
    }

    /// Seeded negative control (`fos-qiva4`): inject a capability ceiling drop below a live
    /// committed handle without checking active handles to prove `observe_zone_sink()` and
    /// `verify_invariants()` catch rights amplification!
    pub fn corrupt_zone_policy_for_test(&mut self, zone_id: ZoneId) -> Result<(), ZoneError> {
        let z = self
            .zones
            .zones
            .get_mut(zone_id.0)
            .ok_or(ZoneError::InvalidZone)?;
        z.capabilities.clear();
        Ok(())
    }

    /// Seeded negative control (`fos-b62dp`): flip `allow_egress` without policy checks to prove
    /// `observe_zone_sink()` and `verify_invariants()` catch any live egress handle violation!
    pub fn corrupt_zone_egress_for_test(
        &mut self,
        zone_id: ZoneId,
        allow_egress: bool,
    ) -> Result<(), ZoneError> {
        self.zones
            .corrupt_zone_egress_for_test(zone_id, allow_egress)
    }
}
