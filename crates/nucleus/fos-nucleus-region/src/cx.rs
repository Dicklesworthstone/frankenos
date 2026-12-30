//! `NUC.13 G1` (`fos-u7st2`: `fos-7lj5`, `fos-mowf`, `fos-2sxk`):
//! Principal objects, `Cx` objects, monotonic derivation (`cx_derive`), scoped
//! `cx_enter`/`cx_exit`, single-use delegation `cx_adopt` with guest accounting
//! and caller-budget charging, §A.6 `CxWire` encoding/validation, stale-generation
//! fencing, and `FOS-INV-19` attribution-completeness oracle (`plan §7.6`, `§A.6`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use crate::CancelKind;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::RegionId;

pub const MAX_CHAIN_DEPTH: usize = 8;
pub const CX_WIRE_VERSION: u32 = 1;
pub const DEADLINE_NEVER: u64 = u64::MAX;

/// Encoded byte length of a fixed-layout §A.6 `CxWire` frame.
/// 4 (version) + 16 (trace_id) + 8 (span) + 1 (chain_len) + 8 * (4 + 8 + 8) (chain)
/// + 8 (zone) + 8 (region) + 8 (deadline) + 1 (priority) + 8 (cost) + 8 (cpu)
/// + 2 + 2 + 4 + 8 + 8 (labels) + 4 (effects) + 8 (policy_epoch) + 1 (mode)
/// + 1 (cancel) + 1 (depth) = 269 bytes.
pub const CX_WIRE_BYTES: usize = 269;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrincipalKind {
    System = 0,
    Human = 1,
    Agent = 2,
    Service = 3,
}

/// Generation-stamped principal reference (`fos-mowf`): slot reuse strictly increments `generation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PrincipalRef {
    pub slot: u32,
    pub generation: u64,
    pub stable_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrincipalChain {
    pub entries: [PrincipalRef; MAX_CHAIN_DEPTH],
    pub len: u8,
}

impl Default for PrincipalChain {
    fn default() -> Self {
        Self::empty()
    }
}

impl PrincipalChain {
    pub const fn empty() -> Self {
        Self {
            entries: [PrincipalRef {
                slot: 0,
                generation: 0,
                stable_id: 0,
            }; MAX_CHAIN_DEPTH],
            len: 0,
        }
    }

    pub fn from_root(root: PrincipalRef) -> Self {
        let mut chain = Self::empty();
        chain.entries[0] = root;
        chain.len = 1;
        chain
    }

    pub fn as_slice(&self) -> &[PrincipalRef] {
        &self.entries[..usize::from(self.len).min(MAX_CHAIN_DEPTH)]
    }

    pub fn root(&self) -> Option<PrincipalRef> {
        if self.len > 0 {
            Some(self.entries[0])
        } else {
            None
        }
    }

    pub fn leaf(&self) -> Option<PrincipalRef> {
        let n = usize::from(self.len);
        if n > 0 && n <= MAX_CHAIN_DEPTH {
            Some(self.entries[n - 1])
        } else {
            None
        }
    }

    pub fn with_appended(&self, next: PrincipalRef) -> Result<Self, CxError> {
        let n = usize::from(self.len);
        if n >= MAX_CHAIN_DEPTH {
            return Err(CxError::DelegationDepthExceeded);
        }
        let mut out = *self;
        out.entries[n] = next;
        out.len = (n + 1) as u8;
        Ok(out)
    }
}

/// Coarse §7.6 effect-class capability bitmask generalizing asupersync's five-entry row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct EffectMask(pub u32);

impl EffectMask {
    pub const NONE: Self = Self(0);
    pub const TIME: Self = Self(1 << 0);
    pub const ENTROPY: Self = Self(1 << 1);
    pub const IO: Self = Self(1 << 2);
    pub const NETWORK: Self = Self(1 << 3);
    pub const SPAWN: Self = Self(1 << 4);
    pub const ALL: Self = Self((1 << 5) - 1);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn contains(self, subset: Self) -> bool {
        (self.0 & subset.0) == subset.0
    }
}

/// Confidentiality / integrity / taint label lattice (`§7.6`, `§22.6`).
/// Joining raises confidentiality (`max`), raises taint (`|`), and lowers integrity (`min`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct LabelSet {
    pub confidentiality: u16,
    pub integrity: u16,
    pub taint: u32,
    pub interned_id: u64,
    pub epoch: u64,
}

impl LabelSet {
    pub const fn new(confidentiality: u16, integrity: u16, taint: u32, epoch: u64) -> Self {
        let id = Self::compute_interned_id(confidentiality, integrity, taint, epoch);
        Self {
            confidentiality,
            integrity,
            taint,
            interned_id: id,
            epoch,
        }
    }

    const fn compute_interned_id(conf: u16, integ: u16, taint: u32, epoch: u64) -> u64 {
        let lo = ((conf as u64) << 48) | ((integ as u64) << 32) | (taint as u64);
        lo ^ epoch.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15
    }

    pub const fn join(self, other: Self) -> Self {
        let conf = if self.confidentiality >= other.confidentiality {
            self.confidentiality
        } else {
            other.confidentiality
        };
        let integ = if self.integrity <= other.integrity {
            self.integrity
        } else {
            other.integrity
        };
        let taint = self.taint | other.taint;
        let epoch = if self.epoch >= other.epoch {
            self.epoch
        } else {
            other.epoch
        };
        Self::new(conf, integ, taint, epoch)
    }

    /// True iff `self` is at least as restrictive as `base` (no label downgrade).
    pub const fn dominates(self, base: Self) -> bool {
        self.confidentiality >= base.confidentiality
            && self.integrity <= base.integrity
            && (self.taint & base.taint) == base.taint
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnforcementMode {
    Strict = 0,
    Hardened = 1,
}

impl EnforcementMode {
    fn from_u8(v: u8) -> Result<Self, CxError> {
        match v {
            0 => Ok(Self::Strict),
            1 => Ok(Self::Hardened),
            _ => Err(CxError::MalformedWire),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CxId {
    pub slot: u32,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegationTokenId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CxError {
    OutOfMemory,
    InvalidPrincipal,
    StalePrincipalGeneration,
    ForgedWireIdentity,
    WireConfersNoAuthority,
    MalformedWire,
    InvalidCx,
    CxRevoked,
    CxCancelled(CancelKind),
    WideningRefused,
    DelegationDepthExceeded,
    PolicyEpochMismatch,
    TokenNotFound,
    TokenAlreadyConsumed,
    TokenRevoked,
    ServerPrincipalMismatch,
    BudgetExhausted,
    NoActiveCx,
    AttributionMismatch {
        attributed_cost: u64,
        total_cost: u64,
        attributed_cpu: u64,
        total_cpu: u64,
    },
    LeakedGuestCount {
        region: RegionId,
        guests: u32,
    },
}

/// §A.6 readable projection of a `Cx`. Information only: writing a `CxWire` confers no authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CxWire {
    pub version: u32,
    pub trace_id: u128,
    pub span: u64,
    pub principal_chain: PrincipalChain,
    pub zone: u64,
    pub region: RegionId,
    pub deadline: u64,
    pub priority: u8,
    pub budget_cost: u64,
    pub budget_cpu: u64,
    pub labels: LabelSet,
    pub effects: EffectMask,
    pub policy_epoch: u64,
    pub mode: EnforcementMode,
    pub cancel: Option<CancelKind>,
    pub depth: u8,
}

fn encode_cancel(c: Option<CancelKind>) -> u8 {
    match c {
        None => 0,
        Some(CancelKind::User) => 1,
        Some(CancelKind::Deadline) => 2,
        Some(CancelKind::CostBudget) => 3,
        Some(CancelKind::ParentCancelled) => 4,
        Some(CancelKind::Timeout) => 5,
        Some(CancelKind::PollQuota) => 6,
        Some(CancelKind::FailFast) => 7,
        Some(CancelKind::RaceLost) => 8,
        Some(CancelKind::LinkedExit) => 9,
        Some(CancelKind::ResourceUnavailable) => 10,
        Some(CancelKind::Shutdown) => 11,
    }
}

fn decode_cancel(v: u8) -> Result<Option<CancelKind>, CxError> {
    match v {
        0 => Ok(None),
        1 => Ok(Some(CancelKind::User)),
        2 => Ok(Some(CancelKind::Deadline)),
        3 => Ok(Some(CancelKind::CostBudget)),
        4 => Ok(Some(CancelKind::ParentCancelled)),
        5 => Ok(Some(CancelKind::Timeout)),
        6 => Ok(Some(CancelKind::PollQuota)),
        7 => Ok(Some(CancelKind::FailFast)),
        8 => Ok(Some(CancelKind::RaceLost)),
        9 => Ok(Some(CancelKind::LinkedExit)),
        10 => Ok(Some(CancelKind::ResourceUnavailable)),
        11 => Ok(Some(CancelKind::Shutdown)),
        _ => Err(CxError::MalformedWire),
    }
}

impl CxWire {
    pub fn encode_bytes(&self) -> [u8; CX_WIRE_BYTES] {
        let mut buf = [0u8; CX_WIRE_BYTES];
        let mut pos = 0usize;
        let mut put = |bytes: &[u8]| {
            buf[pos..pos + bytes.len()].copy_from_slice(bytes);
            pos += bytes.len();
        };
        put(&self.version.to_le_bytes());
        put(&self.trace_id.to_le_bytes());
        put(&self.span.to_le_bytes());
        put(&[self.principal_chain.len]);
        for entry in &self.principal_chain.entries {
            put(&entry.slot.to_le_bytes());
            put(&entry.generation.to_le_bytes());
            put(&entry.stable_id.to_le_bytes());
        }
        put(&self.zone.to_le_bytes());
        put(&(self.region as u64).to_le_bytes());
        put(&self.deadline.to_le_bytes());
        put(&[self.priority]);
        put(&self.budget_cost.to_le_bytes());
        put(&self.budget_cpu.to_le_bytes());
        put(&self.labels.confidentiality.to_le_bytes());
        put(&self.labels.integrity.to_le_bytes());
        put(&self.labels.taint.to_le_bytes());
        put(&self.labels.interned_id.to_le_bytes());
        put(&self.labels.epoch.to_le_bytes());
        put(&self.effects.0.to_le_bytes());
        put(&self.policy_epoch.to_le_bytes());
        put(&[self.mode as u8]);
        put(&[encode_cancel(self.cancel)]);
        put(&[self.depth]);
        debug_assert_eq!(pos, CX_WIRE_BYTES);
        buf
    }

    pub fn decode_bytes(raw: &[u8]) -> Result<Self, CxError> {
        if raw.len() != CX_WIRE_BYTES {
            return Err(CxError::MalformedWire);
        }
        let mut pos = 0usize;
        let read_u8 = |p: &mut usize| -> u8 {
            let v = raw[*p];
            *p += 1;
            v
        };
        let read_u16 = |p: &mut usize| -> u16 {
            let v = u16::from_le_bytes([raw[*p], raw[*p + 1]]);
            *p += 2;
            v
        };
        let read_u32 = |p: &mut usize| -> u32 {
            let v = u32::from_le_bytes([raw[*p], raw[*p + 1], raw[*p + 2], raw[*p + 3]]);
            *p += 4;
            v
        };
        let read_u64 = |p: &mut usize| -> u64 {
            let v = u64::from_le_bytes([
                raw[*p],
                raw[*p + 1],
                raw[*p + 2],
                raw[*p + 3],
                raw[*p + 4],
                raw[*p + 5],
                raw[*p + 6],
                raw[*p + 7],
            ]);
            *p += 8;
            v
        };
        let read_u128 = |p: &mut usize| -> u128 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&raw[*p..*p + 16]);
            *p += 16;
            u128::from_le_bytes(b)
        };

        let version = read_u32(&mut pos);
        if version != CX_WIRE_VERSION {
            return Err(CxError::MalformedWire);
        }
        let trace_id = read_u128(&mut pos);
        let span = read_u64(&mut pos);
        let chain_len = read_u8(&mut pos);
        if chain_len == 0 || usize::from(chain_len) > MAX_CHAIN_DEPTH {
            return Err(CxError::MalformedWire);
        }
        let mut entries = [PrincipalRef::default(); MAX_CHAIN_DEPTH];
        for (idx, entry) in entries.iter_mut().enumerate() {
            let slot = read_u32(&mut pos);
            let generation = read_u64(&mut pos);
            let stable_id = read_u64(&mut pos);
            if idx >= usize::from(chain_len) && (slot != 0 || generation != 0 || stable_id != 0) {
                return Err(CxError::MalformedWire);
            }
            *entry = PrincipalRef {
                slot,
                generation,
                stable_id,
            };
        }
        let zone = read_u64(&mut pos);
        let region_u64 = read_u64(&mut pos);
        let region = usize::try_from(region_u64).map_err(|_| CxError::MalformedWire)?;
        let deadline = read_u64(&mut pos);
        let priority = read_u8(&mut pos);
        let budget_cost = read_u64(&mut pos);
        let budget_cpu = read_u64(&mut pos);
        let confidentiality = read_u16(&mut pos);
        let integrity = read_u16(&mut pos);
        let taint = read_u32(&mut pos);
        let interned_id = read_u64(&mut pos);
        let epoch = read_u64(&mut pos);
        let effects = EffectMask(read_u32(&mut pos));
        let policy_epoch = read_u64(&mut pos);
        let mode = EnforcementMode::from_u8(read_u8(&mut pos))?;
        let cancel = decode_cancel(read_u8(&mut pos))?;
        let depth = read_u8(&mut pos);

        Ok(Self {
            version,
            trace_id,
            span,
            principal_chain: PrincipalChain {
                entries,
                len: chain_len,
            },
            zone,
            region,
            deadline,
            priority,
            budget_cost,
            budget_cpu,
            labels: LabelSet {
                confidentiality,
                integrity,
                taint,
                interned_id,
                epoch,
            },
            effects,
            policy_epoch,
            mode,
            cancel,
            depth,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeriveRequest {
    pub child_region: RegionId,
    pub effects: EffectMask,
    pub deadline: u64,
    pub priority: u8,
    pub budget_cost: u64,
    pub budget_cpu: u64,
    pub extra_labels: LabelSet,
    pub mode: EnforcementMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReferenceDerivedLimits {
    pub effects: EffectMask,
    pub deadline: u64,
    pub priority: u8,
    pub budget_cost: u64,
    pub budget_cpu: u64,
    pub labels: LabelSet,
    pub mode: EnforcementMode,
    pub widened: bool,
}

/// Independent pure reference derivation (`fos-7lj5`) checking monotonic attenuation
/// across every `Cx` dimension without consulting `CxManager` internals.
pub const fn reference_derive_limits(
    parent: &CxWire,
    req: &DeriveRequest,
) -> ReferenceDerivedLimits {
    let widened_effects = !parent.effects.contains(req.effects);
    let widened_deadline = req.deadline > parent.deadline;
    let widened_priority = req.priority > parent.priority;
    let widened_cost = req.budget_cost > parent.budget_cost;
    let widened_cpu = req.budget_cpu > parent.budget_cpu;
    let widened_mode = matches!(
        (parent.mode, req.mode),
        (EnforcementMode::Strict, EnforcementMode::Hardened)
    );
    let widened = widened_effects
        || widened_deadline
        || widened_priority
        || widened_cost
        || widened_cpu
        || widened_mode;

    let eff_effects = parent.effects.intersect(req.effects);
    let eff_deadline = if req.deadline < parent.deadline {
        req.deadline
    } else {
        parent.deadline
    };
    let eff_priority = if req.priority < parent.priority {
        req.priority
    } else {
        parent.priority
    };
    let eff_cost = if req.budget_cost < parent.budget_cost {
        req.budget_cost
    } else {
        parent.budget_cost
    };
    let eff_cpu = if req.budget_cpu < parent.budget_cpu {
        req.budget_cpu
    } else {
        parent.budget_cpu
    };
    let eff_labels = parent.labels.join(req.extra_labels);
    let eff_mode = match parent.mode {
        EnforcementMode::Strict => EnforcementMode::Strict,
        EnforcementMode::Hardened => req.mode,
    };

    ReferenceDerivedLimits {
        effects: eff_effects,
        deadline: eff_deadline,
        priority: eff_priority,
        budget_cost: eff_cost,
        budget_cpu: eff_cpu,
        labels: eff_labels,
        mode: eff_mode,
        widened,
    }
}

#[derive(Clone, Debug)]
struct PrincipalSlot {
    generation: u64,
    live: bool,
    kind: PrincipalKind,
    stable_id: u64,
    attested_attrs_hash: u64,
    chain: PrincipalChain,
}

#[derive(Clone, Debug)]
struct CxRecord {
    generation: u64,
    live: bool,
    revoked: bool,
    trace_id: u128,
    span: u64,
    principal_chain: PrincipalChain,
    zone: u64,
    region: RegionId,
    deadline: u64,
    priority: u8,
    budget_cost: u64,
    budget_cpu: u64,
    labels: LabelSet,
    effects: EffectMask,
    policy_epoch: u64,
    mode: EnforcementMode,
    cancel: Option<CancelKind>,
    depth: u8,
    /// Immediate parent `Cx` (for derived or adopted contexts) so cancellation propagates
    /// transitively across arbitrary derive/adopt trees (`§7.6`).
    parent_cx: Option<CxId>,
    /// When `Some`, this is an adopted delegation charging `delegating_cx` and counting
    /// active `cx_enter` turns as guests of `delegating_region`.
    adopted_from: Option<AdoptedBinding>,
}

#[derive(Clone, Copy, Debug)]
struct AdoptedBinding {
    call_id: u64,
    delegating_cx: CxId,
    delegating_region: RegionId,
}

#[derive(Clone, Debug)]
struct DelegationTokenRecord {
    call_id: u64,
    caller_cx: CxId,
    server_principal: PrincipalRef,
    policy_epoch: u64,
    consumed: bool,
    revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttributionEntry {
    pub root_principal: PrincipalRef,
    pub chain_leaf: PrincipalRef,
    pub region: RegionId,
    pub cost: u64,
    pub cpu: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttributionSummary {
    pub attributed_cost: u64,
    pub attributed_cpu: u64,
    pub total_cost: u64,
    pub total_cpu: u64,
    pub entry_count: usize,
}

#[derive(Clone, Debug)]
struct ThreadState {
    stack: FallibleVec<CxId>,
}

/// Kernel `NUC.13` Principal & `Cx` authority, delegation, and attribution manager.
pub struct CxManager {
    principals: FallibleVec<PrincipalSlot>,
    contexts: FallibleVec<CxRecord>,
    tokens: FallibleVec<DelegationTokenRecord>,
    threads: FallibleVec<ThreadState>,
    region_guests: FallibleVec<u32>,
    attributions: FallibleVec<AttributionEntry>,
    live_policy_epoch: u64,
    next_span: u64,
    total_cost_consumed: u64,
    total_cpu_consumed: u64,
}

impl CxManager {
    pub fn try_new(live_policy_epoch: u64) -> Self {
        Self {
            principals: FallibleVec::new(),
            contexts: FallibleVec::new(),
            tokens: FallibleVec::new(),
            threads: FallibleVec::new(),
            region_guests: FallibleVec::new(),
            attributions: FallibleVec::new(),
            live_policy_epoch,
            next_span: 1,
            total_cost_consumed: 0,
            total_cpu_consumed: 0,
        }
    }

    pub fn live_policy_epoch(&self) -> u64 {
        self.live_policy_epoch
    }

    pub fn advance_policy_epoch(&mut self, new_epoch: u64) {
        if new_epoch > self.live_policy_epoch {
            self.live_policy_epoch = new_epoch;
        }
    }

    pub fn create_principal(
        &mut self,
        kind: PrincipalKind,
        stable_id: u64,
        attested_attrs_hash: u64,
        parent: Option<PrincipalRef>,
        budget: &mut AllocBudget,
    ) -> Result<PrincipalRef, CxError> {
        let base_chain = if let Some(p) = parent {
            let chain = self.verify_principal_live(p)?.chain;
            self.verify_chain_live(&chain)?;
            chain
        } else {
            PrincipalChain::empty()
        };

        // Reuse the first vacant slot while strictly incrementing generation (`fos-mowf`),
        // skipping retired slots that have already saturated `u64::MAX`.
        let vacant_idx = self
            .principals
            .as_slice()
            .iter()
            .position(|s| !s.live && s.generation < u64::MAX);
        if let Some(idx) = vacant_idx {
            let slot = self
                .principals
                .get_mut(idx)
                .ok_or(CxError::InvalidPrincipal)?;
            let next_gen = slot
                .generation
                .checked_add(1)
                .ok_or(CxError::InvalidPrincipal)?;
            let pref = PrincipalRef {
                slot: idx as u32,
                generation: next_gen,
                stable_id,
            };
            let chain = if parent.is_some() {
                base_chain.with_appended(pref)?
            } else {
                PrincipalChain::from_root(pref)
            };
            slot.generation = next_gen;
            slot.live = true;
            slot.kind = kind;
            slot.stable_id = stable_id;
            slot.attested_attrs_hash = attested_attrs_hash;
            slot.chain = chain;
            return Ok(pref);
        }

        let idx = self.principals.len() as u32;
        let pref = PrincipalRef {
            slot: idx,
            generation: 1,
            stable_id,
        };
        let chain = if parent.is_some() {
            base_chain.with_appended(pref)?
        } else {
            PrincipalChain::from_root(pref)
        };
        self.principals
            .try_push(
                PrincipalSlot {
                    generation: 1,
                    live: true,
                    kind,
                    stable_id,
                    attested_attrs_hash,
                    chain,
                },
                budget,
            )
            .map_err(|_| CxError::OutOfMemory)?;
        Ok(pref)
    }

    pub fn retire_principal(&mut self, pref: PrincipalRef) -> Result<(), CxError> {
        let slot = self
            .principals
            .get_mut(pref.slot as usize)
            .ok_or(CxError::InvalidPrincipal)?;
        if !slot.live || slot.generation != pref.generation {
            return Err(CxError::StalePrincipalGeneration);
        }
        if slot.stable_id != pref.stable_id {
            return Err(CxError::ForgedWireIdentity);
        }
        slot.live = false;
        Ok(())
    }

    fn verify_principal_live(&self, pref: PrincipalRef) -> Result<&PrincipalSlot, CxError> {
        let slot = self
            .principals
            .as_slice()
            .get(pref.slot as usize)
            .ok_or(CxError::InvalidPrincipal)?;
        if !slot.live || slot.generation != pref.generation {
            return Err(CxError::StalePrincipalGeneration);
        }
        if slot.stable_id != pref.stable_id {
            return Err(CxError::ForgedWireIdentity);
        }
        Ok(slot)
    }

    pub fn principal_metadata(&self, pref: PrincipalRef) -> Result<(PrincipalKind, u64), CxError> {
        let slot = self.verify_principal_live(pref)?;
        Ok((slot.kind, slot.attested_attrs_hash))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_root_cx(
        &mut self,
        principal: PrincipalRef,
        trace_id: u128,
        zone: u64,
        region: RegionId,
        deadline: u64,
        priority: u8,
        budget_cost: u64,
        budget_cpu: u64,
        labels: LabelSet,
        effects: EffectMask,
        mode: EnforcementMode,
        budget: &mut AllocBudget,
    ) -> Result<CxId, CxError> {
        let chain = self.verify_principal_live(principal)?.chain;
        self.verify_chain_live(&chain)?;
        let span = self.next_span;
        let slot_idx = self.contexts.len() as u32;
        self.contexts
            .try_push(
                CxRecord {
                    generation: 1,
                    live: true,
                    revoked: false,
                    trace_id,
                    span,
                    principal_chain: chain,
                    zone,
                    region,
                    deadline,
                    priority,
                    budget_cost,
                    budget_cpu,
                    labels,
                    effects,
                    policy_epoch: self.live_policy_epoch,
                    mode,
                    cancel: None,
                    depth: 0,
                    parent_cx: None,
                    adopted_from: None,
                },
                budget,
            )
            .map_err(|_| CxError::OutOfMemory)?;
        self.next_span += 1;
        Ok(CxId {
            slot: slot_idx,
            generation: 1,
        })
    }

    fn get_cx(&self, id: CxId) -> Result<&CxRecord, CxError> {
        let rec = self
            .contexts
            .as_slice()
            .get(id.slot as usize)
            .ok_or(CxError::InvalidCx)?;
        if !rec.live || rec.generation != id.generation {
            return Err(CxError::InvalidCx);
        }
        if rec.revoked {
            return Err(CxError::CxRevoked);
        }
        Ok(rec)
    }

    fn verify_chain_live(&self, chain: &PrincipalChain) -> Result<(), CxError> {
        if chain.len == 0 || usize::from(chain.len) > MAX_CHAIN_DEPTH {
            return Err(CxError::InvalidPrincipal);
        }
        for &p in chain.as_slice() {
            let _ = self.verify_principal_live(p)?;
        }
        Ok(())
    }

    /// Strict `cx_derive` (`fos-7lj5`): refuses any attempt to widen effects, deadline,
    /// priority, budget, labels, or mode beyond parent.
    pub fn derive_strict(
        &mut self,
        parent_id: CxId,
        req: &DeriveRequest,
        budget: &mut AllocBudget,
    ) -> Result<CxId, CxError> {
        let parent_wire = self.project_wire(parent_id)?;
        let ref_lim = reference_derive_limits(&parent_wire, req);
        if ref_lim.widened {
            return Err(CxError::WideningRefused);
        }
        self.derive_clamped(parent_id, req, budget)
    }

    /// Monotonically attenuated `cx_derive` (`fos-7lj5`): effective derived limits NEVER exceed parent.
    pub fn derive_clamped(
        &mut self,
        parent_id: CxId,
        req: &DeriveRequest,
        budget: &mut AllocBudget,
    ) -> Result<CxId, CxError> {
        let parent_wire = self.project_wire(parent_id)?;
        let parent = self.get_cx(parent_id)?.clone();
        self.verify_chain_live(&parent.principal_chain)?;
        if parent.policy_epoch != self.live_policy_epoch {
            return Err(CxError::PolicyEpochMismatch);
        }
        if parent.depth as usize + 1 >= MAX_CHAIN_DEPTH {
            return Err(CxError::DelegationDepthExceeded);
        }
        let lim = reference_derive_limits(&parent_wire, req);
        let span = self.next_span;
        let slot_idx = self.contexts.len() as u32;
        self.contexts
            .try_push(
                CxRecord {
                    generation: 1,
                    live: true,
                    revoked: false,
                    trace_id: parent.trace_id,
                    span,
                    principal_chain: parent.principal_chain,
                    zone: parent.zone,
                    region: req.child_region,
                    deadline: lim.deadline,
                    priority: lim.priority,
                    budget_cost: lim.budget_cost,
                    budget_cpu: lim.budget_cpu,
                    labels: lim.labels,
                    effects: lim.effects,
                    policy_epoch: parent.policy_epoch,
                    mode: lim.mode,
                    cancel: parent.cancel,
                    depth: parent.depth + 1,
                    parent_cx: Some(parent_id),
                    adopted_from: parent.adopted_from,
                },
                budget,
            )
            .map_err(|_| CxError::OutOfMemory)?;
        self.next_span += 1;
        Ok(CxId {
            slot: slot_idx,
            generation: 1,
        })
    }

    pub fn project_wire(&self, id: CxId) -> Result<CxWire, CxError> {
        let rec = self.get_cx(id)?;
        Ok(CxWire {
            version: CX_WIRE_VERSION,
            trace_id: rec.trace_id,
            span: rec.span,
            principal_chain: rec.principal_chain,
            zone: rec.zone,
            region: rec.region,
            deadline: rec.deadline,
            priority: rec.priority,
            budget_cost: rec.budget_cost,
            budget_cpu: rec.budget_cpu,
            labels: rec.labels,
            effects: rec.effects,
            policy_epoch: rec.policy_epoch,
            mode: rec.mode,
            cancel: rec.cancel,
            depth: rec.depth,
        })
    }

    /// §7.6: A one-way send delivers `CxWire` information only — NEVER an adoptable token.
    pub fn send_one_way(&self, caller_cx: CxId) -> Result<CxWire, CxError> {
        let wire = self.project_wire(caller_cx)?;
        self.verify_chain_live(&wire.principal_chain)?;
        Ok(wire)
    }

    /// §A.6: Writing or replaying a `CxWire` into a payload confers NO authority.
    pub fn adopt_from_wire_rejected(&self, _wire: &CxWire) -> Result<CxId, CxError> {
        Err(CxError::WireConfersNoAuthority)
    }

    /// `fos-mowf`: Validate a received `CxWire` against live principal slot generations,
    /// stable IDs, and current policy epoch; rejects slot-reuse replay and forged wire identity!
    pub fn validate_wire_identity(&self, wire: &CxWire) -> Result<(), CxError> {
        if wire.version != CX_WIRE_VERSION {
            return Err(CxError::MalformedWire);
        }
        let expected_label_id = LabelSet::new(
            wire.labels.confidentiality,
            wire.labels.integrity,
            wire.labels.taint,
            wire.labels.epoch,
        )
        .interned_id;
        if wire.labels.interned_id != expected_label_id {
            return Err(CxError::ForgedWireIdentity);
        }
        self.verify_chain_live(&wire.principal_chain)?;
        if wire.policy_epoch != self.live_policy_epoch {
            return Err(CxError::PolicyEpochMismatch);
        }
        Ok(())
    }

    /// Mint a kernel-held, single-use delegation token for a synchronous/ring call (`§7.6`).
    pub fn mint_delegation(
        &mut self,
        caller_cx: CxId,
        server_principal: PrincipalRef,
        call_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<DelegationTokenId, CxError> {
        let rec = self.get_cx(caller_cx)?.clone();
        self.verify_chain_live(&rec.principal_chain)?;
        let srv_chain = self.verify_principal_live(server_principal)?.chain;
        self.verify_chain_live(&srv_chain)?;
        if rec.policy_epoch != self.live_policy_epoch {
            return Err(CxError::PolicyEpochMismatch);
        }
        let id = DelegationTokenId(self.tokens.len());
        self.tokens
            .try_push(
                DelegationTokenRecord {
                    call_id,
                    caller_cx,
                    server_principal,
                    policy_epoch: rec.policy_epoch,
                    consumed: false,
                    revoked: false,
                },
                budget,
            )
            .map_err(|_| CxError::OutOfMemory)?;
        Ok(id)
    }

    /// `cx_adopt` (`§7.6`): consume delegation token once for a revocable call handle.
    /// Does NOT increment guest count until `cx_enter` activates a poll!
    pub fn cx_adopt(
        &mut self,
        token_id: DelegationTokenId,
        server_principal: PrincipalRef,
        server_region: RegionId,
        server_labels: LabelSet,
        budget: &mut AllocBudget,
    ) -> Result<CxId, CxError> {
        let tok = self
            .tokens
            .get_mut(token_id.0)
            .ok_or(CxError::TokenNotFound)?;
        if tok.consumed {
            return Err(CxError::TokenAlreadyConsumed);
        }
        if tok.revoked {
            return Err(CxError::TokenRevoked);
        }
        if tok.server_principal != server_principal {
            return Err(CxError::ServerPrincipalMismatch);
        }
        let tok_copy = tok.clone();
        if tok_copy.policy_epoch != self.live_policy_epoch {
            return Err(CxError::PolicyEpochMismatch);
        }
        let caller = self.get_cx(tok_copy.caller_cx)?.clone();
        self.verify_chain_live(&caller.principal_chain)?;
        let srv_chain = self.verify_principal_live(server_principal)?.chain;
        self.verify_chain_live(&srv_chain)?;
        let combined_chain = caller.principal_chain.with_appended(server_principal)?;
        let delegating_region = caller
            .adopted_from
            .map_or(caller.region, |a| a.delegating_region);
        let joined_labels = caller.labels.join(server_labels);
        if caller.depth as usize + 1 >= MAX_CHAIN_DEPTH {
            return Err(CxError::DelegationDepthExceeded);
        }

        let span = self.next_span;
        let slot_idx = self.contexts.len() as u32;
        let _ = server_region;
        // Allocate adopted Cx BEFORE marking token consumed so OOM never burns the token!
        self.contexts
            .try_push(
                CxRecord {
                    generation: 1,
                    live: true,
                    revoked: false,
                    trace_id: caller.trace_id,
                    span,
                    principal_chain: combined_chain,
                    zone: caller.zone,
                    region: delegating_region,
                    deadline: caller.deadline,
                    priority: caller.priority,
                    budget_cost: caller.budget_cost,
                    budget_cpu: caller.budget_cpu,
                    labels: joined_labels,
                    effects: caller.effects,
                    policy_epoch: caller.policy_epoch,
                    mode: caller.mode,
                    cancel: caller.cancel,
                    depth: caller.depth + 1,
                    parent_cx: Some(tok_copy.caller_cx),
                    adopted_from: Some(AdoptedBinding {
                        call_id: tok_copy.call_id,
                        delegating_cx: tok_copy.caller_cx,
                        delegating_region,
                    }),
                },
                budget,
            )
            .map_err(|_| CxError::OutOfMemory)?;
        // Consume token exactly once only after fallible insertion succeeds!
        if let Some(tok_mut) = self.tokens.get_mut(token_id.0) {
            tok_mut.consumed = true;
        }
        self.next_span += 1;
        Ok(CxId {
            slot: slot_idx,
            generation: 1,
        })
    }

    /// Terminal call decision ends adoption even while both caller and server regions remain open (`§7.6`).
    pub fn end_call_adoption(&mut self, call_id: u64) {
        for i in 0..self.tokens.len() {
            if let Some(tok) = self.tokens.get_mut(i)
                && tok.call_id == call_id
            {
                tok.revoked = true;
            }
        }
        // Contexts are append-only in creation order, so one forward pass propagates
        // revocation transitively across arbitrary nested adoptions and derivations.
        for i in 0..self.contexts.len() {
            let should_revoke = {
                let slice = self.contexts.as_slice();
                let Some(cx) = slice.get(i) else {
                    continue;
                };
                if cx.revoked {
                    false
                } else {
                    let direct = cx.adopted_from.is_some_and(|a| a.call_id == call_id);
                    let parent_revoked = cx.parent_cx.is_some_and(|pid| {
                        slice
                            .get(pid.slot as usize)
                            .is_some_and(|p| p.live && p.generation == pid.generation && p.revoked)
                    });
                    let delegator_revoked = cx.adopted_from.is_some_and(|a| {
                        slice.get(a.delegating_cx.slot as usize).is_some_and(|p| {
                            p.live && p.generation == a.delegating_cx.generation && p.revoked
                        })
                    });
                    direct || parent_revoked || delegator_revoked
                }
            };
            if should_revoke && let Some(cx) = self.contexts.get_mut(i) {
                cx.revoked = true;
            }
        }
        for i in 0..self.tokens.len() {
            let caller_revoked = self.tokens.as_slice().get(i).is_some_and(|tok| {
                self.contexts
                    .as_slice()
                    .get(tok.caller_cx.slot as usize)
                    .is_some_and(|c| {
                        c.live && c.generation == tok.caller_cx.generation && c.revoked
                    })
            });
            if caller_revoked && let Some(tok) = self.tokens.get_mut(i) {
                tok.revoked = true;
            }
        }
    }

    pub fn cancel_cx(&mut self, id: CxId, kind: CancelKind) -> Result<(), CxError> {
        let rec = self
            .contexts
            .get_mut(id.slot as usize)
            .ok_or(CxError::InvalidCx)?;
        if !rec.live || rec.generation != id.generation {
            return Err(CxError::InvalidCx);
        }
        rec.cancel = Some(rec.cancel.map_or(kind, |prev| prev.strengthen(kind)));
        // Propagate cancellation transitively to all derived descendants and adopted delegations,
        // strengthening by Plan §7.7 severity order.
        for i in 0..self.contexts.len() {
            let propagate_kind = {
                let slice = self.contexts.as_slice();
                let Some(cx) = slice.get(i) else {
                    continue;
                };
                if !cx.live {
                    None
                } else {
                    let from_adopted = cx.adopted_from.and_then(|a| {
                        slice.get(a.delegating_cx.slot as usize).and_then(|p| {
                            (p.live && p.generation == a.delegating_cx.generation)
                                .then_some(p.cancel)
                                .flatten()
                        })
                    });
                    let from_parent = cx.parent_cx.and_then(|parent_id| {
                        slice.get(parent_id.slot as usize).and_then(|p| {
                            (p.live && p.generation == parent_id.generation)
                                .then_some(p.cancel)
                                .flatten()
                        })
                    });
                    let incoming = match (from_adopted, from_parent) {
                        (Some(a), Some(b)) => Some(a.strengthen(b)),
                        (Some(a), None) => Some(a),
                        (None, Some(b)) => Some(b),
                        (None, None) => None,
                    };
                    incoming.map(|inc| cx.cancel.map_or(inc, |prev| prev.strengthen(inc)))
                }
            };
            if let Some(k) = propagate_kind
                && let Some(cx) = self.contexts.get_mut(i)
            {
                cx.cancel = Some(k);
            }
        }
        Ok(())
    }

    fn ensure_region_slot(
        &mut self,
        region: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<(), CxError> {
        while self.region_guests.len() <= region {
            self.region_guests
                .try_push(0, budget)
                .map_err(|_| CxError::OutOfMemory)?;
        }
        Ok(())
    }

    fn ensure_thread_slot(
        &mut self,
        thread_idx: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), CxError> {
        while self.threads.len() <= thread_idx {
            self.threads
                .try_push(
                    ThreadState {
                        stack: FallibleVec::new(),
                    },
                    budget,
                )
                .map_err(|_| CxError::OutOfMemory)?;
        }
        Ok(())
    }

    pub fn region_guest_count(&self, region: RegionId) -> u32 {
        self.region_guests
            .as_slice()
            .get(region)
            .copied()
            .unwrap_or(0)
    }

    /// `cx_enter`: push `cx_id` onto `thread_idx`'s active scope stack.
    /// If `cx_id` is an adopted delegation, counts this active poll as a guest of the caller's region!
    pub fn cx_enter(
        &mut self,
        thread_idx: usize,
        cx_id: CxId,
        budget: &mut AllocBudget,
    ) -> Result<(), CxError> {
        let rec = self.get_cx(cx_id)?.clone();
        self.verify_chain_live(&rec.principal_chain)?;
        if rec.policy_epoch != self.live_policy_epoch {
            return Err(CxError::PolicyEpochMismatch);
        }
        if let Some(kind) = rec.cancel {
            return Err(CxError::CxCancelled(kind));
        }
        self.ensure_thread_slot(thread_idx, budget)?;
        let delegating_region = if let Some(adopted) = rec.adopted_from {
            // Verify every delegating ancestor Cx is still live & unrevoked.
            let mut cur = Some(adopted.delegating_cx);
            for _ in 0..MAX_CHAIN_DEPTH {
                let Some(aid) = cur else {
                    break;
                };
                let anc = self.get_cx(aid)?;
                cur = anc.parent_cx;
            }
            self.ensure_region_slot(adopted.delegating_region, budget)?;
            Some(adopted.delegating_region)
        } else {
            None
        };
        // Push onto thread stack BEFORE incrementing guest count so OOM never leaks a guest!
        self.threads
            .get_mut(thread_idx)
            .ok_or(CxError::NoActiveCx)?
            .stack
            .try_push(cx_id, budget)
            .map_err(|_| CxError::OutOfMemory)?;
        if let Some(region) = delegating_region
            && let Some(cnt) = self.region_guests.get_mut(region)
        {
            *cnt += 1;
        }
        Ok(())
    }

    /// `cx_exit`: pop the top active `Cx`, releasing guest membership if it was an adopted delegation.
    pub fn cx_exit(&mut self, thread_idx: usize) -> Result<CxId, CxError> {
        let popped = self
            .threads
            .get_mut(thread_idx)
            .and_then(|t| t.stack.pop())
            .ok_or(CxError::NoActiveCx)?;
        if let Some(rec) = self.contexts.as_slice().get(popped.slot as usize)
            && rec.generation == popped.generation
            && let Some(adopted) = rec.adopted_from
            && let Some(cnt) = self.region_guests.get_mut(adopted.delegating_region)
        {
            *cnt = cnt.saturating_sub(1);
        }
        Ok(popped)
    }

    /// Charge `(cost, cpu)` under `thread_idx`'s currently entered `Cx` (`FOS-INV-19`).
    /// While entered in an adopted `Cx`, charges the delegating caller's budget!
    pub fn charge_current(
        &mut self,
        thread_idx: usize,
        cost: u64,
        cpu: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), CxError> {
        let cx_id = self
            .threads
            .as_slice()
            .get(thread_idx)
            .and_then(|t| t.stack.as_slice().last().copied())
            .ok_or(CxError::NoActiveCx)?;
        let rec = self.get_cx(cx_id)?.clone();
        self.verify_chain_live(&rec.principal_chain)?;
        if rec.policy_epoch != self.live_policy_epoch {
            return Err(CxError::PolicyEpochMismatch);
        }
        if let Some(kind) = rec.cancel {
            return Err(CxError::CxCancelled(kind));
        }

        // Validate and collect the full active-to-root ancestor chain so neither
        // sibling derivations nor multi-hop adoptions can overspend an ancestor's budget.
        let mut ancestors = [cx_id; MAX_CHAIN_DEPTH];
        let mut ancestor_len = 0usize;
        let mut cur = Some(cx_id);
        while let Some(id) = cur {
            if ancestor_len >= MAX_CHAIN_DEPTH {
                return Err(CxError::DelegationDepthExceeded);
            }
            let node = self.get_cx(id)?;
            if node.policy_epoch != self.live_policy_epoch {
                return Err(CxError::PolicyEpochMismatch);
            }
            if let Some(kind) = node.cancel {
                return Err(CxError::CxCancelled(kind));
            }
            if node.budget_cost < cost || node.budget_cpu < cpu {
                return Err(CxError::BudgetExhausted);
            }
            ancestors[ancestor_len] = id;
            ancestor_len += 1;
            cur = node.parent_cx;
        }
        let root_principal = rec
            .principal_chain
            .root()
            .ok_or(CxError::InvalidPrincipal)?;
        let chain_leaf = rec
            .principal_chain
            .leaf()
            .ok_or(CxError::InvalidPrincipal)?;
        let attr_region = rec.adopted_from.map_or(rec.region, |a| a.delegating_region);
        let new_total_cost = self
            .total_cost_consumed
            .checked_add(cost)
            .ok_or(CxError::BudgetExhausted)?;
        let new_total_cpu = self
            .total_cpu_consumed
            .checked_add(cpu)
            .ok_or(CxError::BudgetExhausted)?;

        // Fallible append BEFORE mutating totals so OOM leaves accounting completely unchanged!
        self.attributions
            .try_push(
                AttributionEntry {
                    root_principal,
                    chain_leaf,
                    region: attr_region,
                    cost,
                    cpu,
                },
                budget,
            )
            .map_err(|_| CxError::OutOfMemory)?;

        for &aid in &ancestors[..ancestor_len] {
            if let Some(anc_mut) = self.contexts.get_mut(aid.slot as usize) {
                anc_mut.budget_cost -= cost;
                anc_mut.budget_cpu -= cpu;
            }
        }
        self.total_cost_consumed = new_total_cost;
        self.total_cpu_consumed = new_total_cpu;
        Ok(())
    }

    pub fn remaining_budget(&self, cx_id: CxId) -> Result<(u64, u64), CxError> {
        let rec = self.get_cx(cx_id)?;
        Ok((rec.budget_cost, rec.budget_cpu))
    }

    pub fn attributions(&self) -> &[AttributionEntry] {
        self.attributions.as_slice()
    }

    /// Seeded fault helper for `FOS-INV-19` negative-control testing.
    pub fn inject_unattributed_charge_for_test(&mut self, cost: u64, cpu: u64) {
        self.total_cost_consumed += cost;
        self.total_cpu_consumed += cpu;
    }

    /// `FOS-INV-19` attribution-completeness oracle: verifies that the sum of every
    /// principal-attributed consumption entry equals total consumption across all dimensions.
    pub fn verify_attribution_completeness(&self) -> Result<AttributionSummary, CxError> {
        let mut attr_cost = 0u64;
        let mut attr_cpu = 0u64;
        for row in self.attributions.as_slice() {
            attr_cost = attr_cost.saturating_add(row.cost);
            attr_cpu = attr_cpu.saturating_add(row.cpu);
        }
        if attr_cost != self.total_cost_consumed || attr_cpu != self.total_cpu_consumed {
            return Err(CxError::AttributionMismatch {
                attributed_cost: attr_cost,
                total_cost: self.total_cost_consumed,
                attributed_cpu: attr_cpu,
                total_cpu: self.total_cpu_consumed,
            });
        }
        Ok(AttributionSummary {
            attributed_cost: attr_cost,
            attributed_cpu: attr_cpu,
            total_cost: self.total_cost_consumed,
            total_cpu: self.total_cpu_consumed,
            entry_count: self.attributions.len(),
        })
    }

    /// Verify zero leaked guest counts across all regions once all threads have exited scopes.
    pub fn verify_zero_active_guests(&self) -> Result<(), CxError> {
        for (region, &guests) in self.region_guests.as_slice().iter().enumerate() {
            if guests != 0 {
                return Err(CxError::LeakedGuestCount { region, guests });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod batch4_audit_tests {
    use super::*;
    use crate::drv_framework::{DmaDir, DriverFramework, DrvError, SlotOwner};
    use crate::graft_tier0::ProcessPersona;
    use crate::hybrid_rtm::{HybridError, HybridRuntime};
    use crate::labels::{
        CAT_PUBLIC, Integrity, LabelError, LabelPolicyEngine, SinkPolicy, TAINT_NONE,
    };
    use crate::net_config::{ZoneDnsResolver, ZoneNetworkPolicy, is_forbidden_or_metadata_ip};
    use crate::netd_shards::{FlowTuple, NetdCluster, NetdError};
    use crate::seccomp_landlock::{SECCOMP_RET_ERRNO, SECCOMP_RET_TRAP, compose_seccomp_actions};

    #[test]
    fn seccomp_equal_action_prefers_newer_filter_and_prevents_errno_zero_bypass() {
        assert_eq!(
            compose_seccomp_actions(SECCOMP_RET_ERRNO, SECCOMP_RET_ERRNO | 1),
            SECCOMP_RET_ERRNO | 1
        );
        assert_eq!(
            compose_seccomp_actions(SECCOMP_RET_ERRNO | 13, SECCOMP_RET_ERRNO | 1),
            SECCOMP_RET_ERRNO | 1
        );
        assert_eq!(
            compose_seccomp_actions(SECCOMP_RET_TRAP | 7, SECCOMP_RET_ERRNO | 1),
            SECCOMP_RET_TRAP | 7
        );
    }

    #[test]
    fn cx_policy_epoch_monotonic_and_delegation_rejects_retired_server_parent() {
        let mut alloc = AllocBudget::unlimited();
        let mut mgr = CxManager::try_new(10);
        mgr.advance_policy_epoch(7);
        assert_eq!(mgr.live_policy_epoch(), 10);
        mgr.advance_policy_epoch(12);
        assert_eq!(mgr.live_policy_epoch(), 12);

        let caller_p = mgr
            .create_principal(PrincipalKind::Human, 1, 0xA, None, &mut alloc)
            .unwrap();
        let srv_parent = mgr
            .create_principal(PrincipalKind::Service, 2, 0xB, None, &mut alloc)
            .unwrap();
        let srv_child = mgr
            .create_principal(PrincipalKind::Service, 3, 0xC, Some(srv_parent), &mut alloc)
            .unwrap();
        let caller_cx = mgr
            .create_root_cx(
                caller_p,
                1,
                1,
                1,
                1000,
                1,
                100,
                100,
                LabelSet::new(0, 0, 0, 0),
                EffectMask::ALL,
                EnforcementMode::Strict,
                &mut alloc,
            )
            .unwrap();
        let tok = mgr
            .mint_delegation(caller_cx, srv_child, 1, &mut alloc)
            .unwrap();
        mgr.retire_principal(srv_parent).unwrap();
        assert_eq!(
            mgr.mint_delegation(caller_cx, srv_child, 2, &mut alloc),
            Err(CxError::StalePrincipalGeneration)
        );
        assert_eq!(
            mgr.cx_adopt(tok, srv_child, 2, LabelSet::new(0, 0, 0, 0), &mut alloc),
            Err(CxError::StalePrincipalGeneration)
        );
    }

    #[test]
    fn hybrid_rtm_fences_vfork_cancel_and_abort_resumes_parent() {
        let mut alloc = AllocBudget::unlimited();
        let mut rt = HybridRuntime::new();
        let p = rt
            .spawn_worker(10, 1, ProcessPersona::Hybrid, 0x1111, &mut alloc)
            .unwrap();
        let c = rt.vfork_hybrid(10, 1, 12, 1, &mut alloc).unwrap();
        assert_eq!(
            rt.cancel_hybrid_worker(10, 1, p.control_gen),
            Err(HybridError::ParentSuspendedInVfork)
        );
        assert_eq!(
            rt.cancel_hybrid_worker(12, 1, c.control_gen),
            Err(HybridError::VforkGatewayFencedBeforeExec)
        );
        rt.abort_vfork(12, 1).unwrap();
        assert!(!rt.worker(10, 1).unwrap().suspended_for_vfork);
        rt.verify_invariants().unwrap();
    }

    #[test]
    fn net_config_cgnat_blocked_and_unpin_revoked_wildcard_evicts() {
        assert!(is_forbidden_or_metadata_ip([100, 64, 0, 1]));
        assert!(is_forbidden_or_metadata_ip([100, 127, 255, 254]));
        assert!(!is_forbidden_or_metadata_ip([93, 184, 216, 34]));

        let mut dns = ZoneDnsResolver::new(ZoneNetworkPolicy::BrokerOnlySynthetic, 1, 60_000);
        dns.admit_wildcard_suffix(".wild.example");
        let b1 = dns.resolve("a.wild.example", 1_000, 10_000).unwrap();
        let conn = dns.pin_connection(1, "a.wild.example", None).unwrap();
        assert!(dns.revoke_binding("a.wild.example", 1_500));
        let b2 = dns.resolve("b.wild.example", 2_000, 10_000).unwrap();
        assert_ne!(b1.synthetic_ip, b2.synthetic_ip);
        assert!(!dns.unpin_connection(&conn));
        let conn2 = dns.pin_connection(2, "b.wild.example", None).unwrap();
        assert!(dns.unpin_connection(&conn2));
    }

    #[test]
    fn netd_restart_retires_snat_and_undelivered_rx_and_labels_rejects_sink_zero() {
        let mut alloc = AllocBudget::unlimited();
        let mut cl = NetdCluster::try_new([7u8; 16], 2, 10_000, &mut alloc).unwrap();
        let tuple = FlowTuple {
            proto: 6,
            local_ip: [10, 0, 0, 1],
            local_port: 1234,
            remote_ip: [10, 0, 0, 2],
            remote_port: 443,
        };
        let b = cl.allocate_snat_binding(0, tuple, &mut alloc).unwrap();
        cl.inject_rx_completion(0, 99, &mut alloc).unwrap();
        cl.stop_and_restart_shard(0).unwrap();
        assert_eq!(
            cl.route_snat_ingress(b.nat_port, false),
            Err(NetdError::NoMatchingBinding)
        );
        assert_eq!(cl.poll_shard_rx(0).unwrap().1, 0);

        let mut pe = LabelPolicyEngine::new(1);
        assert_eq!(
            pe.add_sink(
                SinkPolicy {
                    sink_id: 0,
                    max_conf: CAT_PUBLIC,
                    min_integrity: Integrity::Untrusted,
                    forbidden_taint: TAINT_NONE,
                    allows_endorsement: false,
                },
                &mut alloc
            ),
            Err(LabelError::InvalidNode)
        );
    }

    #[test]
    fn drv_framework_quarantine_topology_change_recovers_independent_domain_peers() {
        let mut alloc = AllocBudget::unlimited();
        let mut fw = DriverFramework::new();
        fw.discover_function(1, 10, 1, 1, true, 3, &mut alloc)
            .unwrap();
        fw.discover_function(2, 20, 2, 2, true, 3, &mut alloc)
            .unwrap();
        let tg = fw.topology_gen();
        fw.admit_isolation_group(&[1, 2], tg).unwrap();
        fw.alloc_dma_slot(1, 1, 0x100, &mut alloc).unwrap();
        fw.alloc_dma_slot(2, 2, 0x200, &mut alloc).unwrap();
        fw.cpu_write_slot(1, 1, *b"peerone!").unwrap();
        fw.sync_for_device(1, 1, DmaDir::ToDevice).unwrap();
        fw.crash_and_quarantine(1, &mut alloc).unwrap();
        assert!(fw.function(2).unwrap().quarantined);
        fw.on_topology_change();
        assert_eq!(
            fw.trusted_reset_and_restore_routing(1, true, true, true, true, true, &mut alloc),
            Err(DrvError::TopologyStale)
        );
        assert!(!fw.function(1).unwrap().quarantined);
        assert!(!fw.function(2).unwrap().quarantined);
        fw.release_quarantined_slot(1).unwrap();
        fw.release_quarantined_slot(2).unwrap();
        assert_eq!(fw.dma_slot(2).unwrap().owner, SlotOwner::Allocator);

        // Regression: direct `on_topology_change()` while a function owns an active `Device` DMA
        // slot (no prior `crash_and_quarantine`) must quarantine domain peers + driver-held slots
        // and still allow trusted reset, slot release, and re-admission even after an earlier
        // epoch already completed a reset!
        let tg2 = fw.topology_gen();
        fw.admit_isolation_group(&[1, 2], tg2).unwrap();
        fw.alloc_dma_slot(3, 1, 0x300, &mut alloc).unwrap();
        fw.alloc_dma_slot(4, 2, 0x400, &mut alloc).unwrap();
        fw.cpu_write_slot(3, 1, *b"topo-dma").unwrap();
        fw.sync_for_device(3, 1, DmaDir::ToDevice).unwrap();
        let tg3 = fw.on_topology_change();
        assert!(fw.function(1).unwrap().quarantined);
        assert!(fw.function(2).unwrap().quarantined);
        assert!(matches!(
            fw.dma_slot(3).unwrap().owner,
            SlotOwner::Quarantined { func_id: 1, .. }
        ));
        assert!(matches!(
            fw.dma_slot(4).unwrap().owner,
            SlotOwner::Quarantined { func_id: 2, .. }
        ));
        assert_eq!(
            fw.admit_isolation_group(&[2], tg3),
            Err(DrvError::RetirementNotProven)
        );
        assert_eq!(
            fw.trusted_reset_and_restore_routing(1, true, true, false, true, true, &mut alloc),
            Err(DrvError::RetirementNotProven)
        );
        assert_eq!(
            fw.trusted_reset_and_restore_routing(1, true, true, true, true, true, &mut alloc),
            Err(DrvError::TopologyStale)
        );
        assert_eq!(
            fw.trusted_reset_and_restore_routing(1, true, true, true, true, true, &mut alloc),
            Err(DrvError::InvalidConfig)
        );
        fw.release_quarantined_slot(3).unwrap();
        fw.release_quarantined_slot(4).unwrap();
        assert_eq!(fw.dma_slot(3).unwrap().owner, SlotOwner::Allocator);
        assert_eq!(fw.dma_slot(4).unwrap().owner, SlotOwner::Allocator);
        fw.admit_isolation_group(&[1, 2], tg3).unwrap();
        fw.verify_invariants().unwrap();

        // Also verify fresh direct topology-change quarantine with zero prior drain records!
        let mut fw2 = DriverFramework::new();
        fw2.discover_function(1, 10, 1, 1, true, 3, &mut alloc)
            .unwrap();
        let tg0 = fw2.topology_gen();
        fw2.admit_isolation_group(&[1], tg0).unwrap();
        fw2.alloc_dma_slot(1, 1, 0x100, &mut alloc).unwrap();
        fw2.cpu_write_slot(1, 1, *b"freshdma").unwrap();
        fw2.sync_for_device(1, 1, DmaDir::ToDevice).unwrap();
        let tg1 = fw2.on_topology_change();
        assert_eq!(
            fw2.trusted_reset_and_restore_routing(1, true, true, true, true, true, &mut alloc),
            Err(DrvError::TopologyStale)
        );
        fw2.release_quarantined_slot(1).unwrap();
        fw2.admit_isolation_group(&[1], tg1).unwrap();
        fw2.verify_invariants().unwrap();
    }
}
