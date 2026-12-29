//! Independent `NUC.13` (`§7.6`, `§A.6`, `FOS-INV-19`) specification model for
//! Principals, `Cx` monotonic derivation, single-use delegation adoption, guest
//! accounting, stale principal generation fencing, and attribution completeness.
//!
//! Pure `std` reference specification with zero Nucleus imports so differential
//! tests against `fos-nucleus-region::cx` are genuinely independent.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

pub const MAX_CHAIN_DEPTH: usize = 8;
pub const WIRE_VERSION: u32 = 1;
pub const DEADLINE_NEVER: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefPrincipalKind {
    System,
    Human,
    Agent,
    Service,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefPrincipal {
    pub slot: u32,
    pub generation: u64,
    pub stable_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefEffects(pub u32);

impl RefEffects {
    pub const fn contains(self, subset: Self) -> bool {
        (self.0 & subset.0) == subset.0
    }

    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefLabelSet {
    pub confidentiality: u16,
    pub integrity: u16,
    pub taint: u32,
    pub interned_id: u64,
    pub epoch: u64,
}

impl RefLabelSet {
    pub const fn new(confidentiality: u16, integrity: u16, taint: u32, epoch: u64) -> Self {
        let interned_id = Self::intern_id(confidentiality, integrity, taint, epoch);
        Self {
            confidentiality,
            integrity,
            taint,
            interned_id,
            epoch,
        }
    }

    pub const fn intern_id(conf: u16, integ: u16, taint: u32, epoch: u64) -> u64 {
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

    /// True iff `self` is at least as restrictive as `base` in `(C, I, T)` lattice order.
    pub const fn dominates(self, base: Self) -> bool {
        self.confidentiality >= base.confidentiality
            && self.integrity <= base.integrity
            && (self.taint & base.taint) == base.taint
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefMode {
    Strict,
    Hardened,
}

pub type RefCancel = crate::CancelKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefCxId {
    pub slot: u32,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefTokenId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefCxErr {
    InvalidPrincipal,
    StalePrincipalGeneration,
    ForgedWireIdentity,
    WireConfersNoAuthority,
    MalformedWire,
    InvalidCx,
    CxRevoked,
    CxCancelled(RefCancel),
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
        region: usize,
        guests: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefCxLimits {
    pub effects: RefEffects,
    pub deadline: u64,
    pub priority: u8,
    pub budget_cost: u64,
    pub budget_cpu: u64,
    pub labels: RefLabelSet,
    pub mode: RefMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefDeriveReq {
    pub child_region: usize,
    pub effects: RefEffects,
    pub deadline: u64,
    pub priority: u8,
    pub budget_cost: u64,
    pub budget_cpu: u64,
    pub extra_labels: RefLabelSet,
    pub mode: RefMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefDerivedOutcome {
    pub limits: RefCxLimits,
    pub widened: bool,
}

/// Independent pure §7.6 derivation semantics: clamps every dimension monotonically
/// (`effects = parent ∩ req`, `deadline/priority/budget = min`, `labels = join`,
/// `Strict` cannot relax to `Hardened`) and reports whether `req` attempted widening.
pub const fn derive_limits(parent: &RefCxLimits, req: &RefDeriveReq) -> RefDerivedOutcome {
    let widened = !parent.effects.contains(req.effects)
        || req.deadline > parent.deadline
        || req.priority > parent.priority
        || req.budget_cost > parent.budget_cost
        || req.budget_cpu > parent.budget_cpu
        || matches!(
            (parent.mode, req.mode),
            (RefMode::Strict, RefMode::Hardened)
        );

    let limits = RefCxLimits {
        effects: parent.effects.intersect(req.effects),
        deadline: if req.deadline < parent.deadline {
            req.deadline
        } else {
            parent.deadline
        },
        priority: if req.priority < parent.priority {
            req.priority
        } else {
            parent.priority
        },
        budget_cost: if req.budget_cost < parent.budget_cost {
            req.budget_cost
        } else {
            parent.budget_cost
        },
        budget_cpu: if req.budget_cpu < parent.budget_cpu {
            req.budget_cpu
        } else {
            parent.budget_cpu
        },
        labels: parent.labels.join(req.extra_labels),
        mode: match parent.mode {
            RefMode::Strict => RefMode::Strict,
            RefMode::Hardened => req.mode,
        },
    };
    RefDerivedOutcome { limits, widened }
}

/// Independent monotonicity oracle: verifies `child` never exceeds `parent` on any dimension.
pub fn check_monotonic(parent: &RefCxLimits, child: &RefCxLimits) -> Result<(), &'static str> {
    if !parent.effects.contains(child.effects) {
        return Err("derived effects exceed parent");
    }
    if child.deadline > parent.deadline {
        return Err("derived deadline exceeds parent");
    }
    if child.priority > parent.priority {
        return Err("derived priority exceeds parent");
    }
    if child.budget_cost > parent.budget_cost {
        return Err("derived budget_cost exceeds parent");
    }
    if child.budget_cpu > parent.budget_cpu {
        return Err("derived budget_cpu exceeds parent");
    }
    if !child.labels.dominates(parent.labels) {
        return Err("derived labels downgraded below parent");
    }
    if child.labels.epoch < parent.labels.epoch {
        return Err("derived label epoch regressed below parent");
    }
    if child.labels.interned_id
        != RefLabelSet::intern_id(
            child.labels.confidentiality,
            child.labels.integrity,
            child.labels.taint,
            child.labels.epoch,
        )
    {
        return Err("derived labels carry forged interned_id");
    }
    if matches!(
        (parent.mode, child.mode),
        (RefMode::Strict, RefMode::Hardened)
    ) {
        return Err("derived mode relaxed from Strict to Hardened");
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefCxWire {
    pub version: u32,
    pub trace_id: u128,
    pub span: u64,
    pub principal_chain: Vec<RefPrincipal>,
    pub zone: u64,
    pub region: usize,
    pub limits: RefCxLimits,
    pub policy_epoch: u64,
    pub cancel: Option<RefCancel>,
    pub depth: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefAttribution {
    pub root_principal: RefPrincipal,
    pub chain_leaf: RefPrincipal,
    pub region: usize,
    pub cost: u64,
    pub cpu: u64,
}

#[derive(Clone, Debug)]
struct PrincipalEntry {
    generation: u64,
    live: bool,
    kind: RefPrincipalKind,
    stable_id: u64,
    attested_attrs_hash: u64,
    chain: Vec<RefPrincipal>,
}

#[derive(Clone, Copy, Debug)]
struct AdoptedRef {
    call_id: u64,
    delegating_cx: RefCxId,
    delegating_region: usize,
}

#[derive(Clone, Debug)]
struct CxEntry {
    generation: u64,
    live: bool,
    revoked: bool,
    trace_id: u128,
    span: u64,
    chain: Vec<RefPrincipal>,
    zone: u64,
    region: usize,
    limits: RefCxLimits,
    policy_epoch: u64,
    cancel: Option<RefCancel>,
    depth: u8,
    parent_cx: Option<RefCxId>,
    adopted_from: Option<AdoptedRef>,
}

#[derive(Clone, Debug)]
struct TokenEntry {
    call_id: u64,
    caller_cx: RefCxId,
    server_principal: RefPrincipal,
    policy_epoch: u64,
    consumed: bool,
    revoked: bool,
}

/// Independent stateful reference model of `NUC.13` Principals, `Cx`, delegations,
/// guests, cancellation, policy epochs, and `FOS-INV-19` attribution completeness.
#[derive(Clone, Debug)]
pub struct RefCxModel {
    principals: Vec<PrincipalEntry>,
    contexts: Vec<CxEntry>,
    tokens: Vec<TokenEntry>,
    threads: BTreeMap<usize, Vec<RefCxId>>,
    region_guests: BTreeMap<usize, u32>,
    attributions: Vec<RefAttribution>,
    live_policy_epoch: u64,
    next_span: u64,
    total_cost_consumed: u64,
    total_cpu_consumed: u64,
}

impl RefCxModel {
    pub fn new(live_policy_epoch: u64) -> Self {
        Self {
            principals: Vec::new(),
            contexts: Vec::new(),
            tokens: Vec::new(),
            threads: BTreeMap::new(),
            region_guests: BTreeMap::new(),
            attributions: Vec::new(),
            live_policy_epoch,
            next_span: 1,
            total_cost_consumed: 0,
            total_cpu_consumed: 0,
        }
    }

    pub fn live_policy_epoch(&self) -> u64 {
        self.live_policy_epoch
    }

    pub fn advance_policy_epoch(&mut self, epoch: u64) {
        self.live_policy_epoch = epoch;
    }

    fn verify_principal_live(&self, pref: RefPrincipal) -> Result<&PrincipalEntry, RefCxErr> {
        let entry = self
            .principals
            .get(pref.slot as usize)
            .ok_or(RefCxErr::InvalidPrincipal)?;
        if !entry.live || entry.generation != pref.generation {
            return Err(RefCxErr::StalePrincipalGeneration);
        }
        if entry.stable_id != pref.stable_id {
            return Err(RefCxErr::ForgedWireIdentity);
        }
        Ok(entry)
    }

    fn verify_chain_live(&self, chain: &[RefPrincipal]) -> Result<(), RefCxErr> {
        if chain.is_empty() || chain.len() > MAX_CHAIN_DEPTH {
            return Err(RefCxErr::InvalidPrincipal);
        }
        for &p in chain {
            let _ = self.verify_principal_live(p)?;
        }
        Ok(())
    }

    fn get_cx(&self, id: RefCxId) -> Result<&CxEntry, RefCxErr> {
        let entry = self
            .contexts
            .get(id.slot as usize)
            .ok_or(RefCxErr::InvalidCx)?;
        if !entry.live || entry.generation != id.generation {
            return Err(RefCxErr::InvalidCx);
        }
        if entry.revoked {
            return Err(RefCxErr::CxRevoked);
        }
        Ok(entry)
    }

    pub fn create_principal(
        &mut self,
        kind: RefPrincipalKind,
        stable_id: u64,
        attested_attrs_hash: u64,
        parent: Option<RefPrincipal>,
    ) -> Result<RefPrincipal, RefCxErr> {
        let base_chain = if let Some(p) = parent {
            let chain = self.verify_principal_live(p)?.chain.clone();
            self.verify_chain_live(&chain)?;
            chain
        } else {
            Vec::new()
        };
        if base_chain.len() >= MAX_CHAIN_DEPTH {
            return Err(RefCxErr::DelegationDepthExceeded);
        }
        if let Some(idx) = self
            .principals
            .iter()
            .position(|e| !e.live && e.generation < u64::MAX)
        {
            let next_gen = self.principals[idx]
                .generation
                .checked_add(1)
                .ok_or(RefCxErr::InvalidPrincipal)?;
            let slot = u32::try_from(idx).map_err(|_| RefCxErr::InvalidPrincipal)?;
            let pref = RefPrincipal {
                slot,
                generation: next_gen,
                stable_id,
            };
            let mut chain = base_chain;
            chain.push(pref);
            self.principals[idx] = PrincipalEntry {
                generation: next_gen,
                live: true,
                kind,
                stable_id,
                attested_attrs_hash,
                chain,
            };
            return Ok(pref);
        }
        let slot = u32::try_from(self.principals.len()).map_err(|_| RefCxErr::InvalidPrincipal)?;
        let pref = RefPrincipal {
            slot,
            generation: 1,
            stable_id,
        };
        let mut chain = base_chain;
        chain.push(pref);
        self.principals.push(PrincipalEntry {
            generation: 1,
            live: true,
            kind,
            stable_id,
            attested_attrs_hash,
            chain,
        });
        Ok(pref)
    }

    pub fn retire_principal(&mut self, pref: RefPrincipal) -> Result<(), RefCxErr> {
        let entry = self
            .principals
            .get_mut(pref.slot as usize)
            .ok_or(RefCxErr::InvalidPrincipal)?;
        if !entry.live || entry.generation != pref.generation {
            return Err(RefCxErr::StalePrincipalGeneration);
        }
        if entry.stable_id != pref.stable_id {
            return Err(RefCxErr::ForgedWireIdentity);
        }
        entry.live = false;
        Ok(())
    }

    pub fn principal_metadata(
        &self,
        pref: RefPrincipal,
    ) -> Result<(RefPrincipalKind, u64), RefCxErr> {
        let entry = self.verify_principal_live(pref)?;
        Ok((entry.kind, entry.attested_attrs_hash))
    }

    pub fn create_root_cx(
        &mut self,
        principal: RefPrincipal,
        trace_id: u128,
        zone: u64,
        region: usize,
        limits: RefCxLimits,
    ) -> Result<RefCxId, RefCxErr> {
        let chain = self.verify_principal_live(principal)?.chain.clone();
        self.verify_chain_live(&chain)?;
        let slot = u32::try_from(self.contexts.len()).map_err(|_| RefCxErr::InvalidCx)?;
        let span = self.next_span;
        self.next_span += 1;
        self.contexts.push(CxEntry {
            generation: 1,
            live: true,
            revoked: false,
            trace_id,
            span,
            chain,
            zone,
            region,
            limits,
            policy_epoch: self.live_policy_epoch,
            cancel: None,
            depth: 0,
            parent_cx: None,
            adopted_from: None,
        });
        Ok(RefCxId {
            slot,
            generation: 1,
        })
    }

    pub fn derive_strict(
        &mut self,
        parent_id: RefCxId,
        req: &RefDeriveReq,
    ) -> Result<RefCxId, RefCxErr> {
        let parent = self.get_cx(parent_id)?;
        let out = derive_limits(&parent.limits, req);
        if out.widened {
            return Err(RefCxErr::WideningRefused);
        }
        self.derive_clamped(parent_id, req)
    }

    pub fn derive_clamped(
        &mut self,
        parent_id: RefCxId,
        req: &RefDeriveReq,
    ) -> Result<RefCxId, RefCxErr> {
        let parent = self.get_cx(parent_id)?.clone();
        self.verify_chain_live(&parent.chain)?;
        if parent.policy_epoch != self.live_policy_epoch {
            return Err(RefCxErr::PolicyEpochMismatch);
        }
        if usize::from(parent.depth) + 1 >= MAX_CHAIN_DEPTH {
            return Err(RefCxErr::DelegationDepthExceeded);
        }
        let slot = u32::try_from(self.contexts.len()).map_err(|_| RefCxErr::InvalidCx)?;
        let out = derive_limits(&parent.limits, req);
        let span = self.next_span;
        self.next_span += 1;
        self.contexts.push(CxEntry {
            generation: 1,
            live: true,
            revoked: false,
            trace_id: parent.trace_id,
            span,
            chain: parent.chain,
            zone: parent.zone,
            region: req.child_region,
            limits: out.limits,
            policy_epoch: parent.policy_epoch,
            cancel: parent.cancel,
            depth: parent.depth + 1,
            parent_cx: Some(parent_id),
            adopted_from: parent.adopted_from,
        });
        Ok(RefCxId {
            slot,
            generation: 1,
        })
    }

    pub fn project_wire(&self, id: RefCxId) -> Result<RefCxWire, RefCxErr> {
        let entry = self.get_cx(id)?;
        Ok(RefCxWire {
            version: WIRE_VERSION,
            trace_id: entry.trace_id,
            span: entry.span,
            principal_chain: entry.chain.clone(),
            zone: entry.zone,
            region: entry.region,
            limits: entry.limits,
            policy_epoch: entry.policy_epoch,
            cancel: entry.cancel,
            depth: entry.depth,
        })
    }

    pub fn send_one_way(&self, caller_cx: RefCxId) -> Result<RefCxWire, RefCxErr> {
        let wire = self.project_wire(caller_cx)?;
        self.verify_chain_live(&wire.principal_chain)?;
        Ok(wire)
    }

    pub fn validate_wire(&self, wire: &RefCxWire) -> Result<(), RefCxErr> {
        if wire.version != WIRE_VERSION {
            return Err(RefCxErr::MalformedWire);
        }
        let expected_id = RefLabelSet::intern_id(
            wire.limits.labels.confidentiality,
            wire.limits.labels.integrity,
            wire.limits.labels.taint,
            wire.limits.labels.epoch,
        );
        if wire.limits.labels.interned_id != expected_id {
            return Err(RefCxErr::ForgedWireIdentity);
        }
        self.verify_chain_live(&wire.principal_chain)?;
        if wire.policy_epoch != self.live_policy_epoch {
            return Err(RefCxErr::PolicyEpochMismatch);
        }
        Ok(())
    }

    pub fn mint_delegation(
        &mut self,
        caller_cx: RefCxId,
        server_principal: RefPrincipal,
        call_id: u64,
    ) -> Result<RefTokenId, RefCxErr> {
        let rec = self.get_cx(caller_cx)?.clone();
        self.verify_chain_live(&rec.chain)?;
        let _ = self.verify_principal_live(server_principal)?;
        if rec.policy_epoch != self.live_policy_epoch {
            return Err(RefCxErr::PolicyEpochMismatch);
        }
        let id = RefTokenId(self.tokens.len());
        self.tokens.push(TokenEntry {
            call_id,
            caller_cx,
            server_principal,
            policy_epoch: rec.policy_epoch,
            consumed: false,
            revoked: false,
        });
        Ok(id)
    }

    pub fn cx_adopt(
        &mut self,
        token_id: RefTokenId,
        server_principal: RefPrincipal,
        server_labels: RefLabelSet,
    ) -> Result<RefCxId, RefCxErr> {
        let tok = self
            .tokens
            .get(token_id.0)
            .ok_or(RefCxErr::TokenNotFound)?
            .clone();
        if tok.consumed {
            return Err(RefCxErr::TokenAlreadyConsumed);
        }
        if tok.revoked {
            return Err(RefCxErr::TokenRevoked);
        }
        if tok.server_principal != server_principal {
            return Err(RefCxErr::ServerPrincipalMismatch);
        }
        if tok.policy_epoch != self.live_policy_epoch {
            return Err(RefCxErr::PolicyEpochMismatch);
        }
        let caller = self.get_cx(tok.caller_cx)?.clone();
        self.verify_chain_live(&caller.chain)?;
        let _ = self.verify_principal_live(server_principal)?;
        if caller.chain.len() >= MAX_CHAIN_DEPTH || usize::from(caller.depth) + 1 >= MAX_CHAIN_DEPTH
        {
            return Err(RefCxErr::DelegationDepthExceeded);
        }
        let mut combined_chain = caller.chain.clone();
        combined_chain.push(server_principal);
        let delegating_region = caller
            .adopted_from
            .map_or(caller.region, |a| a.delegating_region);
        let mut limits = caller.limits;
        limits.labels = caller.limits.labels.join(server_labels);
        let slot = u32::try_from(self.contexts.len()).map_err(|_| RefCxErr::InvalidCx)?;
        let span = self.next_span;
        self.next_span += 1;
        self.tokens[token_id.0].consumed = true;
        self.contexts.push(CxEntry {
            generation: 1,
            live: true,
            revoked: false,
            trace_id: caller.trace_id,
            span,
            chain: combined_chain,
            zone: caller.zone,
            region: delegating_region,
            limits,
            policy_epoch: caller.policy_epoch,
            cancel: caller.cancel,
            depth: caller.depth + 1,
            parent_cx: Some(tok.caller_cx),
            adopted_from: Some(AdoptedRef {
                call_id: tok.call_id,
                delegating_cx: tok.caller_cx,
                delegating_region,
            }),
        });
        Ok(RefCxId {
            slot,
            generation: 1,
        })
    }

    pub fn end_call_adoption(&mut self, call_id: u64) {
        for tok in &mut self.tokens {
            if tok.call_id == call_id {
                tok.revoked = true;
            }
        }
        // Contexts are append-only in creation order, so one forward pass propagates
        // revocation transitively across arbitrary nested adoptions and derivations.
        for i in 0..self.contexts.len() {
            if self.contexts[i].revoked {
                continue;
            }
            let direct = self.contexts[i]
                .adopted_from
                .is_some_and(|a| a.call_id == call_id);
            let parent_revoked = self.contexts[i].parent_cx.is_some_and(|pid| {
                self.contexts
                    .get(pid.slot as usize)
                    .is_some_and(|p| p.live && p.generation == pid.generation && p.revoked)
            });
            let delegator_revoked = self.contexts[i].adopted_from.is_some_and(|a| {
                self.contexts
                    .get(a.delegating_cx.slot as usize)
                    .is_some_and(|p| {
                        p.live && p.generation == a.delegating_cx.generation && p.revoked
                    })
            });
            if direct || parent_revoked || delegator_revoked {
                self.contexts[i].revoked = true;
            }
        }
        for tok in &mut self.tokens {
            if self
                .contexts
                .get(tok.caller_cx.slot as usize)
                .is_some_and(|c| c.live && c.generation == tok.caller_cx.generation && c.revoked)
            {
                tok.revoked = true;
            }
        }
    }

    pub fn cancel_cx(&mut self, id: RefCxId, kind: RefCancel) -> Result<(), RefCxErr> {
        let entry = self
            .contexts
            .get_mut(id.slot as usize)
            .ok_or(RefCxErr::InvalidCx)?;
        if !entry.live || entry.generation != id.generation {
            return Err(RefCxErr::InvalidCx);
        }
        entry.cancel = Some(entry.cancel.map_or(kind, |prev| prev.strengthen(kind)));
        for i in 0..self.contexts.len() {
            if !self.contexts[i].live {
                continue;
            }
            let from_adopted = self.contexts[i].adopted_from.and_then(|a| {
                self.contexts
                    .get(a.delegating_cx.slot as usize)
                    .and_then(|p| {
                        (p.live && p.generation == a.delegating_cx.generation)
                            .then_some(p.cancel)
                            .flatten()
                    })
            });
            let from_parent = self.contexts[i].parent_cx.and_then(|pid| {
                self.contexts.get(pid.slot as usize).and_then(|p| {
                    (p.live && p.generation == pid.generation)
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
            if let Some(k) = incoming {
                self.contexts[i].cancel =
                    Some(self.contexts[i].cancel.map_or(k, |prev| prev.strengthen(k)));
            }
        }
        Ok(())
    }

    pub fn cx_enter(&mut self, thread_idx: usize, cx_id: RefCxId) -> Result<(), RefCxErr> {
        let rec = self.get_cx(cx_id)?.clone();
        self.verify_chain_live(&rec.chain)?;
        if rec.policy_epoch != self.live_policy_epoch {
            return Err(RefCxErr::PolicyEpochMismatch);
        }
        if let Some(k) = rec.cancel {
            return Err(RefCxErr::CxCancelled(k));
        }
        if let Some(adopted) = rec.adopted_from {
            let mut cur = Some(adopted.delegating_cx);
            for _ in 0..MAX_CHAIN_DEPTH {
                let Some(aid) = cur else {
                    break;
                };
                let anc = self.get_cx(aid)?;
                cur = anc.parent_cx;
            }
            *self
                .region_guests
                .entry(adopted.delegating_region)
                .or_insert(0) += 1;
        }
        self.threads.entry(thread_idx).or_default().push(cx_id);
        Ok(())
    }

    pub fn cx_exit(&mut self, thread_idx: usize) -> Result<RefCxId, RefCxErr> {
        let popped = self
            .threads
            .get_mut(&thread_idx)
            .and_then(Vec::pop)
            .ok_or(RefCxErr::NoActiveCx)?;
        if let Some(rec) = self.contexts.get(popped.slot as usize)
            && rec.generation == popped.generation
            && let Some(adopted) = rec.adopted_from
            && let Some(cnt) = self.region_guests.get_mut(&adopted.delegating_region)
        {
            *cnt = cnt.saturating_sub(1);
        }
        Ok(popped)
    }

    pub fn charge_current(
        &mut self,
        thread_idx: usize,
        cost: u64,
        cpu: u64,
    ) -> Result<(), RefCxErr> {
        let cx_id = self
            .threads
            .get(&thread_idx)
            .and_then(|s| s.last().copied())
            .ok_or(RefCxErr::NoActiveCx)?;
        let rec = self.get_cx(cx_id)?.clone();
        self.verify_chain_live(&rec.chain)?;
        if rec.policy_epoch != self.live_policy_epoch {
            return Err(RefCxErr::PolicyEpochMismatch);
        }
        if let Some(k) = rec.cancel {
            return Err(RefCxErr::CxCancelled(k));
        }
        // Validate and collect the full active-to-root ancestor chain so neither
        // sibling derivations nor multi-hop adoptions can overspend an ancestor's budget.
        let mut ancestors = [cx_id; MAX_CHAIN_DEPTH];
        let mut ancestor_len = 0usize;
        let mut cur = Some(cx_id);
        while let Some(id) = cur {
            if ancestor_len >= MAX_CHAIN_DEPTH {
                return Err(RefCxErr::DelegationDepthExceeded);
            }
            let node = self.get_cx(id)?;
            if node.policy_epoch != self.live_policy_epoch {
                return Err(RefCxErr::PolicyEpochMismatch);
            }
            if let Some(k) = node.cancel {
                return Err(RefCxErr::CxCancelled(k));
            }
            if node.limits.budget_cost < cost || node.limits.budget_cpu < cpu {
                return Err(RefCxErr::BudgetExhausted);
            }
            ancestors[ancestor_len] = id;
            ancestor_len += 1;
            cur = node.parent_cx;
        }
        let root_principal = *rec.chain.first().ok_or(RefCxErr::InvalidPrincipal)?;
        let chain_leaf = *rec.chain.last().ok_or(RefCxErr::InvalidPrincipal)?;
        let attr_region = rec.adopted_from.map_or(rec.region, |a| a.delegating_region);
        let new_total_cost = self
            .total_cost_consumed
            .checked_add(cost)
            .ok_or(RefCxErr::BudgetExhausted)?;
        let new_total_cpu = self
            .total_cpu_consumed
            .checked_add(cpu)
            .ok_or(RefCxErr::BudgetExhausted)?;
        self.attributions.push(RefAttribution {
            root_principal,
            chain_leaf,
            region: attr_region,
            cost,
            cpu,
        });
        for &aid in &ancestors[..ancestor_len] {
            let slot = &mut self.contexts[aid.slot as usize].limits;
            slot.budget_cost -= cost;
            slot.budget_cpu -= cpu;
        }
        self.total_cost_consumed = new_total_cost;
        self.total_cpu_consumed = new_total_cpu;
        Ok(())
    }

    pub fn remaining_budget(&self, cx_id: RefCxId) -> Result<(u64, u64), RefCxErr> {
        let rec = self.get_cx(cx_id)?;
        Ok((rec.limits.budget_cost, rec.limits.budget_cpu))
    }

    pub fn region_guest_count(&self, region: usize) -> u32 {
        self.region_guests.get(&region).copied().unwrap_or(0)
    }

    pub fn attributions(&self) -> &[RefAttribution] {
        &self.attributions
    }

    pub fn totals(&self) -> (u64, u64) {
        (self.total_cost_consumed, self.total_cpu_consumed)
    }

    pub fn verify_attribution_completeness(&self) -> Result<(u64, u64), RefCxErr> {
        let (mut cost, mut cpu) = (0u128, 0u128);
        for row in &self.attributions {
            cost += u128::from(row.cost);
            cpu += u128::from(row.cpu);
        }
        if cost != u128::from(self.total_cost_consumed)
            || cpu != u128::from(self.total_cpu_consumed)
        {
            return Err(RefCxErr::AttributionMismatch {
                attributed_cost: u64::try_from(cost).unwrap_or(u64::MAX),
                total_cost: self.total_cost_consumed,
                attributed_cpu: u64::try_from(cpu).unwrap_or(u64::MAX),
                total_cpu: self.total_cpu_consumed,
            });
        }
        Ok((self.total_cost_consumed, self.total_cpu_consumed))
    }

    pub fn verify_zero_active_guests(&self) -> Result<(), RefCxErr> {
        for (&region, &guests) in &self.region_guests {
            if guests != 0 {
                return Err(RefCxErr::LeakedGuestCount { region, guests });
            }
        }
        Ok(())
    }
}
