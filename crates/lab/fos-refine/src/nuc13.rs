//! `NUC.13 G1` (`fos-u7st2`: `fos-7lj5`, `fos-mowf`, `fos-2sxk`) differential
//! refinement harness comparing `fos_nucleus_region::cx::CxManager` step-by-step
//! against the independent pure-`std` specification `fos_reference::cx::RefCxModel`
//! under deterministic `fos-lab` schedules, OOM injection, and seeded negative controls.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_lab::devices::SeedRng;
use fos_nucleus_region::CancelKind as NucCancel;
use fos_nucleus_region::cx::{
    CxError, CxId, CxManager, CxWire, DEADLINE_NEVER, DeriveRequest, EffectMask, EnforcementMode,
    LabelSet, MAX_CHAIN_DEPTH, PrincipalKind, PrincipalRef,
};
use fos_reference::cx::{
    RefAttribution, RefCancel, RefCxErr, RefCxId, RefCxLimits, RefCxModel, RefCxWire, RefDeriveReq,
    RefEffects, RefLabelSet, RefMode, RefPrincipal, RefPrincipalKind, RefTokenId, check_monotonic,
    derive_limits,
};

pub const DEFAULT_DERIVE_SEEDS: u64 = 2_000;
pub const DEFAULT_CAMPAIGN_SEEDS: u64 = 256;
pub const CAMPAIGN_STEPS_PER_SEED: usize = 48;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nuc13Divergence {
    pub case: &'static str,
    pub seed: u64,
    pub step: usize,
    pub op: String,
    pub expected: String,
    pub observed: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeriveDiffStats {
    pub seeds: u64,
    pub total_derivations: u64,
    pub strict_refusals: u64,
    pub strict_accepts: u64,
    pub depth_refusals: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignStats {
    pub seeds: u64,
    pub total_steps: u64,
    pub delegations_adopted: u64,
    pub charges_succeeded: u64,
    pub budget_exhaustions: u64,
    pub cancellations: u64,
    pub slot_reuses: u64,
    pub oom_adopt_checks: u64,
    pub oom_enter_checks: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegativeControlStats {
    pub controls_passed: usize,
    pub attribution_control: usize,
    pub attribution_error: CxError,
}

fn to_ref_kind(k: PrincipalKind) -> RefPrincipalKind {
    match k {
        PrincipalKind::System => RefPrincipalKind::System,
        PrincipalKind::Human => RefPrincipalKind::Human,
        PrincipalKind::Agent => RefPrincipalKind::Agent,
        PrincipalKind::Service => RefPrincipalKind::Service,
    }
}

fn to_ref_principal(p: PrincipalRef) -> RefPrincipal {
    RefPrincipal {
        slot: p.slot,
        generation: p.generation,
        stable_id: p.stable_id,
    }
}

fn to_ref_label(l: LabelSet) -> RefLabelSet {
    RefLabelSet {
        confidentiality: l.confidentiality,
        integrity: l.integrity,
        taint: l.taint,
        interned_id: l.interned_id,
        epoch: l.epoch,
    }
}

fn to_ref_mode(m: EnforcementMode) -> RefMode {
    match m {
        EnforcementMode::Strict => RefMode::Strict,
        EnforcementMode::Hardened => RefMode::Hardened,
    }
}

fn to_ref_cancel(c: NucCancel) -> RefCancel {
    match c {
        NucCancel::User => RefCancel::User,
        NucCancel::Timeout => RefCancel::Timeout,
        NucCancel::Deadline => RefCancel::Deadline,
        NucCancel::PollQuota => RefCancel::PollQuota,
        NucCancel::CostBudget => RefCancel::CostBudget,
        NucCancel::FailFast => RefCancel::FailFast,
        NucCancel::RaceLost => RefCancel::RaceLost,
        NucCancel::LinkedExit => RefCancel::LinkedExit,
        NucCancel::ParentCancelled => RefCancel::ParentCancelled,
        NucCancel::ResourceUnavailable => RefCancel::ResourceUnavailable,
        NucCancel::Shutdown => RefCancel::Shutdown,
    }
}

fn to_ref_cx_id(id: CxId) -> RefCxId {
    RefCxId {
        slot: id.slot,
        generation: id.generation,
    }
}

fn to_ref_req(req: &DeriveRequest) -> RefDeriveReq {
    RefDeriveReq {
        child_region: req.child_region,
        effects: RefEffects(req.effects.0),
        deadline: req.deadline,
        priority: req.priority,
        budget_cost: req.budget_cost,
        budget_cpu: req.budget_cpu,
        extra_labels: to_ref_label(req.extra_labels),
        mode: to_ref_mode(req.mode),
    }
}

fn to_ref_wire(w: &CxWire) -> RefCxWire {
    RefCxWire {
        version: w.version,
        trace_id: w.trace_id,
        span: w.span,
        principal_chain: w
            .principal_chain
            .as_slice()
            .iter()
            .copied()
            .map(to_ref_principal)
            .collect(),
        zone: w.zone,
        region: w.region,
        limits: RefCxLimits {
            effects: RefEffects(w.effects.0),
            deadline: w.deadline,
            priority: w.priority,
            budget_cost: w.budget_cost,
            budget_cpu: w.budget_cpu,
            labels: to_ref_label(w.labels),
            mode: to_ref_mode(w.mode),
        },
        policy_epoch: w.policy_epoch,
        cancel: w.cancel.map(to_ref_cancel),
        depth: w.depth,
    }
}

fn to_ref_err(e: CxError) -> Option<RefCxErr> {
    Some(match e {
        CxError::OutOfMemory => return None,
        CxError::InvalidPrincipal => RefCxErr::InvalidPrincipal,
        CxError::StalePrincipalGeneration => RefCxErr::StalePrincipalGeneration,
        CxError::ForgedWireIdentity => RefCxErr::ForgedWireIdentity,
        CxError::WireConfersNoAuthority => RefCxErr::WireConfersNoAuthority,
        CxError::MalformedWire => RefCxErr::MalformedWire,
        CxError::InvalidCx => RefCxErr::InvalidCx,
        CxError::CxRevoked => RefCxErr::CxRevoked,
        CxError::CxCancelled(k) => RefCxErr::CxCancelled(to_ref_cancel(k)),
        CxError::WideningRefused => RefCxErr::WideningRefused,
        CxError::DelegationDepthExceeded => RefCxErr::DelegationDepthExceeded,
        CxError::PolicyEpochMismatch => RefCxErr::PolicyEpochMismatch,
        CxError::TokenNotFound => RefCxErr::TokenNotFound,
        CxError::TokenAlreadyConsumed => RefCxErr::TokenAlreadyConsumed,
        CxError::TokenRevoked => RefCxErr::TokenRevoked,
        CxError::ServerPrincipalMismatch => RefCxErr::ServerPrincipalMismatch,
        CxError::BudgetExhausted => RefCxErr::BudgetExhausted,
        CxError::NoActiveCx => RefCxErr::NoActiveCx,
        CxError::AttributionMismatch {
            attributed_cost,
            total_cost,
            attributed_cpu,
            total_cpu,
        } => RefCxErr::AttributionMismatch {
            attributed_cost,
            total_cost,
            attributed_cpu,
            total_cpu,
        },
        CxError::LeakedGuestCount { region, guests } => {
            RefCxErr::LeakedGuestCount { region, guests }
        }
    })
}

fn check_err_eq(
    case: &'static str,
    seed: u64,
    step: usize,
    op: &str,
    ref_err: RefCxErr,
    nuc_err: CxError,
) -> Result<(), Nuc13Divergence> {
    if to_ref_err(nuc_err) != Some(ref_err) {
        return Err(Nuc13Divergence {
            case,
            seed,
            step,
            op: op.to_string(),
            expected: format!("Err({ref_err:?})"),
            observed: format!("Err({nuc_err:?})"),
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check_state_lockstep(
    case: &'static str,
    seed: u64,
    step: usize,
    op: &str,
    rm: &RefCxModel,
    nm: &CxManager,
    live_cxs: &[CxId],
    regions: &[usize],
) -> Result<(), Nuc13Divergence> {
    if rm.live_policy_epoch() != nm.live_policy_epoch() {
        return Err(Nuc13Divergence {
            case,
            seed,
            step,
            op: op.to_string(),
            expected: format!("policy_epoch={}", rm.live_policy_epoch()),
            observed: format!("policy_epoch={}", nm.live_policy_epoch()),
        });
    }
    for &r in regions {
        let rg = rm.region_guest_count(r);
        let ng = nm.region_guest_count(r);
        if rg != ng {
            return Err(Nuc13Divergence {
                case,
                seed,
                step,
                op: format!("{op}[region={r}]"),
                expected: format!("guests={rg}"),
                observed: format!("guests={ng}"),
            });
        }
    }
    for &cid in live_cxs {
        let rcid = to_ref_cx_id(cid);
        let rw = rm.project_wire(rcid);
        let nw = nm.project_wire(cid);
        match (rw, nw) {
            (Ok(rwire), Ok(nwire)) => {
                let encoded = nwire.encode_bytes();
                let decoded = CxWire::decode_bytes(&encoded).map_err(|e| Nuc13Divergence {
                    case,
                    seed,
                    step,
                    op: format!("{op}[wire-decode slot={}]", cid.slot),
                    expected: "Ok(roundtrip)".to_string(),
                    observed: format!("Err({e:?})"),
                })?;
                if decoded != nwire {
                    return Err(Nuc13Divergence {
                        case,
                        seed,
                        step,
                        op: format!("{op}[wire-roundtrip slot={}]", cid.slot),
                        expected: format!("{nwire:?}"),
                        observed: format!("{decoded:?}"),
                    });
                }
                let projected = to_ref_wire(&nwire);
                if rwire != projected {
                    return Err(Nuc13Divergence {
                        case,
                        seed,
                        step,
                        op: format!("{op}[cx slot={}]", cid.slot),
                        expected: format!("{rwire:?}"),
                        observed: format!("{projected:?}"),
                    });
                }
                let rb = rm.remaining_budget(rcid);
                let nb = nm.remaining_budget(cid);
                match (rb, nb) {
                    (Ok(r), Ok(n)) if r == n => {}
                    (Err(re), Err(ne)) => {
                        check_err_eq(
                            case,
                            seed,
                            step,
                            &format!("{op}[budget slot={}]", cid.slot),
                            re,
                            ne,
                        )?;
                    }
                    (r, n) => {
                        return Err(Nuc13Divergence {
                            case,
                            seed,
                            step,
                            op: format!("{op}[budget slot={}]", cid.slot),
                            expected: format!("{r:?}"),
                            observed: format!("{n:?}"),
                        });
                    }
                }
            }
            (Err(re), Err(ne)) => check_err_eq(case, seed, step, op, re, ne)?,
            (r, n) => {
                return Err(Nuc13Divergence {
                    case,
                    seed,
                    step,
                    op: format!("{op}[cx slot={}]", cid.slot),
                    expected: format!("{r:?}"),
                    observed: format!("{n:?}"),
                });
            }
        }
    }

    let ref_attrs: &[RefAttribution] = rm.attributions();
    let nuc_attrs: Vec<RefAttribution> = nm
        .attributions()
        .iter()
        .map(|a| RefAttribution {
            root_principal: to_ref_principal(a.root_principal),
            chain_leaf: to_ref_principal(a.chain_leaf),
            region: a.region,
            cost: a.cost,
            cpu: a.cpu,
        })
        .collect();
    if ref_attrs != nuc_attrs.as_slice() {
        return Err(Nuc13Divergence {
            case,
            seed,
            step,
            op: format!("{op}[attributions]"),
            expected: format!("{ref_attrs:?}"),
            observed: format!("{nuc_attrs:?}"),
        });
    }
    let (rc, rcpu) = rm
        .verify_attribution_completeness()
        .map_err(|e| Nuc13Divergence {
            case,
            seed,
            step,
            op: format!("{op}[ref-inv19]"),
            expected: "Ok".to_string(),
            observed: format!("Err({e:?})"),
        })?;
    let nsum = nm
        .verify_attribution_completeness()
        .map_err(|e| Nuc13Divergence {
            case,
            seed,
            step,
            op: format!("{op}[nuc-inv19]"),
            expected: format!("Ok(({rc}, {rcpu}))"),
            observed: format!("Err({e:?})"),
        })?;
    if nsum.attributed_cost != rc
        || nsum.attributed_cpu != rcpu
        || nsum.total_cost != rc
        || nsum.total_cpu != rcpu
    {
        return Err(Nuc13Divergence {
            case,
            seed,
            step,
            op: format!("{op}[inv19-totals]"),
            expected: format!("({rc}, {rcpu})"),
            observed: format!("{nsum:?}"),
        });
    }
    Ok(())
}

/// `fos-7lj5`: Property-test `CxManager::derive_strict` & `derive_clamped` against
/// the independent `fos_reference::cx` specification across `seeds` multi-hop chains,
/// including boundary widening refusals and `DelegationDepthExceeded`.
pub fn run_fos_7lj5_derive_differential(seeds: u64) -> Result<DeriveDiffStats, Nuc13Divergence> {
    const CASE: &str = "fos-7lj5-derive-diff";
    if seeds == 0 {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 0,
            op: "config".to_string(),
            expected: "seeds > 0".to_string(),
            observed: "seeds == 0".to_string(),
        });
    }
    let mut stats = DeriveDiffStats {
        seeds,
        total_derivations: 0,
        strict_refusals: 0,
        strict_accepts: 0,
        depth_refusals: 0,
    };

    // 1. Explicit bead boundary control: broader rights & later deadline than parent permits.
    {
        let mut alloc = AllocBudget::unlimited();
        let mut nm = CxManager::try_new(7);
        let mut rm = RefCxModel::new(7);
        let np = nm
            .create_principal(PrincipalKind::Agent, 1001, 0xA11C, None, &mut alloc)
            .unwrap();
        let rp = rm
            .create_principal(RefPrincipalKind::Agent, 1001, 0xA11C, None)
            .unwrap();
        let root_labels = LabelSet::new(2, 8, 0x01, 1);
        let nroot = nm
            .create_root_cx(
                np,
                0xCAFE_0001,
                10,
                0,
                500,
                5,
                100,
                1000,
                root_labels,
                EffectMask::TIME.union(EffectMask::IO),
                EnforcementMode::Strict,
                &mut alloc,
            )
            .unwrap();
        let rroot = rm
            .create_root_cx(
                rp,
                0xCAFE_0001,
                10,
                0,
                RefCxLimits {
                    effects: RefEffects(EffectMask::TIME.union(EffectMask::IO).0),
                    deadline: 500,
                    priority: 5,
                    budget_cost: 100,
                    budget_cpu: 1000,
                    labels: to_ref_label(root_labels),
                    mode: RefMode::Strict,
                },
            )
            .unwrap();
        let wide_req = DeriveRequest {
            child_region: 1,
            effects: EffectMask::ALL,
            deadline: 900,
            priority: 9,
            budget_cost: 200,
            budget_cpu: 2000,
            extra_labels: LabelSet::new(1, 10, 0x04, 2),
            mode: EnforcementMode::Hardened,
        };
        let rreq = to_ref_req(&wide_req);
        let r_strict = rm.derive_strict(rroot, &rreq);
        let n_strict = nm.derive_strict(nroot, &wide_req, &mut alloc);
        if r_strict != Err(RefCxErr::WideningRefused) || n_strict != Err(CxError::WideningRefused) {
            return Err(Nuc13Divergence {
                case: CASE,
                seed: 0,
                step: 1,
                op: "boundary-strict-widening".to_string(),
                expected: "Err(WideningRefused)".to_string(),
                observed: format!("ref={r_strict:?} nuc={n_strict:?}"),
            });
        }
        stats.strict_refusals += 1;
        let rc = rm.derive_clamped(rroot, &rreq).unwrap();
        let nc = nm.derive_clamped(nroot, &wide_req, &mut alloc).unwrap();
        let rparent = rm.project_wire(rroot).unwrap();
        let nchild = to_ref_wire(&nm.project_wire(nc).unwrap());
        let expected_lim = derive_limits(&rparent.limits, &rreq);
        if !expected_lim.widened || nchild.limits != expected_lim.limits {
            return Err(Nuc13Divergence {
                case: CASE,
                seed: 0,
                step: 2,
                op: "boundary-clamped-limits".to_string(),
                expected: format!("{:?}", expected_lim.limits),
                observed: format!("{:?}", nchild.limits),
            });
        }
        check_monotonic(&rparent.limits, &nchild.limits).map_err(|msg| Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 2,
            op: "boundary-monotonic".to_string(),
            expected: "monotonic".to_string(),
            observed: msg.to_string(),
        })?;
        check_state_lockstep(CASE, 0, 2, "boundary", &rm, &nm, &[nroot, nc], &[0, 1])?;
        assert_eq!(to_ref_cx_id(nc), rc);
        stats.total_derivations += 1;
    }

    // 2. Multi-seed multi-hop property test against `fos_reference::cx`.
    for seed in 1..=seeds {
        let mut rng = SeedRng::new(seed ^ 0xA5A5_5A5A_1313_0001);
        let mut alloc = AllocBudget::unlimited();
        let mut nm = CxManager::try_new(10 + (seed % 5));
        let mut rm = RefCxModel::new(10 + (seed % 5));
        let np = nm
            .create_principal(PrincipalKind::Agent, 1000 + seed, seed, None, &mut alloc)
            .unwrap();
        let rp = rm
            .create_principal(RefPrincipalKind::Agent, 1000 + seed, seed, None)
            .unwrap();

        let init_effects = EffectMask((rng.next_u64() as u32) & 0x1F);
        let init_deadline = if (rng.next_u64() & 7) == 0 {
            DEADLINE_NEVER
        } else {
            100 + (rng.next_u64() % 2_000)
        };
        let init_prio = (rng.next_u64() % 16) as u8;
        let init_cost = 10 + (rng.next_u64() % 500);
        let init_cpu = 100 + (rng.next_u64() % 5_000);
        let init_labels = LabelSet::new(
            (rng.next_u64() % 8) as u16,
            (rng.next_u64() % 16) as u16,
            (rng.next_u64() as u32) & 0xFF,
            1,
        );
        let init_mode = if (rng.next_u64() & 1) == 0 {
            EnforcementMode::Strict
        } else {
            EnforcementMode::Hardened
        };

        let mut cur_n = nm
            .create_root_cx(
                np,
                u128::from(seed),
                1 + (seed % 4),
                0,
                init_deadline,
                init_prio,
                init_cost,
                init_cpu,
                init_labels,
                init_effects,
                init_mode,
                &mut alloc,
            )
            .unwrap();
        let mut cur_r = rm
            .create_root_cx(
                rp,
                u128::from(seed),
                1 + (seed % 4),
                0,
                RefCxLimits {
                    effects: RefEffects(init_effects.0),
                    deadline: init_deadline,
                    priority: init_prio,
                    budget_cost: init_cost,
                    budget_cpu: init_cpu,
                    labels: to_ref_label(init_labels),
                    mode: to_ref_mode(init_mode),
                },
            )
            .unwrap();

        // Walk all the way past MAX_CHAIN_DEPTH so every seed also checks depth exhaustion!
        for depth_step in 1..=MAX_CHAIN_DEPTH {
            let v = rng.next_u64();
            let req = DeriveRequest {
                child_region: depth_step % 4,
                effects: EffectMask((v as u32) & 0x1F),
                deadline: if (v & 31) == 0 {
                    DEADLINE_NEVER
                } else {
                    (v >> 8) % 2_500
                },
                priority: ((v >> 20) % 20) as u8,
                budget_cost: (v >> 24) % 600,
                budget_cpu: (v >> 32) % 6_000,
                extra_labels: LabelSet::new(
                    ((v >> 40) % 10) as u16,
                    ((v >> 44) % 20) as u16,
                    ((v >> 48) as u32) & 0xFF,
                    1 + ((v >> 56) % 4),
                ),
                mode: if (v & 1) == 0 {
                    EnforcementMode::Strict
                } else {
                    EnforcementMode::Hardened
                },
            };
            let rreq = to_ref_req(&req);
            let parent_limits = rm.project_wire(cur_r).unwrap().limits;
            let ref_out = derive_limits(&parent_limits, &rreq);

            // Check derive_strict agreement first.
            let rs = rm.derive_strict(cur_r, &rreq);
            let ns = nm.derive_strict(cur_n, &req, &mut alloc);
            match (rs, ns) {
                (Ok(rid), Ok(nid)) => {
                    stats.strict_accepts += 1;
                    if ref_out.widened || to_ref_cx_id(nid) != rid {
                        return Err(Nuc13Divergence {
                            case: CASE,
                            seed,
                            step: depth_step,
                            op: "derive_strict".to_string(),
                            expected: format!("widened=false id={rid:?}"),
                            observed: format!("widened={} id={nid:?}", ref_out.widened),
                        });
                    }
                    let nwire = nm.project_wire(nid).unwrap();
                    let rwire = rm.project_wire(rid).unwrap();
                    let nproj = to_ref_wire(&nwire);
                    if nproj != rwire || nproj.limits != ref_out.limits {
                        return Err(Nuc13Divergence {
                            case: CASE,
                            seed,
                            step: depth_step,
                            op: "derive_strict".to_string(),
                            expected: format!("{rwire:?}"),
                            observed: format!("{nproj:?}"),
                        });
                    }
                    check_monotonic(&parent_limits, &nproj.limits).map_err(|m| {
                        Nuc13Divergence {
                            case: CASE,
                            seed,
                            step: depth_step,
                            op: "derive_strict-monotonic".to_string(),
                            expected: "monotonic".to_string(),
                            observed: m.to_string(),
                        }
                    })?;
                    cur_r = rid;
                    cur_n = nid;
                    stats.total_derivations += 1;
                    continue;
                }
                (Err(re), Err(ne)) => {
                    check_err_eq(CASE, seed, depth_step, "derive_strict", re, ne)?;
                    if re == RefCxErr::WideningRefused {
                        stats.strict_refusals += 1;
                    }
                }
                (r, n) => {
                    return Err(Nuc13Divergence {
                        case: CASE,
                        seed,
                        step: depth_step,
                        op: "derive_strict".to_string(),
                        expected: format!("{r:?}"),
                        observed: format!("{n:?}"),
                    });
                }
            }

            // Now test derive_clamped at the same depth step.
            let rc = rm.derive_clamped(cur_r, &rreq);
            let nc = nm.derive_clamped(cur_n, &req, &mut alloc);
            match (rc, nc) {
                (Ok(rid), Ok(nid)) => {
                    if to_ref_cx_id(nid) != rid {
                        return Err(Nuc13Divergence {
                            case: CASE,
                            seed,
                            step: depth_step,
                            op: "derive_clamped".to_string(),
                            expected: format!("id={rid:?}"),
                            observed: format!("id={nid:?}"),
                        });
                    }
                    let nwire = nm.project_wire(nid).unwrap();
                    let rwire = rm.project_wire(rid).unwrap();
                    let nproj = to_ref_wire(&nwire);
                    if nproj != rwire || nproj.limits != ref_out.limits {
                        return Err(Nuc13Divergence {
                            case: CASE,
                            seed,
                            step: depth_step,
                            op: "derive_clamped".to_string(),
                            expected: format!("{rwire:?}"),
                            observed: format!("{nproj:?}"),
                        });
                    }
                    check_monotonic(&parent_limits, &nproj.limits).map_err(|m| {
                        Nuc13Divergence {
                            case: CASE,
                            seed,
                            step: depth_step,
                            op: "derive_clamped-monotonic".to_string(),
                            expected: "monotonic".to_string(),
                            observed: m.to_string(),
                        }
                    })?;
                    cur_r = rid;
                    cur_n = nid;
                    stats.total_derivations += 1;
                }
                (Err(re), Err(ne)) => {
                    check_err_eq(CASE, seed, depth_step, "derive_clamped", re, ne)?;
                    if re == RefCxErr::DelegationDepthExceeded {
                        stats.depth_refusals += 1;
                    }
                }
                (r, n) => {
                    return Err(Nuc13Divergence {
                        case: CASE,
                        seed,
                        step: depth_step,
                        op: "derive_clamped".to_string(),
                        expected: format!("{r:?}"),
                        observed: format!("{n:?}"),
                    });
                }
            }
        }
    }
    Ok(stats)
}

/// `fos-mowf`: Replay `CxWire` after principal slot reuse, verify replacement budget
/// & attribution remain 100% preserved, verify forged generation / stable_id / label_id /
/// trailing chain bytes / ambient wire / stale policy epoch all fail closed identically
/// in `CxManager` and `RefCxModel`.
pub fn run_fos_mowf_stale_and_forged_differential() -> Result<(), Nuc13Divergence> {
    const CASE: &str = "fos-mowf-stale-forged-diff";
    let mut alloc = AllocBudget::unlimited();
    let mut nm = CxManager::try_new(7);
    let mut rm = RefCxModel::new(7);

    let alice_n = nm
        .create_principal(PrincipalKind::Agent, 1001, 0xA11C, None, &mut alloc)
        .unwrap();
    let alice_r = rm
        .create_principal(RefPrincipalKind::Agent, 1001, 0xA11C, None)
        .unwrap();
    let svc_n = nm
        .create_principal(PrincipalKind::Service, 2001, 0x5E7C, None, &mut alloc)
        .unwrap();
    let svc_r = rm
        .create_principal(RefPrincipalKind::Service, 2001, 0x5E7C, None)
        .unwrap();

    let alice_labels = LabelSet::new(2, 8, 0x01, 1);
    let alice_cx_n = nm
        .create_root_cx(
            alice_n,
            0xABCD_0001,
            10,
            0,
            1000,
            5,
            100,
            1000,
            alice_labels,
            EffectMask::ALL,
            EnforcementMode::Strict,
            &mut alloc,
        )
        .unwrap();
    let alice_cx_r = rm
        .create_root_cx(
            alice_r,
            0xABCD_0001,
            10,
            0,
            RefCxLimits {
                effects: RefEffects(EffectMask::ALL.0),
                deadline: 1000,
                priority: 5,
                budget_cost: 100,
                budget_cpu: 1000,
                labels: to_ref_label(alice_labels),
                mode: RefMode::Strict,
            },
        )
        .unwrap();

    // Capture alice's wire bytes via send_one_way and validate round-trip.
    let wire_n = nm.send_one_way(alice_cx_n).unwrap();
    let wire_r = rm.send_one_way(alice_cx_r).unwrap();
    let raw_bytes = wire_n.encode_bytes();
    let decoded_n = CxWire::decode_bytes(&raw_bytes).unwrap();
    if decoded_n != wire_n || to_ref_wire(&decoded_n) != wire_r {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 1,
            op: "wire-roundtrip".to_string(),
            expected: format!("{wire_r:?}"),
            observed: format!("{decoded_n:?}"),
        });
    }
    nm.validate_wire_identity(&decoded_n).unwrap();
    rm.validate_wire(&wire_r).unwrap();

    // Retire alice and allocate mallory into the EXACT same principal slot with bumped gen!
    nm.retire_principal(alice_n).unwrap();
    rm.retire_principal(alice_r).unwrap();
    let mallory_n = nm
        .create_principal(PrincipalKind::Agent, 9999, 0xBEEF, None, &mut alloc)
        .unwrap();
    let mallory_r = rm
        .create_principal(RefPrincipalKind::Agent, 9999, 0xBEEF, None)
        .unwrap();
    if mallory_n.slot != alice_n.slot
        || mallory_n.generation != alice_n.generation + 1
        || to_ref_principal(mallory_n) != mallory_r
    {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 2,
            op: "slot-reuse".to_string(),
            expected: format!("slot={} gen={}", alice_n.slot, alice_n.generation + 1),
            observed: format!("{mallory_n:?}"),
        });
    }

    let mallory_cx_n = nm
        .create_root_cx(
            mallory_n,
            0xABCD_0002,
            11,
            1,
            2000,
            4,
            250,
            2500,
            LabelSet::new(1, 9, 0, 1),
            EffectMask::TIME.union(EffectMask::IO),
            EnforcementMode::Strict,
            &mut alloc,
        )
        .unwrap();
    let mallory_cx_r = rm
        .create_root_cx(
            mallory_r,
            0xABCD_0002,
            11,
            1,
            RefCxLimits {
                effects: RefEffects(EffectMask::TIME.union(EffectMask::IO).0),
                deadline: 2000,
                priority: 4,
                budget_cost: 250,
                budget_cpu: 2500,
                labels: to_ref_label(LabelSet::new(1, 9, 0, 1)),
                mode: RefMode::Strict,
            },
        )
        .unwrap();

    // 1. Replaying alice's CxWire after slot reuse MUST fail with StalePrincipalGeneration.
    if nm.validate_wire_identity(&decoded_n) != Err(CxError::StalePrincipalGeneration)
        || rm.validate_wire(&wire_r) != Err(RefCxErr::StalePrincipalGeneration)
    {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 3,
            op: "replay-stale-wire".to_string(),
            expected: "Err(StalePrincipalGeneration)".to_string(),
            observed: format!(
                "nuc={:?} ref={:?}",
                nm.validate_wire_identity(&decoded_n),
                rm.validate_wire(&wire_r)
            ),
        });
    }

    // 2. Forging mallory's generation onto alice's stable_id MUST fail with ForgedWireIdentity.
    let mut forged_gen_n = decoded_n;
    forged_gen_n.principal_chain.entries[0].generation = mallory_n.generation;
    let mut forged_gen_r = wire_r.clone();
    forged_gen_r.principal_chain[0].generation = mallory_r.generation;
    if nm.validate_wire_identity(&forged_gen_n) != Err(CxError::ForgedWireIdentity)
        || rm.validate_wire(&forged_gen_r) != Err(RefCxErr::ForgedWireIdentity)
    {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 4,
            op: "forged-generation".to_string(),
            expected: "Err(ForgedWireIdentity)".to_string(),
            observed: format!(
                "nuc={:?} ref={:?}",
                nm.validate_wire_identity(&forged_gen_n),
                rm.validate_wire(&forged_gen_r)
            ),
        });
    }

    // 3. Forging label interned_id MUST fail with ForgedWireIdentity.
    let mut forged_lbl_n = nm.project_wire(mallory_cx_n).unwrap();
    forged_lbl_n.labels.interned_id ^= 1;
    let mut forged_lbl_r = rm.project_wire(mallory_cx_r).unwrap();
    forged_lbl_r.limits.labels.interned_id ^= 1;
    if nm.validate_wire_identity(&forged_lbl_n) != Err(CxError::ForgedWireIdentity)
        || rm.validate_wire(&forged_lbl_r) != Err(RefCxErr::ForgedWireIdentity)
    {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 5,
            op: "forged-label-id".to_string(),
            expected: "Err(ForgedWireIdentity)".to_string(),
            observed: "accepted forged label".to_string(),
        });
    }

    // 4. Non-zero unused chain tail bytes in CxWire MUST fail closed with MalformedWire (§A.2).
    let mut bad_tail = raw_bytes;
    // chain_len=1; entries[1] starts at 4 + 16 + 8 + 1 + 20 = 49.
    bad_tail[49] = 1;
    if CxWire::decode_bytes(&bad_tail) != Err(CxError::MalformedWire) {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 6,
            op: "non-canonical-tail".to_string(),
            expected: "Err(MalformedWire)".to_string(),
            observed: format!("{:?}", CxWire::decode_bytes(&bad_tail)),
        });
    }

    // 5. Ambient CxWire NEVER confers authority.
    if nm.adopt_from_wire_rejected(&decoded_n) != Err(CxError::WireConfersNoAuthority) {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 7,
            op: "ambient-wire".to_string(),
            expected: "Err(WireConfersNoAuthority)".to_string(),
            observed: "unexpected result".to_string(),
        });
    }

    // 6. Attempting ANY operation on alice's old Cx fails with StalePrincipalGeneration
    //    AND leaves mallory's budget + attribution 100% UNTOUCHED!
    let narrow_req = DeriveRequest {
        child_region: 2,
        effects: EffectMask::TIME,
        deadline: 500,
        priority: 3,
        budget_cost: 50,
        budget_cpu: 500,
        extra_labels: alice_labels,
        mode: EnforcementMode::Strict,
    };
    let r_narrow = to_ref_req(&narrow_req);
    let ops_fenced = nm.cx_enter(0, alice_cx_n, &mut alloc)
        == Err(CxError::StalePrincipalGeneration)
        && rm.cx_enter(0, alice_cx_r) == Err(RefCxErr::StalePrincipalGeneration)
        && nm.derive_clamped(alice_cx_n, &narrow_req, &mut alloc)
            == Err(CxError::StalePrincipalGeneration)
        && rm.derive_clamped(alice_cx_r, &r_narrow) == Err(RefCxErr::StalePrincipalGeneration)
        && nm.mint_delegation(alice_cx_n, svc_n, 11, &mut alloc)
            == Err(CxError::StalePrincipalGeneration)
        && rm.mint_delegation(alice_cx_r, svc_r, 11) == Err(RefCxErr::StalePrincipalGeneration)
        && nm.send_one_way(alice_cx_n) == Err(CxError::StalePrincipalGeneration)
        && rm.send_one_way(alice_cx_r) == Err(RefCxErr::StalePrincipalGeneration);
    if !ops_fenced {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 8,
            op: "stale-alice-ops".to_string(),
            expected: "all Err(StalePrincipalGeneration)".to_string(),
            observed: "at least one op was not fenced".to_string(),
        });
    }

    // Mallory's budget MUST be 100% preserved and zero charges attributed!
    if nm.remaining_budget(mallory_cx_n) != Ok((250, 2500))
        || rm.remaining_budget(mallory_cx_r) != Ok((250, 2500))
        || !nm.attributions().is_empty()
        || !rm.attributions().is_empty()
    {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 9,
            op: "preserve-replacement-budget".to_string(),
            expected: "(250, 2500) and 0 attributions".to_string(),
            observed: format!(
                "budget={:?} attrs={}",
                nm.remaining_budget(mallory_cx_n),
                nm.attributions().len()
            ),
        });
    }

    // Charging mallory directly works and attributes strictly to mallory.
    nm.cx_enter(0, mallory_cx_n, &mut alloc).unwrap();
    rm.cx_enter(0, mallory_cx_r).unwrap();
    nm.charge_current(0, 20, 200, &mut alloc).unwrap();
    rm.charge_current(0, 20, 200).unwrap();
    nm.cx_exit(0).unwrap();
    rm.cx_exit(0).unwrap();
    check_state_lockstep(
        CASE,
        0,
        10,
        "mallory-charge",
        &rm,
        &nm,
        &[alice_cx_n, mallory_cx_n],
        &[0, 1],
    )?;

    // 7. Policy epoch advancement fences wire, derive, mint, enter, charge identically!
    let m_wire_n = nm.project_wire(mallory_cx_n).unwrap();
    let m_wire_r = rm.project_wire(mallory_cx_r).unwrap();
    nm.advance_policy_epoch(8);
    rm.advance_policy_epoch(8);
    if nm.validate_wire_identity(&m_wire_n) != Err(CxError::PolicyEpochMismatch)
        || rm.validate_wire(&m_wire_r) != Err(RefCxErr::PolicyEpochMismatch)
        || nm.derive_clamped(mallory_cx_n, &narrow_req, &mut alloc)
            != Err(CxError::PolicyEpochMismatch)
        || rm.derive_clamped(mallory_cx_r, &r_narrow) != Err(RefCxErr::PolicyEpochMismatch)
        || nm.mint_delegation(mallory_cx_n, svc_n, 12, &mut alloc)
            != Err(CxError::PolicyEpochMismatch)
        || rm.mint_delegation(mallory_cx_r, svc_r, 12) != Err(RefCxErr::PolicyEpochMismatch)
        || nm.cx_enter(0, mallory_cx_n, &mut alloc) != Err(CxError::PolicyEpochMismatch)
        || rm.cx_enter(0, mallory_cx_r) != Err(RefCxErr::PolicyEpochMismatch)
    {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 11,
            op: "policy-epoch-fence".to_string(),
            expected: "all Err(PolicyEpochMismatch)".to_string(),
            observed: "epoch fence bypassed".to_string(),
        });
    }
    nm.verify_zero_active_guests().unwrap();
    rm.verify_zero_active_guests().unwrap();
    Ok(())
}

/// `fos-2sxk`: Integrated multi-seed deterministic `fos-lab` campaign varying
/// operation order, multi-thread delegation adoption, transitive cancellation,
/// budget exhaustion, principal slot reuse, policy epoch advance, and OOM atomicity.
/// Compares EVERY linearization point against independent `RefCxModel`.
pub fn run_fos_2sxk_integrated_lab_campaign(seeds: u64) -> Result<CampaignStats, Nuc13Divergence> {
    const CASE: &str = "fos-2sxk-lab-campaign";
    if seeds == 0 {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 0,
            op: "config".to_string(),
            expected: "seeds > 0".to_string(),
            observed: "seeds == 0".to_string(),
        });
    }
    let mut stats = CampaignStats {
        seeds,
        total_steps: 0,
        delegations_adopted: 0,
        charges_succeeded: 0,
        budget_exhaustions: 0,
        cancellations: 0,
        slot_reuses: 0,
        oom_adopt_checks: 0,
        oom_enter_checks: 0,
    };

    for seed in 1..=seeds {
        let mut rng = SeedRng::new(seed ^ 0x5EED_1313_F052_0001);
        let mut alloc = AllocBudget::unlimited();
        let mut nm = CxManager::try_new(1);
        let mut rm = RefCxModel::new(1);

        let mut principals_n: Vec<PrincipalRef> = Vec::new();
        let mut principals_r: Vec<RefPrincipal> = Vec::new();
        let mut cxs_n: Vec<CxId> = Vec::new();
        let mut tokens: Vec<(
            fos_nucleus_region::cx::DelegationTokenId,
            RefTokenId,
            PrincipalRef,
            RefPrincipal,
            u64,
        )> = Vec::new();
        let mut next_stable_id = 100u64;
        let mut next_call_id = 1u64;
        let regions = [0usize, 1, 2, 3];

        // Seed 4 initial principals (2 agents + 2 services) and 2 root contexts.
        for kind in [
            PrincipalKind::Agent,
            PrincipalKind::Agent,
            PrincipalKind::Service,
            PrincipalKind::Service,
        ] {
            let sid = next_stable_id;
            next_stable_id += 1;
            let np = nm
                .create_principal(kind, sid, sid ^ 0x5555, None, &mut alloc)
                .unwrap();
            let rp = rm
                .create_principal(to_ref_kind(kind), sid, sid ^ 0x5555, None)
                .unwrap();
            principals_n.push(np);
            principals_r.push(rp);
        }
        for i in 0..2usize {
            let lbl = LabelSet::new(1 + i as u16, 10 - i as u16, 1u32 << i, 1);
            let nc = nm
                .create_root_cx(
                    principals_n[i],
                    u128::from(seed) << 16 | i as u128,
                    1 + i as u64,
                    i,
                    500 + 200 * i as u64,
                    6,
                    80,
                    800,
                    lbl,
                    EffectMask::ALL,
                    if i == 0 {
                        EnforcementMode::Strict
                    } else {
                        EnforcementMode::Hardened
                    },
                    &mut alloc,
                )
                .unwrap();
            let rc = rm
                .create_root_cx(
                    principals_r[i],
                    u128::from(seed) << 16 | i as u128,
                    1 + i as u64,
                    i,
                    RefCxLimits {
                        effects: RefEffects(EffectMask::ALL.0),
                        deadline: 500 + 200 * i as u64,
                        priority: 6,
                        budget_cost: 80,
                        budget_cpu: 800,
                        labels: to_ref_label(lbl),
                        mode: if i == 0 {
                            RefMode::Strict
                        } else {
                            RefMode::Hardened
                        },
                    },
                )
                .unwrap();
            assert_eq!(to_ref_cx_id(nc), rc);
            cxs_n.push(nc);
        }

        let mut thread_depths = [0usize; 3];

        for step in 1..=CAMPAIGN_STEPS_PER_SEED {
            let r = rng.next_u64();
            let op_sel = r % 11;
            let op_name: &'static str;

            match op_sel {
                0 => {
                    // Derive (strict or clamped) from a random existing Cx.
                    op_name = "derive";
                    let parent = cxs_n[(r as usize >> 8) % cxs_n.len()];
                    let req = DeriveRequest {
                        child_region: ((r >> 16) as usize) % regions.len(),
                        effects: EffectMask(((r >> 20) as u32) & 0x1F),
                        deadline: 100 + ((r >> 24) % 900),
                        priority: ((r >> 32) % 10) as u8,
                        budget_cost: 5 + ((r >> 36) % 90),
                        budget_cpu: 50 + ((r >> 44) % 900),
                        extra_labels: LabelSet::new(
                            ((r >> 50) % 5) as u16,
                            ((r >> 54) % 12) as u16,
                            ((r >> 58) as u32) & 0x0F,
                            1,
                        ),
                        mode: if (r & 16) == 0 {
                            EnforcementMode::Strict
                        } else {
                            EnforcementMode::Hardened
                        },
                    };
                    let rreq = to_ref_req(&req);
                    let strict = (r & 32) != 0;
                    let (ro, no) = if strict {
                        (
                            rm.derive_strict(to_ref_cx_id(parent), &rreq),
                            nm.derive_strict(parent, &req, &mut alloc),
                        )
                    } else {
                        (
                            rm.derive_clamped(to_ref_cx_id(parent), &rreq),
                            nm.derive_clamped(parent, &req, &mut alloc),
                        )
                    };
                    match (ro, no) {
                        (Ok(rid), Ok(nid)) => {
                            if to_ref_cx_id(nid) != rid {
                                return Err(Nuc13Divergence {
                                    case: CASE,
                                    seed,
                                    step,
                                    op: op_name.to_string(),
                                    expected: format!("{rid:?}"),
                                    observed: format!("{nid:?}"),
                                });
                            }
                            cxs_n.push(nid);
                        }
                        (Err(re), Err(ne)) => check_err_eq(CASE, seed, step, op_name, re, ne)?,
                        (a, b) => {
                            return Err(Nuc13Divergence {
                                case: CASE,
                                seed,
                                step,
                                op: op_name.to_string(),
                                expected: format!("{a:?}"),
                                observed: format!("{b:?}"),
                            });
                        }
                    }
                }
                1 => {
                    // Mint delegation token for a service principal.
                    op_name = "mint_delegation";
                    let caller = cxs_n[(r as usize >> 8) % cxs_n.len()];
                    let svc_idx = 2 + ((r as usize >> 16) % (principals_n.len() - 2).max(1));
                    let svc_idx = svc_idx.min(principals_n.len() - 1);
                    let call_id = next_call_id;
                    next_call_id += 1;
                    let ro =
                        rm.mint_delegation(to_ref_cx_id(caller), principals_r[svc_idx], call_id);
                    let no = nm.mint_delegation(caller, principals_n[svc_idx], call_id, &mut alloc);
                    match (ro, no) {
                        (Ok(rtok), Ok(ntok)) => {
                            tokens.push((
                                ntok,
                                rtok,
                                principals_n[svc_idx],
                                principals_r[svc_idx],
                                call_id,
                            ));
                        }
                        (Err(re), Err(ne)) => check_err_eq(CASE, seed, step, op_name, re, ne)?,
                        (a, b) => {
                            return Err(Nuc13Divergence {
                                case: CASE,
                                seed,
                                step,
                                op: op_name.to_string(),
                                expected: format!("{a:?}"),
                                observed: format!("{b:?}"),
                            });
                        }
                    }
                }
                2 => {
                    // Adopt delegation (sometimes with wrong server or double-adopt!).
                    op_name = "cx_adopt";
                    if !tokens.is_empty() {
                        let idx = (r as usize >> 8) % tokens.len();
                        let (ntok, rtok, mut srv_n, mut srv_r, _) = tokens[idx];
                        if (r & 64) != 0 {
                            // Exercise ServerPrincipalMismatch control!
                            srv_n = principals_n[0];
                            srv_r = principals_r[0];
                        }
                        let slbl = LabelSet::new(2, 7, 0x08, 1);
                        let ro = rm.cx_adopt(rtok, srv_r, to_ref_label(slbl));
                        let no = nm.cx_adopt(ntok, srv_n, 2, slbl, &mut alloc);
                        match (ro, no) {
                            (Ok(rid), Ok(nid)) => {
                                if to_ref_cx_id(nid) != rid {
                                    return Err(Nuc13Divergence {
                                        case: CASE,
                                        seed,
                                        step,
                                        op: op_name.to_string(),
                                        expected: format!("{rid:?}"),
                                        observed: format!("{nid:?}"),
                                    });
                                }
                                cxs_n.push(nid);
                                stats.delegations_adopted += 1;
                            }
                            (Err(re), Err(ne)) => check_err_eq(CASE, seed, step, op_name, re, ne)?,
                            (a, b) => {
                                return Err(Nuc13Divergence {
                                    case: CASE,
                                    seed,
                                    step,
                                    op: op_name.to_string(),
                                    expected: format!("{a:?}"),
                                    observed: format!("{b:?}"),
                                });
                            }
                        }
                    }
                }
                3 | 4 => {
                    // Enter a Cx on one of 3 concurrent threads.
                    op_name = "cx_enter";
                    let tid = ((r >> 8) as usize) % thread_depths.len();
                    let cid = cxs_n[((r >> 16) as usize) % cxs_n.len()];
                    let ro = rm.cx_enter(tid, to_ref_cx_id(cid));
                    let no = nm.cx_enter(tid, cid, &mut alloc);
                    match (ro, no) {
                        (Ok(()), Ok(())) => {
                            thread_depths[tid] += 1;
                        }
                        (Err(re), Err(ne)) => check_err_eq(CASE, seed, step, op_name, re, ne)?,
                        (a, b) => {
                            return Err(Nuc13Divergence {
                                case: CASE,
                                seed,
                                step,
                                op: op_name.to_string(),
                                expected: format!("{a:?}"),
                                observed: format!("{b:?}"),
                            });
                        }
                    }
                }
                5 | 6 => {
                    // Charge current Cx on a thread (hitting both success and BudgetExhausted!).
                    op_name = "charge_current";
                    let tid = ((r >> 8) as usize) % thread_depths.len();
                    let cost = 5 + ((r >> 16) % 45);
                    let cpu = 50 + ((r >> 24) % 450);
                    let ro = rm.charge_current(tid, cost, cpu);
                    let no = nm.charge_current(tid, cost, cpu, &mut alloc);
                    match (ro, no) {
                        (Ok(()), Ok(())) => {
                            stats.charges_succeeded += 1;
                        }
                        (Err(re), Err(ne)) => {
                            check_err_eq(CASE, seed, step, op_name, re, ne)?;
                            if re == RefCxErr::BudgetExhausted {
                                stats.budget_exhaustions += 1;
                            }
                        }
                        (a, b) => {
                            return Err(Nuc13Divergence {
                                case: CASE,
                                seed,
                                step,
                                op: op_name.to_string(),
                                expected: format!("{a:?}"),
                                observed: format!("{b:?}"),
                            });
                        }
                    }
                }
                7 => {
                    // Exit current Cx on a thread.
                    op_name = "cx_exit";
                    let tid = ((r >> 8) as usize) % thread_depths.len();
                    let ro = rm.cx_exit(tid);
                    let no = nm.cx_exit(tid);
                    match (ro, no) {
                        (Ok(rid), Ok(nid)) => {
                            if to_ref_cx_id(nid) != rid {
                                return Err(Nuc13Divergence {
                                    case: CASE,
                                    seed,
                                    step,
                                    op: op_name.to_string(),
                                    expected: format!("{rid:?}"),
                                    observed: format!("{nid:?}"),
                                });
                            }
                            thread_depths[tid] -= 1;
                        }
                        (Err(re), Err(ne)) => check_err_eq(CASE, seed, step, op_name, re, ne)?,
                        (a, b) => {
                            return Err(Nuc13Divergence {
                                case: CASE,
                                seed,
                                step,
                                op: op_name.to_string(),
                                expected: format!("{a:?}"),
                                observed: format!("{b:?}"),
                            });
                        }
                    }
                }
                8 => {
                    // Cancel a Cx (transitively propagating to derived children & adopted delegations!).
                    op_name = "cancel_cx";
                    let cid = cxs_n[((r >> 8) as usize) % cxs_n.len()];
                    let nk = NucCancel::ALL[((r >> 16) as usize) % NucCancel::ALL.len()];
                    let rk = to_ref_cancel(nk);
                    let ro = rm.cancel_cx(to_ref_cx_id(cid), rk);
                    let no = nm.cancel_cx(cid, nk);
                    match (ro, no) {
                        (Ok(()), Ok(())) => {
                            stats.cancellations += 1;
                        }
                        (Err(re), Err(ne)) => check_err_eq(CASE, seed, step, op_name, re, ne)?,
                        (a, b) => {
                            return Err(Nuc13Divergence {
                                case: CASE,
                                seed,
                                step,
                                op: op_name.to_string(),
                                expected: format!("{a:?}"),
                                observed: format!("{b:?}"),
                            });
                        }
                    }
                }
                9 => {
                    // Terminal call decision ends adoption!
                    op_name = "end_call_adoption";
                    if !tokens.is_empty() {
                        let call_id = tokens[((r >> 8) as usize) % tokens.len()].4;
                        rm.end_call_adoption(call_id);
                        nm.end_call_adoption(call_id);
                    }
                }
                _ => {
                    // Retire a principal & reuse its slot with a fresh replacement principal + root Cx!
                    op_name = "retire_and_reuse_principal";
                    let pidx = ((r >> 8) as usize) % principals_n.len();
                    let ro = rm.retire_principal(principals_r[pidx]);
                    let no = nm.retire_principal(principals_n[pidx]);
                    match (ro, no) {
                        (Ok(()), Ok(())) => {
                            let sid = next_stable_id;
                            next_stable_id += 1;
                            let np = nm
                                .create_principal(
                                    PrincipalKind::Agent,
                                    sid,
                                    sid ^ 0x7777,
                                    None,
                                    &mut alloc,
                                )
                                .unwrap();
                            let rp = rm
                                .create_principal(RefPrincipalKind::Agent, sid, sid ^ 0x7777, None)
                                .unwrap();
                            if to_ref_principal(np) != rp {
                                return Err(Nuc13Divergence {
                                    case: CASE,
                                    seed,
                                    step,
                                    op: "reuse_principal".to_string(),
                                    expected: format!("{rp:?}"),
                                    observed: format!("{np:?}"),
                                });
                            }
                            principals_n.push(np);
                            principals_r.push(rp);
                            let lbl = LabelSet::new(1, 9, 0, 1);
                            let nc = nm
                                .create_root_cx(
                                    np,
                                    u128::from(sid),
                                    3,
                                    2,
                                    900,
                                    5,
                                    60,
                                    600,
                                    lbl,
                                    EffectMask::ALL,
                                    EnforcementMode::Strict,
                                    &mut alloc,
                                )
                                .unwrap();
                            let rc = rm
                                .create_root_cx(
                                    rp,
                                    u128::from(sid),
                                    3,
                                    2,
                                    RefCxLimits {
                                        effects: RefEffects(EffectMask::ALL.0),
                                        deadline: 900,
                                        priority: 5,
                                        budget_cost: 60,
                                        budget_cpu: 600,
                                        labels: to_ref_label(lbl),
                                        mode: RefMode::Strict,
                                    },
                                )
                                .unwrap();
                            assert_eq!(to_ref_cx_id(nc), rc);
                            cxs_n.push(nc);
                            stats.slot_reuses += 1;
                        }
                        (Err(re), Err(ne)) => check_err_eq(CASE, seed, step, op_name, re, ne)?,
                        (a, b) => {
                            return Err(Nuc13Divergence {
                                case: CASE,
                                seed,
                                step,
                                op: op_name.to_string(),
                                expected: format!("{a:?}"),
                                observed: format!("{b:?}"),
                            });
                        }
                    }
                }
            }

            // Lockstep check at EVERY linearization point!
            check_state_lockstep(CASE, seed, step, op_name, &rm, &nm, &cxs_n, &regions)?;
            stats.total_steps += 1;
        }

        // Drain all active threads and assert ZERO active guests + FOS-INV-19 completeness!
        for (tid, depth) in thread_depths.iter().enumerate() {
            for _ in 0..*depth {
                let r_exit = rm.cx_exit(tid).unwrap();
                let n_exit = nm.cx_exit(tid).unwrap();
                if to_ref_cx_id(n_exit) != r_exit {
                    return Err(Nuc13Divergence {
                        case: CASE,
                        seed,
                        step: CAMPAIGN_STEPS_PER_SEED + 1,
                        op: "drain-exit".to_string(),
                        expected: format!("{r_exit:?}"),
                        observed: format!("{n_exit:?}"),
                    });
                }
            }
        }
        rm.verify_zero_active_guests()
            .map_err(|e| Nuc13Divergence {
                case: CASE,
                seed,
                step: CAMPAIGN_STEPS_PER_SEED + 2,
                op: "ref-zero-guests".to_string(),
                expected: "Ok(())".to_string(),
                observed: format!("Err({e:?})"),
            })?;
        nm.verify_zero_active_guests()
            .map_err(|e| Nuc13Divergence {
                case: CASE,
                seed,
                step: CAMPAIGN_STEPS_PER_SEED + 2,
                op: "nuc-zero-guests".to_string(),
                expected: "Ok(())".to_string(),
                observed: format!("Err({e:?})"),
            })?;
        check_state_lockstep(
            CASE,
            seed,
            CAMPAIGN_STEPS_PER_SEED + 2,
            "post-drain",
            &rm,
            &nm,
            &cxs_n,
            &regions,
        )?;
    }

    // OOM atomicity sweep: verify OOM during `cx_adopt` NEVER burns the token and
    // OOM during `cx_enter` NEVER leaks a guest count!
    // Sweep pre-filled context counts `0..=16` so at least one iteration lands on
    // `FallibleVec`'s exact capacity boundary and forces a real reallocation in `cx_adopt`.
    for pre_cxs in 0..=16usize {
        let mut alloc = AllocBudget::unlimited();
        let mut nm = CxManager::try_new(1);
        let a = nm
            .create_principal(PrincipalKind::Agent, 1, 1, None, &mut alloc)
            .unwrap();
        let s = nm
            .create_principal(PrincipalKind::Service, 2, 2, None, &mut alloc)
            .unwrap();
        let mut root = nm
            .create_root_cx(
                a,
                1,
                1,
                0,
                1000,
                5,
                100,
                1000,
                LabelSet::new(1, 8, 0, 1),
                EffectMask::ALL,
                EnforcementMode::Strict,
                &mut alloc,
            )
            .unwrap();
        for extra in 0..pre_cxs {
            root = nm
                .create_root_cx(
                    a,
                    2 + extra as u128,
                    1,
                    0,
                    1000,
                    5,
                    100,
                    1000,
                    LabelSet::new(1, 8, 0, 1),
                    EffectMask::ALL,
                    EnforcementMode::Strict,
                    &mut alloc,
                )
                .unwrap();
        }
        let tok = nm.mint_delegation(root, s, 99, &mut alloc).unwrap();
        let mut short = AllocBudget::fail_on(1);
        let adopt_res = nm.cx_adopt(tok, s, 1, LabelSet::new(1, 8, 0, 1), &mut short);
        match adopt_res {
            Ok(_) => {}
            Err(CxError::OutOfMemory) => {
                stats.oom_adopt_checks += 1;
                // Token MUST still be unconsumed after OOM!
                let _adopted = nm
                    .cx_adopt(tok, s, 1, LabelSet::new(1, 8, 0, 1), &mut alloc)
                    .map_err(|e| Nuc13Divergence {
                        case: CASE,
                        seed: pre_cxs as u64,
                        step: 1,
                        op: "oom-adopt-token-preserved".to_string(),
                        expected: "Ok(CxId)".to_string(),
                        observed: format!("Err({e:?})"),
                    })?;
            }
            Err(other) => {
                return Err(Nuc13Divergence {
                    case: CASE,
                    seed: pre_cxs as u64,
                    step: 1,
                    op: "oom-adopt-sweep".to_string(),
                    expected: "Ok(_) or Err(OutOfMemory)".to_string(),
                    observed: format!("Err({other:?})"),
                });
            }
        }
    }
    // Sweep every allocation point inside `cx_enter` (thread slot, region guest slot, stack push):
    // EVERY OOM must leave `region_guest_count(0) == 0` and allow a subsequent clean enter/exit!
    for fail_at in 1..=6usize {
        let mut alloc = AllocBudget::unlimited();
        let mut nm = CxManager::try_new(1);
        let a = nm
            .create_principal(PrincipalKind::Agent, 1, 1, None, &mut alloc)
            .unwrap();
        let s = nm
            .create_principal(PrincipalKind::Service, 2, 2, None, &mut alloc)
            .unwrap();
        let root = nm
            .create_root_cx(
                a,
                1,
                1,
                0,
                1000,
                5,
                100,
                1000,
                LabelSet::new(1, 8, 0, 1),
                EffectMask::ALL,
                EnforcementMode::Strict,
                &mut alloc,
            )
            .unwrap();
        let tok = nm.mint_delegation(root, s, 99, &mut alloc).unwrap();
        let adopted = nm
            .cx_adopt(tok, s, 1, LabelSet::new(1, 8, 0, 1), &mut alloc)
            .unwrap();
        let mut enter_short = AllocBudget::fail_on(fail_at);
        match nm.cx_enter(0, adopted, &mut enter_short) {
            Ok(()) => {
                nm.cx_exit(0).map_err(|e| Nuc13Divergence {
                    case: CASE,
                    seed: fail_at as u64,
                    step: 2,
                    op: "oom-enter-clean-exit".to_string(),
                    expected: "Ok(())".to_string(),
                    observed: format!("Err({e:?})"),
                })?;
            }
            Err(CxError::OutOfMemory) => {
                stats.oom_enter_checks += 1;
                if nm.region_guest_count(0) != 0 {
                    return Err(Nuc13Divergence {
                        case: CASE,
                        seed: fail_at as u64,
                        step: 2,
                        op: "oom-enter-no-guest-leak".to_string(),
                        expected: "guests=0".to_string(),
                        observed: format!("guests={}", nm.region_guest_count(0)),
                    });
                }
                // Retrying with full budget must enter cleanly (guests=1) and exit cleanly (guests=0).
                nm.cx_enter(0, adopted, &mut alloc).unwrap();
                assert_eq!(nm.region_guest_count(0), 1);
                nm.cx_exit(0).unwrap();
                assert_eq!(nm.region_guest_count(0), 0);
            }
            Err(other) => {
                return Err(Nuc13Divergence {
                    case: CASE,
                    seed: fail_at as u64,
                    step: 2,
                    op: "oom-enter-sweep".to_string(),
                    expected: "Ok(()) or Err(OutOfMemory)".to_string(),
                    observed: format!("Err({other:?})"),
                });
            }
        }
    }
    if stats.oom_adopt_checks == 0 || stats.oom_enter_checks == 0 {
        return Err(Nuc13Divergence {
            case: CASE,
            seed: 0,
            step: 0,
            op: "oom-sweep-coverage".to_string(),
            expected: "oom_adopt_checks > 0 && oom_enter_checks > 0".to_string(),
            observed: format!(
                "adopt={} enter={}",
                stats.oom_adopt_checks, stats.oom_enter_checks
            ),
        });
    }

    Ok(stats)
}

/// Seeded negative controls (`fos-7lj5`, `fos-mowf`, `fos-2sxk`): every seeded defect
/// MUST be detected and rejected; an unexpected pass fails this check!
pub fn run_nuc13_negative_controls() -> Result<NegativeControlStats, Nuc13Divergence> {
    const CASE: &str = "fos-2sxk-negative-controls";
    let mut passed = 0usize;

    // Control 1 (`fos-7lj5`): seeded widened deadline/effect MUST be caught by monotonicity oracle.
    {
        let parent = RefCxLimits {
            effects: RefEffects(EffectMask::TIME.0),
            deadline: 500,
            priority: 4,
            budget_cost: 50,
            budget_cpu: 500,
            labels: RefLabelSet::new(2, 8, 0x01, 1),
            mode: RefMode::Strict,
        };
        let seeded_bad_deadline = RefCxLimits {
            deadline: 501,
            ..parent
        };
        if check_monotonic(&parent, &seeded_bad_deadline).is_ok() {
            return Err(Nuc13Divergence {
                case: CASE,
                seed: 1,
                step: 1,
                op: "seed-widened-deadline".to_string(),
                expected: "Err".to_string(),
                observed: "Ok".to_string(),
            });
        }
        let seeded_bad_effects = RefCxLimits {
            effects: RefEffects(EffectMask::TIME.union(EffectMask::NETWORK).0),
            ..parent
        };
        if check_monotonic(&parent, &seeded_bad_effects).is_ok() {
            return Err(Nuc13Divergence {
                case: CASE,
                seed: 1,
                step: 2,
                op: "seed-widened-effects".to_string(),
                expected: "Err".to_string(),
                observed: "Ok".to_string(),
            });
        }
        passed += 1;
    }

    // Control 2 (`fos-mowf`): seeded attribution to replacement principal after slot reuse
    // MUST diverge against the reference model!
    {
        let mut alloc = AllocBudget::unlimited();
        let mut nm = CxManager::try_new(7);
        let mut rm = RefCxModel::new(7);
        let a_n = nm
            .create_principal(PrincipalKind::Agent, 1001, 1, None, &mut alloc)
            .unwrap();
        let a_r = rm
            .create_principal(RefPrincipalKind::Agent, 1001, 1, None)
            .unwrap();
        nm.retire_principal(a_n).unwrap();
        rm.retire_principal(a_r).unwrap();
        let m_n = nm
            .create_principal(PrincipalKind::Agent, 9999, 2, None, &mut alloc)
            .unwrap();
        let m_r = rm
            .create_principal(RefPrincipalKind::Agent, 9999, 2, None)
            .unwrap();
        let lbl = LabelSet::new(1, 9, 0, 1);
        let mcx_n = nm
            .create_root_cx(
                m_n,
                2,
                1,
                0,
                1000,
                5,
                100,
                1000,
                lbl,
                EffectMask::ALL,
                EnforcementMode::Strict,
                &mut alloc,
            )
            .unwrap();
        let _mcx_r = rm
            .create_root_cx(
                m_r,
                2,
                1,
                0,
                RefCxLimits {
                    effects: RefEffects(EffectMask::ALL.0),
                    deadline: 1000,
                    priority: 5,
                    budget_cost: 100,
                    budget_cpu: 1000,
                    labels: to_ref_label(lbl),
                    mode: RefMode::Strict,
                },
            )
            .unwrap();
        // Seed bug: erroneously charge mallory on Nucleus while Reference rejected stale replay!
        nm.cx_enter(0, mcx_n, &mut alloc).unwrap();
        nm.charge_current(0, 10, 100, &mut alloc).unwrap();
        nm.cx_exit(0).unwrap();
        if check_state_lockstep(
            CASE,
            2,
            1,
            "seed-mischarge-replacement",
            &rm,
            &nm,
            &[mcx_n],
            &[0],
        )
        .is_ok()
        {
            return Err(Nuc13Divergence {
                case: CASE,
                seed: 2,
                step: 1,
                op: "seed-mischarge-replacement".to_string(),
                expected: "Err(Nuc13Divergence)".to_string(),
                observed: "Ok(())".to_string(),
            });
        }
        passed += 1;
    }

    // Control 3 (`FOS-INV-19`): the same manager has to accept the clean
    // account before it rejects the first charge without an attribution.
    let attribution_control = passed + 1;
    let attribution_error = {
        let mut nm = CxManager::try_new(7);
        nm.verify_attribution_completeness()
            .map_err(|e| Nuc13Divergence {
                case: CASE,
                seed: 3,
                step: 0,
                op: "before-unattributed-charge".to_string(),
                expected: "Ok".to_string(),
                observed: format!("Err({e:?})"),
            })?;
        nm.inject_unattributed_charge_for_test(5, 50);
        let observed = nm.verify_attribution_completeness();
        if !matches!(
            observed,
            Err(CxError::AttributionMismatch {
                attributed_cost: 0,
                total_cost: 5,
                attributed_cpu: 0,
                total_cpu: 50,
            })
        ) {
            return Err(Nuc13Divergence {
                case: CASE,
                seed: 3,
                step: 1,
                op: "seed-unattributed-charge".to_string(),
                expected: "Err(AttributionMismatch)".to_string(),
                observed: format!("{observed:?}"),
            });
        }
        passed += 1;
        observed.unwrap_err()
    };

    // Control 4 (`fos-2sxk`): leaked active guest (missing cx_exit) MUST fail zero-guest oracle!
    {
        let mut alloc = AllocBudget::unlimited();
        let mut nm = CxManager::try_new(7);
        let a = nm
            .create_principal(PrincipalKind::Agent, 1, 1, None, &mut alloc)
            .unwrap();
        let s = nm
            .create_principal(PrincipalKind::Service, 2, 2, None, &mut alloc)
            .unwrap();
        let root = nm
            .create_root_cx(
                a,
                1,
                1,
                0,
                1000,
                5,
                100,
                1000,
                LabelSet::new(1, 8, 0, 1),
                EffectMask::ALL,
                EnforcementMode::Strict,
                &mut alloc,
            )
            .unwrap();
        let tok = nm.mint_delegation(root, s, 1, &mut alloc).unwrap();
        let adopted = nm
            .cx_adopt(tok, s, 1, LabelSet::new(1, 8, 0, 1), &mut alloc)
            .unwrap();
        nm.cx_enter(0, adopted, &mut alloc).unwrap();
        if nm.verify_zero_active_guests()
            != Err(CxError::LeakedGuestCount {
                region: 0,
                guests: 1,
            })
        {
            return Err(Nuc13Divergence {
                case: CASE,
                seed: 4,
                step: 1,
                op: "seed-leaked-guest".to_string(),
                expected: "Err(LeakedGuestCount { region: 0, guests: 1 })".to_string(),
                observed: format!("{:?}", nm.verify_zero_active_guests()),
            });
        }
        passed += 1;
    }

    // Control 5 (`fos-mowf`): non-canonical wire tail byte MUST be refused on decode!
    {
        let mut alloc = AllocBudget::unlimited();
        let mut nm = CxManager::try_new(7);
        let a = nm
            .create_principal(PrincipalKind::Agent, 1, 1, None, &mut alloc)
            .unwrap();
        let root = nm
            .create_root_cx(
                a,
                1,
                1,
                0,
                1000,
                5,
                100,
                1000,
                LabelSet::new(1, 8, 0, 1),
                EffectMask::ALL,
                EnforcementMode::Strict,
                &mut alloc,
            )
            .unwrap();
        let mut raw = nm.project_wire(root).unwrap().encode_bytes();
        raw[60] = 0x42; // non-zero byte in unused chain slot 1
        if CxWire::decode_bytes(&raw) != Err(CxError::MalformedWire) {
            return Err(Nuc13Divergence {
                case: CASE,
                seed: 5,
                step: 1,
                op: "seed-noncanonical-wire-tail".to_string(),
                expected: "Err(MalformedWire)".to_string(),
                observed: format!("{:?}", CxWire::decode_bytes(&raw)),
            });
        }
        passed += 1;
    }

    Ok(NegativeControlStats {
        controls_passed: passed,
        attribution_control,
        attribution_error,
    })
}

/// Run the complete NUC.13 G1 differential, `fos-lab` multi-seed campaign, and negative controls.
pub fn run_all_nuc13_checks(
    derive_seeds: u64,
    campaign_seeds: u64,
) -> Result<(DeriveDiffStats, CampaignStats, NegativeControlStats), Nuc13Divergence> {
    let derive = run_fos_7lj5_derive_differential(derive_seeds)?;
    run_fos_mowf_stale_and_forged_differential()?;
    let campaign = run_fos_2sxk_integrated_lab_campaign(campaign_seeds)?;
    let controls = run_nuc13_negative_controls()?;
    Ok((derive, campaign, controls))
}
