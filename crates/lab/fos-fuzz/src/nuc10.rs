//! `NUC.10 G1` (`fos-2d5ua`) differential refinement, `fos-lab` multi-seed
//! campaign, OOM/exhaustion atomicity sweeps, and seeded negative controls
//! comparing `fos-nucleus-sched` (`CpuTimerWheel` + `Scheduler` timer ports)
//! against the independent sorted-list specification `fos-reference::timer`.
//!
//! Strictly `#![forbid(unsafe_code)]`, deterministic (`SeedRng`), zero external
//! crates, and strictly `Simulated` evidence class.
#![forbid(unsafe_code)]

use std::num::NonZeroU64;

use fos_frame_sync::{AllocBudget, NoopYield};
use fos_lab::devices::SeedRng;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_region::{Budget as NucBudget, RegionError, RegionOp, RegionRuntime};
use fos_nucleus_sched::port::{PortPacket, Signals, TriggerMode};
use fos_nucleus_sched::timer::{
    CpuTimerWheel, FiredTimer, NEAR_HORIZON_NS, PeriodicTimer, TimerError, TimerHandle,
    WHEEL_TICK_NS,
};
use fos_nucleus_sched::{CpuTopology, SchedError, ScheduledTimer, Scheduler};
use fos_reference::timer::{
    REF_SIGNAL_SIGNALLED, RefFiredTimer, RefPortPacket, RefScheduledTimer, RefTimerError,
    RefTimerHandle, RefTimerList, RefTimerPortModel, TimerOracleFault,
    check_fire_order_and_no_early_expiry, check_once_per_expiry, check_tickless_idle,
};

pub const DEFAULT_SORTED_LIST_SEEDS: u64 = 512;
pub const SORTED_LIST_STEPS_PER_SEED: usize = 80;
pub const DEFAULT_TIMER_PORTS_SEEDS: u64 = 128;
pub const TIMER_PORTS_STEPS_PER_SEED: usize = 64;

/// First divergence captured with exact seed, step, operation, owner/generation,
/// expected specification value, and observed Nucleus value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nuc10Divergence {
    pub case: &'static str,
    pub seed: u64,
    pub step: usize,
    pub op: String,
    pub expected: String,
    pub observed: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SortedListStats {
    pub seeds: u64,
    pub total_steps: u64,
    pub arms: u64,
    pub cancels: u64,
    pub stale_cancel_refusals: u64,
    pub region_cancels: u64,
    pub advances: u64,
    pub fired_timers: u64,
    pub wrap_boundary_fires: u64,
    pub clock_regressions_refused: u64,
    pub tickless_idle_checks: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerPortsStats {
    pub seeds: u64,
    pub total_steps: u64,
    pub oneshot_arms: u64,
    pub periodic_arms: u64,
    pub packets_delivered: u64,
    pub periodic_edges_delivered: u64,
    pub oneshot_once_verified: u64,
    pub region_retirements: u64,
    pub tickless_idle_checks: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OomExhaustionStats {
    pub oom_arm_checks: u64,
    pub oom_advance_checks: u64,
    pub oom_sched_checks: u64,
    pub boundary_checks: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegativeControlStats {
    pub controls_passed: u64,
}

fn to_ref_handle(h: TimerHandle) -> RefTimerHandle {
    RefTimerHandle {
        slot: h.slot,
        generation: h.generation,
    }
}

fn to_nuc_handle(h: RefTimerHandle) -> TimerHandle {
    TimerHandle {
        slot: h.slot,
        generation: h.generation,
    }
}

fn to_ref_fired(f: FiredTimer) -> RefFiredTimer {
    RefFiredTimer {
        handle: to_ref_handle(f.handle),
        owner_region: f.owner_region,
        key: f.key,
        deadline_ns: f.deadline_ns,
        slack_ns: f.slack_ns,
        fired_at_ns: f.fired_at_ns,
        periodic: f.periodic,
        expiries: f.expiries,
    }
}

pub fn to_ref_timer_err(e: TimerError) -> Option<RefTimerError> {
    match e {
        TimerError::InvalidHandle => Some(RefTimerError::InvalidHandle),
        TimerError::StaleHandle => Some(RefTimerError::StaleHandle),
        TimerError::GenerationExhausted => Some(RefTimerError::GenerationExhausted),
        TimerError::SequenceExhausted => Some(RefTimerError::SequenceExhausted),
        TimerError::ClockRegression => Some(RefTimerError::ClockRegression),
        TimerError::OutOfMemory | TimerError::InvariantViolation(_) => None,
    }
}

pub fn to_ref_sched_err(e: SchedError) -> Option<RefTimerError> {
    match e {
        SchedError::InvalidCpu => Some(RefTimerError::InvalidCpu),
        SchedError::Region(
            RegionError::NoRegion | RegionError::Closing | RegionError::WrongPhase,
        ) => Some(RefTimerError::RegionNotOpen),
        SchedError::Region(RegionError::ClockRegression) => Some(RefTimerError::ClockRegression),
        SchedError::Timer(te) => to_ref_timer_err(te),
        _ => None,
    }
}

fn results_match<T: PartialEq, E: Copy>(
    ref_res: &Result<T, RefTimerError>,
    nuc_res: &Result<T, E>,
    map_err: fn(E) -> Option<RefTimerError>,
) -> bool {
    match (ref_res, nuc_res) {
        (Ok(rv), Ok(nv)) => rv == nv,
        (Err(re), Err(ne)) => map_err(*ne) == Some(*re),
        _ => false,
    }
}

fn to_ref_packet(p: PortPacket) -> Result<RefPortPacket, String> {
    let periodic = match p.trigger {
        TriggerMode::OneShot => false,
        TriggerMode::EdgeTriggered => true,
        TriggerMode::LevelTriggered => {
            return Err("unexpected LevelTriggered packet from timer port".into());
        }
    };
    Ok(RefPortPacket {
        key: p.key,
        observed_bits: p.observed.0,
        seq: p.seq,
        edge_count: p.edge_count,
        periodic,
    })
}

/// Deterministic deadline generator targeting wheel-wrap boundaries (L0..L3),
/// near-deadline heap, overflow heap (>49.7 days), tied deadlines, and past-due.
fn pick_deadline_ns(rng: &mut SeedRng, now_ns: u64, wrap_base_ns: u64) -> u64 {
    let r = rng.next_u64();
    match r % 10 {
        // Exact wheel level-0 wrap boundary (255, 256, 257 ms) with frequent ties!
        0..=2 => {
            let tick_offset = (r / 10) % 4; // 0..3 -> 255..258 ms
            wrap_base_ns.saturating_add(tick_offset * WHEEL_TICK_NS)
        }
        // Near-deadline heap (<= 4 ms) with fine sub-ms tie clusters.
        3..=4 => now_ns.saturating_add(((r / 10) % 16) * 250_000),
        // Wheel level 0 (5..254 ms).
        5 => now_ns.saturating_add((5 + ((r / 10) % 250)) * WHEEL_TICK_NS),
        // Wheel level 1 (256..4096 ms).
        6 => now_ns.saturating_add((256 + ((r / 10) % 3_840)) * WHEEL_TICK_NS),
        // Wheel level 2 / level 3 (~65.5 s / ~16,777 s wrap boundaries).
        7 => {
            if (r / 10) & 1 == 0 {
                now_ns.saturating_add((65_535 + ((r / 20) % 3)) * WHEEL_TICK_NS)
            } else {
                now_ns.saturating_add((16_777_215 + ((r / 20) % 3)) * WHEEL_TICK_NS)
            }
        }
        // Overflow heap (> 49.7 days = 2^32 ms).
        8 => now_ns.saturating_add(((1u64 << 32) + ((r / 10) % 4)) * WHEEL_TICK_NS),
        // Already-past deadline (deadline <= now_ns) to test immediate firing.
        _ => now_ns.saturating_sub(((r / 10) % 3) * 100_000),
    }
}

/// Operation-by-operation sorted-list differential campaign over `CpuTimerWheel`
/// vs `fos-reference::timer::RefTimerList` across wheel wraps, tied deadlines,
/// O(1) cancel + reinsert, slack coalescing, tickless idle, and clock regression.
pub fn run_nuc10_sorted_list_differential(
    seeds: u64,
) -> Result<SortedListStats, Box<Nuc10Divergence>> {
    if seeds == 0 {
        return Err(Box::new(Nuc10Divergence {
            case: "nuc10-sorted-list-diff",
            seed: 0,
            step: 0,
            op: "init".into(),
            expected: "seeds >= 1".into(),
            observed: "seeds == 0".into(),
        }));
    }

    let mut stats = SortedListStats {
        seeds,
        total_steps: 0,
        arms: 0,
        cancels: 0,
        stale_cancel_refusals: 0,
        region_cancels: 0,
        advances: 0,
        fired_timers: 0,
        wrap_boundary_fires: 0,
        clock_regressions_refused: 0,
        tickless_idle_checks: 0,
    };

    let mut budget = AllocBudget::unlimited();
    let mut fired_buf = FallibleVec::<FiredTimer>::new();

    for seed in 0..seeds {
        let mut rng =
            SeedRng::new(seed.wrapping_mul(0x517c_c1b7_2722_0a95) ^ 0x9e37_79b9_7f4a_7c15);
        // Start just before L0 wheel wrap (253 ms + seed jitter) so wraps happen quickly!
        let init_now = 253 * WHEEL_TICK_NS + (rng.next_u64() % 4) * 250_000;
        let wrap_base = 255 * WHEEL_TICK_NS;
        let mut wheel = CpuTimerWheel::try_new(init_now, &mut budget).map_err(|e| {
            Box::new(Nuc10Divergence {
                case: "nuc10-sorted-list-diff",
                seed,
                step: 0,
                op: format!("try_new({init_now})"),
                expected: "Ok".into(),
                observed: format!("Err({e:?})"),
            })
        })?;
        let mut ref_list = RefTimerList::new(init_now);
        let mut known_handles: Vec<RefTimerHandle> = Vec::new();
        let mut has_unadvanced_past_deadline = false;
        let mut next_key = 1u64;

        for step in 1..=SORTED_LIST_STEPS_PER_SEED {
            stats.total_steps += 1;
            let choice = rng.next_u64() % 100;

            if step <= 8 || choice < 40 {
                // Arm around wheel wraps, near heap, L0..L3, overflow, or past-due.
                let owner = (rng.next_u64() % 4) as usize;
                let key = next_key;
                next_key += 1;
                let deadline = pick_deadline_ns(&mut rng, ref_list.now_ns(), wrap_base);
                let slack = match rng.next_u64() % 4 {
                    0 => 0,
                    1 => 500_000,
                    2 => 2 * WHEEL_TICK_NS,
                    _ => 10 * WHEEL_TICK_NS,
                };
                let ref_res = ref_list.arm(owner, key, deadline, slack);
                let nuc_res = wheel
                    .arm(owner, key, deadline, slack, &mut budget)
                    .map(to_ref_handle);
                if !results_match(&ref_res, &nuc_res, to_ref_timer_err) {
                    return Err(Box::new(Nuc10Divergence {
                        case: "nuc10-sorted-list-diff",
                        seed,
                        step,
                        op: format!("arm(owner={owner}, key={key}, dl={deadline}, slack={slack})"),
                        expected: format!("{ref_res:?}"),
                        observed: format!("{nuc_res:?}"),
                    }));
                }
                if let Ok(h) = ref_res {
                    stats.arms += 1;
                    known_handles.push(h);
                    if deadline.saturating_add(slack) < ref_list.now_ns() {
                        has_unadvanced_past_deadline = true;
                    }
                }
            } else if choice < 62 && !known_handles.is_empty() {
                // Cancel a live or stale/already-fired/reused handle (including OOB probe).
                let probe_oob = rng.next_u64().is_multiple_of(16);
                let handle = if probe_oob {
                    RefTimerHandle {
                        slot: 9999,
                        generation: 1,
                    }
                } else {
                    let idx = (rng.next_u64() as usize) % known_handles.len();
                    known_handles[idx]
                };
                let ref_res = ref_list.cancel(handle);
                let nuc_res = wheel.cancel(to_nuc_handle(handle));
                if !results_match(&ref_res, &nuc_res, to_ref_timer_err) {
                    return Err(Box::new(Nuc10Divergence {
                        case: "nuc10-sorted-list-diff",
                        seed,
                        step,
                        op: format!("cancel({handle:?})"),
                        expected: format!("{ref_res:?}"),
                        observed: format!("{nuc_res:?}"),
                    }));
                }
                if ref_res.is_ok() {
                    stats.cancels += 1;
                } else if ref_res == Err(RefTimerError::StaleHandle) {
                    stats.stale_cancel_refusals += 1;
                }
            } else if choice < 70 {
                // Cancel all live timers for a region.
                let region = (rng.next_u64() % 4) as usize;
                let ref_n = ref_list.cancel_region(region);
                let nuc_n = wheel.cancel_region(region);
                if nuc_n != ref_n {
                    return Err(Box::new(Nuc10Divergence {
                        case: "nuc10-sorted-list-diff",
                        seed,
                        step,
                        op: format!("cancel_region({region})"),
                        expected: format!("{ref_n}"),
                        observed: format!("{nuc_n}"),
                    }));
                }
                stats.region_cancels += 1;
            } else if choice < 76 {
                // Explicit clock regression attempt must fail closed with no state change.
                let reg_now = ref_list.now_ns().saturating_sub(1 + (rng.next_u64() % 500));
                if reg_now < ref_list.now_ns() {
                    fired_buf.clear();
                    let ref_res = ref_list.advance_to(reg_now);
                    let nuc_res = wheel.advance_to(reg_now, &mut fired_buf, &mut budget);
                    if ref_res != Err(RefTimerError::ClockRegression)
                        || !matches!(nuc_res, Err(TimerError::ClockRegression))
                        || !fired_buf.is_empty()
                    {
                        return Err(Box::new(Nuc10Divergence {
                            case: "nuc10-sorted-list-diff",
                            seed,
                            step,
                            op: format!("advance_to_regression({reg_now})"),
                            expected: "Err(ClockRegression), fired=[]".into(),
                            observed: format!("{nuc_res:?}, fired_len={}", fired_buf.len()),
                        }));
                    }
                    stats.clock_regressions_refused += 1;
                }
            } else {
                // Advance clock: either jump directly to next coalesced shot, jump across
                // wheel wrap (255..258 ms), step by small delta, or jump to far horizon.
                let cur = ref_list.now_ns();
                let next_now = match rng.next_u64() % 5 {
                    0 => ref_list
                        .next_shot_ns(None, None)
                        .unwrap_or(cur.saturating_add(WHEEL_TICK_NS)),
                    1 => cur.max(wrap_base + ((rng.next_u64() % 4) * WHEEL_TICK_NS)),
                    2 => cur.saturating_add(500_000 + (rng.next_u64() % (3 * WHEEL_TICK_NS))),
                    3 => cur.saturating_add(NEAR_HORIZON_NS + WHEEL_TICK_NS),
                    _ => cur.saturating_add(100 * WHEEL_TICK_NS),
                };
                fired_buf.clear();
                let ref_fired = ref_list.advance_to(next_now).map_err(|e| {
                    Box::new(Nuc10Divergence {
                        case: "nuc10-sorted-list-diff",
                        seed,
                        step,
                        op: format!("advance_to({next_now})"),
                        expected: "Ok".into(),
                        observed: format!("ref Err({e:?})"),
                    })
                })?;
                let nuc_count = wheel
                    .advance_to(next_now, &mut fired_buf, &mut budget)
                    .map_err(|e| {
                        Box::new(Nuc10Divergence {
                            case: "nuc10-sorted-list-diff",
                            seed,
                            step,
                            op: format!("advance_to({next_now})"),
                            expected: format!("Ok(len={})", ref_fired.len()),
                            observed: format!("Err({e:?})"),
                        })
                    })?;
                let nuc_fired: Vec<RefFiredTimer> = fired_buf
                    .as_slice()
                    .iter()
                    .copied()
                    .map(to_ref_fired)
                    .collect();
                if nuc_count != nuc_fired.len() || nuc_fired != ref_fired {
                    return Err(Box::new(Nuc10Divergence {
                        case: "nuc10-sorted-list-diff",
                        seed,
                        step,
                        op: format!("advance_to({next_now})"),
                        expected: format!("{ref_fired:?}"),
                        observed: format!("count={nuc_count} fired={nuc_fired:?}"),
                    }));
                }
                if let Err(fault) = check_fire_order_and_no_early_expiry(next_now, &nuc_fired) {
                    return Err(Box::new(Nuc10Divergence {
                        case: "nuc10-sorted-list-diff",
                        seed,
                        step,
                        op: format!("oracle_fire_order({next_now})"),
                        expected: "Ok(())".into(),
                        observed: format!("Err({fault:?})"),
                    }));
                }
                has_unadvanced_past_deadline = false;
                stats.advances += 1;
                stats.fired_timers += nuc_fired.len() as u64;
                for f in &nuc_fired {
                    if f.deadline_ns >= wrap_base && f.deadline_ns <= wrap_base + 3 * WHEEL_TICK_NS
                    {
                        stats.wrap_boundary_fires += 1;
                    }
                }
            }

            // Linearization-point full observable equivalence checks after EVERY op!
            if wheel.now_ns() != ref_list.now_ns()
                || wheel.active_count() != ref_list.active_count()
                || wheel.is_idle() != ref_list.is_idle()
            {
                return Err(Box::new(Nuc10Divergence {
                    case: "nuc10-sorted-list-diff",
                    seed,
                    step,
                    op: "state_check".into(),
                    expected: format!(
                        "now={} active={} idle={}",
                        ref_list.now_ns(),
                        ref_list.active_count(),
                        ref_list.is_idle()
                    ),
                    observed: format!(
                        "now={} active={} idle={}",
                        wheel.now_ns(),
                        wheel.active_count(),
                        wheel.is_idle()
                    ),
                }));
            }

            // Compare slack-coalesced next_shot_ns both bare and with external deadlines.
            let ext_slice = ((rng.next_u64() & 1) == 0)
                .then(|| ref_list.now_ns().saturating_add(2 * WHEEL_TICK_NS));
            let ext_timed = ((rng.next_u64() & 1) == 0)
                .then(|| ref_list.now_ns().saturating_add(5 * WHEEL_TICK_NS));
            for (s, t) in [(None, None), (ext_slice, ext_timed)] {
                let ref_shot = ref_list.next_shot_ns(s, t);
                let nuc_shot = wheel.next_shot_ns(s, t);
                if nuc_shot != ref_shot {
                    return Err(Box::new(Nuc10Divergence {
                        case: "nuc10-sorted-list-diff",
                        seed,
                        step,
                        op: format!("next_shot_ns(slice={s:?}, timed={t:?})"),
                        expected: format!("{ref_shot:?}"),
                        observed: format!("{nuc_shot:?}"),
                    }));
                }
                if s.is_none() && t.is_none() {
                    if let Err(fault) = check_tickless_idle(wheel.active_count(), false, nuc_shot) {
                        return Err(Box::new(Nuc10Divergence {
                            case: "nuc10-sorted-list-diff",
                            seed,
                            step,
                            op: "tickless_idle_oracle".into(),
                            expected: "None".into(),
                            observed: format!("{fault:?}"),
                        }));
                    }
                    if wheel.is_idle() {
                        stats.tickless_idle_checks += 1;
                    }
                }
            }

            if !has_unadvanced_past_deadline && let Err(e) = wheel.verify_invariants() {
                return Err(Box::new(Nuc10Divergence {
                    case: "nuc10-sorted-list-diff",
                    seed,
                    step,
                    op: "verify_invariants".into(),
                    expected: "Ok(())".into(),
                    observed: format!("Err({e:?})"),
                }));
            }
        }

        // End-of-seed full drain to u64::MAX: every remaining timer fires cleanly and leaves idle!
        fired_buf.clear();
        let ref_drain = ref_list.advance_to(u64::MAX).map_err(|e| {
            Box::new(Nuc10Divergence {
                case: "nuc10-sorted-list-diff",
                seed,
                step: SORTED_LIST_STEPS_PER_SEED + 1,
                op: "drain(u64::MAX)".into(),
                expected: "Ok".into(),
                observed: format!("ref Err({e:?})"),
            })
        })?;
        let nuc_drain_n = wheel
            .advance_to(u64::MAX, &mut fired_buf, &mut budget)
            .map_err(|e| {
                Box::new(Nuc10Divergence {
                    case: "nuc10-sorted-list-diff",
                    seed,
                    step: SORTED_LIST_STEPS_PER_SEED + 1,
                    op: "drain(u64::MAX)".into(),
                    expected: format!("Ok({})", ref_drain.len()),
                    observed: format!("Err({e:?})"),
                })
            })?;
        let nuc_drain: Vec<RefFiredTimer> = fired_buf
            .as_slice()
            .iter()
            .copied()
            .map(to_ref_fired)
            .collect();
        if nuc_drain_n != nuc_drain.len() || nuc_drain != ref_drain {
            return Err(Box::new(Nuc10Divergence {
                case: "nuc10-sorted-list-diff",
                seed,
                step: SORTED_LIST_STEPS_PER_SEED + 1,
                op: "drain(u64::MAX)".into(),
                expected: format!("{ref_drain:?}"),
                observed: format!("{nuc_drain:?}"),
            }));
        }
        if !wheel.is_idle() || wheel.next_shot_ns(None, None).is_some() {
            return Err(Box::new(Nuc10Divergence {
                case: "nuc10-sorted-list-diff",
                seed,
                step: SORTED_LIST_STEPS_PER_SEED + 1,
                op: "post_drain_idle".into(),
                expected: "idle=true, next_shot=None".into(),
                observed: format!(
                    "idle={}, next_shot={:?}",
                    wheel.is_idle(),
                    wheel.next_shot_ns(None, None)
                ),
            }));
        }
        wheel.verify_invariants().map_err(|e| {
            Box::new(Nuc10Divergence {
                case: "nuc10-sorted-list-diff",
                seed,
                step: SORTED_LIST_STEPS_PER_SEED + 1,
                op: "post_drain_verify_invariants".into(),
                expected: "Ok(())".into(),
                observed: format!("Err({e:?})"),
            })
        })?;
        stats.fired_timers += nuc_drain.len() as u64;
        stats.tickless_idle_checks += 1;
    }

    if stats.wrap_boundary_fires == 0
        || stats.stale_cancel_refusals == 0
        || stats.clock_regressions_refused == 0
    {
        return Err(Box::new(Nuc10Divergence {
            case: "nuc10-sorted-list-diff",
            seed: 0,
            step: 0,
            op: "non_vacuous_coverage".into(),
            expected: "wrap_boundary_fires>0 && stale_cancel_refusals>0 && clock_regressions>0"
                .into(),
            observed: format!("{stats:?}"),
        }));
    }

    Ok(stats)
}

/// Multi-CPU, region-bound `Scheduler` timer-port differential campaign vs
/// `RefTimerPortModel`: verifies one-shot signals fire `Signals::SIGNALLED`
/// **exactly once per expiry**, periodic multi-edge coalescing, owner isolation,
/// subtree cancellation, inherited region grant cutoffs, and tickless idle.
pub fn run_nuc10_timer_ports_differential(
    seeds: u64,
) -> Result<TimerPortsStats, Box<Nuc10Divergence>> {
    if seeds == 0 {
        return Err(Box::new(Nuc10Divergence {
            case: "nuc10-timer-ports-diff",
            seed: 0,
            step: 0,
            op: "init".into(),
            expected: "seeds >= 1".into(),
            observed: "seeds == 0".into(),
        }));
    }

    let mut stats = TimerPortsStats {
        seeds,
        total_steps: 0,
        oneshot_arms: 0,
        periodic_arms: 0,
        packets_delivered: 0,
        periodic_edges_delivered: 0,
        oneshot_once_verified: 0,
        region_retirements: 0,
        tickless_idle_checks: 0,
    };

    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;
    let topos = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];

    for seed in 0..seeds {
        let mut rng =
            SeedRng::new(seed.wrapping_mul(0x94d0_49bb_1331_11eb) ^ 0xbf58_476d_1ce4_e5b9);
        let mut regions = RegionRuntime::with_budget(NucBudget::cost(64), false, 4096, &mut budget)
            .map_err(|e| {
                Box::new(Nuc10Divergence {
                    case: "nuc10-timer-ports-diff",
                    seed,
                    step: 0,
                    op: "RegionRuntime::with_budget".into(),
                    expected: "Ok".into(),
                    observed: format!("Err({e:?})"),
                })
            })?;
        let mut sched = Scheduler::try_new(&topos, 16, &mut budget).map_err(|e| {
            Box::new(Nuc10Divergence {
                case: "nuc10-timer-ports-diff",
                seed,
                step: 0,
                op: "Scheduler::try_new".into(),
                expected: "Ok".into(),
                observed: format!("Err({e:?})"),
            })
        })?;
        sched.bind_regions(&mut regions).map_err(|e| {
            Box::new(Nuc10Divergence {
                case: "nuc10-timer-ports-diff",
                seed,
                step: 0,
                op: "bind_regions".into(),
                expected: "Ok".into(),
                observed: format!("Err({e:?})"),
            })
        })?;

        let mut ref_model = RefTimerPortModel::new(2, u64::MAX);

        // Carve region 1 (finite deadline around wheel wrap), region 2 (unbounded),
        // and region 3 (child of 1, inheriting region 1's finite deadline!).
        let child1_dl = (257 + (rng.next_u64() % 4)) * WHEEL_TICK_NS;
        let mut b1 = NucBudget::cost(16);
        b1.deadline = child1_dl;
        let b2 = NucBudget::cost(16);
        let b3 = NucBudget::cost(8);

        for (parent, nuc_b, ref_dl) in [(0, b1, child1_dl), (0, b2, u64::MAX), (1, b3, u64::MAX)] {
            let ref_id = ref_model.carve_region(parent, ref_dl).map_err(|e| {
                Box::new(Nuc10Divergence {
                    case: "nuc10-timer-ports-diff",
                    seed,
                    step: 0,
                    op: "carve_region(ref)".into(),
                    expected: "Ok".into(),
                    observed: format!("Err({e:?})"),
                })
            })?;
            let nuc_reply = sched
                .region_step(RegionOp::CarveBudget(parent, nuc_b), &mut budget)
                .map_err(|e| {
                    Box::new(Nuc10Divergence {
                        case: "nuc10-timer-ports-diff",
                        seed,
                        step: 0,
                        op: "carve_region(nuc)".into(),
                        expected: format!("Ok(Child({ref_id}))"),
                        observed: format!("Err({e:?})"),
                    })
                })?;
            if nuc_reply != fos_nucleus_region::RegionReply::Child(ref_id) {
                return Err(Box::new(Nuc10Divergence {
                    case: "nuc10-timer-ports-diff",
                    seed,
                    step: 0,
                    op: "carve_region".into(),
                    expected: format!("Child({ref_id})"),
                    observed: format!("{nuc_reply:?}"),
                }));
            }
        }

        let wrap_base = 255 * WHEEL_TICK_NS;
        let mut handles: Vec<(ScheduledTimer, RefScheduledTimer)> = Vec::new();
        // Track unread one-shot expiries `(cpu, region, key)` separately from already-delivered
        // one-shot keys: a later region cancellation withdraws only UNREAD packets, never
        // packets that were already consumed by an earlier `take_timer_packet`.
        let mut ref_unread_oneshots: Vec<(usize, usize, u64)> = Vec::new();
        let mut expected_delivered_oneshots: Vec<u64> = Vec::new();
        let mut delivered_packets_all: Vec<RefPortPacket> = Vec::new();
        let mut cpu_now = [0u64; 2];
        let mut next_key = 100u64;

        for step in 1..=TIMER_PORTS_STEPS_PER_SEED {
            stats.total_steps += 1;
            let choice = rng.next_u64() % 100;
            let cpu = (rng.next_u64() % 2) as usize;
            let region = (rng.next_u64() % 4) as usize;

            if step <= 6 || choice < 26 {
                // Arm one-shot timer (unique key so once-per-expiry oracle tracks exact keys!).
                let key = next_key;
                next_key += 1;
                let deadline = wrap_base.saturating_add((rng.next_u64() % 8) * WHEEL_TICK_NS);
                let slack = (rng.next_u64() % 3) * 500_000;
                let ref_res = ref_model.arm_timer(cpu, region, key, deadline, slack);
                let nuc_res = sched.arm_timer(cpu, region, key, deadline, slack, &mut budget);
                match (ref_res, nuc_res) {
                    (Ok(rh), Ok(nh)) => {
                        handles.push((nh, rh));
                        stats.oneshot_arms += 1;
                    }
                    (Err(re), Err(ne)) if to_ref_sched_err(ne) == Some(re) => {}
                    (r, n) => {
                        return Err(Box::new(Nuc10Divergence {
                            case: "nuc10-timer-ports-diff",
                            seed,
                            step,
                            op: format!("arm_timer(cpu={cpu}, region={region}, dl={deadline})"),
                            expected: format!("{r:?}"),
                            observed: format!("{n:?}"),
                        }));
                    }
                }
            } else if choice < 44 {
                // Arm periodic timer across wheel wraps with varying periods (multi-edge bursts!).
                let key = next_key;
                next_key += 1;
                let first_dl = wrap_base.saturating_add((rng.next_u64() % 4) * WHEEL_TICK_NS);
                let period_ns =
                    NonZeroU64::new((1 + (rng.next_u64() % 3)) * WHEEL_TICK_NS).expect("nonzero");
                let slack_ns = (rng.next_u64() % 2) * 500_000;
                let pt = PeriodicTimer {
                    first_deadline_ns: first_dl,
                    period_ns,
                    slack_ns,
                };
                let ref_res =
                    ref_model.arm_periodic_timer(cpu, region, key, first_dl, period_ns, slack_ns);
                let nuc_res = sched.arm_periodic_timer(cpu, region, key, pt, &mut budget);
                match (ref_res, nuc_res) {
                    (Ok(rh), Ok(nh)) => {
                        handles.push((nh, rh));
                        stats.periodic_arms += 1;
                    }
                    (Err(re), Err(ne)) if to_ref_sched_err(ne) == Some(re) => {}
                    (r, n) => {
                        return Err(Box::new(Nuc10Divergence {
                            case: "nuc10-timer-ports-diff",
                            seed,
                            step,
                            op: format!(
                                "arm_periodic(cpu={cpu}, region={region}, first={first_dl}, period={period_ns})"
                            ),
                            expected: format!("{r:?}"),
                            observed: format!("{n:?}"),
                        }));
                    }
                }
            } else if choice < 58 && !handles.is_empty() {
                // O(1) cancel_timer (live, stale, already-fired, or already-cancelled).
                let idx = (rng.next_u64() as usize) % handles.len();
                let (nh, rh) = handles[idx];
                let ref_res = ref_model.cancel_timer(rh);
                let nuc_res = sched.cancel_timer(nh);
                if !results_match(&ref_res, &nuc_res, to_ref_sched_err) {
                    return Err(Box::new(Nuc10Divergence {
                        case: "nuc10-timer-ports-diff",
                        seed,
                        step,
                        op: format!("cancel_timer({rh:?})"),
                        expected: format!("{ref_res:?}"),
                        observed: format!("{nuc_res:?}"),
                    }));
                }
            } else if choice < 64 {
                // Direct cancel_region_timers (must withdraw armed AND unread packets for region).
                let target_r = 1 + ((rng.next_u64() % 3) as usize);
                let ref_n = ref_model.cancel_region_timers(target_r);
                let nuc_n = sched.cancel_region_timers(target_r);
                if nuc_n != ref_n {
                    return Err(Box::new(Nuc10Divergence {
                        case: "nuc10-timer-ports-diff",
                        seed,
                        step,
                        op: format!("cancel_region_timers({target_r})"),
                        expected: format!("{ref_n}"),
                        observed: format!("{nuc_n}"),
                    }));
                }
                ref_unread_oneshots.retain(|&(_, r, _)| r != target_r);
                stats.region_retirements += ref_n as u64;
            } else if choice < 68 {
                // Explicit NUC.02 region subtree cancellation via `sched.region_step(Cancel(r))`.
                let target_r = 1 + ((rng.next_u64() % 3) as usize);
                let ref_res = ref_model.cancel_region_tree(target_r);
                let nuc_res = sched
                    .region_step(RegionOp::Cancel(target_r), &mut budget)
                    .map(|_| ());
                if !results_match(&ref_res, &nuc_res, to_ref_sched_err) {
                    return Err(Box::new(Nuc10Divergence {
                        case: "nuc10-timer-ports-diff",
                        seed,
                        step,
                        op: format!("region_step(Cancel({target_r}))"),
                        expected: format!("{ref_res:?}"),
                        observed: format!("{nuc_res:?}"),
                    }));
                }
                if ref_res.is_ok() {
                    ref_unread_oneshots.retain(|&(_, r, _)| ref_model.is_region_open(r));
                    stats.region_retirements += 1;
                }
            } else if choice < 84 {
                // Advance CPU clock via `on_timer_tick` (including occasional clock regression).
                let regress = rng.next_u64().is_multiple_of(12) && cpu_now[cpu] > 0;
                let next_now = if regress {
                    cpu_now[cpu] - 1
                } else if cpu_now[cpu] < wrap_base {
                    wrap_base + ((rng.next_u64() % 3) * WHEEL_TICK_NS)
                } else {
                    cpu_now[cpu].saturating_add((1 + (rng.next_u64() % 4)) * WHEEL_TICK_NS)
                };
                let ref_res = ref_model.on_timer_tick(cpu, next_now);
                let nuc_res = sched.on_timer_tick(cpu, next_now, &mut budget, &hook);
                match (ref_res, nuc_res) {
                    (Ok(fired), Ok(_outcome)) => {
                        cpu_now[cpu] = next_now;
                        // Any region whose grant expired had its unread packets withdrawn on all CPUs!
                        ref_unread_oneshots.retain(|&(_, r, _)| ref_model.is_region_open(r));
                        for f in fired {
                            if !f.periodic {
                                ref_unread_oneshots.push((cpu, f.owner_region, f.key));
                            }
                        }
                    }
                    (Err(re), Err(ne)) if to_ref_sched_err(ne) == Some(re) => {}
                    (r, n) => {
                        return Err(Box::new(Nuc10Divergence {
                            case: "nuc10-timer-ports-diff",
                            seed,
                            step,
                            op: format!("on_timer_tick(cpu={cpu}, now={next_now})"),
                            expected: format!("{r:?}"),
                            observed: format!("{n:?}"),
                        }));
                    }
                }
            } else {
                // Take next owner-isolated packet from CPU's timer port.
                let ref_res = ref_model.take_timer_packet(cpu, region);
                let nuc_res = match sched.take_timer_packet(cpu, region) {
                    Ok(Some(pkt)) => match to_ref_packet(pkt) {
                        Ok(rp) => Ok(Some(rp)),
                        Err(msg) => {
                            return Err(Box::new(Nuc10Divergence {
                                case: "nuc10-timer-ports-diff",
                                seed,
                                step,
                                op: format!("take_timer_packet(cpu={cpu}, region={region})"),
                                expected: format!("{ref_res:?}"),
                                observed: msg,
                            }));
                        }
                    },
                    Ok(None) => Ok(None),
                    Err(e) => Err(e),
                };
                if !results_match(&ref_res, &nuc_res, to_ref_sched_err) {
                    return Err(Box::new(Nuc10Divergence {
                        case: "nuc10-timer-ports-diff",
                        seed,
                        step,
                        op: format!("take_timer_packet(cpu={cpu}, region={region})"),
                        expected: format!("{ref_res:?}"),
                        observed: format!("{nuc_res:?}"),
                    }));
                }
                if let Ok(Some(pkt)) = nuc_res {
                    if pkt.observed_bits != Signals::SIGNALLED.0 {
                        return Err(Box::new(Nuc10Divergence {
                            case: "nuc10-timer-ports-diff",
                            seed,
                            step,
                            op: format!("signal_mask(cpu={cpu}, region={region})"),
                            expected: format!("{:#x}", REF_SIGNAL_SIGNALLED),
                            observed: format!("{:#x}", pkt.observed_bits),
                        }));
                    }
                    if !pkt.periodic {
                        let pos = ref_unread_oneshots
                            .iter()
                            .position(|&(c, r, k)| c == cpu && r == region && k == pkt.key)
                            .ok_or_else(|| {
                                Box::new(Nuc10Divergence {
                                    case: "nuc10-timer-ports-diff",
                                    seed,
                                    step,
                                    op: format!("consume_oneshot(cpu={cpu}, region={region})"),
                                    expected: "unread one-shot entry present".into(),
                                    observed: format!("spurious key={}", pkt.key),
                                })
                            })?;
                        ref_unread_oneshots.remove(pos);
                        expected_delivered_oneshots.push(pkt.key);
                    }
                    stats.packets_delivered += 1;
                    if pkt.periodic {
                        stats.periodic_edges_delivered += pkt.edge_count;
                    }
                    delivered_packets_all.push(pkt);
                }
            }

            // Linearization-point next-deadline and tickless-idle equivalence on BOTH CPUs!
            for c in 0..2 {
                let ref_dl = ref_model.compute_next_deadline(c);
                let nuc_dl = sched.compute_next_deadline(c);
                if !results_match(&ref_dl, &nuc_dl, to_ref_sched_err) {
                    return Err(Box::new(Nuc10Divergence {
                        case: "nuc10-timer-ports-diff",
                        seed,
                        step,
                        op: format!("compute_next_deadline(cpu={c})"),
                        expected: format!("{ref_dl:?}"),
                        observed: format!("{nuc_dl:?}"),
                    }));
                }
                if let Ok(shot) = nuc_dl {
                    let has_reg_dl = c == 0 && ref_model.has_open_finite_region_deadline();
                    if let Err(fault) =
                        check_tickless_idle(ref_model.active_timer_count(c), has_reg_dl, shot)
                    {
                        return Err(Box::new(Nuc10Divergence {
                            case: "nuc10-timer-ports-diff",
                            seed,
                            step,
                            op: format!("tickless_idle(cpu={c})"),
                            expected: "None".into(),
                            observed: format!("{fault:?}"),
                        }));
                    }
                    if ref_model.active_timer_count(c) == 0 && !has_reg_dl {
                        stats.tickless_idle_checks += 1;
                    }
                }
            }
        }

        // End-of-seed drain: consume all remaining unread packets on open regions and
        // verify EVERY surviving one-shot expiry raised `Signals::SIGNALLED` EXACTLY ONCE!
        for c in 0..2 {
            for r in 0..4 {
                if !ref_model.is_region_open(r) {
                    continue;
                }
                loop {
                    let ref_pkt = ref_model.take_timer_packet(c, r).map_err(|e| {
                        Box::new(Nuc10Divergence {
                            case: "nuc10-timer-ports-diff",
                            seed,
                            step: TIMER_PORTS_STEPS_PER_SEED + 1,
                            op: format!("drain_take(cpu={c}, region={r})"),
                            expected: "Ok".into(),
                            observed: format!("ref Err({e:?})"),
                        })
                    })?;
                    let nuc_pkt = sched
                        .take_timer_packet(c, r)
                        .map_err(|e| {
                            Box::new(Nuc10Divergence {
                                case: "nuc10-timer-ports-diff",
                                seed,
                                step: TIMER_PORTS_STEPS_PER_SEED + 1,
                                op: format!("drain_take(cpu={c}, region={r})"),
                                expected: format!("{ref_pkt:?}"),
                                observed: format!("Err({e:?})"),
                            })
                        })?
                        .map(to_ref_packet)
                        .transpose()
                        .map_err(|msg| {
                            Box::new(Nuc10Divergence {
                                case: "nuc10-timer-ports-diff",
                                seed,
                                step: TIMER_PORTS_STEPS_PER_SEED + 1,
                                op: format!("drain_take(cpu={c}, region={r})"),
                                expected: format!("{ref_pkt:?}"),
                                observed: msg,
                            })
                        })?;
                    if nuc_pkt != ref_pkt {
                        return Err(Box::new(Nuc10Divergence {
                            case: "nuc10-timer-ports-diff",
                            seed,
                            step: TIMER_PORTS_STEPS_PER_SEED + 1,
                            op: format!("drain_take(cpu={c}, region={r})"),
                            expected: format!("{ref_pkt:?}"),
                            observed: format!("{nuc_pkt:?}"),
                        }));
                    }
                    match nuc_pkt {
                        Some(pkt) => {
                            if !pkt.periodic {
                                let pos = ref_unread_oneshots
                                    .iter()
                                    .position(|&(pc, pr, pk)| pc == c && pr == r && pk == pkt.key)
                                    .ok_or_else(|| {
                                        Box::new(Nuc10Divergence {
                                            case: "nuc10-timer-ports-diff",
                                            seed,
                                            step: TIMER_PORTS_STEPS_PER_SEED + 1,
                                            op: format!("drain_oneshot(cpu={c}, region={r})"),
                                            expected: "unread one-shot entry present".into(),
                                            observed: format!("spurious key={}", pkt.key),
                                        })
                                    })?;
                                ref_unread_oneshots.remove(pos);
                                expected_delivered_oneshots.push(pkt.key);
                            }
                            stats.packets_delivered += 1;
                            if pkt.periodic {
                                stats.periodic_edges_delivered += pkt.edge_count;
                            }
                            delivered_packets_all.push(pkt);
                        }
                        None => break,
                    }
                }
            }
        }

        if !ref_unread_oneshots.is_empty() {
            return Err(Box::new(Nuc10Divergence {
                case: "nuc10-timer-ports-diff",
                seed,
                step: TIMER_PORTS_STEPS_PER_SEED + 2,
                op: "drain_completeness".into(),
                expected: "zero unread one-shot expiries remaining".into(),
                observed: format!("{ref_unread_oneshots:?}"),
            }));
        }
        if let Err(fault) =
            check_once_per_expiry(&expected_delivered_oneshots, &delivered_packets_all)
        {
            return Err(Box::new(Nuc10Divergence {
                case: "nuc10-timer-ports-diff",
                seed,
                step: TIMER_PORTS_STEPS_PER_SEED + 2,
                op: "check_once_per_expiry".into(),
                expected: format!(
                    "exact 1x delivery for {} one-shots",
                    expected_delivered_oneshots.len()
                ),
                observed: format!("Err({fault:?})"),
            }));
        }
        stats.oneshot_once_verified += expected_delivered_oneshots.len() as u64;

        // Cancel all regions 0..4 and confirm tickless idle `None` on both CPUs!
        for r in 0..4 {
            let _cancelled_sched = sched.cancel_region_timers(r);
            let _cancelled_ref = ref_model.cancel_region_timers(r);
        }
        if ref_model.is_region_open(1) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "cleanup cancel at end of fuzz sequence; region 1 may already be closing"
            )]
            let _ = sched.region_step(RegionOp::Cancel(1), &mut budget);
            let _cancelled_tree = ref_model.cancel_region_tree(1);
        }
        for c in 0..2 {
            let shot = sched.compute_next_deadline(c).map_err(|e| {
                Box::new(Nuc10Divergence {
                    case: "nuc10-timer-ports-diff",
                    seed,
                    step: TIMER_PORTS_STEPS_PER_SEED + 3,
                    op: format!("post_quiesce_deadline(cpu={c})"),
                    expected: "Ok(None)".into(),
                    observed: format!("Err({e:?})"),
                })
            })?;
            if shot.is_some() {
                return Err(Box::new(Nuc10Divergence {
                    case: "nuc10-timer-ports-diff",
                    seed,
                    step: TIMER_PORTS_STEPS_PER_SEED + 3,
                    op: format!("post_quiesce_deadline(cpu={c})"),
                    expected: "None".into(),
                    observed: format!("{shot:?}"),
                }));
            }
            stats.tickless_idle_checks += 1;
        }
    }

    if stats.oneshot_once_verified == 0
        || stats.periodic_edges_delivered == 0
        || stats.region_retirements == 0
    {
        return Err(Box::new(Nuc10Divergence {
            case: "nuc10-timer-ports-diff",
            seed: 0,
            step: 0,
            op: "non_vacuous_coverage".into(),
            expected: "oneshot_once>0 && periodic_edges>0 && region_retirements>0".into(),
            observed: format!("{stats:?}"),
        }));
    }

    Ok(stats)
}

/// Non-vacuous OOM (`AllocBudget::fail_on`) atomicity sweeps across `CpuTimerWheel`
/// and `Scheduler` timer ports + clock-regression, stale-handle, `SequenceExhausted`,
/// and terminal-clock periodic retirement boundary controls.
pub fn run_nuc10_oom_and_exhaustion() -> Result<OomExhaustionStats, Box<Nuc10Divergence>> {
    let mut stats = OomExhaustionStats {
        oom_arm_checks: 0,
        oom_advance_checks: 0,
        oom_sched_checks: 0,
        boundary_checks: 0,
    };

    // 3a. CpuTimerWheel::arm OOM atomicity across near heap, wheel bucket, and overflow heap.
    for (regime_idx, dl) in [
        1_000_000u64,                       // near heap
        256 * WHEEL_TICK_NS,                // wheel L0/L1 wrap
        ((1u64 << 32) + 5) * WHEEL_TICK_NS, // overflow heap
    ]
    .into_iter()
    .enumerate()
    {
        for pre in 0..=8usize {
            for fail_at in 1..=3usize {
                let mut unlim = AllocBudget::unlimited();
                let mut wheel = CpuTimerWheel::try_new(0, &mut unlim).unwrap();
                let mut ref_list = RefTimerList::new(0);
                for i in 0..pre {
                    let t_dl = dl.saturating_add(i as u64);
                    let h = wheel.arm(0, i as u64, t_dl, 0, &mut unlim).unwrap();
                    let rh = ref_list.arm(0, i as u64, t_dl, 0).unwrap();
                    assert_eq!(to_ref_handle(h), rh);
                }
                let before_active = wheel.active_count();
                let before_shot = wheel.next_shot_ns(None, None);
                let mut oom = AllocBudget::fail_on(fail_at);
                if let Err(err) = wheel.arm(0, 999, dl, 0, &mut oom) {
                    if err != TimerError::OutOfMemory {
                        return Err(Box::new(Nuc10Divergence {
                            case: "nuc10-oom-and-exhaustion",
                            seed: regime_idx as u64,
                            step: pre * 10 + fail_at,
                            op: "wheel_arm_oom".into(),
                            expected: "Err(OutOfMemory)".into(),
                            observed: format!("Err({err:?})"),
                        }));
                    }
                    if wheel.active_count() != before_active
                        || wheel.next_shot_ns(None, None) != before_shot
                        || wheel.verify_invariants().is_err()
                    {
                        return Err(Box::new(Nuc10Divergence {
                            case: "nuc10-oom-and-exhaustion",
                            seed: regime_idx as u64,
                            step: pre * 10 + fail_at,
                            op: "wheel_arm_oom_rollback".into(),
                            expected: format!("active={before_active}, shot={before_shot:?}"),
                            observed: format!(
                                "active={}, shot={:?}, inv={:?}",
                                wheel.active_count(),
                                wheel.next_shot_ns(None, None),
                                wheel.verify_invariants()
                            ),
                        }));
                    }
                    // Retry with unlimited budget must succeed and match ref_list!
                    let h = wheel.arm(0, 999, dl, 0, &mut unlim).unwrap();
                    let rh = ref_list.arm(0, 999, dl, 0).unwrap();
                    if to_ref_handle(h) != rh {
                        return Err(Box::new(Nuc10Divergence {
                            case: "nuc10-oom-and-exhaustion",
                            seed: regime_idx as u64,
                            step: pre * 10 + fail_at,
                            op: "wheel_arm_oom_retry".into(),
                            expected: format!("{rh:?}"),
                            observed: format!("{h:?}"),
                        }));
                    }
                    stats.oom_arm_checks += 1;
                }
            }
        }
    }

    // 3b. CpuTimerWheel::advance_to OOM atomicity (promotion + output buffer growth).
    for fail_at in 1..=6usize {
        let mut unlim = AllocBudget::unlimited();
        let mut wheel = CpuTimerWheel::try_new(0, &mut unlim).unwrap();
        let mut ref_list = RefTimerList::new(0);
        for i in 0..6u64 {
            let dl = (255 + i) * WHEEL_TICK_NS;
            let _ = wheel.arm(0, i + 1, dl, 0, &mut unlim).unwrap();
            let _ = ref_list.arm(0, i + 1, dl, 0).unwrap();
        }
        let mut out = FallibleVec::<FiredTimer>::new();
        let mut oom = AllocBudget::fail_on(fail_at);
        if let Err(err) = wheel.advance_to(262 * WHEEL_TICK_NS, &mut out, &mut oom) {
            if err != TimerError::OutOfMemory || wheel.now_ns() != 0 || !out.is_empty() {
                return Err(Box::new(Nuc10Divergence {
                    case: "nuc10-oom-and-exhaustion",
                    seed: 100,
                    step: fail_at,
                    op: "wheel_advance_oom".into(),
                    expected: "Err(OutOfMemory), now=0, out=[]".into(),
                    observed: format!("err={err:?}, now={}, out_len={}", wheel.now_ns(), out.len()),
                }));
            }
            // Retry on the EXACT SAME wheel must deliver all 6 timers in exact sorted order!
            let fired_n = wheel
                .advance_to(262 * WHEEL_TICK_NS, &mut out, &mut unlim)
                .unwrap();
            let ref_fired = ref_list.advance_to(262 * WHEEL_TICK_NS).unwrap();
            let nuc_fired: Vec<RefFiredTimer> =
                out.as_slice().iter().copied().map(to_ref_fired).collect();
            if fired_n != 6 || nuc_fired != ref_fired || wheel.verify_invariants().is_err() {
                return Err(Box::new(Nuc10Divergence {
                    case: "nuc10-oom-and-exhaustion",
                    seed: 100,
                    step: fail_at,
                    op: "wheel_advance_oom_retry".into(),
                    expected: format!("{ref_fired:?}"),
                    observed: format!("{nuc_fired:?}"),
                }));
            }
            stats.oom_advance_checks += 1;
        }
    }

    // 3c. Scheduler timer-port OOM atomicity on arm_timer, arm_periodic_timer, and on_timer_tick.
    let topos = [CpuTopology::uniform(0, 0, 0)];
    let hook = NoopYield;
    for fail_at in 1..=8usize {
        let mut unlim = AllocBudget::unlimited();
        let mut regions =
            RegionRuntime::with_budget(NucBudget::cost(16), false, 4096, &mut unlim).unwrap();
        let mut sched = Scheduler::try_new(&topos, 8, &mut unlim).unwrap();
        sched.bind_regions(&mut regions).unwrap();
        let mut oom = AllocBudget::fail_on(fail_at);
        if let Err(err) = sched.arm_timer(0, 0, 77, 256 * WHEEL_TICK_NS, 0, &mut oom) {
            if err != SchedError::OutOfMemory {
                return Err(Box::new(Nuc10Divergence {
                    case: "nuc10-oom-and-exhaustion",
                    seed: 200,
                    step: fail_at,
                    op: "sched_arm_oom".into(),
                    expected: "Err(OutOfMemory)".into(),
                    observed: format!("Err({err:?})"),
                }));
            }
            if sched.compute_next_deadline(0).unwrap().is_some() {
                return Err(Box::new(Nuc10Divergence {
                    case: "nuc10-oom-and-exhaustion",
                    seed: 200,
                    step: fail_at,
                    op: "sched_arm_oom_state".into(),
                    expected: "next_deadline=None".into(),
                    observed: format!("{:?}", sched.compute_next_deadline(0)),
                }));
            }
            let _ = sched
                .arm_timer(0, 0, 77, 256 * WHEEL_TICK_NS, 0, &mut unlim)
                .unwrap();
            let _ = sched
                .on_timer_tick(0, 256 * WHEEL_TICK_NS, &mut unlim, &hook)
                .unwrap();
            let pkt = sched.take_timer_packet(0, 0).unwrap().unwrap();
            if pkt.key != 77 || pkt.observed != Signals::SIGNALLED || pkt.edge_count != 1 {
                return Err(Box::new(Nuc10Divergence {
                    case: "nuc10-oom-and-exhaustion",
                    seed: 200,
                    step: fail_at,
                    op: "sched_arm_oom_retry".into(),
                    expected: "key=77 SIGNALLED edges=1".into(),
                    observed: format!("{pkt:?}"),
                }));
            }
            stats.oom_sched_checks += 1;
        }
    }

    // 3d. Boundary exhaustion controls: SequenceExhausted (both wheel-level and port-level),
    // non-wrapping near-u64::MAX periodic retirement, and terminal u64::MAX root-grant cutoff.
    {
        let mut unlim = AllocBudget::unlimited();
        let mut regions =
            RegionRuntime::with_budget(NucBudget::cost(16), false, 4096, &mut unlim).unwrap();
        let mut sched = Scheduler::try_new(&topos, 8, &mut unlim).unwrap();
        sched.bind_regions(&mut regions).unwrap();
        let _ = sched
            .arm_periodic_timer(
                0,
                0,
                501,
                PeriodicTimer {
                    first_deadline_ns: 0,
                    period_ns: NonZeroU64::new(1).unwrap(),
                    slack_ns: 0,
                },
                &mut unlim,
            )
            .unwrap();
        // At `u64::MAX - 1`, root region 0 (`grant.deadline = u64::MAX`) remains open,
        // so `elapsed = u64::MAX - 1` demands `u64::MAX` edges on `next_seq = 1` -> overflow!
        let seq_res = sched.on_timer_tick(0, u64::MAX - 1, &mut unlim, &hook);
        if seq_res != Err(SchedError::Timer(TimerError::SequenceExhausted)) {
            return Err(Box::new(Nuc10Divergence {
                case: "nuc10-oom-and-exhaustion",
                seed: 300,
                step: 1,
                op: "periodic_sequence_exhausted".into(),
                expected: "Err(Timer(SequenceExhausted))".into(),
                observed: format!("{seq_res:?}"),
            }));
        }
        stats.boundary_checks += 1;

        // Near-terminal periodic timer (`u64::MAX - 5`, period 10) ticked at `u64::MAX - 1`:
        // root region stays open, 1 edge delivers cleanly, and `next = (u64::MAX - 1) + 6`
        // overflows cleanly into retirement (no wrap, next_deadline = None!).
        let mut regions2 =
            RegionRuntime::with_budget(NucBudget::cost(16), false, 4096, &mut unlim).unwrap();
        let mut sched2 = Scheduler::try_new(&topos, 8, &mut unlim).unwrap();
        sched2.bind_regions(&mut regions2).unwrap();
        let _ = sched2
            .arm_periodic_timer(
                0,
                0,
                502,
                PeriodicTimer {
                    first_deadline_ns: u64::MAX - 5,
                    period_ns: NonZeroU64::new(10).unwrap(),
                    slack_ns: 0,
                },
                &mut unlim,
            )
            .unwrap();
        let _ = sched2
            .on_timer_tick(0, u64::MAX - 1, &mut unlim, &hook)
            .unwrap();
        let pkt = sched2.take_timer_packet(0, 0).unwrap().unwrap();
        if pkt.key != 502
            || pkt.edge_count != 1
            || sched2.compute_next_deadline(0).unwrap().is_some()
        {
            return Err(Box::new(Nuc10Divergence {
                case: "nuc10-oom-and-exhaustion",
                seed: 300,
                step: 2,
                op: "periodic_near_terminal_retire".into(),
                expected: "key=502 edges=1 next_deadline=None".into(),
                observed: format!("pkt={pkt:?} next={:?}", sched2.compute_next_deadline(0)),
            }));
        }
        stats.boundary_checks += 1;

        // At terminal sample `u64::MAX`, root region's `grant.deadline = u64::MAX` elapses
        // and retires its timers BEFORE firing (equal-time deadline cutoff precedence!).
        let _ = sched
            .on_timer_tick(0, u64::MAX, &mut unlim, &hook)
            .map_err(|e| {
                Box::new(Nuc10Divergence {
                    case: "nuc10-oom-and-exhaustion",
                    seed: 300,
                    step: 3,
                    op: "terminal_root_grant_cutoff".into(),
                    expected: "Ok(Idle)".into(),
                    observed: format!("Err({e:?})"),
                })
            })?;
        if sched.take_timer_packet(0, 0).is_ok()
            || sched.compute_next_deadline(0).unwrap().is_some()
        {
            return Err(Box::new(Nuc10Divergence {
                case: "nuc10-oom-and-exhaustion",
                seed: 300,
                step: 3,
                op: "terminal_root_grant_quiesced".into(),
                expected: "take_timer_packet Err && next_deadline None".into(),
                observed: format!("{:?}", sched.compute_next_deadline(0)),
            }));
        }
        stats.boundary_checks += 1;
    }

    if stats.oom_arm_checks == 0 || stats.oom_advance_checks == 0 || stats.oom_sched_checks == 0 {
        return Err(Box::new(Nuc10Divergence {
            case: "nuc10-oom-and-exhaustion",
            seed: 0,
            step: 0,
            op: "non_vacuous_oom_coverage".into(),
            expected: "oom_arm>0 && oom_advance>0 && oom_sched>0".into(),
            observed: format!("{stats:?}"),
        }));
    }

    Ok(stats)
}

/// Five seeded negative controls proving our sorted-list differential and
/// independent oracles FAIL CLOSED if any invariant is violated.
/// An unexpected pass of ANY negative control returns `Err`.
pub fn run_nuc10_negative_controls() -> Result<NegativeControlStats, Box<Nuc10Divergence>> {
    let mut passed = 0u64;

    // Control 1: Seeded early expiry (`fired_at_ns < deadline_ns`) MUST be caught.
    let early = [RefFiredTimer {
        handle: RefTimerHandle {
            slot: 0,
            generation: 1,
        },
        owner_region: 0,
        key: 1,
        deadline_ns: 256 * WHEEL_TICK_NS,
        slack_ns: 0,
        fired_at_ns: 256 * WHEEL_TICK_NS - 1,
        periodic: false,
        expiries: 1,
    }];
    match check_fire_order_and_no_early_expiry(256 * WHEEL_TICK_NS - 1, &early) {
        Err(TimerOracleFault::EarlyExpiry { .. }) => passed += 1,
        other => {
            return Err(Box::new(Nuc10Divergence {
                case: "nuc10-negative-controls",
                seed: 1,
                step: 1,
                op: "seeded_early_expiry".into(),
                expected: "Err(EarlyExpiry)".into(),
                observed: format!("{other:?}"),
            }));
        }
    }

    // Control 2: Seeded out-of-order tied-deadline fire (slot 2 before slot 1) MUST be caught.
    let swapped = [
        RefFiredTimer {
            handle: RefTimerHandle {
                slot: 2,
                generation: 1,
            },
            owner_region: 0,
            key: 20,
            deadline_ns: 256 * WHEEL_TICK_NS,
            slack_ns: 0,
            fired_at_ns: 256 * WHEEL_TICK_NS,
            periodic: false,
            expiries: 1,
        },
        RefFiredTimer {
            handle: RefTimerHandle {
                slot: 1,
                generation: 1,
            },
            owner_region: 0,
            key: 10,
            deadline_ns: 256 * WHEEL_TICK_NS,
            slack_ns: 0,
            fired_at_ns: 256 * WHEEL_TICK_NS,
            periodic: false,
            expiries: 1,
        },
    ];
    match check_fire_order_and_no_early_expiry(256 * WHEEL_TICK_NS, &swapped) {
        Err(TimerOracleFault::OutOfOrderFire { .. }) => passed += 1,
        other => {
            return Err(Box::new(Nuc10Divergence {
                case: "nuc10-negative-controls",
                seed: 2,
                step: 2,
                op: "seeded_out_of_order_tie".into(),
                expected: "Err(OutOfOrderFire)".into(),
                observed: format!("{other:?}"),
            }));
        }
    }

    // Control 3: Seeded duplicate one-shot signal (2 packets for 1 expiry) MUST be caught.
    let dup_packets = [
        RefPortPacket {
            key: 42,
            observed_bits: REF_SIGNAL_SIGNALLED,
            seq: 1,
            edge_count: 1,
            periodic: false,
        },
        RefPortPacket {
            key: 42,
            observed_bits: REF_SIGNAL_SIGNALLED,
            seq: 2,
            edge_count: 1,
            periodic: false,
        },
    ];
    match check_once_per_expiry(&[42], &dup_packets) {
        Err(TimerOracleFault::DuplicateOrDroppedOneShotSignal {
            key: 42,
            expected_count: 1,
            observed_count: 2,
        }) => passed += 1,
        other => {
            return Err(Box::new(Nuc10Divergence {
                case: "nuc10-negative-controls",
                seed: 3,
                step: 3,
                op: "seeded_duplicate_oneshot_signal".into(),
                expected: "Err(DuplicateOrDroppedOneShotSignal(1 vs 2))".into(),
                observed: format!("{other:?}"),
            }));
        }
    }

    // Control 4: Seeded stale-generation cancel after slot reuse MUST be refused by both models.
    let mut ref_list = RefTimerList::new(0);
    let mut unlim = AllocBudget::unlimited();
    let mut wheel = CpuTimerWheel::try_new(0, &mut unlim).unwrap();
    let h1_ref = ref_list.arm(0, 1, 1000, 0).unwrap();
    let h1_nuc = wheel.arm(0, 1, 1000, 0, &mut unlim).unwrap();
    ref_list.cancel(h1_ref).unwrap();
    wheel.cancel(h1_nuc).unwrap();
    let h2_ref = ref_list.arm(0, 2, 2000, 0).unwrap();
    let h2_nuc = wheel.arm(0, 2, 2000, 0, &mut unlim).unwrap();
    assert_eq!(h1_ref.slot, h2_ref.slot);
    assert!(h2_ref.generation > h1_ref.generation);
    assert_eq!(to_ref_handle(h2_nuc), h2_ref);
    // Simulate a buggy mutant returning Ok(()) on stale h1 cancel: differential MUST detect it!
    let ref_stale = ref_list.cancel(h1_ref);
    let nuc_stale = wheel.cancel(h1_nuc);
    let mutant_accepted: Result<(), RefTimerError> = Ok(());
    if ref_stale == Err(RefTimerError::StaleHandle)
        && results_match(&ref_stale, &nuc_stale, to_ref_timer_err)
        && mutant_accepted != ref_stale
        && wheel.active_count() == 1
    {
        passed += 1;
    } else {
        return Err(Box::new(Nuc10Divergence {
            case: "nuc10-negative-controls",
            seed: 4,
            step: 4,
            op: "seeded_stale_cancel_after_reuse".into(),
            expected: "Err(StaleHandle) + active_count=1".into(),
            observed: format!(
                "ref={ref_stale:?}, nuc={nuc_stale:?}, active={}",
                wheel.active_count()
            ),
        }));
    }

    // Control 5: Seeded tickless idle violation (`Some(tick)` when 0 active timers) MUST be caught.
    match check_tickless_idle(0, false, Some(WHEEL_TICK_NS)) {
        Err(TimerOracleFault::TicklessIdleViolation {
            observed_next_shot: WHEEL_TICK_NS,
        }) => passed += 1,
        other => {
            return Err(Box::new(Nuc10Divergence {
                case: "nuc10-negative-controls",
                seed: 5,
                step: 5,
                op: "seeded_tickless_idle_violation".into(),
                expected: "Err(TicklessIdleViolation)".into(),
                observed: format!("{other:?}"),
            }));
        }
    }

    if passed != 5 {
        return Err(Box::new(Nuc10Divergence {
            case: "nuc10-negative-controls",
            seed: 0,
            step: 0,
            op: "control_count".into(),
            expected: "5".into(),
            observed: format!("{passed}"),
        }));
    }

    Ok(NegativeControlStats {
        controls_passed: passed,
    })
}

pub fn run_all_nuc10_checks(
    sorted_seeds: u64,
    port_seeds: u64,
) -> Result<
    (
        SortedListStats,
        TimerPortsStats,
        OomExhaustionStats,
        NegativeControlStats,
    ),
    Box<Nuc10Divergence>,
> {
    let s = run_nuc10_sorted_list_differential(sorted_seeds)?;
    let p = run_nuc10_timer_ports_differential(port_seeds)?;
    let o = run_nuc10_oom_and_exhaustion()?;
    let n = run_nuc10_negative_controls()?;
    Ok((s, p, o, n))
}
