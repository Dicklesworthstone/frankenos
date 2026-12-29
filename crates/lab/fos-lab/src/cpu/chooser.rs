//! Shared deterministic scheduling chooser for `fos-lab` (`fos-gmu0o.18`).
//!
//! Both `cpu::explore` (`crates/lab/fos-lab/src/cpu.rs`) and the unified
//! scheduler (`crates/lab/fos-lab/src/cpu/scheduler.rs`) route every scheduling
//! choice through [`Chooser`].
//!
//! Two modes are supported:
//! - [`ScheduleMode::Uniform`]: legacy uniform-at-random selection over ready
//!   participants, consuming one SplitMix64 draw per decision even for a
//!   singleton ready set so every pre-existing recorded seed replays byte for
//!   byte.
//! - [`ScheduleMode::Pct`]: Probabilistic Concurrency Testing (PCT). Every
//!   participant receives a random initial priority from the seed (tier 2),
//!   and at `d - 1` random steps drawn from `1..=K` the running participant is
//!   demoted to the lowest normal priority (tier 1). A declared spin point
//!   lowers the spinning participant below all non-spinning peers (tier 0) so
//!   spin-wait loops make progress instead of starving held-back peers.
//!
//! Only `d <= 2` is admitted for depth claims until higher depths are
//! independently checked for this demotion rule.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::{Cpu, Stop, draw};

/// Maximum ordering depth this chooser is authorized to claim.
pub const MAX_CLAIMED_DEPTH: usize = 2;

/// Errors returned when constructing or validating a [`ScheduleMode`] or [`Chooser`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChooserError {
    /// Depth `0` or depth `> MAX_CLAIMED_DEPTH` cannot be claimed.
    UnsupportedDepth(usize),
    /// PCT requires a positive step bound `K >= 1`.
    ZeroMaxSteps,
}

impl fmt::Display for ChooserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedDepth(d) => write!(
                f,
                "unsupported PCT depth {d} (only 1..={MAX_CLAIMED_DEPTH} admitted)"
            ),
            Self::ZeroMaxSteps => write!(f, "PCT max_steps K must be >= 1"),
        }
    }
}

/// Scheduling policy used by [`Chooser`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ScheduleMode {
    /// Legacy uniform random selection over currently ready participants.
    #[default]
    Uniform,
    /// Probabilistic Concurrency Testing with claimed depth `depth` (1 or 2)
    /// and pre-declared step bound `max_steps` (`K >= 1`).
    Pct { depth: usize, max_steps: usize },
}

impl ScheduleMode {
    /// Construct a validated PCT scheduling mode.
    pub fn pct(depth: usize, max_steps: usize) -> Result<Self, ChooserError> {
        if depth == 0 || depth > MAX_CLAIMED_DEPTH {
            return Err(ChooserError::UnsupportedDepth(depth));
        }
        if max_steps == 0 {
            return Err(ChooserError::ZeroMaxSteps);
        }
        Ok(Self::Pct { depth, max_steps })
    }

    pub fn validate(self) -> Result<Self, ChooserError> {
        match self {
            Self::Uniform => Ok(Self::Uniform),
            Self::Pct { depth, max_steps } => Self::pct(depth, max_steps),
        }
    }

    pub fn depth(self) -> Option<usize> {
        match self {
            Self::Uniform => None,
            Self::Pct { depth, .. } => Some(depth),
        }
    }

    pub fn max_steps(self) -> Option<usize> {
        match self {
            Self::Uniform => None,
            Self::Pct { max_steps, .. } => Some(max_steps),
        }
    }

    /// Format CLI-style replay arguments naming the exact mode and seed.
    pub fn replay_args(self, seed: u64) -> String {
        match self {
            Self::Uniform => format!("--mode uniform --seed {seed}"),
            Self::Pct { depth, max_steps } => {
                format!("--mode pct --depth {depth} --max-steps {max_steps} --seed {seed}")
            }
        }
    }
}

impl fmt::Display for ScheduleMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uniform => write!(f, "uniform"),
            Self::Pct { depth, max_steps } => write!(f, "pct(d={depth},K={max_steps})"),
        }
    }
}

/// Priority assigned to a participant under [`ScheduleMode::Pct`].
/// Higher values run first (`tier` 2 = initial, 1 = demoted, 0 = spin-lowered).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Priority {
    pub tier: u8,
    pub key: u64,
}

impl Priority {
    pub const TIER_SPIN: u8 = 0;
    pub const TIER_DEMOTED: u8 = 1;
    pub const TIER_INITIAL: u8 = 2;
}

/// Single shared chooser invoked by both `cpu::explore` and `scheduler::drive_unified`.
#[derive(Clone, Debug)]
pub struct Chooser<P: Ord + Copy> {
    mode: ScheduleMode,
    seed: u64,
    rng: u64,
    demotion_steps: Vec<usize>,
    priorities: BTreeMap<P, Priority>,
    /// Active spin-wait lowering overlay; cleared once the participant completes a non-spin step
    /// so its base `TIER_INITIAL`/`TIER_DEMOTED` priority (and PCT depth guarantees) are preserved.
    spin_keys: BTreeMap<P, u64>,
    seen: BTreeSet<P>,
    steps_completed: usize,
    next_demote_key: u64,
    next_spin_key: u64,
}

impl<P: Ord + Copy> Chooser<P> {
    /// Build a chooser for `mode` and `seed`.
    ///
    /// In `Uniform` mode zero RNG draws occur during construction so legacy
    /// seeds consume the exact same stream as before.
    pub fn new(mode: ScheduleMode, seed: u64) -> Result<Self, ChooserError> {
        mode.validate()?;
        let mut rng = seed;
        let mut demotion_steps = Vec::new();
        if let ScheduleMode::Pct { depth, max_steps } = mode {
            for _ in 0..(depth - 1) {
                let step = 1 + (draw(&mut rng) % max_steps as u64) as usize;
                demotion_steps.push(step);
            }
        }
        Ok(Self {
            mode,
            seed,
            rng,
            demotion_steps,
            priorities: BTreeMap::new(),
            spin_keys: BTreeMap::new(),
            seen: BTreeSet::new(),
            steps_completed: 0,
            next_demote_key: u64::MAX,
            next_spin_key: u64::MAX,
        })
    }

    pub fn mode(&self) -> ScheduleMode {
        self.mode
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    pub fn steps_completed(&self) -> usize {
        self.steps_completed
    }

    pub fn participants_seen(&self) -> usize {
        self.seen.len()
    }

    pub fn demotion_steps(&self) -> &[usize] {
        &self.demotion_steps
    }

    pub fn priority_of(&self, participant: P) -> Option<Priority> {
        if let Some(&key) = self.spin_keys.get(&participant) {
            return Some(Priority {
                tier: Priority::TIER_SPIN,
                key,
            });
        }
        self.priorities.get(&participant).copied()
    }

    /// True if this is a PCT run whose observed step count exceeded `K`.
    pub fn exceeded_bound(&self) -> bool {
        matches!(self.mode, ScheduleMode::Pct { max_steps, .. } if self.steps_completed > max_steps)
    }

    /// Register a participant so it counts in `n` and, in PCT mode, gets its
    /// deterministic random initial priority from the seed.
    pub fn register(&mut self, participant: P) {
        self.seen.insert(participant);
        if matches!(self.mode, ScheduleMode::Pct { .. })
            && !self.priorities.contains_key(&participant)
        {
            let key = draw(&mut self.rng);
            self.priorities.insert(
                participant,
                Priority {
                    tier: Priority::TIER_INITIAL,
                    key,
                },
            );
        }
    }

    /// Register a batch of initial participants in deterministic order.
    pub fn register_all(&mut self, participants: impl IntoIterator<Item = P>) {
        for p in participants {
            self.register(p);
        }
    }

    /// Choose the next ready participant from `eligible`.
    ///
    /// Callers pass `eligible` in canonical ascending order. In `Uniform` mode
    /// one draw is consumed even when `eligible.len() == 1` to preserve exact
    /// legacy replay.
    pub fn choose(&mut self, eligible: &[P]) -> Option<P> {
        if eligible.is_empty() {
            return None;
        }
        for &p in eligible {
            self.register(p);
        }
        match self.mode {
            ScheduleMode::Uniform => {
                let idx = (draw(&mut self.rng) % eligible.len() as u64) as usize;
                Some(eligible[idx])
            }
            ScheduleMode::Pct { .. } => eligible.iter().copied().max_by(|a, b| {
                let pa = self.priority_of(*a).unwrap_or(self.priorities[a]);
                let pb = self.priority_of(*b).unwrap_or(self.priorities[b]);
                pa.cmp(&pb).then_with(|| a.cmp(b))
            }),
        }
    }

    /// Record completion of one step by `chosen`.
    ///
    /// `spin_point` is true when `chosen` suspended at a declared spin wait,
    /// lowering its priority below all non-spinning peers. If the 1-indexed
    /// completed step matches a PCT demotion point, `chosen` is lowered to the
    /// demoted tier (without ever raising a spin-lowered participant).
    pub fn finish_step(&mut self, chosen: P, spin_point: bool) {
        self.steps_completed += 1;
        if !matches!(self.mode, ScheduleMode::Pct { .. }) {
            return;
        }
        self.register(chosen);
        if spin_point {
            let key = self.next_spin_key;
            self.next_spin_key = self.next_spin_key.saturating_sub(1);
            self.spin_keys.insert(chosen, key);
        } else {
            self.spin_keys.remove(&chosen);
        }
        if self.demotion_steps.contains(&self.steps_completed)
            && let Some(prio) = self.priorities.get_mut(&chosen)
            && prio.tier > Priority::TIER_DEMOTED
        {
            let key = self.next_demote_key;
            self.next_demote_key = self.next_demote_key.saturating_sub(1);
            *prio = Priority {
                tier: Priority::TIER_DEMOTED,
                key,
            };
        }
    }
}

/// Minimum number of PCT runs for ~95% detection probability (`1 - e^-3 > 0.95`):
/// - `d = 1`: `3 * n`
/// - `d = 2`: `3 * n * K`
///
/// Returns `None` if `depth` is unsupported (`0` or `> 2`), `participants == 0`,
/// `max_steps == 0`, or arithmetic overflows.
pub fn required_pct_runs(participants: usize, max_steps: usize, depth: usize) -> Option<usize> {
    if participants == 0 || max_steps == 0 || depth == 0 || depth > MAX_CLAIMED_DEPTH {
        return None;
    }
    match depth {
        1 => 3usize.checked_mul(participants),
        2 => 3usize.checked_mul(participants)?.checked_mul(max_steps),
        _ => None,
    }
}

/// Theoretical per-run PCT detection probability lower bound `1 / (n * K^(d - 1))`.
pub fn depth_probability_bound(participants: usize, max_steps: usize, depth: usize) -> Option<f64> {
    if participants == 0 || max_steps == 0 || depth == 0 || depth > MAX_CLAIMED_DEPTH {
        return None;
    }
    let denom = match depth {
        1 => participants as f64,
        2 => (participants as f64) * (max_steps as f64),
        _ => return None,
    };
    Some(1.0 / denom)
}

/// Estimate `K` from a non-empty slice of trial run step counts.
pub fn estimate_k_from_trials(trial_lengths: &[usize]) -> Option<usize> {
    let max = trial_lengths.iter().copied().max()?;
    (max > 0).then_some(max)
}

/// Structured accounting for a dual-mode (Uniform + PCT) concurrency campaign.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PctCampaignReport {
    pub name: String,
    pub participants: usize,
    pub configured_k: usize,
    pub target_depth: usize,
    pub uniform_runs: usize,
    pub pct_runs: usize,
    pub required_pct_runs: Option<usize>,
    pub max_observed_steps: usize,
    pub long_runs: usize,
    pub inconclusive_runs: usize,
    pub defects_found_in_long_runs: usize,
    pub planted_defect_uniform_hits: usize,
    pub planted_defect_pct_hits: usize,
}

impl PctCampaignReport {
    /// Claimed ordering depth. Returns `Some(target_depth)` ONLY when:
    /// 1. `1 <= target_depth <= MAX_CLAIMED_DEPTH`,
    /// 2. `pct_runs >= required_pct_runs(n, K, d)`,
    /// 3. no run exceeded `K` (`long_runs == 0 && max_observed_steps <= configured_k`),
    /// 4. no run hit the turn limit (`inconclusive_runs == 0`), and
    /// 5. the campaign's planted ordering defect of the claimed depth was found.
    pub fn claimed_depth(&self) -> Option<usize> {
        if self.target_depth == 0 || self.target_depth > MAX_CLAIMED_DEPTH {
            return None;
        }
        let required = required_pct_runs(self.participants, self.configured_k, self.target_depth)?;
        if self.required_pct_runs != Some(required) || self.pct_runs < required {
            return None;
        }
        if self.long_runs > 0
            || self.max_observed_steps == 0
            || self.max_observed_steps > self.configured_k
            || self.defects_found_in_long_runs > 0
        {
            return None;
        }
        if self.inconclusive_runs > 0 {
            return None;
        }
        if self.planted_defect_pct_hits == 0
            || self.planted_defect_pct_hits > self.pct_runs
            || self.planted_defect_uniform_hits > self.uniform_runs
        {
            return None;
        }
        Some(self.target_depth)
    }

    pub fn summary_line(&self) -> String {
        let claimed = self
            .claimed_depth()
            .map_or_else(|| "none".to_owned(), |d| d.to_string());
        let req = self
            .required_pct_runs
            .map_or_else(|| "invalid".to_owned(), |r| r.to_string());
        format!(
            "campaign={} n={} K={} target_d={} claimed_d={} uniform_runs={} pct_runs={} required_pct_runs={} max_steps={} long_runs={} inconclusive={} planted_uniform_hits={} planted_pct_hits={}",
            self.name,
            self.participants,
            self.configured_k,
            self.target_depth,
            claimed,
            self.uniform_runs,
            self.pct_runs,
            req,
            self.max_observed_steps,
            self.long_runs,
            self.inconclusive_runs,
            self.planted_defect_uniform_hits,
            self.planted_defect_pct_hits,
        )
    }
}

/// Run a planted depth-2 ordering defect probe with `participants` CPUs and
/// `steps_per_cpu` turns each (`K = participants * steps_per_cpu`).
///
/// The planted defect fires iff CPU 0 starts step 0 before CPU 1 finishes,
/// then CPU 1 runs ALL `steps_per_cpu` of its steps while CPU 0 is held back,
/// and CPU 0 observes CPU 1's completion on step 1.
///
/// Under `ScheduleMode::Uniform`, CPU 1 must win `steps_per_cpu` consecutive
/// random draws without CPU 0 stepping once; under `ScheduleMode::Pct` with
/// `d = 2`, demoting CPU 0 right after its first step immediately hands control
/// to CPU 1, catching the defect at rate >= `1 / (n * K)`.
pub fn run_planted_depth2_probe(
    participants: usize,
    steps_per_cpu: usize,
    mode: ScheduleMode,
    seed: u64,
    max_turns: usize,
) -> Result<(super::ExploreRun, bool), Stop> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    if participants < 2 || steps_per_cpu < 2 {
        return Err(Stop::InvalidCpu);
    }
    let cpu0_started = AtomicBool::new(false);
    let cpu1_steps = AtomicUsize::new(0);
    let defect_triggered = AtomicBool::new(false);

    let run = super::explore_with_mode(participants, mode, seed, max_turns, |cpu: &mut Cpu| {
        if cpu.id() == 0 {
            let cpu1_before = cpu1_steps.load(Ordering::SeqCst);
            cpu0_started.store(true, Ordering::SeqCst);
            cpu.yield_now()?;
            let cpu1_after = cpu1_steps.load(Ordering::SeqCst);
            if cpu1_before == 0 && cpu1_after == steps_per_cpu {
                defect_triggered.store(true, Ordering::SeqCst);
            }
            for _ in 2..steps_per_cpu {
                cpu.yield_now()?;
            }
        } else if cpu.id() == 1 {
            for _ in 0..steps_per_cpu {
                cpu1_steps.fetch_add(1, Ordering::SeqCst);
                if cpu1_steps.load(Ordering::SeqCst) < steps_per_cpu {
                    cpu.yield_now()?;
                }
            }
        } else {
            for _ in 1..steps_per_cpu {
                cpu.yield_now()?;
            }
        }
        Ok(())
    })?;
    Ok((run, defect_triggered.load(Ordering::SeqCst)))
}

/// Run the hold-back defect from the bead specification:
/// `participants` CPUs each run `steps_per_cpu` turns; the defect triggers iff
/// CPU 0 takes its very first turn only AFTER CPU 1 has completed all its turns.
pub fn run_planted_holdback_probe(
    participants: usize,
    steps_per_cpu: usize,
    mode: ScheduleMode,
    seed: u64,
    max_turns: usize,
) -> Result<(super::ExploreRun, bool), Stop> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    if participants < 2 || steps_per_cpu < 1 {
        return Err(Stop::InvalidCpu);
    }
    let cpu1_done = AtomicUsize::new(0);
    let defect_triggered = AtomicBool::new(false);

    let run = super::explore_with_mode(participants, mode, seed, max_turns, |cpu: &mut Cpu| {
        if cpu.id() == 0 {
            if cpu1_done.load(Ordering::SeqCst) == steps_per_cpu {
                defect_triggered.store(true, Ordering::SeqCst);
            }
            for _ in 1..steps_per_cpu {
                cpu.yield_now()?;
            }
        } else if cpu.id() == 1 {
            for i in 0..steps_per_cpu {
                cpu1_done.fetch_add(1, Ordering::SeqCst);
                if i + 1 < steps_per_cpu {
                    cpu.yield_now()?;
                }
            }
        } else {
            for _ in 1..steps_per_cpu {
                cpu.yield_now()?;
            }
        }
        Ok(())
    })?;
    Ok((run, defect_triggered.load(Ordering::SeqCst)))
}

/// Fixed LAB.02 PCT vs Uniform comparison profile (`fos-lab pct` / `spark-replay pct`).
pub fn campaign(tree: &str) -> Result<fos_seam::Evidence<crate::Simulated, String>, String> {
    pct_corpus(tree, None).map(crate::simulated)
}

pub fn replay(record: &str, tree: &str) -> Result<(), String> {
    pct_corpus(tree, Some(record)).map(drop)
}

fn schedule_digits(turns: &[super::Turn]) -> String {
    turns
        .iter()
        .map(|t| char::from(b'0' + t.cpu as u8))
        .collect()
}

fn pct_corpus(tree: &str, record: Option<&str>) -> Result<String, String> {
    crate::validate_tree(tree)?;
    let mut trace = super::CpuTrace {
        input: record.map(|r| r.split_inclusive('\n')),
        output: String::new(),
        line: 0,
        cases: 0,
        turns: 0,
    };
    trace.emit(format!("pct-v1 Simulated tree={tree}"))?;

    // Case 1: Hold-back defect (2 CPUs, 16 steps/CPU => n=2, K=32, d=2, 3*n*K=192 PCT runs + 256 Uniform runs).
    let (h_n, h_steps, h_k) = (2usize, 16usize, 32usize);
    let h_pct_runs = required_pct_runs(h_n, h_k, 2).ok_or("invalid holdback formula")?;
    let h_uniform_runs = 256usize;
    let h_pct_mode = ScheduleMode::pct(2, h_k).map_err(|e| e.to_string())?;
    let mut h_uniform_hits = 0usize;
    let mut h_pct_hits = 0usize;
    let mut h_max_steps = 0usize;
    let mut h_long_runs = 0usize;
    let mut h_long_defects = 0usize;

    for seed in 0..h_uniform_runs as u64 {
        let (run, hit) = run_planted_holdback_probe(h_n, h_steps, ScheduleMode::Uniform, seed, 64)
            .map_err(|e| format!("holdback uniform seed={seed}: {e:?}"))?;
        h_uniform_hits += usize::from(hit);
        if seed < 16 {
            trace.emit(format!(
                "sample case=holdback-2cpu-16 mode=uniform seed={seed} n={h_n} K={h_k} d=0 steps={} defect={hit} schedule={}",
                run.turns.len(),
                schedule_digits(&run.turns),
            ))?;
        }
        trace.cases += 1;
        trace.turns += run.turns.len();
    }
    for seed in 0..h_pct_runs as u64 {
        let (run, hit) = run_planted_holdback_probe(h_n, h_steps, h_pct_mode, seed, 64)
            .map_err(|e| format!("holdback pct seed={seed}: {e:?}"))?;
        h_pct_hits += usize::from(hit);
        h_max_steps = h_max_steps.max(run.turns.len());
        if run.exceeded_max_steps {
            h_long_runs += 1;
            h_long_defects += usize::from(hit);
        }
        if seed < 16 {
            trace.emit(format!(
                "sample case=holdback-2cpu-16 mode=pct(d=2,K={h_k}) seed={seed} n={h_n} K={h_k} d=2 steps={} defect={hit} schedule={}",
                run.turns.len(),
                schedule_digits(&run.turns),
            ))?;
        }
        trace.cases += 1;
        trace.turns += run.turns.len();
    }
    let h_report = PctCampaignReport {
        name: "holdback-2cpu-16".to_owned(),
        participants: h_n,
        configured_k: h_k,
        target_depth: 2,
        uniform_runs: h_uniform_runs,
        pct_runs: h_pct_runs,
        required_pct_runs: Some(h_pct_runs),
        max_observed_steps: h_max_steps,
        long_runs: h_long_runs,
        inconclusive_runs: 0,
        defects_found_in_long_runs: h_long_defects,
        planted_defect_uniform_hits: h_uniform_hits,
        planted_defect_pct_hits: h_pct_hits,
    };
    if h_report.claimed_depth() != Some(2) {
        return Err(format!(
            "holdback campaign failed to claim depth 2: {}",
            h_report.summary_line()
        ));
    }
    trace.emit(h_report.summary_line())?;

    // Case 2: Depth-2 ordering defect (4 CPUs, 8 steps/CPU => n=4, K=32, d=2, 3*n*K=384 PCT runs + 256 Uniform runs).
    let (d2_n, d2_steps, d2_k) = (4usize, 8usize, 32usize);
    let d2_pct_runs = required_pct_runs(d2_n, d2_k, 2).ok_or("invalid depth2 formula")?;
    let d2_uniform_runs = 256usize;
    let d2_pct_mode = ScheduleMode::pct(2, d2_k).map_err(|e| e.to_string())?;
    let mut d2_uniform_hits = 0usize;
    let mut d2_pct_hits = 0usize;
    let mut d2_max_steps = 0usize;
    let mut d2_long_runs = 0usize;
    let mut d2_long_defects = 0usize;

    for seed in 0..d2_uniform_runs as u64 {
        let (run, hit) = run_planted_depth2_probe(d2_n, d2_steps, ScheduleMode::Uniform, seed, 64)
            .map_err(|e| format!("depth2 uniform seed={seed}: {e:?}"))?;
        d2_uniform_hits += usize::from(hit);
        if seed < 16 {
            trace.emit(format!(
                "sample case=depth2-4cpu-8 mode=uniform seed={seed} n={d2_n} K={d2_k} d=0 steps={} defect={hit} schedule={}",
                run.turns.len(),
                schedule_digits(&run.turns),
            ))?;
        }
        trace.cases += 1;
        trace.turns += run.turns.len();
    }
    for seed in 0..d2_pct_runs as u64 {
        let (run, hit) = run_planted_depth2_probe(d2_n, d2_steps, d2_pct_mode, seed, 64)
            .map_err(|e| format!("depth2 pct seed={seed}: {e:?}"))?;
        d2_pct_hits += usize::from(hit);
        d2_max_steps = d2_max_steps.max(run.turns.len());
        if run.exceeded_max_steps {
            d2_long_runs += 1;
            d2_long_defects += usize::from(hit);
        }
        if seed < 16 {
            trace.emit(format!(
                "sample case=depth2-4cpu-8 mode=pct(d=2,K={d2_k}) seed={seed} n={d2_n} K={d2_k} d=2 steps={} defect={hit} schedule={}",
                run.turns.len(),
                schedule_digits(&run.turns),
            ))?;
        }
        trace.cases += 1;
        trace.turns += run.turns.len();
    }
    let d2_report = PctCampaignReport {
        name: "depth2-4cpu-8".to_owned(),
        participants: d2_n,
        configured_k: d2_k,
        target_depth: 2,
        uniform_runs: d2_uniform_runs,
        pct_runs: d2_pct_runs,
        required_pct_runs: Some(d2_pct_runs),
        max_observed_steps: d2_max_steps,
        long_runs: d2_long_runs,
        inconclusive_runs: 0,
        defects_found_in_long_runs: d2_long_defects,
        planted_defect_uniform_hits: d2_uniform_hits,
        planted_defect_pct_hits: d2_pct_hits,
    };
    if d2_report.claimed_depth() != Some(2) {
        return Err(format!(
            "depth2 campaign failed to claim depth 2: {}",
            d2_report.summary_line()
        ));
    }
    trace.emit(d2_report.summary_line())?;

    // Case 3: Unified scheduler PCT sample (1 CPU + timer + io + wake = n=4 participants).
    let u_mode = ScheduleMode::pct(2, 6).map_err(|e| e.to_string())?;
    for seed in 0..16u64 {
        let u_run = super::scheduler::explore_unified_with_mode(
            1,
            u_mode,
            seed,
            16,
            |h| {
                h.schedule_timer(1, 50, |_, h2| h2.note("timer"))?;
                h.schedule_io(0, 50, |tick, h2| {
                    h2.wake_cpu(0, tick)?;
                    h2.note("io")
                })?;
                h.schedule_task_wake(1, 50, |tick, h2| {
                    h2.wake_cpu(0, tick)?;
                    h2.note("wake")
                })
            },
            |cpu| {
                cpu.park()?;
                cpu.scheduler().note("cpu-done")
            },
        )
        .map_err(|e| format!("unified pct seed={seed}: {e:?}"))?;
        let chosen: Vec<String> = u_run
            .decisions
            .iter()
            .map(|d| d.chosen.to_string())
            .collect();
        trace.emit(format!(
            "unified-sample mode={u_mode} seed={seed} n={} K=6 d=2 steps={} chosen={}",
            u_run.participants,
            u_run.decisions.len(),
            chosen.join(","),
        ))?;
        trace.cases += 1;
        trace.turns += u_run.decisions.len();
    }

    trace.emit(format!(
        "end cases={} turns={} holdback_uniform={}/{} holdback_pct={}/{} depth2_uniform={}/{} depth2_pct={}/{}",
        trace.cases,
        trace.turns,
        h_uniform_hits,
        h_uniform_runs,
        h_pct_hits,
        h_pct_runs,
        d2_uniform_hits,
        d2_uniform_runs,
        d2_pct_hits,
        d2_pct_runs,
    ))?;
    if trace.input.is_some_and(|mut lines| lines.next().is_some()) {
        return Err(format!("pct replay diverged at line {}", trace.line + 1));
    }
    Ok(trace.output)
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn spin_yield_clears_after_non_spin_step_preserving_pct_depth2_priority() {
        let mode = ScheduleMode::pct(2, 10).unwrap();
        let mut found_hit = false;
        for seed in 0..200u64 {
            let mut chooser = Chooser::new(mode, seed).unwrap();
            chooser.register_all([0usize, 1]);
            // Participant 0 spins once, then takes a non-spin step.
            chooser.finish_step(0, true);
            assert_eq!(chooser.priority_of(0).unwrap().tier, Priority::TIER_SPIN);
            chooser.finish_step(0, false);
            assert!(
                chooser.priority_of(0).unwrap().tier >= Priority::TIER_DEMOTED,
                "spin lowering must clear after non-spin step"
            );
            // Once participant 1 hits a demotion step, participant 0 can outrank participant 1.
            for _ in 0..10 {
                chooser.finish_step(1, false);
                if chooser.choose(&[0, 1]) == Some(0) {
                    found_hit = true;
                    break;
                }
            }
            if found_hit {
                break;
            }
        }
        assert!(
            found_hit,
            "PCT d=2 must be able to schedule participant 0 ahead of demoted participant 1 after spin clears"
        );
    }
}
