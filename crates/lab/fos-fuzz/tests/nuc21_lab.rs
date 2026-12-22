//! NUC.21 G0 (`fos-e6n`): the radix directory of `fos-nucleus-collections`
//! under `fos-lab` schedules. One writer inserts, replaces and removes keys and
//! reclaims retired slots between operations, while two readers pin and look
//! keys up. Every declared yield point is a lab scheduling point. Each history
//! must linearize against a plain map, so no lookup can see a freed or reused
//! slot, and a failing history is replayed from its recorded schedule before
//! the test reports it.
#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fos_frame_sync::{AllocBudget, YieldHook};
use fos_lab::cpu::{
    self, Cpu, PctCampaignReport, ScheduleMode, Stop, Turn, estimate_k_from_trials,
    required_pct_runs, run_planted_depth2_probe,
};
use fos_nucleus_collections::{CollectionError, RadixDirectory, RadixWriter};

const UNIFORM_SEEDS: u64 = 256;
const TARGET_DEPTH: usize = 2;
const MAX_TURNS: usize = 1024;
const KEYS: [usize; 3] = [1, 2, 65];
/// One spare slot for three keys: after the first replacement, each new value
/// must wait for a retired slot to be reclaimed.
const SLOTS: usize = 4;
const READERS: usize = 2;

struct LabYield<'a> {
    cpu: RefCell<&'a mut Cpu>,
    stop: Cell<Option<Stop>>,
}

impl<'a> LabYield<'a> {
    fn new(cpu: &'a mut Cpu) -> Self {
        Self {
            cpu: RefCell::new(cpu),
            stop: Cell::new(None),
        }
    }

    fn id(&self) -> usize {
        self.cpu.borrow().id()
    }

    fn finish(&self) -> Result<(), Stop> {
        self.stop.get().map_or(Ok(()), Err)
    }
}

impl LabYield<'_> {
    fn spin_at(&self, _point: &'static str) {
        if self.stop.get().is_none()
            && let Err(stop) = self.cpu.borrow_mut().spin_yield()
        {
            self.stop.set(Some(stop));
        }
    }
}

impl YieldHook for LabYield<'_> {
    fn yield_at(&self, _point: &'static str) {
        if self.stop.get().is_none()
            && let Err(stop) = self.cpu.borrow_mut().yield_now()
        {
            self.stop.set(Some(stop));
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Call {
    Insert(usize, u64),
    Remove(usize),
    Lookup(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Ret {
    Inserted(Result<Option<u64>, CollectionError>),
    Removed(Result<bool, CollectionError>),
    Found(Result<Option<u64>, CollectionError>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Op {
    call: Call,
    ret: Ret,
    start: usize,
    end: usize,
}

/// What one schedule produced: the operations, and whether a reclaim found
/// retired slots held back by a reader that had pinned before they retired.
#[derive(Debug, Eq, PartialEq)]
struct Outcome {
    ops: Vec<Op>,
    held_back: bool,
}

/// Wing and Gong against a plain map: lookups see the latest mapping, inserts
/// return the replaced value, removes say whether the key was present.
fn linearizable(state: &BTreeMap<usize, u64>, ops: &[Op], remaining: u64) -> bool {
    if remaining == 0 {
        return true;
    }
    let live = |i: usize| remaining & (1 << i) != 0;
    (0..ops.len()).filter(|&i| live(i)).any(|i| {
        let minimal = (0..ops.len()).all(|j| !live(j) || ops[j].end > ops[i].start);
        let mut next = state.clone();
        let legal = match (ops[i].call, ops[i].ret) {
            (Call::Insert(k, v), Ret::Inserted(Ok(old))) => next.insert(k, v) == old,
            (Call::Remove(k), Ret::Removed(Ok(present))) => next.remove(&k).is_some() == present,
            (Call::Lookup(k), Ret::Found(Ok(seen))) => next.get(&k).copied() == seen,
            _ => false,
        };
        minimal && legal && linearizable(&next, ops, remaining & !(1 << i))
    })
}

/// The writer's script: fill every slot, then replace and remove so each new
/// value needs a slot that a reader may still hold.
const SCRIPT: [Call; 7] = [
    Call::Insert(1, 0x11),
    Call::Insert(2, 0x21),
    Call::Insert(65, 0x31),
    Call::Insert(1, 0x12),
    Call::Remove(2),
    Call::Insert(65, 0x32),
    Call::Insert(2, 0x22),
];

fn run_case(
    schedule: Option<&[usize]>,
    mode: ScheduleMode,
    seed: u64,
) -> Result<(Vec<Turn>, bool, Outcome), Stop> {
    let mut budget = AllocBudget::unlimited();
    let dir = RadixDirectory::try_new(128, READERS, SLOTS, &mut budget).expect("directory");
    let writer = Mutex::new(RadixWriter::try_for_directory(&dir, &mut budget).expect("writer"));
    let clock = AtomicUsize::new(0);
    let ops = Mutex::new(Vec::new());
    let pins = Mutex::new(Vec::new());
    let held = Mutex::new(Vec::new());
    let now = || clock.fetch_add(1, Ordering::SeqCst);
    let record = |call, start, ret| {
        let end = now();
        ops.lock().expect("ops").push(Op {
            call,
            ret,
            start,
            end,
        });
    };
    let work = |cpu: &mut Cpu| {
        let hook = LabYield::new(cpu);
        if hook.id() == 0 {
            let mut writer = writer.lock().expect("writer");
            let mut budget = AllocBudget::unlimited();
            for call in SCRIPT {
                let start = now();
                // A full slot table is the caller's to drain: reclaim and retry.
                let mut attempts = 0;
                let ret = loop {
                    attempts += 1;
                    let ret = match call {
                        Call::Insert(k, v) => {
                            Ret::Inserted(writer.try_insert(&dir, k, v, &mut budget, &hook))
                        }
                        Call::Remove(k) => Ret::Removed(writer.remove(&dir, k, &mut budget, &hook)),
                        Call::Lookup(_) => unreachable!(),
                    };
                    let exhausted = matches!(
                        ret,
                        Ret::Inserted(Err(CollectionError::SlotsExhausted))
                            | Ret::Removed(Err(CollectionError::SlotsExhausted))
                    );
                    if !exhausted || attempts == 64 || hook.finish().is_err() {
                        break ret;
                    }
                    let pending = writer.pending_reclaim_len();
                    let at = now();
                    if writer.reclaim(&dir, &hook) == 0 && pending > 0 {
                        held.lock().expect("held").push(at);
                    }
                    // Declared spin point: lower the writer's priority under PCT
                    // so a pinned reader can finish and release the slot.
                    hook.spin_at("writer_waits_for_a_slot");
                };
                record(call, start, ret);
                writer.reclaim(&dir, &hook);
                hook.yield_at("writer_between_ops");
            }
        } else {
            let reader = hook.id() - 1;
            for _ in 0..2 {
                let guard = dir.pin(reader, &hook).expect("pin");
                let pinned = now();
                for key in KEYS {
                    let start = now();
                    let ret = Ret::Found(dir.lookup(&guard, key, &hook));
                    record(Call::Lookup(key), start, ret);
                    hook.yield_at("reader_between_lookups");
                }
                drop(guard);
                pins.lock().expect("pins").push((pinned, now()));
                hook.yield_at("reader_between_pins");
            }
        }
        hook.finish()
    };
    let (turns, exceeded_max_steps) = match schedule {
        Some(order) => (cpu::run(1 + READERS, order, work)?, false),
        None => {
            let run = cpu::explore_with_mode(1 + READERS, mode, seed, MAX_TURNS, work)?;
            (run.turns, run.exceeded_max_steps)
        }
    };
    let pins = pins.into_inner().expect("pins");
    let held_back = held
        .into_inner()
        .expect("held")
        .iter()
        .any(|&at| pins.iter().any(|&(from, to)| from < at && at < to));
    let mut ops = ops.into_inner().expect("ops");
    ops.sort_by_key(|op| op.start);
    Ok((turns, exceeded_max_steps, Outcome { ops, held_back }))
}

#[test]
fn fos_e6n_radix_lookups_linearize_and_never_see_a_freed_slot_under_lab_schedules() {
    let cpus = 1 + READERS;
    let mut held_back = 0usize;
    let mut trial_lengths = Vec::with_capacity(UNIFORM_SEEDS as usize);

    let check_run = |mode: ScheduleMode, seed: u64, turns: &[Turn], outcome: &Outcome| {
        let order: Vec<usize> = turns.iter().map(|t| t.cpu).collect();
        let ops = &outcome.ops;
        assert!(ops.len() < 64);
        let writes = ops
            .iter()
            .filter(|op| !matches!(op.call, Call::Lookup(_)))
            .count();
        assert_eq!(
            writes,
            SCRIPT.len(),
            "{}: writer did not finish its script",
            mode.replay_args(seed)
        );
        if !linearizable(&BTreeMap::new(), ops, (1u64 << ops.len()) - 1) {
            let (_, _, replay) = run_case(Some(&order), mode, seed)
                .unwrap_or_else(|stop| panic!("{}: replay stopped: {stop:?}", mode.replay_args(seed)));
            assert_eq!(
                &replay,
                outcome,
                "{}: the schedule did not replay",
                mode.replay_args(seed)
            );
            panic!(
                "{}: no legal linearization; replay schedule {order:?}: {ops:?}",
                mode.replay_args(seed)
            );
        }
    };

    for seed in 0..UNIFORM_SEEDS {
        let (turns, _, outcome) = run_case(None, ScheduleMode::Uniform, seed).unwrap_or_else(|stop| {
            panic!("uniform seed {seed}: {stop:?} (inconclusive runs never pass)")
        });
        check_run(ScheduleMode::Uniform, seed, &turns, &outcome);
        held_back += usize::from(outcome.held_back);
        trial_lengths.push(turns.len());
    }

    let mut k = estimate_k_from_trials(&trial_lengths).expect("trial lengths for K");
    let (pct_runs, max_observed_steps, long_runs) = loop {
        let req = required_pct_runs(cpus, k, TARGET_DEPTH).expect("valid PCT d=2 formula");
        let mode = ScheduleMode::pct(TARGET_DEPTH, k).expect("valid PCT mode");
        let mut observed_max = 0usize;
        let mut exceeded = 0usize;
        for seed in 0..req as u64 {
            let (turns, over_k, outcome) = run_case(None, mode, seed).unwrap_or_else(|stop| {
                panic!(
                    "pct {} failed: {stop:?} (turn limit is inconclusive and never passes)",
                    mode.replay_args(seed)
                )
            });
            check_run(mode, seed, &turns, &outcome);
            held_back += usize::from(outcome.held_back);
            observed_max = observed_max.max(turns.len());
            if over_k {
                exceeded += 1;
            }
        }
        if exceeded == 0 {
            break (req, observed_max, exceeded);
        }
        assert!(observed_max > k);
        k = observed_max;
    };

    // Planted depth-2 ordering defect of the claimed depth under the exact same
    // (n, K, d=2, pct_runs) parameters; missing it gives zero credit.
    let probe_steps_per_cpu = (k / cpus).clamp(2, 8);
    let pct_mode = ScheduleMode::pct(TARGET_DEPTH, k).expect("valid PCT mode");
    let mut planted_uniform_hits = 0usize;
    for seed in 0..UNIFORM_SEEDS {
        let (_, hit) = run_planted_depth2_probe(
            cpus,
            probe_steps_per_cpu,
            ScheduleMode::Uniform,
            seed,
            MAX_TURNS,
        )
        .expect("planted depth-2 uniform probe");
        planted_uniform_hits += usize::from(hit);
    }
    let mut planted_pct_hits = 0usize;
    for seed in 0..pct_runs as u64 {
        let (run, hit) =
            run_planted_depth2_probe(cpus, probe_steps_per_cpu, pct_mode, seed, MAX_TURNS)
                .expect("planted depth-2 PCT probe");
        assert!(!run.exceeded_max_steps);
        planted_pct_hits += usize::from(hit);
    }

    let report = PctCampaignReport {
        name: "RadixDirectory".to_owned(),
        participants: cpus,
        configured_k: k,
        target_depth: TARGET_DEPTH,
        uniform_runs: UNIFORM_SEEDS as usize,
        pct_runs,
        required_pct_runs: required_pct_runs(cpus, k, TARGET_DEPTH),
        max_observed_steps,
        long_runs,
        inconclusive_runs: 0,
        defects_found_in_long_runs: 0,
        planted_defect_uniform_hits: planted_uniform_hits,
        planted_defect_pct_hits: planted_pct_hits,
    };
    assert_eq!(
        report.claimed_depth(),
        Some(TARGET_DEPTH),
        "RadixDirectory failed depth-2 qualification: {}",
        report.summary_line()
    );
    assert_eq!(
        PctCampaignReport {
            planted_defect_pct_hits: 0,
            ..report.clone()
        }
        .claimed_depth(),
        None
    );
    // Some schedule must pause a reader across a retirement and refuse the reuse.
    assert!(held_back > 0, "no reader held back a retired slot");
    eprintln!(
        "fos-e6n {}: all linearizable, a pinned reader held back reuse in {held_back}",
        report.summary_line()
    );
}
