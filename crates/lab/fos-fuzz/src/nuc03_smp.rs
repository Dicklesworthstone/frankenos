//! `NUC.03` G1 (`fos-gmu0o.3.2`) `fos-lab` multi-CPU seeded campaign and fault controls.
//!
//! Runs the exact same `fos_nucleus_sched::smp::SmpScheduler` workload that executes on the
//! secondary CPUs of booted `x86_64` and `aarch64` guests under `fos-lab`'s seeded scheduler
//! (`ScheduleMode::Uniform` and `ScheduleMode::pct(2, ...)`), covering:
//! 1. Multi-CPU runs across 1, 2, 4, 8, and 12 CPUs (per-CPU sharded `IrqSpinLock` run queues,
//!    lock-free `StaticWakeInbox`, DEC-19 `try_lock` stealing, forced migration with 4-word
//!    register integrity, and per-object linearizability histories).
//! 2. Offline-CPU topology tolerance (4 configured CPUs with 1 offline; zero dispatches on the
//!    offline CPU, 4 distinct queue locks).
//! 3. Bit-for-bit deterministic replay on the same seed.
//! 4. All three required seeded faults (`dropped_wake`, `double_queued`, `unlocked_shared_counter`).
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};

use fos_lab::cpu::{self, ScheduleMode};
use fos_nucleus_sched::NOMINAL_CAPACITY;
use fos_nucleus_sched::smp::{
    DiscoveredCpu, MAX_SMP_CPUS, SMP_OBJECT_COUNT, SmpFault, SmpSchedSummary, SmpScheduler,
};

pub const DEFAULT_SMP_LAB_SEEDS: u64 = 8;
pub const DEFAULT_SMP_CPU_COUNTS: [usize; 5] = [1, 2, 4, 8, 12];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CpuCountResult {
    pub cpus: usize,
    pub seeds_run: u64,
    pub total_dispatches: u64,
    pub total_migrations: u64,
    pub total_steals: u64,
    pub total_wakes: u64,
    pub unique_queue_locks: usize,
    pub passed: bool,
    pub first_divergence: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmpLabCampaignReport {
    pub seeds_per_count: u64,
    pub per_count: Vec<CpuCountResult>,
    pub offline_topology_passed: bool,
    pub deterministic_replay_passed: bool,
    pub first_divergence: Option<String>,
}

impl SmpLabCampaignReport {
    pub fn passed(&self) -> bool {
        !self.per_count.is_empty()
            && self.per_count.iter().all(|r| r.passed)
            && self.offline_topology_passed
            && self.deterministic_replay_passed
            && self.first_divergence.is_none()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmpFaultControlResult {
    pub name: &'static str,
    pub caught: bool,
    pub diagnostic: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmpFaultControlReport {
    pub controls: Vec<SmpFaultControlResult>,
}

impl SmpFaultControlReport {
    pub fn passed(&self) -> bool {
        !self.controls.is_empty() && self.controls.iter().all(|c| c.caught)
    }
}

#[allow(clippy::too_many_arguments)]
fn run_single_lab_schedule(
    discovered: &[DiscoveredCpu],
    online_logical_ids: &[usize],
    threads_per_cpu: usize,
    units_per_thread: u32,
    fault: SmpFault,
    mode: ScheduleMode,
    seed: u64,
    max_idle_turns_per_cpu: usize,
) -> Result<(SmpSchedSummary, usize), String> {
    let sched = Box::new(SmpScheduler::new_static());
    let map = sched
        .configure_topology(discovered)
        .map_err(|e| format!("configure_topology failed: {e:?}"))?;
    if map.unique_queue_locks != discovered.len() {
        return Err(format!(
            "unique_queue_locks={} != configured={}",
            map.unique_queue_locks,
            discovered.len()
        ));
    }
    let _submitted = sched
        .submit_work_program(threads_per_cpu, units_per_thread, fault)
        .map_err(|e| format!("submit_work_program failed: {e:?}"))?;

    let clock = AtomicU64::new(1);
    let online_count = online_logical_ids.len();
    let max_turns = (online_count * (threads_per_cpu * units_per_thread as usize + max_idle_turns_per_cpu) * 4)
        .max(2048);

    let run = cpu::explore_with_mode(online_count, mode, seed, max_turns, |vcpu| {
        let logical_cpu = online_logical_ids[vcpu.id()];
        let mut idle_streak = 0usize;
        while !sched.all_threads_done() && idle_streak < max_idle_turns_per_cpu {
            let before = sched.summary().total_dispatches;
            let done = sched.step_cpu(logical_cpu, &mut || clock.fetch_add(1, Ordering::AcqRel));
            if done {
                break;
            }
            let after = sched.summary().total_dispatches;
            if after == before {
                idle_streak += 1;
                vcpu.spin_yield()?;
            } else {
                idle_streak = 0;
                vcpu.yield_now()?;
            }
        }
        Ok(())
    })
    .map_err(|stop| format!("fos-lab explore stopped: {stop:?}"))?;

    Ok((sched.summary(), run.turns.len()))
}

/// Run the multi-CPU `fos-lab` campaign for `NUC.03` (`fos-gmu0o.3.2`) across every
/// requested CPU count (mixing Uniform and PCT `d = 2`), plus an offline-CPU topology
/// test and deterministic replay check.
pub fn run_nuc03_smp_lab_campaign(
    seeds_per_count: u64,
    cpu_counts: &[usize],
) -> SmpLabCampaignReport {
    let mut per_count = Vec::with_capacity(cpu_counts.len());
    let mut overall_div: Option<String> = None;

    for &ncpus in cpu_counts {
        if ncpus == 0 || ncpus > MAX_SMP_CPUS || seeds_per_count == 0 {
            let msg = format!("invalid parameters: cpus={ncpus} seeds={seeds_per_count}");
            overall_div.get_or_insert_with(|| msg.clone());
            per_count.push(CpuCountResult {
                cpus: ncpus,
                seeds_run: 0,
                total_dispatches: 0,
                total_migrations: 0,
                total_steals: 0,
                total_wakes: 0,
                unique_queue_locks: 0,
                passed: false,
                first_divergence: Some(msg),
            });
            continue;
        }

        let discovered: Vec<DiscoveredCpu> = (0..ncpus)
            .map(|c| DiscoveredCpu {
                logical_id: c,
                hw_id: (c as u32) * 2,
                cache_domain: (c / 2) as u32,
                numa_node: (c / 6) as u32,
                capacity: NOMINAL_CAPACITY,
                online: true,
            })
            .collect();
        let online_ids: Vec<usize> = (0..ncpus).collect();
        let threads_per_cpu = if ncpus == 1 { 3 } else { 2 };
        let units_per_thread = 4u32;
        let expected_work = (ncpus * threads_per_cpu * units_per_thread as usize) as u64;

        let mut total_dispatches = 0u64;
        let mut total_migrations = 0u64;
        let mut total_steals = 0u64;
        let mut total_wakes = 0u64;
        let mut unique_queue_locks = 0usize;
        let mut seeds_run = 0u64;
        let mut div: Option<String> = None;

        for seed in 0..seeds_per_count {
            let mode = if seed.is_multiple_of(2) {
                ScheduleMode::Uniform
            } else {
                ScheduleMode::pct(2, (ncpus * 32).max(32)).expect("valid PCT mode")
            };
            let lab_seed = 0x4E55_4303_0000_0000u64 ^ ((ncpus as u64) << 16) ^ seed;
            match run_single_lab_schedule(
                &discovered,
                &online_ids,
                threads_per_cpu,
                units_per_thread,
                SmpFault::None,
                mode,
                lab_seed,
                256,
            ) {
                Ok((sum, _turns)) => {
                    seeds_run += 1;
                    unique_queue_locks = sum.unique_queue_locks;
                    total_dispatches = total_dispatches.saturating_add(sum.total_dispatches);
                    total_migrations = total_migrations.saturating_add(sum.migrations);
                    total_steals = total_steals.saturating_add(sum.steals);
                    total_wakes = total_wakes.saturating_add(sum.inbox_wakes);
                    let ok = sum.passed()
                        && sum.configured_cpus == ncpus
                        && sum.online_cpus == ncpus
                        && sum.unique_queue_locks == ncpus
                        && sum.active_online_cpus == ncpus
                        && sum.work_completed == expected_work
                        && sum.shared_counter == expected_work
                        && sum.linearizable_objects == SMP_OBJECT_COUNT
                        && (ncpus < 2 || sum.migrations > 0);
                    if !ok {
                        div = Some(format!(
                            "cpus={ncpus} seed={seed} failed summary={sum:?}"
                        ));
                        break;
                    }
                }
                Err(err) => {
                    div = Some(format!("cpus={ncpus} seed={seed}: {err}"));
                    break;
                }
            }
        }

        if let Some(ref d) = div {
            overall_div.get_or_insert_with(|| d.clone());
        }
        per_count.push(CpuCountResult {
            cpus: ncpus,
            seeds_run,
            total_dispatches,
            total_migrations,
            total_steals,
            total_wakes,
            unique_queue_locks,
            passed: div.is_none() && seeds_run == seeds_per_count,
            first_divergence: div,
        });
    }

    // Offline-CPU topology tolerance under fos-lab: 4 configured CPUs, logical CPU 2 offline.
    let offline_topo = [
        DiscoveredCpu { logical_id: 0, hw_id: 0, cache_domain: 0, numa_node: 0, capacity: NOMINAL_CAPACITY, online: true },
        DiscoveredCpu { logical_id: 1, hw_id: 2, cache_domain: 0, numa_node: 0, capacity: NOMINAL_CAPACITY, online: true },
        DiscoveredCpu { logical_id: 2, hw_id: 4, cache_domain: 1, numa_node: 1, capacity: NOMINAL_CAPACITY, online: false },
        DiscoveredCpu { logical_id: 3, hw_id: 6, cache_domain: 1, numa_node: 1, capacity: NOMINAL_CAPACITY, online: true },
    ];
    let offline_online_ids = [0usize, 1, 3];
    let offline_topology_passed = match run_single_lab_schedule(
        &offline_topo,
        &offline_online_ids,
        2,
        4,
        SmpFault::None,
        ScheduleMode::pct(2, 128).expect("valid PCT mode"),
        0x4E55_4303_0FF1_1E00,
        256,
    ) {
        Ok((sum, _)) => {
            let ok = sum.passed()
                && sum.configured_cpus == 4
                && sum.online_cpus == 3
                && sum.offline_cpus == 1
                && sum.offline_dispatches == 0
                && sum.active_online_cpus == 3
                && sum.unique_queue_locks == 4
                && sum.migrations >= 3;
            if !ok {
                overall_div.get_or_insert_with(|| format!("offline topology failed: {sum:?}"));
            }
            ok
        }
        Err(err) => {
            overall_div.get_or_insert_with(|| format!("offline topology error: {err}"));
            false
        }
    };

    // Deterministic replay check: two runs on the same seed must produce identical summaries & turn counts.
    let four: Vec<DiscoveredCpu> = (0..4)
        .map(|c| DiscoveredCpu::uniform(c, c as u32, true))
        .collect();
    let four_ids = [0usize, 1, 2, 3];
    let replay_mode = ScheduleMode::pct(2, 128).expect("valid PCT mode");
    let r1 = run_single_lab_schedule(&four, &four_ids, 2, 4, SmpFault::None, replay_mode, 0x4E55_4303_BEEF, 256);
    let r2 = run_single_lab_schedule(&four, &four_ids, 2, 4, SmpFault::None, replay_mode, 0x4E55_4303_BEEF, 256);
    let deterministic_replay_passed = match (r1, r2) {
        (Ok((s1, t1)), Ok((s2, t2))) => {
            let same = s1 == s2 && t1 == t2 && s1.passed();
            if !same {
                overall_div.get_or_insert_with(|| {
                    format!("replay mismatch: t1={t1} t2={t2} s1={s1:?} s2={s2:?}")
                });
            }
            same
        }
        (Err(e), _) | (_, Err(e)) => {
            overall_div.get_or_insert_with(|| format!("replay error: {e}"));
            false
        }
    };

    SmpLabCampaignReport {
        seeds_per_count,
        per_count,
        offline_topology_passed,
        deterministic_replay_passed,
        first_divergence: overall_div,
    }
}

/// Prove the `fos-lab` multi-CPU harness catches all three required seeded scheduler faults:
/// 1. `dropped_wake`
/// 2. `double_queued`
/// 3. `unlocked_shared_counter`
pub fn run_nuc03_smp_fault_controls() -> SmpFaultControlReport {
    let two = [
        DiscoveredCpu::uniform(0, 0, true),
        DiscoveredCpu::uniform(1, 1, true),
    ];
    let two_ids = [0usize, 1];
    let mode = ScheduleMode::pct(2, 64).expect("valid PCT mode");

    let mut controls = Vec::with_capacity(3);

    // 1. Dropped wake
    let c1 = match run_single_lab_schedule(
        &two,
        &two_ids,
        2,
        4,
        SmpFault::DroppedWake,
        mode,
        0x4E55_4303_FA01,
        32,
    ) {
        Ok((sum, _)) => {
            let caught = !sum.passed() && sum.dropped_wakes >= 1 && sum.work_completed < sum.work_submitted;
            SmpFaultControlResult {
                name: "dropped_wake",
                caught,
                diagnostic: format!(
                    "passed={} dropped_wakes={} work={}/{}",
                    sum.passed(),
                    sum.dropped_wakes,
                    sum.work_completed,
                    sum.work_submitted
                ),
            }
        }
        Err(e) => SmpFaultControlResult {
            name: "dropped_wake",
            caught: false,
            diagnostic: e,
        },
    };
    controls.push(c1);

    // 2. Double-queued thread
    let c2 = match run_single_lab_schedule(
        &two,
        &two_ids,
        2,
        4,
        SmpFault::DoubleQueued,
        mode,
        0x4E55_4303_FA02,
        64,
    ) {
        Ok((sum, _)) => {
            let caught = !sum.passed() && sum.double_queue_violations >= 1;
            SmpFaultControlResult {
                name: "double_queued",
                caught,
                diagnostic: format!(
                    "passed={} double_queue_violations={}",
                    sum.passed(),
                    sum.double_queue_violations
                ),
            }
        }
        Err(e) => SmpFaultControlResult {
            name: "double_queued",
            caught: false,
            diagnostic: e,
        },
    };
    controls.push(c2);

    // 3. Unlocked shared counter
    let c3 = match run_single_lab_schedule(
        &two,
        &two_ids,
        2,
        4,
        SmpFault::UnlockedSharedCounter,
        mode,
        0x4E55_4303_FA03,
        64,
    ) {
        Ok((sum, _)) => {
            let caught = !sum.passed()
                && sum.work_completed == sum.work_submitted
                && sum.shared_counter < sum.work_submitted;
            SmpFaultControlResult {
                name: "unlocked_shared_counter",
                caught,
                diagnostic: format!(
                    "passed={} work={}/{} counter={}",
                    sum.passed(),
                    sum.work_completed,
                    sum.work_submitted,
                    sum.shared_counter
                ),
            }
        }
        Err(e) => SmpFaultControlResult {
            name: "unlocked_shared_counter",
            caught: false,
            diagnostic: e,
        },
    };
    controls.push(c3);

    SmpFaultControlReport { controls }
}
