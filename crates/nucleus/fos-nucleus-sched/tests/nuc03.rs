//! `NUC.03` (`fos-8jmrg`) executable verification and seeded negative fault controls
//! covering two-thread timer-driven preemption plus all six unit contracts
//! (`fos-7dr8`, `fos-dej1`, `fos-htx4`, `fos-lwt2`, `fos-5gru`, `fos-2pri`) and `FOS-INV-34`.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};

use fos_frame_sync::{AllocBudget, AtomicIrqMask, LockClass, NoopYield, SyncError, YieldHook};
use fos_nucleus_region::{Budget, CancelKind, RegionError, RegionOp, RegionReply, RegionRuntime};
use fos_nucleus_sched::finalizers::{
    FINALIZER_SLICE_NS, FinalizerRun, FinalizerTicket, FinalizerWork,
};
use fos_nucleus_sched::shared::{At, CpuPort, CpuSet, SchedCore};
use fos_nucleus_sched::{
    BudgetEvent, BudgetMode, CANCEL_STREAK_LIMIT, CpuTopology, DEFAULT_TIMESLICE_NS,
    DispatchAction, ExhaustionPolicy, LaneKind, NOMINAL_CAPACITY, OracleFault, SchedError,
    Scheduler, SchedulerOracle, ThreadSpec, ThreadState, TickOutcome,
};

fn unlimited_own_budget() -> BudgetMode {
    BudgetMode::Own {
        remaining_ns: u64::MAX / 4,
        exhaustion: ExhaustionPolicy::Throttle,
    }
}

fn spec(
    id: u64,
    group: u64,
    prio: u8,
    lane: LaneKind,
    cpu: usize,
    deadline_ns: Option<u64>,
) -> ThreadSpec {
    ThreadSpec {
        id,
        home_region: group as usize,
        group,
        base_priority: prio,
        budget_ceiling: 7,
        lane,
        deadline_ns,
        cancel_severity: 1,
        initial_cpu: cpu,
        home_node: 0,
        pinned: false,
        budget: unlimited_own_budget(),
    }
}

/// Guest milestone contract (§36.7): two independently scheduled threads on one CPU
/// alternate cleanly across timer ticks with exact runtime accounting and tickless deadlines.
#[test]
fn two_thread_timer_driven_preemption_and_tickless_deadlines() {
    check_capacity_clock();
    check_yield_commit();
    check_timer_retries();
    check_reclaimed_timer_destinations();
    check_timers_without_a_tree();
    check_timer_ports();
    check_periodic_ports();
    check_cutoff_retry();
    check_periodic_rearm_refusals();
    check_periodic_owner_expiry();
    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;
    let mut sched = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 16, &mut budget).unwrap();
    sched.add_group(1, 100, None, &mut budget).unwrap();
    sched
        .spawn_thread(spec(1, 1, 4, LaneKind::Ready, 0, None), &mut budget, &hook)
        .unwrap();
    sched
        .spawn_thread(spec(2, 1, 4, LaneKind::Ready, 0, None), &mut budget, &hook)
        .unwrap();

    // First dispatch selects thread 1 (FIFO).
    let first = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert_eq!(
        first,
        DispatchAction::Switch {
            from: None,
            to: 1,
            lane: LaneKind::Ready,
            next_deadline_ns: Some(DEFAULT_TIMESLICE_NS),
        }
    );
    SchedulerOracle::verify(&sched).unwrap();

    // Mid-slice tick continues thread 1 without premature preemption.
    let half = DEFAULT_TIMESLICE_NS / 2;
    let mid = sched.on_timer_tick(0, half, &mut budget, &hook).unwrap();
    assert_eq!(mid.charged_ns, half);
    assert_eq!(
        mid.action,
        DispatchAction::Continue {
            thread: 1,
            lane: LaneKind::Ready,
            next_deadline_ns: Some(DEFAULT_TIMESLICE_NS),
        }
    );
    SchedulerOracle::verify(&sched).unwrap();

    // A backward sample cannot rewind the watermark, then double charge the
    // same interval once the clock returns to its earlier high point.
    assert_eq!(
        sched.on_timer_tick(0, half - 1, &mut budget, &hook),
        Err(SchedError::Timer(
            fos_nucleus_sched::timer::TimerError::ClockRegression
        ))
    );
    assert_eq!(sched.cpu(0).unwrap().now_ns, half);
    let repeat = sched.on_timer_tick(0, half, &mut budget, &hook).unwrap();
    assert_eq!(repeat.charged_ns, 0);
    assert_eq!(sched.thread(1).unwrap().total_runtime_ns, half);

    // Full slice expiry switches thread 1 -> thread 2, then thread 2 -> thread 1 across 6 slices.
    let mut observed = Vec::new();
    let mut now = DEFAULT_TIMESLICE_NS;
    for _ in 0..6 {
        let tick = sched.on_timer_tick(0, now, &mut budget, &hook).unwrap();
        match tick.action {
            DispatchAction::Switch { to, .. } => observed.push(to),
            other => panic!("expected switch at slice expiry, got {other:?}"),
        }
        SchedulerOracle::verify(&sched).unwrap();
        now += DEFAULT_TIMESLICE_NS;
    }
    assert_eq!(observed, vec![2, 1, 2, 1, 2, 1]);
    assert_eq!(
        sched.thread(1).unwrap().total_runtime_ns,
        3 * DEFAULT_TIMESLICE_NS
    );
    assert_eq!(
        sched.thread(2).unwrap().total_runtime_ns,
        3 * DEFAULT_TIMESLICE_NS
    );

    // Only the running thread may yield. A refused call must preserve its
    // slice, and each accepted call must identify both ends of the switch.
    let clock = sched.cpu(0).unwrap().now_ns;
    let deadline = sched.cpu(0).unwrap().slice_deadline_ns;
    assert_eq!(
        sched.yield_current(0, 2, &mut budget, &hook),
        Err(SchedError::WrongState)
    );
    assert_eq!(sched.cpu(0).unwrap().current, Some(1));
    assert_eq!(sched.cpu(0).unwrap().slice_deadline_ns, deadline);
    for (caller, next) in [(1, 2), (2, 1)] {
        assert_eq!(
            sched.yield_current(0, caller, &mut budget, &hook).unwrap(),
            DispatchAction::Switch {
                from: Some(caller),
                to: next,
                lane: LaneKind::Ready,
                next_deadline_ns: deadline,
            }
        );
        assert_eq!(sched.cpu(0).unwrap().now_ns, clock);
        assert_eq!(
            sched.thread(caller).unwrap().total_runtime_ns,
            3 * DEFAULT_TIMESLICE_NS
        );
        SchedulerOracle::verify(&sched).unwrap();
    }

    // Cleanly exit both threads (guest milestone exit path) and verify Idle + exited wake refusal.
    let exited_first = sched.exit_current(0, &mut budget, &hook).unwrap();
    assert_eq!(exited_first, 1);
    assert_eq!(sched.thread(1).unwrap().state, ThreadState::Exited);
    assert_eq!(sched.wake_remote(1, &hook), Err(SchedError::WrongState));
    SchedulerOracle::verify(&sched).unwrap();

    let next = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(next, DispatchAction::Switch { to: 2, .. }));
    assert_eq!(sched.exit_current(0, &mut budget, &hook).unwrap(), 2);
    assert!(matches!(
        sched.dispatch_cpu(0, &mut budget, &hook).unwrap(),
        DispatchAction::Idle { .. }
    ));
    SchedulerOracle::verify(&sched).unwrap();
}

fn check_capacity_clock() {
    let mut b = AllocBudget::unlimited();
    for (capacity, quantum) in [(512, 8_000_000), (1536, 2_666_667), (2048, 2_000_000)] {
        let cpu = CpuTopology {
            capacity,
            ..CpuTopology::uniform(0, 0, 0)
        };
        let mut s = Scheduler::try_new(&[cpu], 2, &mut b).unwrap();
        s.add_group(1, 100, None, &mut b).unwrap();
        for id in [1, 2] {
            s.spawn_thread(spec(id, 1, 4, LaneKind::Ready, 0, None), &mut b, &NoopYield)
                .unwrap();
        }
        s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
        assert_eq!(s.compute_next_deadline(0), Ok(Some(quantum)));
        for now in [1, 2, 3, quantum - 1] {
            let tick = s.on_timer_tick(0, now, &mut b, &NoopYield).unwrap();
            assert!(matches!(
                tick.action,
                DispatchAction::Continue { thread: 1, .. }
            ));
            assert_eq!(
                s.thread(1).unwrap().total_runtime_ns,
                now * u64::from(capacity) / 1024
            );
            assert_eq!(s.compute_next_deadline(0), Ok(Some(quantum)));
        }
        let tick = s.on_timer_tick(0, quantum, &mut b, &NoopYield).unwrap();
        assert!(matches!(tick.action, DispatchAction::Switch { to: 2, .. }));
        assert_eq!(s.thread(1).unwrap().total_runtime_ns, DEFAULT_TIMESLICE_NS);
        assert_eq!(s.cpu(0).unwrap().total_dispatched_ns, quantum);
        SchedulerOracle::verify(&s).unwrap();
    }

    // At nominal speed even the largest clock delta must survive scaling.
    let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 2, &mut b).unwrap();
    s.add_group(1, 100, None, &mut b).unwrap();
    s.spawn_thread(spec(1, 1, 4, LaneKind::Ready, 0, None), &mut b, &NoopYield)
        .unwrap();
    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    let late = s.on_timer_tick(0, u64::MAX, &mut b, &NoopYield).unwrap();
    assert_eq!(late.charged_ns, u64::MAX / 4);
    assert_eq!(s.group(1).unwrap().total_service_ns, u64::MAX);
    assert_eq!(s.group(1).unwrap().vruntime_on(0), u128::from(u64::MAX));
    SchedulerOracle::verify(&s).unwrap();

    // Both shares fit easily even when the intermediate product does not.
    let mut cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    cpus[0].capacity = 512;
    cpus[1].capacity = 1536;
    let mut s = Scheduler::try_new(&cpus, 2, &mut b).unwrap();
    s.add_group(1, 1 << 50, None, &mut b).unwrap();
    for (id, cpu) in [(1, 0), (2, 1)] {
        s.spawn_thread(
            spec(id, 1, 4, LaneKind::Ready, cpu, None),
            &mut b,
            &NoopYield,
        )
        .unwrap();
    }
    s.rebalance(0, &mut b).unwrap();
    assert_eq!(
        s.group(1).unwrap().per_cpu_share.as_slice(),
        &[1 << 58, 3 << 58]
    );
    assert_eq!(s.group(1).unwrap().fractional_credit, 0);
}

// Start each cut with the same capacity. A refusal must be retryable
// by the original caller.
fn check_yield_commit() {
    for nth in 1..=5 {
        let mut budget = AllocBudget::unlimited();
        let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 2, &mut budget).unwrap();
        s.add_group(1, 100, Some(1), &mut budget).unwrap();
        for id in [1, 2] {
            s.spawn_thread(
                spec(id, 1, 4, LaneKind::Ready, 0, None),
                &mut budget,
                &NoopYield,
            )
            .unwrap();
        }
        s.dispatch_cpu(0, &mut budget, &NoopYield).unwrap();
        s.on_timer_tick(0, 17, &mut budget, &NoopYield).unwrap();
        let caller = s.thread(1).unwrap().clone();
        let slot = s.group(1).unwrap().slots.slots.as_slice()[0];
        let deadline = s.cpu(0).unwrap().slice_deadline_ns;
        let attempt = s.yield_current(0, 1, &mut AllocBudget::fail_on(nth), &NoopYield);
        let refused = attempt == Err(SchedError::OutOfMemory);
        let action = if refused {
            let rq = s.cpu(0).unwrap();
            assert_eq!(rq.current, Some(1), "lost caller on cut {nth}");
            assert_eq!(rq.slice_deadline_ns, deadline);
            assert_eq!(rq.now_ns, 17);
            assert_eq!(rq.local_threads.as_slice(), &[2]);
            assert_eq!(s.thread(1).unwrap(), &caller);
            assert_eq!(s.group(1).unwrap().slots.slots.as_slice()[0], slot);
            SchedulerOracle::verify(&s).unwrap();
            s.yield_current(0, 1, &mut budget, &NoopYield).unwrap()
        } else {
            attempt.unwrap()
        };
        assert!(matches!(
            action,
            DispatchAction::Switch {
                from: Some(1),
                to: 2,
                ..
            }
        ));
        assert_eq!(s.cpu(0).unwrap().now_ns, 17);
        assert_eq!(s.cpu(0).unwrap().local_threads.as_slice(), &[1]);
        assert_eq!(s.thread(1).unwrap().total_runtime_ns, 17);
        SchedulerOracle::verify(&s).unwrap();
        if !refused {
            assert!(nth > 1);
            return;
        }
    }
    panic!("no funded yield in the fault sweep");
}

/// `fos-7dr8`: Race a remote lock-free `MpscInbox` wake with queue removal and idle entry;
/// require one runnable instance and eventual dispatch, and prove the oracle catches a seeded
/// duplicate runnable instance.
#[test]
fn fos_7dr8_remote_wake_queue_removal_idle_race_and_duplicate_oracle() {
    check_wake_order();
    check_lease_placement();
    check_wait_retries();
    check_full_inbox();
    check_wake_placement();
    check_shared_placement();
    check_cache_before_node();
    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;
    let topo = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut sched = Scheduler::try_new(&topo, 16, &mut budget).unwrap();
    sched.add_group(1, 100, None, &mut budget).unwrap();
    sched
        .spawn_thread(spec(10, 1, 4, LaneKind::Ready, 0, None), &mut budget, &hook)
        .unwrap();

    // Start thread 10 on CPU 0, then block it so CPU 0 is idle.
    let _ = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    let (blocked_id, _) = sched.block_current(0, false, &mut budget, &hook).unwrap();
    assert_eq!(blocked_id, 10);
    assert!(sched.cpu(0).unwrap().idle);
    SchedulerOracle::verify(&sched).unwrap();

    // Simulate duplicate/racy remote wakes from CPU 1 while CPU 0 is entering idle:
    // first wake posts gen=2, second concurrent wake posts gen=3 (making gen=2 stale).
    let (target1, ipi1, gen1) = sched.wake_remote(10, &hook).unwrap();
    let (target2, ipi2, gen2) = sched.wake_remote(10, &hook).unwrap();
    assert_eq!(target1, 0);
    assert_eq!(target2, 0);
    assert!(ipi1 && ipi2);
    assert!(gen2 > gen1);

    // CPU 0 drains both inbox tickets; only the current generation is admitted once.
    let admitted = sched.drain_inbox(0, &mut budget, &hook).unwrap();
    assert_eq!(admitted, 1);
    assert_eq!(sched.cpu(0).unwrap().local_threads.len(), 1);
    SchedulerOracle::verify(&sched).unwrap();

    // Dispatch runs thread 10 cleanly with zero duplicates.
    let act = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(act, DispatchAction::Switch { to: 10, .. }));
    SchedulerOracle::verify(&sched).unwrap();

    // Seeded negative control: duplicate thread 10 into CPU 1's queue while running on CPU 0.
    sched
        .cpu_mut(1)
        .unwrap()
        .local_threads
        .try_push(10, &mut budget)
        .unwrap();
    let duplicate = SchedulerOracle::verify(&sched);
    if let Ok(run) = std::env::var("FOS_NUC03_RUN") {
        println!("wake {run} duplicate {admitted} {duplicate:?}");
    }
    assert_eq!(duplicate, Err(OracleFault::RunningThreadStillQueued(10)));
}

/// Drive the actual inbox, not just the shared placement function. CPU 1
/// shares the cache with 0. CPUs 2 and 3 are on the sleeper's home node. CPU 4 is near neither, so
/// no wake goes there, even if nobody else is idle.
fn check_shared_placement() {
    // Name, occupied CPUs, their priority, pin, lease CPU 1 away, PI boost,
    // destination, interrupt. The last queue remains eligible even when busy.
    for (name, busy, level, pinned, leased, boost, target, kick) in [
        ("idle", 0, 0, false, false, None, 0, true),
        ("preempt", 1, 3, false, false, None, 0, true),
        ("cache", 1, 4, false, false, None, 1, true),
        ("node", 2, 5, false, false, None, 2, true),
        ("lease", 1, 4, false, true, None, 2, true),
        ("far", 4, 5, false, false, None, 0, false),
        ("last", 5, 5, false, false, None, 0, false),
        ("pin", 1, 5, true, false, None, 0, false),
        ("boost", 1, 5, false, false, Some(6), 0, true),
    ] {
        let mut b = AllocBudget::unlimited();
        let mut cpus = [0, 1, 2, 3, 4].map(|i| CpuTopology::uniform(i, i / 2, i / 2));
        cpus[1].leased_to = leased.then_some(2);
        let mut core = SchedCore::try_new(&cpus, 2, 8, &mut b).unwrap();
        core.add_group(1, 100, None, &mut b).unwrap();
        core.add_group(2, 100, None, &mut b).unwrap();
        let ports = (0..cpus.len())
            .map(|i| core.open_port(i, 0, &mut b).unwrap())
            .collect();
        let mut s = SharedTurns {
            core,
            ports,
            now: 0,
            due: None,
            filler: 1000,
            mask: AtomicIrqMask::new(false),
        };
        let mut sleeper = spec(1, 1, 4, LaneKind::Ready, 0, None);
        sleeper.home_node = 1;
        sleeper.pinned = pinned;
        s.spawn(0, &sleeper);
        let at = quiet(0, &s.mask);
        let seen = s.core.wakes_of(1, at).unwrap();
        s.core.block(&mut s.ports[0], 2, seen, false, at).unwrap();
        s.tick(0);
        for cpu in 0..busy {
            let mut other = spec(10 + cpu as u64, 1, level, LaneKind::Ready, cpu, None);
            other.pinned = true;
            s.spawn(cpu, &other);
        }
        let remote = quiet(3, &s.mask);
        if boost.is_some() {
            assert_eq!(s.core.set_pi_boost(1, boost, remote), Ok(None));
        }
        let interrupt = s.core.wake(1, remote).unwrap();
        // A duplicate counts as a wake without replacing the published ticket.
        assert_eq!(s.core.wake(1, remote), Ok(None));
        let count = s.core.wakes_of(1, remote).unwrap() - seen;
        let destination = s.core.cell_of(1).unwrap().announced_to;
        if let Ok(run) = std::env::var("FOS_NUC03_RUN") {
            println!("wake {run} {name} {destination:?} {interrupt:?} {count}");
        }
        assert_eq!(destination, Some(target), "{name}");
        assert_eq!(interrupt, kick.then_some(target), "{name}");
        assert_eq!(count, 2);
        s.tick(target);
        if !kick {
            assert_eq!(s.ends(target), 10);
            s.tick(target);
        }
        assert_eq!(s.ports[target].current().unwrap().id, 1, "{name}");
        let owner = s.core.cell_of(1).unwrap();
        assert_eq!((owner.on, owner.announced_to), (Some(target), None));
        for cpu in 0..cpus.len() {
            assert!(!s.core.ready_on(cpu).iter().any(|t| t.id == 1));
        }
    }
}

/// §8.5: the last CPU, then an idle cache sibling, then an idle CPU of the home node. CPU 4 is none
/// of these, so the wake goes to the queue of the last CPU while it is idle.
fn check_wake_placement() {
    let cpus = [(0, 0), (1, 0), (2, 1), (3, 1), (4, 2)]
        .map(|(c, near)| CpuTopology::uniform(c, near, near));
    // CPUs with work, its level on CPU 0, and where the wake goes with or without a signal.
    for (busy, level, expected) in [
        (0..1, 3, (0, true)),
        (0..1, 4, (1, true)),
        (0..2, 4, (2, true)),
        (0..4, 4, (0, false)),
        (0..5, 4, (0, false)),
    ] {
        let mut b = AllocBudget::unlimited();
        let mut s = Scheduler::try_new(&cpus, 4, &mut b).unwrap();
        s.add_group(1, 100, None, &mut b).unwrap();
        let mut sleeper = spec(1, 1, 4, LaneKind::Ready, 0, None);
        sleeper.home_node = 1;
        s.spawn_thread(sleeper, &mut b, &NoopYield).unwrap();
        s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
        s.block_current(0, false, &mut b, &NoopYield).unwrap();
        for cpu in busy.clone() {
            let level = if cpu == 0 { level } else { 4 };
            let mut other = spec(10 + cpu as u64, 1, level, LaneKind::Ready, cpu, None);
            other.pinned = true;
            s.spawn_thread(other, &mut b, &NoopYield).unwrap();
            s.dispatch_cpu(cpu, &mut b, &NoopYield).unwrap();
        }
        let (target, signal, _) = s.wake_remote(1, &NoopYield).unwrap();
        assert_eq!((target, signal), expected, "busy {busy:?} at level {level}");
        s.dispatch_cpu(target, &mut b, &NoopYield).unwrap();
        assert_eq!(s.cpu(target).unwrap().current == Some(1), signal);
        SchedulerOracle::verify(&s).unwrap();
    }
}

/// A node can have several caches. CPUs 0 and 2 share one, and all three are on the sleeper's home
/// node. The idle CPU with the same cache comes first, and then any on the node.
fn check_cache_before_node() {
    let cpus = [(0, 0), (1, 1), (2, 0)].map(|(cpu, cache)| CpuTopology::uniform(cpu, cache, 0));
    let sleeper = || spec(1, 1, 4, LaneKind::Ready, 0, None);
    let other = |cpu| ThreadSpec {
        pinned: true,
        ..spec(10 + cpu as u64, 1, 4, LaneKind::Ready, cpu, None)
    };
    for (busy, target) in [(&[0][..], 2), (&[0, 2], 1)] {
        let mut b = AllocBudget::unlimited();
        let mut s = Scheduler::try_new(&cpus, 4, &mut b).unwrap();
        s.add_group(1, 100, None, &mut b).unwrap();
        s.spawn_thread(sleeper(), &mut b, &NoopYield).unwrap();
        s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
        s.block_current(0, false, &mut b, &NoopYield).unwrap();
        for &cpu in busy {
            s.spawn_thread(other(cpu), &mut b, &NoopYield).unwrap();
            s.dispatch_cpu(cpu, &mut b, &NoopYield).unwrap();
        }
        let (to, signal, _) = s.wake_remote(1, &NoopYield).unwrap();
        assert_eq!((to, signal), (target, true), "Scheduler, busy {busy:?}");

        let mut s = shared_by(&cpus, &[100], None);
        s.spawn(0, &sleeper());
        let at = quiet(0, &s.mask);
        let seen = s.core.wakes_of(1, at).unwrap();
        s.core
            .block(&mut s.ports[0], s.now, seen, false, at)
            .unwrap();
        s.tick(0);
        for &cpu in busy {
            s.spawn(cpu, &other(cpu));
        }
        let called = s.core.wake(1, quiet(1, &s.mask));
        assert_eq!(called, Ok(Some(target)), "SchedCore, busy {busy:?}");
    }
}

fn check_wake_order() {
    for lane in [LaneKind::Ready, LaneKind::Timed, LaneKind::Cancel] {
        let mut b = AllocBudget::unlimited();
        let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 2, &mut b).unwrap();
        s.add_group(1, 100, None, &mut b).unwrap();
        let peer = |id| spec(id, 1, 4, lane, 0, Some(100));
        s.spawn_thread(peer(1), &mut b, &NoopYield).unwrap();
        s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
        s.block_current(0, false, &mut b, &NoopYield).unwrap();
        s.spawn_thread(peer(2), &mut b, &NoopYield).unwrap();
        s.wake_remote(1, &NoopYield).unwrap();
        s.spawn_thread(peer(3), &mut b, &NoopYield).unwrap();
        // Supersede the ticket, then hit a full inbox. Neither attempt
        // should change the first wake's position between peers 2 and 3.
        s.wake_remote(1, &NoopYield).unwrap();
        assert_eq!(s.wake_remote(1, &NoopYield), Err(SchedError::InboxFull));
        for expected in [2, 1, 3] {
            s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
            assert_eq!(
                s.exit_current(0, &mut b, &NoopYield),
                Ok(expected),
                "{lane:?}"
            );
            SchedulerOracle::verify(&s).unwrap();
        }
    }
}

fn check_lease_placement() {
    let mut b = AllocBudget::unlimited();
    let mut cpus = [
        CpuTopology::uniform(0, 0, 0),
        CpuTopology::uniform(1, 0, 0),
        CpuTopology::uniform(2, 0, 0),
    ];
    cpus[1].leased_to = Some(2);
    let mut s = Scheduler::try_new(&cpus, 2, &mut b).unwrap();
    for id in [1, 2] {
        s.add_group(id, 100, None, &mut b).unwrap();
    }
    for pinned in [false, true] {
        let mut t = spec(3, 1, 4, LaneKind::Ready, 1, None);
        t.pinned = pinned;
        assert_eq!(
            s.spawn_thread(t, &mut AllocBudget::fail_on(1), &NoopYield),
            Err(SchedError::WrongState)
        );
    }
    assert!(s.cpu(1).unwrap().local_threads.is_empty());
    s.spawn_thread(spec(3, 1, 4, LaneKind::Ready, 0, None), &mut b, &NoopYield)
        .unwrap();
    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    s.block_current(0, false, &mut b, &NoopYield).unwrap();
    s.spawn_thread(spec(4, 1, 6, LaneKind::Ready, 0, None), &mut b, &NoopYield)
        .unwrap();
    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    // CPU 1 is the first idle cache peer, but only CPU 2 can take this wake.
    assert_eq!(s.wake_remote(3, &NoopYield), Ok((2, true, 2)));
    assert_eq!(s.drain_inbox(1, &mut b, &NoopYield), Ok(0));
    // Seed an incompatible owner after publication, then after admission.
    // Neither check can discard the wake or move the ready thread.
    s.cpu_mut(2).unwrap().topology.leased_to = Some(2);
    let mismatch = SchedulerOracle::verify(&s);
    if let Ok(run) = std::env::var("FOS_NUC03_RUN") {
        println!("wake {run} wrong-lease {mismatch:?}");
    }
    assert_eq!(mismatch, Err(OracleFault::LeaseMismatch(3, 2)));
    assert_eq!(
        s.drain_inbox(2, &mut b, &NoopYield),
        Err(SchedError::WrongState)
    );
    s.cpu_mut(2).unwrap().topology.leased_to = None;
    assert_eq!(s.drain_inbox(2, &mut b, &NoopYield), Ok(1));
    s.cpu_mut(2).unwrap().topology.leased_to = Some(2);
    assert_eq!(
        SchedulerOracle::verify(&s),
        Err(OracleFault::LeaseMismatch(3, 2))
    );
    assert!(matches!(
        s.dispatch_cpu(2, &mut b, &NoopYield),
        Ok(DispatchAction::Idle { .. })
    ));
    assert_eq!(s.cpu(2).unwrap().local_threads.as_slice(), &[3]);
    s.cpu_mut(2).unwrap().topology.leased_to = None;
    s.spawn_thread(spec(5, 2, 4, LaneKind::Ready, 1, None), &mut b, &NoopYield)
        .unwrap();
    s.dispatch_cpu(1, &mut b, &NoopYield).unwrap();
    assert_eq!(s.cpu(1).unwrap().current, Some(5));
    SchedulerOracle::verify(&s).unwrap();
}

fn check_full_inbox() {
    let mut budget = AllocBudget::unlimited();
    let mut sched = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 2, &mut budget).unwrap();
    for id in 1..=2 {
        sched.add_group(id, 100, None, &mut budget).unwrap();
        sched
            .spawn_thread(
                spec(id, id, 4, LaneKind::Ready, 0, None),
                &mut budget,
                &NoopYield,
            )
            .unwrap();
        sched.dispatch_cpu(0, &mut budget, &NoopYield).unwrap();
        sched
            .block_current(0, false, &mut budget, &NoopYield)
            .unwrap();
    }
    sched.group_mut(1).unwrap().vruntime_ns = 99;
    assert_eq!(sched.wake_remote(1, &NoopYield), Ok((0, true, 2)));
    assert_eq!(sched.wake_remote(1, &NoopYield), Ok((0, true, 3)));
    SchedulerOracle::verify(&sched).unwrap();
    // Neither a duplicate nor a new wake can commit if the inbox refuses it.
    for id in [1, 2] {
        let before = sched.thread(id).unwrap().clone();
        let posted = sched.wake_remote(id, &NoopYield);
        if let Ok(run) = std::env::var("FOS_NUC03_RUN") {
            println!(
                "wake {run} full-{id} {posted:?} {}",
                sched.thread(id).unwrap() == &before
            );
        }
        assert_eq!(posted, Err(SchedError::InboxFull));
        assert_eq!(sched.thread(id).unwrap(), &before);
    }
    assert_eq!(sched.group(2).unwrap().vruntime_ns, 0);
    assert_eq!(sched.drain_inbox(0, &mut budget, &NoopYield), Ok(1));
    assert_eq!(sched.cpu(0).unwrap().local_threads.as_slice(), &[1]);
    assert_eq!(sched.wake_remote(2, &NoopYield), Ok((0, true, 2)));
    assert_eq!(sched.group(2).unwrap().vruntime_ns, 99);
    assert_eq!(sched.drain_inbox(0, &mut budget, &NoopYield), Ok(1));
    assert_eq!(sched.cpu(0).unwrap().local_threads.as_slice(), &[1, 2]);
    SchedulerOracle::verify(&sched).unwrap();

    // SCHED-3 regressions:
    // (a) Low-priority background group at vruntime 0 must NOT pin higher-priority wake clamp.
    // (b) Spawning into a previously idle group clamps vruntime to active same-priority peers.
    // (c) add_group ignores idle groups at vruntime 0 when computing min_vruntime.
    {
        let mut s3 = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut budget).unwrap();
        s3.add_group(1, 100, None, &mut budget).unwrap();
        s3.add_group(2, 100, None, &mut budget).unwrap();
        s3.add_group(3, 100, None, &mut budget).unwrap();
        s3.add_group(4, 100, None, &mut budget).unwrap();
        s3.add_group(6, 100, None, &mut budget).unwrap(); // stays idle at vruntime 0
        s3.spawn_thread(
            spec(1, 1, 4, LaneKind::Ready, 0, None),
            &mut budget,
            &NoopYield,
        )
        .unwrap();
        s3.spawn_thread(
            spec(2, 2, 4, LaneKind::Ready, 0, None),
            &mut budget,
            &NoopYield,
        )
        .unwrap();
        s3.dispatch_cpu(0, &mut budget, &NoopYield).unwrap();
        s3.block_current(0, false, &mut budget, &NoopYield).unwrap();
        s3.dispatch_cpu(0, &mut budget, &NoopYield).unwrap();
        s3.block_current(0, false, &mut budget, &NoopYield).unwrap();
        s3.group_mut(1).unwrap().vruntime_ns = 1000;
        // Background group 3 at lower priority (1) stays at vruntime 0.
        s3.spawn_thread(
            spec(3, 3, 1, LaneKind::Ready, 0, None),
            &mut budget,
            &NoopYield,
        )
        .unwrap();
        assert_eq!(s3.group(3).unwrap().vruntime_ns, 0);
        // Wake group 1 (active at prio 4, vruntime 1000), then wake group 2 at prio 4.
        s3.wake_remote(1, &NoopYield).unwrap();
        s3.drain_inbox(0, &mut budget, &NoopYield).unwrap();
        s3.wake_remote(2, &NoopYield).unwrap();
        assert_eq!(s3.group(2).unwrap().vruntime_ns, 1000);
        // Spawning a prio-4 thread into idle group 4 must clamp to 1000.
        s3.spawn_thread(
            spec(4, 4, 4, LaneKind::Ready, 0, None),
            &mut budget,
            &NoopYield,
        )
        .unwrap();
        assert_eq!(s3.group(4).unwrap().vruntime_ns, 1000);
        // add_group with only prio-4 active groups (remove bg prio-1 from consideration via throttle).
        s3.group_mut(3).unwrap().throttled = true;
        s3.add_group(5, 100, None, &mut budget).unwrap();
        assert_eq!(s3.group(5).unwrap().vruntime_ns, 1000);
        SchedulerOracle::verify(&s3).unwrap();
    }

    // A failed consumer cannot rotate the head behind a later wake.
    for id in [1, 2] {
        sched.dispatch_cpu(0, &mut budget, &NoopYield).unwrap();
        assert_eq!(
            sched.block_current(0, false, &mut budget, &NoopYield),
            Ok((id, None))
        );
    }
    for id in [2, 1] {
        sched.wake_remote(id, &NoopYield).unwrap();
    }
    assert_eq!(
        sched.drain_inbox(0, &mut AllocBudget::fail_on(1), &NoopYield),
        Err(SchedError::OutOfMemory)
    );
    SchedulerOracle::verify(&sched).unwrap();
    assert_eq!(sched.drain_inbox(0, &mut budget, &NoopYield), Ok(2));
    assert_eq!(sched.cpu(0).unwrap().local_threads.as_slice(), &[2, 1]);

    // Lose a published wake deliberately. A Ready thread with no runnable
    // copy must not pass the oracle merely because its queue metadata agrees.
    sched.dispatch_cpu(0, &mut budget, &NoopYield).unwrap();
    let (id, _) = sched
        .block_current(0, false, &mut budget, &NoopYield)
        .unwrap();
    sched.wake_remote(id, &NoopYield).unwrap();
    assert!(sched.cpu(0).unwrap().inbox.pop(&NoopYield).is_some());
    let lost = SchedulerOracle::verify(&sched);
    if let Ok(run) = std::env::var("FOS_NUC03_RUN") {
        println!("wake {run} lost {id} {lost:?}");
    }
    assert_eq!(lost, Err(OracleFault::LostRunnableInstance(id)));
}

/// `fos-dej1`: Queue a PI-boosted holder, cancellation, and two timed deadlines;
/// verify effective priority first, then `Cancel` -> `Timed` (EDF) -> `Ready` + streak bound.
#[test]
fn fos_dej1_effective_priority_pi_boost_cancel_timed_edf_ready_order() {
    check_rule_order();
    check_lent_level_costs_the_holder();
    check_holder_debt();
    check_turns_in_parts();
    check_slot_in_parts();
    check_place_after_a_cut();
    check_floor_after_a_cut();
    check_cut_after_a_theft();
    check_debt_after_a_cut();
    check_wait_after_a_theft();
    check_cut_after_a_call();
    check_debt_beside_sleepers();
    check_newcomer_after_cuts();
    check_sweep_of_another_level();
    check_cuts_on_two_cpus();
    check_slot_debt_across_cpus();
    check_places_in_a_sweep();
    check_debts_of_another_level();
    check_thefts_are_no_turns_of_others();
    check_wait_of_an_open_turn();
    check_place_after_a_theft();
    check_place_after_a_call();
    check_slot_claims_of_a_higher_level();
    check_slots_in_turn();
    check_wait_beside_claims();
    check_claims_in_a_row();
    check_displacement();
    check_cancel_among_ready();
    check_slot_claims();
    check_claims_that_change();
    check_claims_of_the_past();
    check_claim_debt();
    check_thief_debt();
    check_claim_and_seat();
    check_return_order();
    check_remote_streak();
    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;
    let mut sched = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 16, &mut budget).unwrap();
    sched.add_group(1, 100, None, &mut budget).unwrap();

    // Thread 1: low base priority (2), PI-boosted to 6 (lock holder).
    sched
        .spawn_thread(spec(1, 1, 2, LaneKind::Ready, 0, None), &mut budget, &hook)
        .unwrap();
    sched.set_pi_boost(1, Some(6)).unwrap();

    // Threads 2, 3, 4, 5: all priority 4 in Ready, Timed(late), Timed(early), Cancel.
    sched
        .spawn_thread(spec(2, 1, 4, LaneKind::Ready, 0, None), &mut budget, &hook)
        .unwrap();
    sched
        .spawn_thread(
            spec(3, 1, 4, LaneKind::Timed, 0, Some(9_000_000)),
            &mut budget,
            &hook,
        )
        .unwrap();
    sched
        .spawn_thread(
            spec(4, 1, 4, LaneKind::Timed, 0, Some(3_000_000)),
            &mut budget,
            &hook,
        )
        .unwrap();
    sched
        .spawn_thread(spec(5, 1, 4, LaneKind::Cancel, 0, None), &mut budget, &hook)
        .unwrap();

    // 1. Highest effective priority wins first: PI-boosted thread 1 (effective prio 6).
    let d1 = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(d1, DispatchAction::Switch { to: 1, .. }));
    let _ = sched.block_current(0, false, &mut budget, &hook).unwrap();

    // 2. At priority 4: Cancel (thread 5) beats Timed and Ready.
    let d2 = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(
        d2,
        DispatchAction::Switch {
            to: 5,
            lane: LaneKind::Cancel,
            ..
        }
    ));
    let _ = sched.block_current(0, false, &mut budget, &hook).unwrap();

    // 3. Next is Timed EDF: earlier deadline 3ms (thread 4) beats later deadline 9ms (thread 3).
    let d3 = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(
        d3,
        DispatchAction::Switch {
            to: 4,
            lane: LaneKind::Timed,
            ..
        }
    ));
    let _ = sched.block_current(0, false, &mut budget, &hook).unwrap();

    let d4 = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(
        d4,
        DispatchAction::Switch {
            to: 3,
            lane: LaneKind::Timed,
            ..
        }
    ));
    let _ = sched.block_current(0, false, &mut budget, &hook).unwrap();

    // 4. Finally Ready (thread 2).
    let d5 = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(
        d5,
        DispatchAction::Switch {
            to: 2,
            lane: LaneKind::Ready,
            ..
        }
    ));
    SchedulerOracle::verify(&sched).unwrap();

    // Verify CANCEL_STREAK_LIMIT forces a non-cancel turn after 16 consecutive cancels.
    let mut s2 = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 16, &mut budget).unwrap();
    s2.add_group(1, 100, None, &mut budget).unwrap();
    for i in 1..=(u64::from(CANCEL_STREAK_LIMIT) + 2) {
        s2.spawn_thread(spec(i, 1, 4, LaneKind::Cancel, 0, None), &mut budget, &hook)
            .unwrap();
    }
    s2.spawn_thread(
        spec(999, 1, 4, LaneKind::Ready, 0, None),
        &mut budget,
        &hook,
    )
    .unwrap();
    for _ in 0..CANCEL_STREAK_LIMIT {
        let act = s2.dispatch_cpu(0, &mut budget, &hook).unwrap();
        assert!(matches!(
            act,
            DispatchAction::Switch {
                lane: LaneKind::Cancel,
                ..
            }
        ));
        let _ = s2.block_current(0, false, &mut budget, &hook).unwrap();
    }
    // 17th dispatch MUST break the cancel streak and serve the Ready thread 999!
    let break_act = s2.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(
        break_act,
        DispatchAction::Switch {
            to: 999,
            lane: LaneKind::Ready,
            ..
        }
    ));
    SchedulerOracle::verify(&s2).unwrap();
    check_queue_streaks();
}

/// `fos-htx4`: Multiply threads in one equal-weight group across four CPUs:
/// Group 1 has `(97, 1, 1, 1)` threads vs Group 2 with `(1, 1, 1, 1)` threads.
/// Capped-demand weight division MUST keep machine-wide service equal within 1 slice per CPU!
#[test]
fn fos_htx4_capped_demand_weight_division_fairness_under_skewed_threads() {
    // The numbers of the specification. The checks measure in these units, so they would follow
    // a change of any of them.
    use fos_nucleus_sched::{BALANCE_INTERVAL_NS, CLOCK_TURN_LIMIT, GROUP_WAIT_NS, SEND_AFTER_NS};
    let times = [DEFAULT_TIMESLICE_NS, BALANCE_INTERVAL_NS, SEND_AFTER_NS];
    assert_eq!(times, [4_000_000, 10_000_000, 40_000_000]);
    assert_eq!(GROUP_WAIT_NS, 640_000_000);
    assert_eq!((CLOCK_TURN_LIMIT, CANCEL_STREAK_LIMIT), (16, 16));

    check_weighted_clock();
    check_tick_balance();
    check_parts();
    check_skewed_turns();
    check_pinned_groups();
    check_far_weights();
    check_waiting_groups();
    check_sent_threads();
    check_spread_threads();
    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;
    let topo = [
        CpuTopology::uniform(0, 0, 0),
        CpuTopology::uniform(1, 0, 0),
        CpuTopology::uniform(2, 1, 0),
        CpuTopology::uniform(3, 1, 0),
    ];
    let mut sched = Scheduler::try_new(&topo, 32, &mut budget).unwrap();
    sched.add_group(1, 100, None, &mut budget).unwrap();
    sched.add_group(2, 100, None, &mut budget).unwrap();

    // Group 1: 97 threads on CPU 0, 1 each on CPUs 1, 2, 3.
    let mut next_tid = 1u64;
    for _ in 0..97 {
        sched
            .spawn_thread(
                spec(next_tid, 1, 4, LaneKind::Ready, 0, None),
                &mut budget,
                &hook,
            )
            .unwrap();
        next_tid += 1;
    }
    for cpu in 1..4 {
        sched
            .spawn_thread(
                spec(next_tid, 1, 4, LaneKind::Ready, cpu, None),
                &mut budget,
                &hook,
            )
            .unwrap();
        next_tid += 1;
    }
    // Group 2: 1 thread on each of CPUs 0, 1, 2, 3.
    for cpu in 0..4 {
        sched
            .spawn_thread(
                spec(next_tid, 2, 4, LaneKind::Ready, cpu, None),
                &mut budget,
                &hook,
            )
            .unwrap();
        next_tid += 1;
    }

    // Both scratch allocations precede the first group update. A third
    // allocation between groups would leave the first share committed.
    for cut in [1, 2] {
        assert_eq!(
            sched.rebalance(0, &mut AllocBudget::fail_on(cut)),
            Err(SchedError::OutOfMemory)
        );
    }
    sched.rebalance(0, &mut AllocBudget::fail_on(3)).unwrap();
    let parts = [1, 2].map(|id| sched.group(id).unwrap().per_cpu_share.as_slice());
    observed("parts", format!("{parts:?}"));
    assert_eq!(
        sched.group(1).unwrap().per_cpu_share.as_slice(),
        sched.group(2).unwrap().per_cpu_share.as_slice(),
        "capped local demand must give (97,1,1,1) and (1,1,1,1) identical per-CPU shares"
    );

    // Simulate 40 timeslices across all 4 CPUs.
    for cpu in 0..4 {
        let _ = sched.dispatch_cpu(cpu, &mut budget, &hook).unwrap();
    }
    for step in 1..=40u64 {
        let now = step * DEFAULT_TIMESLICE_NS;
        for cpu in 0..4 {
            let _ = sched.on_timer_tick(cpu, now, &mut budget, &hook).unwrap();
        }
    }
    SchedulerOracle::verify(&sched).unwrap();

    let svc1 = sched.group(1).unwrap().total_service_ns;
    let svc2 = sched.group(2).unwrap().total_service_ns;
    let slices = [svc1, svc2].map(|ns| ns / DEFAULT_TIMESLICE_NS);
    observed("service", format!("{slices:?}"));
    let diff = svc1.abs_diff(svc2);
    assert!(
        diff <= 4 * DEFAULT_TIMESLICE_NS,
        "equal-weight skewed groups diverged beyond lag bound: g1={svc1}, g2={svc2}, diff={diff}"
    );
}

/// The timer tick divides a group's weight anew, once per interval.
fn check_tick_balance() {
    use fos_nucleus_sched::BALANCE_INTERVAL_NS;
    let mut b = AllocBudget::unlimited();
    let topology = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut s = Scheduler::try_new(&topology, 8, &mut b).unwrap();
    s.add_group(1, 100, None, &mut b).unwrap();
    let mut pinned = spec(1, 1, 4, LaneKind::Ready, 0, None);
    pinned.pinned = true;
    s.spawn_thread(pinned, &mut b, &NoopYield).unwrap();
    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    let shares = |s: &Scheduler| {
        let group = s.group(1).unwrap();
        let share = group.per_cpu_share.as_slice();
        [share[0], share[1]]
    };
    assert_ne!(shares(&s)[1], 0);
    s.on_timer_tick(0, BALANCE_INTERVAL_NS, &mut b, &NoopYield)
        .unwrap();
    assert_eq!(shares(&s)[1], 0);
    pinned.id = 2;
    pinned.initial_cpu = 1;
    s.spawn_thread(pinned, &mut b, &NoopYield).unwrap();
    s.on_timer_tick(0, BALANCE_INTERVAL_NS + 1, &mut b, &NoopYield)
        .unwrap();
    assert_eq!(shares(&s)[1], 0);
    s.on_timer_tick(0, 2 * BALANCE_INTERVAL_NS, &mut b, &NoopYield)
        .unwrap();
    let [first, second] = shares(&s);
    assert_eq!(first, second);
    assert_ne!(first, 0);
}

/// The parts of a group's weight, worked out by hand: its weight times 1024, divided by the
/// capacities of the CPUs on which it has a thread, however many it has there. What a pass cannot
/// divide goes into the next one, so 64 passes lose less than one unit for each CPU.
fn check_parts() {
    use fos_nucleus_sched::BALANCE_INTERVAL_NS;
    type Row = (&'static [u32], u64, &'static [usize], &'static [u64]);
    let rows: [Row; 4] = [
        (&[1024; 4], 100, &[97, 1, 1, 1], &[25_600; 4]),
        (&[1024; 4], 100, &[1; 4], &[25_600; 4]),
        (
            &[1024, 512, 256],
            100,
            &[5, 1, 2],
            &[58_514, 29_257, 14_628],
        ),
        (&[1024, 512, 256], 7, &[0, 3, 1], &[0, 4_778, 2_389]),
    ];
    for (capacities, weight, threads, expected) in rows {
        for mut s in loads_on(capacities, &[weight], None) {
            let places = (0..).zip(threads);
            let cpus = places.flat_map(|(cpu, &many)| (0..many).map(move |_| cpu));
            for (id, cpu) in (1..).zip(cpus) {
                let mut t = spec(id, 1, 4, LaneKind::Ready, cpu, None);
                t.pinned = true;
                s.add(t);
            }
            // A thread counts on its CPU once that one has looked.
            for cpu in 0..capacities.len() {
                s.runs(cpu, 1);
            }
            let mut had = 0;
            for pass in 1..=64 {
                s.runs(0, pass * BALANCE_INTERVAL_NS);
                let parts = s.parts(1);
                if pass == 1 {
                    assert_eq!(parts, expected, "{threads:?} threads on {capacities:?}");
                }
                had += parts.iter().sum::<u64>();
                let lost = pass * weight * u64::from(NOMINAL_CAPACITY) - had;
                assert!(lost < capacities.len() as u64, "pass {pass}: {lost} lost");
            }
        }
    }
}

/// 97 threads of group 1 on one CPU and one on each of three others, beside one thread of group 2
/// on each. Every CPU gives half of its turns to each group.
fn check_skewed_turns() {
    let slices = 200;
    let first = [0; 97].into_iter().chain([1, 2, 3]).map(|cpu| (1, cpu));
    let threads: Vec<_> = first.chain((0..4).map(|cpu| (2, cpu))).collect();
    let turns_on = |s| {
        let got = turns_under(s, 4, &threads, slices);
        let mut turns = [0; 4];
        for (&(group, cpu), (had, _)) in threads.iter().zip(got) {
            turns[cpu] += if group == 1 { had } else { 0 };
        }
        turns
    };
    let fair = |&had: &u64| had.abs_diff(slices / 2) <= slices / 20;
    let [equal, wrong] = [[100, 100], [300, 100]].map(|weights| loads(4, &weights).map(&turns_on));
    observed("turns", format!("{equal:?}"));
    // Told another weight than the judge, the schedulers give wrong turns on every CPU.
    observed("wrong-weight", format!("{wrong:?}"));
    assert!(equal.iter().flatten().all(fair), "of group 1: {equal:?}");
    assert!(!wrong.iter().flatten().any(fair), "of group 1: {wrong:?}");
}

fn check_weighted_clock() {
    let mut b = AllocBudget::unlimited();
    for split in [false, true] {
        let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 2, &mut b).unwrap();
        for (id, weight) in [(1, 300), (2, 100)] {
            s.add_group(id, weight, None, &mut b).unwrap();
            s.spawn_thread(
                spec(id, id, 4, LaneKind::Ready, 0, None),
                &mut b,
                &NoopYield,
            )
            .unwrap();
        }
        s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
        if split {
            for now in 1..9 {
                s.on_timer_tick(0, now, &mut b, &NoopYield).unwrap();
            }
        }
        s.on_timer_tick(0, 9, &mut b, &NoopYield).unwrap();
        assert!(matches!(
            s.yield_current(0, 1, &mut b, &NoopYield),
            Ok(DispatchAction::Switch { to: 2, .. })
        ));
        s.on_timer_tick(0, 13, &mut b, &NoopYield).unwrap();
        // Nine units at weight 300 cost less than four at weight 100.
        assert!(matches!(
            s.yield_current(0, 2, &mut b, &NoopYield),
            Ok(DispatchAction::Switch { to: 1, .. })
        ));
        assert_eq!(s.group(1).unwrap().vruntime_on(0), 3);
        assert_eq!(s.group(2).unwrap().vruntime_on(0), 4);
        SchedulerOracle::verify(&s).unwrap();
    }

    // The provisional two-CPU split charges 2/3 of a virtual ns on this CPU.
    // Each pass adds the service over the whole weight, whatever the local
    // share was, so three units at weight 300 cost one virtual ns.
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut s = Scheduler::try_new(&cpus, 2, &mut b).unwrap();
    s.add_group(1, 300, None, &mut b).unwrap();
    s.spawn_thread(spec(1, 1, 4, LaneKind::Ready, 0, None), &mut b, &NoopYield)
        .unwrap();
    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    for now in 1..=3 {
        s.on_timer_tick(0, now, &mut b, &NoopYield).unwrap();
        assert_eq!(s.group(1).unwrap().vruntime_on(0), 0);
        s.rebalance(now, &mut b).unwrap();
    }
    assert_eq!(s.group(1).unwrap().vruntime_on(0), 1);

    // Cold-CPU activity before the next rebalance (`per_cpu_share[1] == 0`) must
    // use the provisional even per-CPU share rather than dividing by 1 and
    // triggering a 100,000x vruntime starvation cliff.
    assert_eq!(s.group(1).unwrap().per_cpu_share.as_slice()[1], 0);
    s.spawn_thread(spec(2, 1, 4, LaneKind::Ready, 1, None), &mut b, &NoopYield)
        .unwrap();
    s.dispatch_cpu(1, &mut b, &NoopYield).unwrap();
    s.on_timer_tick(1, 3, &mut b, &NoopYield).unwrap();
    assert_eq!(s.group(1).unwrap().vruntime_on(1), 3);
    assert_eq!(s.group(1).unwrap().vruntime_on(0), 1);
    SchedulerOracle::verify(&s).unwrap();
}

/// Weights 1:3 with group 1 pinned to CPU 0 and group 2 to both CPUs (§8.13). Of the two
/// CPUs, half of one belongs to group 1. A clock that adds up the local clocks of a group
/// drifts away from that without a limit.
fn check_pinned_groups() {
    use fos_nucleus_sched::BALANCE_INTERVAL_NS;
    const SLICES: u64 = 1_000;
    let mut b = AllocBudget::unlimited();
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut s = Scheduler::try_new(&cpus, 4, &mut b).unwrap();
    s.add_group(1, 100, None, &mut b).unwrap();
    s.add_group(2, 300, None, &mut b).unwrap();
    for (id, group, cpu) in [(1, 1, 0), (2, 2, 0), (3, 2, 1)] {
        let mut t = spec(id, group, 4, LaneKind::Ready, cpu, None);
        t.pinned = true;
        s.spawn_thread(t, &mut b, &NoopYield).unwrap();
    }
    for cpu in [0, 1] {
        s.dispatch_cpu(cpu, &mut b, &NoopYield).unwrap();
    }
    for slice in 1..=SLICES {
        for cpu in [0, 1] {
            s.on_timer_tick(cpu, slice * DEFAULT_TIMESLICE_NS, &mut b, &NoopYield)
                .unwrap();
        }
    }
    let elapsed = SLICES * DEFAULT_TIMESLICE_NS;
    let [first, second] = [1, 2].map(|g| s.group(g).unwrap().total_service_ns);
    assert_eq!(first + second, 2 * elapsed);
    let bound = 4 * 2 * (BALANCE_INTERVAL_NS + 2 * DEFAULT_TIMESLICE_NS);
    assert!(
        first.abs_diff(elapsed / 2) <= bound,
        "group 1 got {first} ns of {elapsed} ns, group 2 got {second} ns"
    );
    SchedulerOracle::verify(&s).unwrap();
}

/// Threads that never block. Each CPU looks once in a slice, so each look ends a turn.
trait Load {
    fn add(&mut self, new: ThreadSpec);
    /// Who runs on `cpu` from now on, if anyone.
    fn runs(&mut self, cpu: usize, now_ns: u64) -> Option<u64>;
    fn turn(&mut self, cpu: usize, now_ns: u64) -> u64 {
        self.runs(cpu, now_ns).unwrap()
    }
    /// Somebody of this level waits for a lock of the thread.
    fn lends(&mut self, id: u64, level: u8);
    /// The running thread of CPU 0 waits for something, and then it comes.
    fn sleeps(&mut self) -> u64 {
        self.sleeps_on(0)
    }
    fn sleeps_on(&mut self, cpu: usize) -> u64;
    fn wakes(&mut self, id: u64);
    /// The thread that the last look of `cpu` sent away, and where it went.
    fn sent(&mut self, _cpu: usize) -> Option<(u64, usize)> {
        None
    }
    /// The part of a group's weight that each CPU has.
    fn parts(&self, group: u64) -> Vec<u64>;
    /// What is left of the budget of a thread that runs or waits for a turn, and what its group got.
    fn bill(&mut self, id: u64) -> (u64, u64);
}

/// What is left of a thread's own budget.
fn left_of(budget: BudgetMode) -> u64 {
    match budget {
        BudgetMode::Own { remaining_ns, .. } => remaining_ns,
        BudgetMode::Donated { .. } => panic!("a budget of somebody else: {budget:?}"),
    }
}

impl Load for Scheduler<'_> {
    fn add(&mut self, new: ThreadSpec) {
        self.arrives(new);
    }

    fn runs(&mut self, cpu: usize, now_ns: u64) -> Option<u64> {
        let mut budget = AllocBudget::unlimited();
        self.on_timer_tick(cpu, now_ns, &mut budget, &NoopYield)
            .unwrap();
        self.cpu(cpu).unwrap().current
    }

    fn lends(&mut self, id: u64, level: u8) {
        self.set_pi_boost(id, Some(level)).unwrap();
    }

    fn sleeps_on(&mut self, cpu: usize) -> u64 {
        let mut budget = AllocBudget::unlimited();
        let slept = self.block_current(cpu, false, &mut budget, &NoopYield);
        slept.unwrap().0
    }

    fn wakes(&mut self, id: u64) {
        self.wake_remote(id, &NoopYield).unwrap();
    }

    fn parts(&self, group: u64) -> Vec<u64> {
        self.group(group).unwrap().per_cpu_share.as_slice().to_vec()
    }

    fn bill(&mut self, id: u64) -> (u64, u64) {
        let thread = self.thread(id).unwrap();
        let group = self.group(thread.group).unwrap();
        (left_of(thread.budget), group.total_service_ns)
    }
}

impl Load for SharedTurns {
    fn add(&mut self, new: ThreadSpec) {
        self.core.spawn(&new, quiet(0, &self.mask)).unwrap();
    }

    fn runs(&mut self, cpu: usize, now_ns: u64) -> Option<u64> {
        self.look(cpu, now_ns);
        self.ports[cpu].current().map(|t| t.id)
    }

    fn lends(&mut self, id: u64, level: u8) {
        let at = quiet(0, &self.mask);
        self.core.set_pi_boost(id, Some(level), at).unwrap();
    }

    fn sleeps_on(&mut self, cpu: usize) -> u64 {
        sleeps(self, cpu)
    }

    fn wakes(&mut self, id: u64) {
        self.core.wake(id, quiet(0, &self.mask)).unwrap();
    }

    fn sent(&mut self, cpu: usize) -> Option<(u64, usize)> {
        self.ports[cpu].take_sent()
    }

    fn parts(&self, group: u64) -> Vec<u64> {
        self.core.shares_of(group).collect()
    }

    fn bill(&mut self, id: u64) -> (u64, u64) {
        let runs = self.ports.iter().filter_map(|port| port.current());
        let runs = runs.map(|t| (t.id, t.group, t.budget)).collect::<Vec<_>>();
        let waits = (0..self.ports.len()).flat_map(|cpu| {
            let queue = self.core.ready_on(cpu).iter();
            queue.map(|t| (t.id, t.group, t.budget)).collect::<Vec<_>>()
        });
        let mut all = runs.into_iter().chain(waits);
        let (_, group, budget) = all.find(|(tid, ..)| *tid == id).unwrap();
        (left_of(budget), self.core.total_service_ns(group).unwrap())
    }
}

/// The turns of each of `threads`, given as group and CPU, and the most turns of its CPU that
/// went to others before it had the next one.
fn turns_under(
    mut s: Box<dyn Load>,
    cpus: usize,
    threads: &[(u64, usize)],
    slices: u64,
) -> Vec<(u64, u64)> {
    for (id, &(group, cpu)) in (0..).zip(threads) {
        let mut t = spec(id, group, 4, LaneKind::Ready, cpu, None);
        t.pinned = true;
        s.add(t);
    }
    let mut seen = vec![(0, 0, 0); threads.len()];
    for slice in 0..slices {
        for cpu in 0..cpus {
            let runs = s.turn(cpu, slice * DEFAULT_TIMESLICE_NS);
            for (id, (turns, waits, longest)) in (0..).zip(&mut seen) {
                if id == runs {
                    (*turns, *waits) = (*turns + 1, 0);
                } else if threads[id as usize].1 == cpu {
                    *waits += 1;
                    *longest = u64::max(*longest, *waits);
                }
            }
        }
    }
    seen.into_iter()
        .map(|(turns, _, longest)| (turns, longest))
        .collect()
}

/// Both schedulers with these group weights, for a load on `cpus` CPUs of one cache domain.
fn loads(cpus: usize, weights: &[u64]) -> [Box<dyn Load>; 2] {
    loads_with(cpus, weights, None)
}

fn loads_with(cpus: usize, weights: &[u64], slots: Option<usize>) -> [Box<dyn Load>; 2] {
    loads_on(&vec![NOMINAL_CAPACITY; cpus], weights, slots)
}

/// CPUs of one cache domain with these capacities.
fn machine(capacities: &[u32]) -> Vec<CpuTopology> {
    let cpus = capacities.iter().enumerate();
    cpus.map(|(cpu, &capacity)| CpuTopology {
        capacity,
        ..CpuTopology::uniform(cpu, 0, 0)
    })
    .collect()
}

fn loads_on(capacities: &[u32], weights: &[u64], slots: Option<usize>) -> [Box<dyn Load>; 2] {
    let cpus = machine(capacities);
    let mut b = AllocBudget::unlimited();
    let mut whole = Scheduler::try_new(&cpus, 64, &mut b).unwrap();
    for (group, &weight) in (1..).zip(weights) {
        whole.add_group(group, weight, slots, &mut b).unwrap();
    }
    [
        Box::new(whole),
        Box::new(shared_on(capacities, weights, slots)),
    ]
}

fn shared_turns(cpus: usize, weights: &[u64], slots: Option<usize>) -> SharedTurns {
    shared_on(&vec![NOMINAL_CAPACITY; cpus], weights, slots)
}

fn shared_on(capacities: &[u32], weights: &[u64], slots: Option<usize>) -> SharedTurns {
    shared_by(&machine(capacities), weights, slots)
}

fn shared_by(cpus: &[CpuTopology], weights: &[u64], slots: Option<usize>) -> SharedTurns {
    let mut b = AllocBudget::unlimited();
    let mut core = SchedCore::try_new(cpus, 128, 128, &mut b).unwrap();
    for (group, &weight) in (1..).zip(weights) {
        core.add_group(group, weight, slots, &mut b).unwrap();
    }
    core.add_finalizer_places(16, &mut b).unwrap();
    let ports = (0..cpus.len()).map(|cpu| core.open_port(cpu, 0, &mut b).unwrap());
    SharedTurns {
        ports: ports.collect(),
        core,
        filler: 0,
        now: 0,
        due: None,
        mask: AtomicIrqMask::new(false),
    }
}

/// The clocks divide the machine, and not each CPU. No group may wait for ever for that.
fn check_waiting_groups() {
    use fos_nucleus_sched::{CLOCK_TURN_LIMIT, GROUP_WAIT_NS};
    let wait = GROUP_WAIT_NS / DEFAULT_TIMESLICE_NS;
    let turns = u64::from(CLOCK_TURN_LIMIT) + 1;

    // Group 1 is confined to CPU 0. Thread 2 of group 2 fills CPU 1 and uses up the share of
    // its group there, so by the clocks thread 1, which is on CPU 0 too, never gets a turn.
    let slices = 6 * wait;
    for s in loads(2, &[100, 100]) {
        let got = turns_under(s, 2, &[(1, 0), (2, 0), (2, 1)], slices);
        let (had, longest) = got[1];
        assert!(longest <= wait + 2 * turns, "{got:?}");
        assert!((4..=slices / 20).contains(&had), "{got:?}");
    }

    // One heavy group beside many light ones. All of these are overdue most of the time, and
    // still take no more than one turn in 17 from the heavy one.
    let (light, slices) = (20, 4 * wait);
    let weights: Vec<_> = [1000].into_iter().chain([1; 20]).collect();
    let threads: Vec<_> = (1..=light + 1).map(|group| (group, 0)).collect();
    for s in loads(1, &weights) {
        let got = turns_under(s, 1, &threads, slices);
        assert!(got[0].0 * 100 >= slices * 92, "{got:?}");
        assert!(got.iter().all(|(turns, _)| *turns != 0), "{got:?}");
        let longest = got[1..].iter().map(|(_, longest)| *longest).max();
        assert!(longest <= Some(wait + (light + 1) * turns), "{got:?}");
    }

    // The turn of one thread is a turn of its group. The other one does not make it overdue again.
    for s in loads(1, &[1000, 1]) {
        let got = turns_under(s, 1, &[(1, 0), (2, 0), (2, 0)], slices);
        assert!((2..=5).contains(&(got[1].0 + got[2].0)), "{got:?}");
    }
}

/// The same machine, but thread 1 may move. It goes where its group runs and gets half of the
/// turns there. A higher level on that CPU keeps it here, and then it has the turns of the floor.
fn check_sent_threads() {
    use fos_nucleus_sched::{BALANCE_INTERVAL_NS, GROUP_WAIT_NS, SEND_AFTER_NS};
    let wait = GROUP_WAIT_NS / DEFAULT_TIMESLICE_NS;
    let soon = (SEND_AFTER_NS + 2 * BALANCE_INTERVAL_NS) / DEFAULT_TIMESLICE_NS;
    let slices = 6 * wait;
    for level in [4, 5] {
        let [_, mut s] = loads(2, &[100, 100]);
        for (id, group, prio, cpu) in [(0, 1, 4, 0), (1, 2, 4, 0), (2, 2, level, 1)] {
            let mut t = spec(id, group, prio, LaneKind::Ready, cpu, None);
            t.pinned = id != 1;
            s.add(t);
        }
        let (mut turns, mut last, mut longest) = ([0_u64; 3], 0, 0);
        for slice in 0..slices {
            for cpu in 0..2 {
                let runs = s.turn(cpu, slice * DEFAULT_TIMESLICE_NS);
                turns[runs as usize] += 1;
                if runs == 1 {
                    longest = longest.max(slice - last);
                    last = slice;
                }
            }
        }
        if level == 4 {
            assert!(longest <= soon, "{turns:?}, {longest}");
            assert!(turns[1].abs_diff(turns[2]) <= 2 * soon, "{turns:?}");
        } else {
            assert_eq!(turns[2], slices);
            assert!((wait..=2 * wait).contains(&longest), "{turns:?}, {longest}");
        }
    }
}

/// All threads of group 1 begin on one of four busy CPUs. No CPU is idle and takes one, and still
/// the group gets the share that it can use: half of the machine with four threads, and with two
/// threads a CPU for each, although three quarters are its share.
fn check_spread_threads() {
    let slices = 1_000;
    for (weight, threads) in [(100, 4), (300, 2)] {
        let [_, mut s] = loads(4, &[weight, 100]);
        for id in 0..4 + threads {
            let own = id >= 4;
            let (group, cpu) = if own { (1, 0) } else { (2, id as usize) };
            let mut t = spec(id, group, 4, LaneKind::Ready, cpu, None);
            t.pinned = !own;
            s.add(t);
        }
        let mut turns = 0;
        for slice in 0..slices {
            for cpu in 0..4 {
                let runs = s.turn(cpu, slice * DEFAULT_TIMESLICE_NS);
                turns += u64::from(slice >= slices / 2 && runs >= 4);
            }
        }
        // Half of all turns of four CPUs in the second half of the time.
        assert!(
            turns.abs_diff(slices) <= slices / 20,
            "{threads} threads: {turns}"
        );
    }

    // CPU 1 has none of group 1, so CPU 0 sends one of its two there. It does not if another
    // one is on its way at that moment.
    let first_sent = |arrives: Option<u64>| {
        let [_, mut s] = loads(2, &[300, 100]);
        for (id, group, cpu) in [(0, 2, 0), (1, 2, 1), (2, 1, 0), (3, 1, 0)] {
            let mut t = spec(id, group, 4, LaneKind::Ready, cpu, None);
            t.pinned = group == 2;
            s.add(t);
        }
        for slice in 0..slices {
            if arrives == Some(slice) {
                s.add(spec(4, 1, 4, LaneKind::Ready, 1, None));
            }
            s.turn(0, slice * DEFAULT_TIMESLICE_NS);
            if let Some((_, to)) = s.sent(0) {
                return Some((slice, to));
            }
            if arrives == Some(slice) {
                return None;
            }
            s.turn(1, slice * DEFAULT_TIMESLICE_NS);
        }
        None
    };
    let (slice, to) = first_sent(None).expect("the group has two threads on one CPU");
    assert_eq!(to, 1);
    assert_eq!(first_sent(Some(slice)), None, "sent in slice {slice}");
}

/// On one CPU a turn of a light group is worth many of a heavy one, also when a balancing pass
/// comes in between.
fn check_far_weights() {
    for ratio in [3, 10, 30, 100] {
        let slices = 8 * (ratio + 1);
        for s in loads(1, &[10 * ratio, 10]) {
            let got = turns_under(s, 1, &[(1, 0), (2, 0)], slices);
            assert!(got[1].0.abs_diff(8) <= 2, "1 to {ratio}: {got:?}");
        }
    }
}

/// One scheduler with one CPU, as a finalizer sees it.
trait Cleans {
    fn reserve(&mut self, work: FinalizerWork) -> Result<FinalizerTicket, SchedError>;
    fn close(&mut self, ticket: FinalizerTicket, priority: u8) -> Result<(), SchedError>;
    fn next(&mut self) -> Option<FinalizerRun>;
    fn ran(&mut self, run: FinalizerRun, ran_ns: u64, done: bool) -> Result<(), SchedError>;
    /// A dispatch at this time, and when the next one is due.
    fn at(&mut self, now_ns: u64) -> Option<u64>;
    /// What the running thread has had.
    fn served_ns(&mut self) -> u64;
}

fn deadline_of(action: DispatchAction) -> Option<u64> {
    match action {
        DispatchAction::Continue {
            next_deadline_ns, ..
        }
        | DispatchAction::Switch {
            next_deadline_ns, ..
        }
        | DispatchAction::Idle {
            next_deadline_ns, ..
        } => next_deadline_ns,
    }
}

impl Cleans for Scheduler<'_> {
    fn reserve(&mut self, work: FinalizerWork) -> Result<FinalizerTicket, SchedError> {
        self.reserve_finalizer(0, work, &mut AllocBudget::unlimited())
    }

    fn close(&mut self, ticket: FinalizerTicket, priority: u8) -> Result<(), SchedError> {
        self.close_finalizer(ticket, priority)
    }

    fn next(&mut self) -> Option<FinalizerRun> {
        self.next_finalizer(0).unwrap()
    }

    fn ran(&mut self, run: FinalizerRun, ran_ns: u64, done: bool) -> Result<(), SchedError> {
        self.finalizer_ran(0, run, ran_ns, done, &mut AllocBudget::unlimited())
    }

    fn at(&mut self, now_ns: u64) -> Option<u64> {
        let mut budget = AllocBudget::unlimited();
        let tick = self.on_timer_tick(0, now_ns, &mut budget, &NoopYield);
        SchedulerOracle::verify(self).unwrap();
        deadline_of(tick.unwrap().action)
    }

    fn served_ns(&mut self) -> u64 {
        let id = self.cpu(0).unwrap().current.unwrap();
        self.thread(id).unwrap().total_runtime_ns
    }
}

impl Cleans for SharedTurns {
    fn reserve(&mut self, work: FinalizerWork) -> Result<FinalizerTicket, SchedError> {
        self.core
            .reserve_finalizer(work, 0, self.now, quiet(0, &self.mask))
    }

    fn close(&mut self, ticket: FinalizerTicket, priority: u8) -> Result<(), SchedError> {
        let at = quiet(0, &self.mask);
        let kicks = self.core.close_finalizer(ticket, priority, self.now, at)?;
        assert_eq!(kicks, 1);
        Ok(())
    }

    fn next(&mut self) -> Option<FinalizerRun> {
        let at = quiet(0, &self.mask);
        self.core.next_finalizer(&mut self.ports[0], at).unwrap()
    }

    fn ran(&mut self, run: FinalizerRun, ran_ns: u64, done: bool) -> Result<(), SchedError> {
        let at = quiet(0, &self.mask);
        let port = &mut self.ports[0];
        let kicks = self.core.finalizer_ran(port, run, ran_ns, done, at)?;
        assert_eq!(kicks, 0);
        Ok(())
    }

    fn at(&mut self, now_ns: u64) -> Option<u64> {
        self.look(0, now_ns);
        self.due
    }

    fn served_ns(&mut self) -> u64 {
        self.ports[0].current().unwrap().total_runtime_ns
    }
}

/// The same with several CPUs, each with a service that never stops. Regions go to CPU 0.
trait Brings: Cleans {
    fn opens(&mut self, cpu: usize, work: FinalizerWork) -> Result<FinalizerTicket, SchedError>;
    fn brings(&mut self, ticket: FinalizerTicket) -> Result<FinalizerTicket, SchedError>;
    fn gives_back(&mut self, ticket: FinalizerTicket) -> Result<(), SchedError>;
}

impl Brings for Scheduler<'_> {
    fn opens(&mut self, cpu: usize, work: FinalizerWork) -> Result<FinalizerTicket, SchedError> {
        self.reserve_finalizer(cpu, work, &mut AllocBudget::unlimited())
    }

    fn brings(&mut self, ticket: FinalizerTicket) -> Result<FinalizerTicket, SchedError> {
        self.move_finalizer(ticket, 0, &mut AllocBudget::unlimited())
    }

    fn gives_back(&mut self, ticket: FinalizerTicket) -> Result<(), SchedError> {
        self.release_finalizer(ticket)
    }
}

impl Brings for SharedTurns {
    fn opens(&mut self, cpu: usize, work: FinalizerWork) -> Result<FinalizerTicket, SchedError> {
        let at = quiet(cpu, &self.mask);
        self.core.reserve_finalizer(work, cpu, self.now, at)
    }

    fn brings(&mut self, ticket: FinalizerTicket) -> Result<FinalizerTicket, SchedError> {
        let at = quiet(ticket.cpu, &self.mask);
        self.core.move_finalizer(ticket, 0, self.now, at)
    }

    fn gives_back(&mut self, ticket: FinalizerTicket) -> Result<(), SchedError> {
        let at = quiet(ticket.cpu, &self.mask);
        self.core.release_finalizer(ticket, at)
    }
}

/// Three CPUs offer eleven regions each to CPU 0, which takes them until it has no time for one
/// more. What it has taken closes at once. The answer is how many those are, and when the last
/// one is clean. If the caller is not `honest`, it asks CPU 0 for a part of the work only.
fn regions_that_move(mut s: impl Brings, honest: bool) -> (usize, u64) {
    const WORK_NS: u64 = FINALIZER_SLICE_NS;
    let work = |region, pinned| FinalizerWork {
        region,
        group: Some(1),
        work_ns: WORK_NS,
        window: 3,
        pinned,
    };
    // Those that may not go, and those that are there, stay.
    for (cpu, pinned) in [(1, true), (0, false)] {
        let stays = s.opens(cpu, work(0, pinned)).unwrap();
        assert_eq!(s.brings(stays), Err(SchedError::WrongState));
        s.gives_back(stays).unwrap();
    }
    let mut left_ns = Vec::new();
    let mut here = Vec::new();
    for cpu in 1..4 {
        for _ in 0..11 {
            let work = work(left_ns.len(), false);
            let old = s.opens(cpu, work).unwrap();
            assert_eq!(old.cpu, cpu);
            let new = if honest {
                s.brings(old)
            } else {
                let part = s.reserve(FinalizerWork { work_ns: 1, ..work });
                part.inspect(|_| s.gives_back(old).unwrap())
            };
            match new {
                Ok(new) => {
                    assert_eq!(new.cpu, 0);
                    here.push(new);
                    left_ns.push(WORK_NS);
                }
                Err(error) => {
                    assert_eq!(error, SchedError::FinalizerOvercommitted);
                    s.gives_back(old).unwrap();
                }
            }
            let again = s.gives_back(old);
            assert_eq!(again, Err(SchedError::DuplicateTicketDebit));
        }
        // Whoever has left takes up no time there.
        let fit: Vec<_> = (0..12).map(|_| s.opens(cpu, work(0, true))).collect();
        assert!(fit[..11].iter().all(Result::is_ok), "{fit:?}");
        assert_eq!(fit[11], Err(SchedError::FinalizerOvercommitted));
    }
    let (mut now, mut clean) = (CLOSED_NS, 0);
    s.at(now);
    for &ticket in &here {
        s.close(ticket, 2).unwrap();
    }
    let mut due = Some(now);
    while clean < here.len() {
        now = due.expect("closed regions wait");
        due = s.at(now);
        while let Some(run) = s.next() {
            let ran_ns = run.run_ns.min(left_ns[run.region]);
            left_ns[run.region] -= ran_ns;
            let done = left_ns[run.region] == 0;
            s.ran(run, ran_ns, done).unwrap();
            clean += usize::from(done);
            now += ran_ns;
            due = s.at(now);
        }
        assert!(due > Some(now), "{due:?} at {now}");
    }
    (here.len(), now)
}

/// When the regions of [`regions_that_move`] close.
const CLOSED_NS: u64 = 10;

/// A region that has moved ends in its window like any other one. A tenth of 80 ms without the
/// 5.05 ms for the start, and three quarters of that, are 5.62 ms. That is enough for eleven of
/// 0.5 ms, and the floor serves one of those in each 5 ms, counted from the start of the clock.
fn check_moved_regions() {
    let whole = || {
        let mut b = AllocBudget::unlimited();
        let mut s = Scheduler::try_new(&machine(&[NOMINAL_CAPACITY; 4]), 16, &mut b).unwrap();
        s.add_group(1, 100, None, &mut b).unwrap();
        for cpu in 0..4 {
            let mut t = spec(1 + cpu as u64, 1, 6, LaneKind::Ready, cpu, None);
            t.pinned = true;
            s.spawn_thread(t, &mut b, &NoopYield).unwrap();
            s.on_timer_tick(cpu, 1, &mut b, &NoopYield).unwrap();
        }
        s
    };
    let shared = || {
        let mut s = shared_turns(4, &[100], None);
        let mut b = AllocBudget::unlimited();
        s.core.add_finalizer_places(32, &mut b).unwrap();
        (0..4).for_each(|cpu| s.fill(cpu));
        s
    };
    let in_time = (11, 50_500_000);
    assert_eq!(regions_that_move(whole(), true), in_time);
    assert_eq!(regions_that_move(shared(), true), in_time);
    // The planted mistake: CPU 0 takes them all, and the last one ends after its window.
    for (taken, end_ns) in [
        regions_that_move(whole(), false),
        regions_that_move(shared(), false),
    ] {
        let is_late = end_ns > CLOSED_NS + 80_000_000;
        assert!(taken == 33 && is_late, "{taken}, {end_ns}");
    }
}

/// `fos-lwt2`: ten regions close at once beside a critical service (e.g. `witnessd`) that never
/// stops. `tests/finalizers.rs` has the rules of the lane. This is about both schedulers.
#[test]
fn fos_lwt2_finalizer_floor_ceiling_and_single_ticket_debit() {
    check_funded_stop();
    check_finalizer_timer();
    check_finalizer_help();
    check_moved_regions();
    for priority in [7, 6, 2] {
        let mut budget = AllocBudget::unlimited();
        let cpus = [CpuTopology::uniform(0, 0, 0)];
        let mut whole = Scheduler::try_new(&cpus, 16, &mut budget).unwrap();
        whole.add_group(1, 100, None, &mut budget).unwrap();
        whole.arrives(spec(1, 1, 6, LaneKind::Ready, 0, None));
        let mut shared = shared_turns(1, &[100], None);
        shared.arrives(spec(1, 1, 6, LaneKind::Ready, 0, None));
        check_closes(whole, "Whole", priority);
        check_closes(shared, "Shared", priority);
    }
    check_lent_cpu();
}

/// CPU 1 is lent to another group. It cleans nothing for CPU 0, which calls CPU 2 instead.
fn check_lent_cpu() {
    let mut budget = AllocBudget::unlimited();
    let mut cpus = [0, 1, 2].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
    cpus[1].leased_to = Some(2);
    let mut core = SchedCore::try_new(&cpus, 8, 8, &mut budget).unwrap();
    core.add_group(1, 100, None, &mut budget).unwrap();
    core.add_group(2, 100, None, &mut budget).unwrap();
    core.add_finalizer_places(4, &mut budget).unwrap();
    let mut ports = [0, 1, 2].map(|cpu| core.open_port(cpu, 0, &mut budget).unwrap());
    let mask = AtomicIrqMask::new(false);
    let mut busy = spec(1, 1, 6, LaneKind::Ready, 0, None);
    busy.pinned = true;
    core.spawn(&busy, quiet(0, &mask)).unwrap();
    for (cpu, port) in ports.iter_mut().enumerate() {
        core.tick(port, 1, &mut budget, quiet(cpu, &mask)).unwrap();
        if cpu == 0 {
            core.switched(port, quiet(cpu, &mask)).unwrap();
        }
    }
    let tickets = [1, 2].map(|region| {
        let work = FinalizerWork {
            region,
            group: Some(1),
            work_ns: 10_000,
            window: 0,
            pinned: false,
        };
        let at = quiet(0, &mask);
        let ticket = core.reserve_finalizer(work, 0, 1, at).unwrap();
        assert_eq!(core.close_finalizer(ticket, 1, 1, at), Ok(1 << 0));
        ticket
    });
    let mut next = |cpu: usize| {
        let port = &mut ports[cpu];
        let _ = port.take_kicks();
        let run = core.next_finalizer(port, quiet(cpu, &mask)).unwrap();
        (run.map(|run| run.ticket), port.take_kicks())
    };
    assert_eq!(next(0), (Some(tickets[0]), 1 << 2));
    assert_eq!(next(1), (None, 0));
    assert_eq!(next(2), (Some(tickets[1]), 0));
}

fn check_closes(mut s: impl Cleans, kind: &str, priority: u8) {
    const WORK_NS: u64 = 500_000;
    let region = |region, work_ns| FinalizerWork {
        region,
        group: Some(1),
        work_ns,
        window: 3,
        pinned: false,
    };
    // Three quarters of a tenth of 80 ms, without 5.05 ms for the start, are 5.62 ms.
    let tickets: Vec<_> = (1..=10)
        .map(|id| s.reserve(region(id, WORK_NS)).unwrap())
        .collect();
    let over = s.reserve(region(11, 700_000));
    assert_eq!(over, Err(SchedError::FinalizerOvercommitted));
    let mut now = 10;
    s.at(now);
    let before = s.served_ns();
    let mut refused = 0;
    for &ticket in &tickets {
        s.close(ticket, priority).unwrap();
        let again = s.close(ticket, priority);
        assert_eq!(again, Err(SchedError::DuplicateTicketDebit));
        refused += usize::from(again.is_err());
        if (ticket, priority) == (tickets[0], 7) {
            observed(
                &format!("closed-twice-{kind}"),
                format!("{:?}", again.err()),
            );
        }
    }
    let (start, mut cleaned, mut clean) = (now, 0, Vec::new());
    let mut due = Some(now);
    while clean.len() < tickets.len() {
        now = due.expect("closed regions wait");
        due = s.at(now);
        while let Some(run) = s.next() {
            s.ran(run, run.run_ns, true).unwrap();
            let paid_twice = s.ran(run, 1, true);
            if clean.is_empty() && priority == 7 {
                let error = paid_twice.as_ref().err();
                observed(&format!("paid-twice-{kind}"), format!("{error:?}"));
            }
            assert_eq!(paid_twice, Err(SchedError::DuplicateTicketDebit));
            clean.push(run.region);
            cleaned += run.run_ns;
            now += run.run_ns;
            due = s.at(now);
        }
        // Otherwise the CPU would look for ever and get nowhere.
        assert!(due > Some(now), "{due:?} at {now}");
        // The thread has every ns that no finalizer had.
        assert_eq!(s.served_ns() - before, now - start - cleaned);
    }
    clean.sort_unstable();
    assert_eq!(clean, (1..=10).collect::<Vec<_>>());
    let took = now - start;
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        let served = s.served_ns() - before;
        println!(
            "row=g1-observation {run} cleanup-{kind}-{priority} {} 0 {took},{cleaned},{served},{refused},{:?}",
            clean.len(),
            over.unwrap_err()
        );
    }
    assert!(took <= 80_000_000, "{took}");
    if priority < 6 {
        // Only the floor: ten slices, and nine rests between them. The first slice began a few
        // ns after the clock did. A late interrupt could be why, so its rest began with the clock.
        assert_eq!(now, 9 * 10 * FINALIZER_SLICE_NS + WORK_NS);
    } else {
        // At most 6/10 and a slice, so the service keeps its 4/10.
        assert!(10 * cleaned <= 6 * took + 10 * FINALIZER_SLICE_NS, "{took}");
        assert!(took <= 10_000_000, "{took}");
    }
}

/// Who helps, who does not, and where reservations go in the shared core.
fn check_finalizer_help() {
    let work = |region, group, work_ns, pinned| FinalizerWork {
        region,
        group,
        work_ns,
        window: 0,
        pinned,
    };
    let mut s = shared_turns(3, &[100, 100], None);
    let mask = AtomicIrqMask::new(false);
    let reserve = |s: &SharedTurns, asked, home| {
        s.core
            .reserve_finalizer(asked, home, s.now, quiet(home, &mask))
    };
    for cpu in [0, 2] {
        let mut t = spec(1 + cpu as u64, 1, 6, LaneKind::Ready, cpu, None);
        t.pinned = true;
        s.spawn(cpu, &t);
    }
    s.tick(1);
    let mut b = AllocBudget::unlimited();
    // Half of three quarters of a tenth of 4.95 ms.
    const FULL: u64 = 185_625;
    let homes: Vec<_> = (0..4)
        .map(|_| reserve(&s, work(1, Some(1), FULL, false), 0).map(|ticket| ticket.cpu))
        .collect();
    let over = Err(SchedError::FinalizerOvercommitted);
    assert_eq!(homes, [Ok(0), Ok(1), Ok(2), over]);
    // The other group has its own part. Pinned work stays, and so does what fits at home.
    let stays = reserve(&s, work(2, Some(2), FULL - 1_000, true), 0).unwrap();
    assert_eq!(stays.cpu, 0);
    assert_eq!(
        reserve(&s, work(2, Some(2), FULL, true), 0),
        Err(SchedError::FinalizerOvercommitted)
    );
    let goes = reserve(&s, work(3, None, 50_000, false), 0).unwrap();
    // One that moves has a place there first. A refusal leaves it where it was.
    let at = quiet(0, &mask);
    let moves = |s: &SharedTurns, ticket, to| s.core.move_finalizer(ticket, to, s.now, at);
    assert_eq!(moves(&s, stays, 1), Err(SchedError::WrongState));
    assert_eq!(moves(&s, goes, 3), Err(SchedError::InvalidCpu));
    let full = reserve(&s, work(4, None, 100_000, true), 2).unwrap();
    assert_eq!(moves(&s, goes, 2), Err(SchedError::FinalizerOvercommitted));
    let went = moves(&s, goes, 1).unwrap();
    assert_eq!(moves(&s, goes, 1), Err(SchedError::DuplicateTicketDebit));
    let back = moves(&s, went, 0).unwrap();
    s.core.release_finalizer(full, at).unwrap();

    // Both close on CPU 0, which is busy.
    let close = |s: &SharedTurns, ticket| s.core.close_finalizer(ticket, 1, s.now, at).unwrap();
    assert_eq!(close(&s, stays), 0b01);
    assert_eq!(close(&s, back), 0b01);
    let next = |s: &mut SharedTurns, cpu: usize| {
        let port = &mut s.ports[cpu];
        let _ = port.take_kicks();
        s.core.next_finalizer(port, quiet(cpu, &mask)).unwrap()
    };
    // It takes the call like every interrupt: it dispatches, and then it asks. One region is
    // left that others may clean, so it calls CPU 1, which has no thread.
    s.tick(0);
    let own = next(&mut s, 0).unwrap();
    assert_eq!(own.ticket, stays);
    assert_eq!(s.ports[0].take_kicks(), 0b10);
    let run = next(&mut s, 1).unwrap();
    assert_eq!((run.ticket, run.run_ns), (back, 50_000));
    assert_eq!(next(&mut s, 1), None);
    assert_eq!(next(&mut s, 2), None);
    let ran = |s: &mut SharedTurns, cpu: usize, run: FinalizerRun, done| {
        let port = &mut s.ports[cpu];
        let at = quiet(cpu, &mask);
        s.core.finalizer_ran(port, run, run.run_ns, done, at)
    };
    // It is not clean yet, so CPU 0 has to know that it waits there again.
    assert_eq!(ran(&mut s, 1, run, false), Ok(0b01));
    let more = next(&mut s, 1).unwrap();
    assert_eq!(more.ticket, back);
    assert_eq!(ran(&mut s, 1, more, true), Ok(0));
    assert_eq!(ran(&mut s, 0, own, true), Ok(0));
    assert_eq!(
        ran(&mut s, 0, own, true),
        Err(SchedError::DuplicateTicketDebit)
    );
    for cpu in 0..3 {
        assert_eq!(next(&mut s, cpu), None);
    }

    // Without a place there is no reservation, and none for a CPU that has not started.
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut core = SchedCore::try_new(&cpus, 8, 8, &mut b).unwrap();
    core.add_group(1, 100, None, &mut b).unwrap();
    let _port = core.open_port(0, 0, &mut b).unwrap();
    let asked = work(1, Some(1), 1, true);
    for (home, why) in [(0, SchedError::OutOfMemory), (1, SchedError::InvalidCpu)] {
        let got = core.reserve_finalizer(asked, home, 0, quiet(0, &mask));
        assert_eq!(got, Err(why));
    }

    // The same in the scheduler with one caller, which finds its own room.
    let cpus: Vec<_> = (0..3).map(|cpu| CpuTopology::uniform(cpu, 0, 0)).collect();
    let mut whole = Scheduler::try_new(&cpus, 8, &mut b).unwrap();
    whole.add_group(1, 100, None, &mut b).unwrap();
    whole.arrives(spec(1, 1, 6, LaneKind::Ready, 0, None));
    whole.at(1);
    let asked = work(5, Some(1), 1_000, false);
    assert_eq!(
        whole.reserve_finalizer(0, asked, &mut AllocBudget::fail_on(1)),
        Err(SchedError::OutOfMemory)
    );
    let first = whole.reserve_finalizer(0, asked, &mut b).unwrap();
    let there = whole.move_finalizer(first, 1, &mut b).unwrap();
    assert_eq!(
        whole.release_finalizer(first),
        Err(SchedError::DuplicateTicketDebit)
    );
    whole.close_finalizer(there, 1).unwrap();
    whole.raise_finalizer(there, 5).unwrap();
    assert_eq!(whole.next_finalizer(0), Ok(None));
    let run = whole.next_finalizer(2).unwrap().unwrap();
    assert_eq!((run.ticket, run.region), (there, 5));
    whole.finalizer_ran(2, run, 1_000, true, &mut b).unwrap();
    assert_eq!(whole.next_finalizer(1), Ok(None));
    SchedulerOracle::verify(&whole).unwrap();
}

fn check_funded_stop() {
    for policy in [
        ExhaustionPolicy::Fail,
        ExhaustionPolicy::Cancel,
        ExhaustionPolicy::Throttle,
    ] {
        let mut b = AllocBudget::unlimited();
        let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 2, &mut b).unwrap();
        s.add_group(1, 100, Some(1), &mut b).unwrap();
        let mut t = spec(1, 1, 4, LaneKind::Ready, 0, None);
        t.budget = BudgetMode::Own {
            remaining_ns: 0,
            exhaustion: policy,
        };
        assert_eq!(
            s.spawn_thread(t, &mut b, &NoopYield),
            Err(SchedError::BudgetExhausted)
        );
        t.budget = BudgetMode::Own {
            remaining_ns: 7,
            exhaustion: policy,
        };
        s.spawn_thread(t, &mut b, &NoopYield).unwrap();
        s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
        assert_eq!(s.compute_next_deadline(0), Ok(Some(7)));
        let tick = s.on_timer_tick(0, 9, &mut b, &NoopYield).unwrap();
        assert_eq!(tick.charged_ns, 7);
        assert_eq!(s.thread(1).unwrap().total_runtime_ns, 9);
        assert_eq!(s.group(1).unwrap().total_service_ns, 9);
        assert!(matches!(
            tick.action,
            DispatchAction::Idle { from: Some(1), .. }
        ));
        assert!(s.group(1).unwrap().slots.has_free_slot());
        if policy == ExhaustionPolicy::Throttle {
            assert_eq!(s.thread(1).unwrap().state, ThreadState::Throttled);
        } else {
            assert_eq!(s.thread(1).unwrap().state, ThreadState::Blocked);
            assert_eq!(
                s.wake_remote(1, &NoopYield),
                Err(SchedError::BudgetExhausted)
            );
        }
        let expected = match policy {
            ExhaustionPolicy::Fail => BudgetEvent::ThreadBudgetExhausted { thread: 1 },
            ExhaustionPolicy::Cancel => BudgetEvent::RegionCancelledCostBudget {
                thread: 1,
                region: 1,
            },
            ExhaustionPolicy::Throttle => BudgetEvent::ThreadThrottled {
                thread: 1,
                group: 1,
            },
        };
        assert_eq!(tick.budget_event, expected);
        assert_eq!(
            s.on_timer_tick(0, 9, &mut b, &NoopYield)
                .unwrap()
                .budget_event,
            BudgetEvent::None
        );
        SchedulerOracle::verify(&s).unwrap();
    }
}

fn check_finalizer_timer() {
    let mut budget = AllocBudget::unlimited();
    let mut regions = timer_regions(&mut budget);
    let mut sched = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut budget).unwrap();
    sched.bind_regions(&mut regions).unwrap();
    sched.arm_timer(0, 1, 73, 5, 0, &mut budget).unwrap();
    let work = FinalizerWork {
        region: 2,
        group: None,
        work_ns: 10,
        window: 0,
        pinned: false,
    };
    let ticket = sched.reserve_finalizer(0, work, &mut budget).unwrap();
    assert_eq!(sched.compute_next_deadline(0), Ok(Some(5)));
    sched.close_finalizer(ticket, 7).unwrap();
    assert_eq!(sched.compute_next_deadline(0), Ok(Some(0)));
    let run = sched.next_finalizer(0).unwrap().unwrap();
    // A refusal of the room for the packet must not consume work, an expiry, or time.
    assert_eq!(
        sched.finalizer_ran(0, run, 10, true, &mut AllocBudget::fail_on(1)),
        Err(SchedError::OutOfMemory)
    );
    assert_eq!(sched.cpu(0).unwrap().now_ns, 0);
    assert_eq!(sched.regions().unwrap().now(), 0);
    assert_eq!(sched.compute_next_deadline(0), Ok(Some(5)));
    assert_eq!(sched.take_timer_packet(0, 1), Ok(None));
    sched.finalizer_ran(0, run, 10, true, &mut budget).unwrap();
    assert_eq!(sched.cpu(0).unwrap().now_ns, 10);
    assert_eq!(sched.regions().unwrap().now(), 10);
    assert_eq!(
        sched.take_timer_packet(0, 1).unwrap().map(|p| p.key),
        Some(73)
    );
    sched.on_timer_tick(0, 10, &mut budget, &NoopYield).unwrap();
    assert_eq!(sched.take_timer_packet(0, 1), Ok(None));
    assert_eq!(sched.compute_next_deadline(0), Ok(None));
}

/// The oracle names each way in which the records of a thread and of a CPU can contradict each
/// other. Thread 1 runs on CPU 0, thread 2 waits there, and CPU 1 has nothing.
fn check_thread_oracle() {
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut found = Vec::new();
    for planted in [
        OracleFault::DuplicateRunnableInstance(2),
        OracleFault::RunningCpuMismatch(1),
        OracleFault::RunningCpuMismatch(2),
        OracleFault::QueueMetadataMismatch(2),
        OracleFault::ThreadRunningOnTwoCpus(1),
        OracleFault::LeakedRunQueueLock(1),
        OracleFault::FinalizerAccount(1),
    ] {
        let mut b = AllocBudget::unlimited();
        let mut s = Scheduler::try_new(&cpus, 4, &mut b).unwrap();
        s.add_group(1, 100, None, &mut b).unwrap();
        for id in [1, 2] {
            let t = spec(id, 1, 4, LaneKind::Ready, 0, None);
            s.spawn_thread(t, &mut b, &NoopYield).unwrap();
        }
        s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
        SchedulerOracle::verify(&s).unwrap();
        assert_eq!(s.cpu(0).unwrap().current, Some(1));
        match planted {
            OracleFault::DuplicateRunnableInstance(id) => {
                let queue = &mut s.cpu_mut(1).unwrap().local_threads;
                queue.try_push(id, &mut b).unwrap();
            }
            OracleFault::RunningCpuMismatch(1) => s.cpu_mut(0).unwrap().current = None,
            OracleFault::QueueMetadataMismatch(id) => {
                s.thread_mut(id).unwrap().on_queue_cpu = Some(1);
            }
            OracleFault::RunningCpuMismatch(id) | OracleFault::ThreadRunningOnTwoCpus(id) => {
                s.cpu_mut(1).unwrap().current = Some(id);
            }
            OracleFault::FinalizerAccount(cpu) => {
                let work = FinalizerWork {
                    region: 1,
                    group: Some(1),
                    work_ns: 1_000,
                    window: 0,
                    pinned: false,
                };
                s.reserve_finalizer(cpu, work, &mut b).unwrap();
                SchedulerOracle::verify(&s).unwrap();
                // A second account of the group, and that one knows nothing of the region.
                s.cpu_mut(cpu).unwrap().finalizers.add_group(1, 100, 0);
            }
            _ => {
                let locks = &mut s.cpu_mut(1).unwrap().lock_state;
                let own = LockClass::RunQueue(1);
                locks.acquire(own, &mut b, &NoopYield).unwrap();
            }
        }
        let fault = SchedulerOracle::verify(&s).unwrap_err();
        assert_eq!(fault, planted);
        found.push(fault);
    }
    observed("planted-thread", format!("{found:?}"));
}

/// The oracle names each way in which a slot can have a wrong owner.
fn check_slot_oracle() {
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut found = Vec::new();
    for planted in [
        OracleFault::RelinquishingSlotOccupied(1, 0),
        OracleFault::SlotExclusivityViolation(1, 0),
        OracleFault::SlotOwnershipMismatch(1, 0),
    ] {
        let mut b = AllocBudget::unlimited();
        let mut s = Scheduler::try_new(&cpus, 4, &mut b).unwrap();
        s.add_group(1, 100, Some(2), &mut b).unwrap();
        for cpu in [0, 1] {
            let t = spec(1 + cpu as u64, 1, 4, LaneKind::Ready, cpu, None);
            s.spawn_thread(t, &mut b, &NoopYield).unwrap();
            s.dispatch_cpu(cpu, &mut b, &NoopYield).unwrap();
        }
        SchedulerOracle::verify(&s).unwrap();
        let slots = &mut s.group_mut(1).unwrap().slots.slots;
        let other = slots.as_slice()[1].occupant;
        let slot = slots.get_mut(0).unwrap();
        match planted {
            OracleFault::RelinquishingSlotOccupied(..) => slot.relinquishing = true,
            OracleFault::SlotExclusivityViolation(..) => slot.occupant = other,
            _ => slot.generation += 1,
        }
        let fault = SchedulerOracle::verify(&s).unwrap_err();
        assert_eq!(fault, planted);
        found.push(fault);
    }
    observed("planted", format!("{found:?}"));
}

/// `fos-5gru`: Delay virtual-CPU slot relinquishment; reject simultaneous direct dispatch into
/// the relinquishing slot (`SlotBusy`) and reject stale handoff generations (`StaleSlotHandoff`).
#[test]
fn fos_5gru_delayed_slot_relinquishment_rejects_simultaneous_and_stale_handoff() {
    check_leased_handoff();
    check_slot_oracle();
    check_thread_oracle();
    check_slot_generations();
    check_used_tokens();
    check_calls_within_a_turn();
    check_debts_after_a_call();
    check_calls_between_groups();
    check_calls_that_wait();
    check_refused_calls();
    check_calls_give_no_credit();
    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;
    let topo = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut sched = Scheduler::try_new(&topo, 16, &mut budget).unwrap();
    // Concurrency-capped group with exactly 1 virtual-CPU slot.
    sched.add_group(1, 100, Some(1), &mut budget).unwrap();
    sched
        .spawn_thread(spec(1, 1, 4, LaneKind::Ready, 0, None), &mut budget, &hook)
        .unwrap();
    sched
        .spawn_thread(spec(2, 1, 4, LaneKind::Ready, 1, None), &mut budget, &hook)
        .unwrap();

    // Thread 1 takes slot 0 on CPU 0.
    let _ = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    let old_gen = match sched.thread(1).unwrap().state {
        ThreadState::Running {
            slot: Some((0, g)), ..
        } => g,
        other => panic!("expected thread 1 holding slot 0, got {other:?}"),
    };
    // CPU 1 cannot run thread 2 while slot 0 is occupied!
    assert!(matches!(
        sched.dispatch_cpu(1, &mut budget, &hook).unwrap(),
        DispatchAction::Idle { .. }
    ));

    // Thread 1 blocks with DELAYED slot relinquishment.
    let (_, pending) = sched.block_current(0, true, &mut budget, &hook).unwrap();
    let (gid, slot_id, rel_gen) = pending.expect("delayed relinquish token");
    assert_eq!((gid, slot_id), (1, 0));
    SchedulerOracle::verify(&sched).unwrap();

    // Simultaneous direct dispatch into the still-relinquishing slot MUST be rejected!
    let early = sched.direct_dispatch_slot(1, 2, 0, rel_gen, &mut budget, &hook);
    assert_eq!(early, Err(SchedError::SlotBusy));
    // Ordinary dispatch on CPU 1 also stays Idle while slot is relinquishing.
    assert!(matches!(
        sched.dispatch_cpu(1, &mut budget, &hook).unwrap(),
        DispatchAction::Idle { .. }
    ));

    // Wrong generation acknowledgment is rejected.
    let foreign = sched.ack_slot_relinquish(1, 0, old_gen);
    assert_eq!(foreign, Err(SchedError::StaleSlotHandoff));
    // Acknowledge relinquishment -> fresh generation issued!
    let fresh_gen = sched.ack_slot_relinquish(1, 0, rel_gen).unwrap();
    // Stale handoff using old_gen or rel_gen is rejected!
    let late = [old_gen, rel_gen].map(|generation| {
        sched
            .direct_dispatch_slot(1, 2, 0, generation, &mut budget, &hook)
            .unwrap_err()
    });
    assert_eq!(late, [SchedError::StaleSlotHandoff; 2]);
    observed("generations", format!("{old_gen} {rel_gen} {fresh_gen}"));
    observed("refused", format!("{early:?} {foreign:?} {late:?}"));
    // Fresh authoritative generation succeeds!
    let act = sched
        .direct_dispatch_slot(1, 2, 0, fresh_gen, &mut budget, &hook)
        .unwrap();
    assert!(matches!(act, DispatchAction::Switch { to: 2, .. }));
    SchedulerOracle::verify(&sched).unwrap();
    observed("taken", format!("{:?}", sched.cpu(1).unwrap().current));

    // Direct dispatch onto a BUSY CPU cleanly preempts the prior occupant without leaking its slot.
    sched.add_group(2, 100, Some(1), &mut budget).unwrap();
    sched
        .spawn_thread(spec(3, 2, 4, LaneKind::Ready, 0, None), &mut budget, &hook)
        .unwrap();
    // Reject the stale handoff before disturbing CPU 1. Both queue-lock
    // admissions must also be retryable with the very same generation.
    let incumbent = sched.thread(2).unwrap().clone();
    let deadline = sched.cpu(1).unwrap().slice_deadline_ns;
    let remote = LockClass::RunQueue(0);
    sched
        .cpu_mut(0)
        .unwrap()
        .lock_state
        .acquire(remote, &mut budget, &hook)
        .unwrap();
    assert_eq!(
        sched.direct_dispatch_slot(1, 3, 0, 1, &mut budget, &hook),
        Err(SchedError::QueueBusy)
    );
    sched
        .cpu_mut(0)
        .unwrap()
        .lock_state
        .release(remote, &hook)
        .unwrap();
    assert_eq!(sched.thread(2).unwrap(), &incumbent);
    // An occupied slot may not be made available by preempting its own holder.
    sched
        .spawn_thread(spec(4, 1, 4, LaneKind::Ready, 1, None), &mut budget, &hook)
        .unwrap();
    assert_eq!(
        sched.direct_dispatch_slot(1, 4, 0, fresh_gen + 1, &mut budget, &hook),
        Err(SchedError::SlotBusy)
    );
    assert_eq!(sched.cpu(1).unwrap().current, Some(2));
    for (generation, mut fault, expected) in [
        (0, AllocBudget::unlimited(), SchedError::StaleSlotHandoff),
        (1, AllocBudget::fail_on(1), SchedError::OutOfMemory),
        (1, AllocBudget::fail_on(2), SchedError::OutOfMemory),
    ] {
        assert_eq!(
            sched.direct_dispatch_slot(1, 3, 0, generation, &mut fault, &hook),
            Err(expected)
        );
        assert_eq!(sched.cpu(1).unwrap().current, Some(2));
        assert_eq!(sched.cpu(1).unwrap().slice_deadline_ns, deadline);
        assert_eq!(sched.thread(2).unwrap(), &incumbent);
        assert_eq!(sched.cpu(0).unwrap().local_threads.as_slice(), &[3]);
        assert_eq!(
            sched.group(2).unwrap().slots.slots.as_slice()[0].generation,
            1
        );
        SchedulerOracle::verify(&sched).unwrap();
    }
    let act2 = sched
        .direct_dispatch_slot(1, 3, 0, 1, &mut budget, &hook)
        .unwrap();
    assert!(matches!(
        act2,
        DispatchAction::Switch {
            from: Some(2),
            to: 3,
            ..
        }
    ));
    SchedulerOracle::verify(&sched).unwrap();
}

/// A slot that changes its thread changes its generation, also when a sibling takes it over on the
/// same CPU. While somebody is in it, nobody can confirm that it has been left, not even with the
/// generation that it has.
fn check_slot_generations() {
    let mut s = shared_turns(1, &[100], Some(1));
    for id in [1, 2] {
        s.add(spec(id, 1, 4, LaneKind::Ready, 0, None));
    }
    let mut seen: Vec<(Option<u64>, u64)> = Vec::new();
    for slice in 0..4 {
        let runs = s.runs(0, slice * DEFAULT_TIMESLICE_NS);
        let held = s.core.slots_of(1).next().unwrap();
        assert_eq!((held.0, runs), (runs, Some(1 + slice % 2)));
        let fresh = seen.iter().all(|&(_, old)| old != held.1);
        assert!(fresh, "slice {slice}: {held:?} after {seen:?}");
        seen.push(held);
        for &(_, generation) in &seen {
            let said = s.core.ack_slot_relinquish((1, 0, generation), 0);
            assert_eq!(said, Err(SchedError::StaleSlotHandoff));
        }
        assert_eq!(s.core.slots_of(1).next(), Some(held));
    }
    observed("siblings", format!("{seen:?}"));
}

/// A token is good once. After the slot has had another thread, it does not confirm that this one
/// has left.
fn check_used_tokens() {
    let mut s = shared_turns(1, &[100], Some(1));
    for id in [1, 2] {
        s.add(spec(id, 1, 4, LaneKind::Ready, 0, None));
    }
    let leaves = |s: &mut SharedTurns, id| {
        s.tick(0);
        let at = quiet(0, &s.mask);
        let seen = s.core.wakes_of(id, at).unwrap();
        let left = s.core.block(&mut s.ports[0], s.now, seen, true, at);
        let (who, token) = left.unwrap();
        assert_eq!(who, id);
        token.unwrap()
    };
    let first = leaves(&mut s, 1);
    s.core.ack_slot_relinquish(first, 0).unwrap();
    let second = leaves(&mut s, 2);
    let stale = Err(SchedError::StaleSlotHandoff);
    let after_another = s.core.ack_slot_relinquish(first, 0);
    s.core.ack_slot_relinquish(second, 0).unwrap();
    let twice = s.core.ack_slot_relinquish(second, 0);
    observed("used-token", format!("{after_another:?} {twice:?}"));
    assert_eq!([after_another, twice], [stale; 2]);
}

/// The running thread of a CPU goes to sleep.
fn sleeps(s: &mut SharedTurns, cpu: usize) -> u64 {
    let (at, port) = (quiet(cpu, &s.mask), &mut s.ports[cpu]);
    let seen = s.core.wakes_of(port.current().unwrap().id, at).unwrap();
    s.core.block(port, s.now, seen, false, at).unwrap().0
}

/// The running thread of a CPU calls `to` at this time. Whether that one runs there at once.
fn calls(s: &mut SharedTurns, cpu: usize, to: u64, now_ns: u64) -> Result<bool, SchedError> {
    s.now = now_ns;
    let (at, port) = (quiet(cpu, &s.mask), &mut s.ports[cpu]);
    let caller = port.current().unwrap().id;
    let seen = s.core.wakes_of(caller, at).unwrap();
    let mut budget = AllocBudget::unlimited();
    let next = s.core.switch_to(port, s.now, to, seen, &mut budget, at)?;
    let Some(next) = next else {
        assert_eq!(port.current().map(|t| t.id), None, "the caller waits");
        return Ok(false);
    };
    s.due = deadline_of(next.action);
    let DispatchAction::Switch {
        from: Some(from),
        to: runs,
        ..
    } = next.action
    else {
        panic!("{next:?}");
    };
    assert_eq!((from, runs), (caller, to));
    s.core.switched(port, at).unwrap();
    Ok(true)
}

/// CPU 0 has thread 2 of `group`, which sleeps there, and thread 1 of group 1, which runs.
fn caller_and_server(groups: usize, slots: Option<usize>, server: ThreadSpec) -> SharedTurns {
    let mut s = shared_turns(3, &vec![100; groups], slots);
    s.add(server);
    assert_eq!(looks(&mut s, 0), (Some(2), 0));
    assert_eq!(sleeps(&mut s, 0), 2);
    s.add(stays(1, 4, LaneKind::Ready, 0));
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    s
}

/// The same, but thread 2 has used up its time to the last nanosecond.
fn caller_and_spent_server(exhaustion: ExhaustionPolicy) -> SharedTurns {
    let mut s = shared_turns(1, &[100], None);
    let remaining_ns = 1_000;
    s.add(ThreadSpec {
        budget: BudgetMode::Own {
            remaining_ns,
            exhaustion,
        },
        ..stays(2, 4, LaneKind::Ready, 0)
    });
    assert_eq!(looks(&mut s, 0), (Some(2), 0));
    s.now += remaining_ns;
    assert_eq!(sleeps(&mut s, 0), 2);
    s.add(stays(1, 4, LaneKind::Ready, 0));
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    s
}

/// Threads 1 and 2 call each other. Each runs at once, although thread 3 has waited longer, but
/// together they have one turn and one slot. (`fos-5gru`, §8.6)
fn check_calls_within_a_turn() {
    use LaneKind::Ready;
    let mut handed = Vec::new();
    for slots in [None, Some(1), Some(2)] {
        let mut s = caller_and_server(1, slots, stays(2, 4, Ready, 0));
        let end = s.due.unwrap();
        for (id, cpu) in [(3, 0), (4, 1), (5, 2)] {
            s.add(stays(id, 4, Ready, cpu));
        }
        assert_eq!(looks(&mut s, 0), (Some(1), 0));
        let beside = [looks(&mut s, 1).0, looks(&mut s, 2).0];
        let wanted = match slots {
            None => [Some(4), Some(5)],
            Some(1) => [None, None],
            Some(_) => [Some(4), None],
        };
        assert_eq!(beside, wanted);
        let slot = |s: &SharedTurns| s.core.slots_of(1).next();
        let mut had = vec![slot(&s)];
        for (part, to) in [(1, 2), (2, 1), (3, 2)] {
            let now = end - (4 - part) * DEFAULT_TIMESLICE_NS / 4;
            assert_eq!(calls(&mut s, 0, to, now), Ok(true), "slots {slots:?}");
            assert_eq!(s.due, Some(end), "still the turn of thread 1");
            assert_eq!(s.ports[0].take_kicks(), 0, "nobody else gets the slot");
            had.push(slot(&s));
        }
        s.look(0, end);
        let next = s.ports[0].current().map(|t| t.id);
        let kicks = s.ports[0].take_kicks();
        had.push(slot(&s));
        match slots {
            None => {
                assert_eq!((next, kicks), (Some(3), 0));
                assert_eq!(had, [None; 5]);
            }
            // The turn is over, and so a CPU that waits for the slot gets it.
            Some(count) => {
                assert_eq!((next, kicks), (None, 1 << count));
                let had: Vec<_> = had.into_iter().flatten().collect();
                let first = had[0].1;
                let owners = [Some(1), Some(2), Some(1), Some(2)];
                for ((has, owner), turn) in had.iter().zip(owners).zip(0..) {
                    assert_eq!(*has, (owner, first + 3 * turn));
                }
                assert_eq!(had[4], (None, first + 11));
                handed.push(had);
            }
        }
    }
    observed("calls", format!("{handed:?}"));

    // Thread 1 has its turn because thread 10, which holds a lock and never stops, has used up its
    // debt. Within the group that turn is whole, for whomever thread 1 calls. A thread of another
    // group has no part in it, and there thread 11 goes first. Nor has one of a higher level:
    // thread 12 had no turns there.
    for (group, level) in [(1, 4), (2, 4), (1, 5)] {
        let server = ThreadSpec {
            group,
            ..stays(2, level, Ready, 0)
        };
        let mut s = caller_and_server(2, None, server);
        for (id, of) in [(10, 1), (11, 2)].into_iter().take(group as usize) {
            s.add(ThreadSpec {
                group: of,
                ..stays(id, 3, Ready, 0)
            });
            s.lends(id, 4);
        }
        let mut order = vec![looks(&mut s, 0).0.unwrap()];
        while !order.ends_with(&[1]) || !order.contains(&10) {
            assert!(order.len() < 100, "thread 1 never has its turn: {order:?}");
            let end = s.due.unwrap();
            s.look(0, end);
            order.push(s.ports[0].current().unwrap().id);
        }
        let turns = order.iter().filter(|&&id| id == 10).count();
        assert_eq!(turns, CANCEL_STREAK_LIMIT as usize, "{order:?}");
        let end = s.due.unwrap();
        let quarter = (end - s.now) / 4;
        let direct = calls(&mut s, 0, 2, end - 2 * quarter);
        assert_eq!(direct, Ok(group == 1), "thread 2 of group {group}");
        if level == 5 {
            s.add(stays(12, 3, Ready, 0));
            s.lends(12, 5);
            s.look(0, end - quarter);
            assert_eq!(s.ports[0].current().unwrap().id, 12);
        } else if group == 1 {
            for (now, runs) in [(end - quarter, 2), (end, 10)] {
                s.look(0, now);
                assert_eq!(s.ports[0].current().unwrap().id, runs);
            }
        }
    }

    // A call counts as a wake. Whoever ran for it does not sleep with the count from before.
    let mut s = caller_and_server(1, None, stays(2, 4, Ready, 0));
    let before = s.core.wakes_of(2, quiet(0, &s.mask)).unwrap();
    let now = s.now;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(true));
    let (at, port) = (quiet(0, &s.mask), &mut s.ports[0]);
    let slept = s.core.block(port, s.now, before, false, at);
    assert_eq!(slept, Err(SchedError::WakePending));
}

/// A turn has been counted as what its thread was when it began. So it ends no long run of that
/// kind, also if a call hands it to another thread and a higher level cuts it short there. Nor does
/// the time that a higher level lends with a call. Thread 14 never stops, is cancelled or holds a
/// lock, and calls thread 12, or thread 6 does while thread 14 sleeps. Thread 1 waits. In the last
/// case thread 14 is the holder, and cancelled thread 13 owes thread 1 a turn too. (`fos-5gru`, §8.6)
fn check_debts_after_a_call() {
    use LaneKind::{Cancel, Ready};
    let limit = CANCEL_STREAK_LIMIT;
    // The most turns that others had in a row, by case.
    let mut rows = [0; 9];
    for (case, longest) in rows.iter_mut().enumerate() {
        let beside = case == 8;
        let slots = [None, Some(1)][case & 1];
        let lane = [Cancel, Ready][usize::from(case & 2 != 0 || beside)];
        let from_above = case & 4 != 0;
        let (turns, most) = match beside {
            true => (4 * (limit + 1) * (limit + 1), (limit + 1) * (limit + 1)),
            false => (30 * limit, limit),
        };
        let what = format!("slots {slots:?}, {lane:?}, from above {from_above}, beside {beside}");
        let mut s = shared_turns(1, &[100], slots);
        let runs = |s: &mut SharedTurns| looks(s, 0).0.unwrap();
        let mut sleepers = vec![(5, 5, Ready), (6, 5, Ready), (12, 4, Ready)];
        sleepers.extend(beside.then_some((13, 4, Cancel)));
        for (id, level, lane) in sleepers {
            s.add(stays(id, level, lane, 0));
            assert_eq!((runs(&mut s), sleeps(&mut s, 0)), (id, id));
        }
        s.add(stays(14, 3 + u8::from(lane == Cancel), lane, 0));
        if lane == Ready {
            s.lends(14, 4);
        }
        s.add(stays(1, 4, Ready, 0));
        let cut = |s: &mut SharedTurns, wakes: Option<u64>| {
            s.wakes(5);
            assert_eq!(runs(s), 5, "{what}");
            if let Some(id) = wakes {
                s.wakes(id);
            }
            assert_eq!(sleeps(s, 0), 5);
        };
        // Thread 13 sleeps at the end of each of its turns, or else nobody would run by a call.
        let (mut row, mut had, mut called) = (0, 0, 0);
        let mut asleep = [true, beside];
        for _ in 0..turns {
            let now = runs(&mut s);
            let end = s.due.unwrap();
            if now == 1 {
                (row, had) = (0, had + 1);
            } else if now != 12 {
                row += 1;
                assert!(row <= most, "{what}: {row} turns in a row, {had} of 1");
                *longest = row.max(*longest);
            }
            match now {
                12 if from_above => {
                    assert_eq!(sleeps(&mut s, 0), 12);
                    asleep[0] = true;
                    continue;
                }
                12 => {
                    let now = s.now;
                    assert_eq!(calls(&mut s, 0, 14, now), Ok(true), "{what}");
                    asleep[0] = true;
                }
                13 => {
                    s.now = s.now.max(end - 1_000);
                    assert_eq!(sleeps(&mut s, 0), 13);
                    asleep[1] = true;
                    continue;
                }
                14 if asleep[0] && from_above => {
                    s.now = s.now.max(end - 1_000);
                    assert_eq!(sleeps(&mut s, 0), 14);
                    s.wakes(6);
                    assert_eq!(runs(&mut s), 6);
                    let now = s.now;
                    assert_eq!(calls(&mut s, 0, 12, now), Ok(true), "{what}");
                    (asleep[0], called) = (false, called + 1);
                    cut(&mut s, Some(14));
                    continue;
                }
                14 if asleep[0] && (asleep[1] || !beside) => {
                    let half = end - DEFAULT_TIMESLICE_NS / 2;
                    assert_eq!(calls(&mut s, 0, 12, half), Ok(true), "{what}");
                    called += 1;
                    cut(&mut s, beside.then_some(13));
                    asleep = [false; 2];
                    continue;
                }
                _ => {}
            }
            let end = s.due.unwrap();
            s.look(0, end);
        }
        assert!(
            had >= turns / (3 * most) && called >= limit,
            "{what}: {had} turns, {called} calls"
        );
    }
    observed("debts-after-a-call", format!("{rows:?}"));
}

/// The caller's slot goes to whoever waits for it if the other thread is of another group. That
/// one needs a slot of its own.
fn check_calls_between_groups() {
    use LaneKind::Ready;
    let of = |group, new| ThreadSpec { group, ..new };
    let server = of(2, stays(2, 4, Ready, 0));
    let mut s = caller_and_server(2, Some(1), server);
    let end = s.due.unwrap();
    for (id, cpu) in [(3, 0), (4, 1), (5, 1)] {
        s.add(stays(id, 4, Ready, cpu));
    }
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    assert_eq!(looks(&mut s, 1), (None, 0));
    let now = s.now;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(true));
    assert_eq!(s.ports[0].take_kicks(), 1 << 1, "CPU 1 waits for the slot");
    assert_eq!(looks(&mut s, 1), (Some(4), 0));
    // Thread 3 has waited since for the slot that CPU 0 had before, and CPU 1 knows that.
    s.look(1, end + DEFAULT_TIMESLICE_NS / 2);
    assert_eq!(
        s.ports[1].take_kicks(),
        1 << 0,
        "CPU 0 waits for a slot too"
    );

    // The other group has no slot.
    let mut s = caller_and_server(2, Some(1), server);
    s.add(of(2, stays(6, 4, Ready, 1)));
    assert_eq!(looks(&mut s, 1), (Some(6), 0));
    let now = s.now;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(false));
    assert_eq!(looks(&mut s, 0), (None, 0));
    assert_eq!(s.core.slots_of(1).next().unwrap().0, None);
    assert_eq!(sleeps(&mut s, 1), 6);
    assert_eq!(s.ports[1].take_kicks(), 1 << 0);
    assert_eq!(looks(&mut s, 0), (Some(2), 0));

    // A thread that is weaker than the caller can have a slot that somebody claims.
    let mut s = caller_and_server(1, Some(1), stays(2, 3, Ready, 0));
    s.add(stays(9, 3, Ready, 1));
    s.lends(9, 4);
    s.lends(1, 5);
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    assert_eq!(looks(&mut s, 1), (None, 0));
    let now = s.now;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(true));
    assert_eq!(s.due, Some(s.now), "CPU 0 has to look again");
    assert_eq!(looks(&mut s, 0), (None, 1 << 1));
    assert_eq!(looks(&mut s, 1), (Some(9), 0));

    // CPU 0 has claimed a slot of group 2 for thread 7, and now something more urgent runs there.
    let mut s = caller_and_server(3, Some(1), of(3, stays(2, 6, Ready, 0)));
    s.add(of(2, stays(6, 4, Ready, 1)));
    assert_eq!(looks(&mut s, 1), (Some(6), 0));
    s.add(of(2, stays(7, 3, Ready, 0)));
    s.lends(7, 5);
    assert_eq!(looks(&mut s, 0), (Some(1), 1 << 1));
    let now = s.now;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(true));
    assert_eq!(looks(&mut s, 1), (Some(6), 0), "nobody claims it any more");
}

/// If the other thread cannot go on in the turn of the caller, it wakes in the ordinary way.
fn check_calls_that_wait() {
    use LaneKind::Ready;
    // Thread 3 waits here and is stronger than the one that is called.
    let mut s = caller_and_server(1, None, stays(2, 3, Ready, 0));
    s.lends(1, 5);
    s.add(stays(3, 4, Ready, 0));
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    let now = s.now;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(false));
    assert_eq!(looks(&mut s, 0), (Some(3), 0));
    assert_eq!(sleeps(&mut s, 0), 3);
    assert_eq!(looks(&mut s, 0), (Some(2), 0));

    // The turn of the caller is over, and thread 3 has waited longer.
    let mut s = caller_and_server(1, None, stays(2, 4, Ready, 0));
    let end = s.due.unwrap();
    s.add(stays(3, 4, Ready, 0));
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    assert_eq!(calls(&mut s, 0, 2, end), Ok(false));
    assert_eq!(looks(&mut s, 0), (Some(3), 0));

    // The caller has no time left in the middle of its turn, so there is no turn to go on with.
    let mut s = shared_turns(1, &[100], None);
    s.add(stays(2, 4, Ready, 0));
    assert_eq!(looks(&mut s, 0), (Some(2), 0));
    assert_eq!(sleeps(&mut s, 0), 2);
    let remaining_ns = 1_000;
    s.add(ThreadSpec {
        budget: BudgetMode::Own {
            remaining_ns,
            exhaustion: ExhaustionPolicy::Throttle,
        },
        ..stays(1, 4, Ready, 0)
    });
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    let now = s.now + remaining_ns;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(false));
    assert_eq!(looks(&mut s, 0), (Some(2), 0));

    // It slept on another CPU, or is awake already.
    let mut s = shared_turns(2, &[100], None);
    for (id, cpu) in [(1, 0), (2, 1)] {
        s.add(stays(id, 4, Ready, cpu));
        assert_eq!(looks(&mut s, cpu), (Some(id), 0));
    }
    assert_eq!(sleeps(&mut s, 1), 2);
    assert_eq!(looks(&mut s, 1), (None, 0));
    let now = s.now;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(false));
    assert_eq!(s.ports[0].take_kicks(), 1 << 1);
    assert_eq!(looks(&mut s, 1), (Some(2), 0));
    assert_eq!(looks(&mut s, 0), (None, 0));

    let mut s = caller_and_server(1, None, stays(2, 4, Ready, 0));
    s.core.wake(2, quiet(0, &s.mask)).unwrap();
    let now = s.now;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(false));
    assert_eq!(looks(&mut s, 0), (Some(2), 0));

    // Something more urgent has come in, and the CPU has not looked since.
    let mut s = caller_and_server(1, None, stays(2, 4, Ready, 0));
    s.add(stays(3, 5, Ready, 0));
    let now = s.now;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(true));
    assert_eq!(s.due, Some(now), "CPU 0 has to look again");
    assert_eq!(looks(&mut s, 0), (Some(3), 0));

    // It has no time of its own left, and the caller's turn gives it none.
    let mut s = caller_and_spent_server(ExhaustionPolicy::Throttle);
    let now = s.now;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(false));
    assert_eq!(looks(&mut s, 0), (None, 0));
    s.core.refill(2, 1_000, quiet(0, &s.mask)).unwrap();
    assert_eq!(looks(&mut s, 0), (Some(2), 0));
}

/// A refused call leaves the caller where it was.
fn check_refused_calls() {
    use LaneKind::Ready;
    let server = || stays(2, 4, Ready, 0);
    let mut s = caller_and_server(1, Some(1), server());
    let now = s.now;
    let unknown = calls(&mut s, 0, 77, now);
    assert_eq!(unknown, Err(SchedError::InvalidThread));
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    let now = s.now;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(true));

    // Nobody can wake a thread that has failed for want of time.
    let mut s = caller_and_spent_server(ExhaustionPolicy::Fail);
    let now = s.now;
    let spent = calls(&mut s, 0, 2, now);
    assert_eq!(spent, Err(SchedError::BudgetExhausted));
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    // That wake is forgotten, and new time alone does not wake it. It may wait for something else.
    let at = quiet(0, &s.mask);
    let forgotten = s.core.wake(2, at);
    assert_eq!(forgotten, Err(SchedError::BudgetExhausted));
    assert_eq!(s.core.refill(2, 1_000, at), Ok(None));
    assert_eq!(sleeps(&mut s, 0), 1);
    assert_eq!(looks(&mut s, 0), (None, 0));
    s.core.wake(2, quiet(0, &s.mask)).unwrap();
    assert_eq!(looks(&mut s, 0), (Some(2), 0));

    // A wake for the caller has come. Thread 2 is awake all the same.
    let mut s = caller_and_server(1, Some(1), server());
    let at = quiet(0, &s.mask);
    let seen = s.core.wakes_of(1, at).unwrap();
    s.core.wake(1, at).unwrap();
    let mut budget = AllocBudget::unlimited();
    let port = &mut s.ports[0];
    let late = s.core.switch_to(port, s.now, 2, seen, &mut budget, at);
    assert_eq!(late, Err(SchedError::WakePending));
    observed("refused-calls", format!("{unknown:?} {late:?}"));
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    assert_eq!(sleeps(&mut s, 0), 1);
    assert_eq!(looks(&mut s, 0), (Some(2), 0));

    // It is stronger than the caller, so this CPU has to look again.
    let mut s = caller_and_server(1, Some(1), stays(2, 5, Ready, 0));
    let at = quiet(0, &s.mask);
    let port = &mut s.ports[0];
    let late = s.core.switch_to(port, s.now, 2, 99, &mut budget, at);
    assert_eq!(late, Err(SchedError::WakePending));
    assert_eq!(looks(&mut s, 0), (Some(2), 1 << 0));

    // There is no memory for one more thread in the queue.
    let mut s = caller_and_server(1, Some(1), server());
    let mut refused = 0;
    for id in 10..20 {
        s.add(stays(id, 3, Ready, 0));
        assert_eq!(looks(&mut s, 0), (Some(1), 0));
        let at = quiet(0, &s.mask);
        let seen = [1, 2].map(|id| s.core.wakes_of(id, at).unwrap());
        let mut none = AllocBudget::fail_from(1);
        let port = &mut s.ports[0];
        match s.core.switch_to(port, s.now, 2, seen[0], &mut none, at) {
            Err(SchedError::OutOfMemory) => {
                refused += 1;
                assert_eq!(seen, [1, 2].map(|id| s.core.wakes_of(id, at).unwrap()));
                assert_eq!(looks(&mut s, 0), (Some(1), 0));
                let now = s.now;
                assert_eq!(calls(&mut s, 0, 2, now), Ok(true));
            }
            got => {
                assert!(matches!(got, Ok(Some(_))), "{got:?}");
                s.core.switched(&mut s.ports[0], at).unwrap();
            }
        }
        let now = s.now;
        assert_eq!(calls(&mut s, 0, 1, now), Ok(true));
    }
    assert_ne!(refused, 0);
}

/// A group whose thread slept for long while it was not called has no more than its share after
/// that.
fn check_calls_give_no_credit() {
    let slice = DEFAULT_TIMESLICE_NS;
    let of = |group, new| ThreadSpec { group, ..new };
    let mut s = caller_and_server(2, None, of(2, stays(2, 4, LaneKind::Ready, 0)));
    s.add(stays(3, 4, LaneKind::Ready, 0));
    for turn in 1..=50 {
        s.look(0, turn * slice);
        assert_ne!(s.ports[0].current().unwrap().id, 2);
    }
    if s.ports[0].current().unwrap().id == 3 {
        s.look(0, 51 * slice);
    }
    let start = s.now;
    assert_eq!(calls(&mut s, 0, 2, start), Ok(true));
    let ran = (1..=20).map(|turn| s.turn(0, start + turn * slice));
    let others = ran.filter(|id| *id == 3).count();
    assert!((9..=11).contains(&others), "{others} of 20");
}

fn check_leased_handoff() {
    let mut b = AllocBudget::unlimited();
    let mut cpus = [
        CpuTopology::uniform(0, 0, 0),
        CpuTopology::uniform(1, 0, 0),
        CpuTopology::uniform(2, 0, 0),
    ];
    cpus[1].leased_to = Some(2);
    let mut s = Scheduler::try_new(&cpus, 2, &mut b).unwrap();
    for (id, cpu) in [(1, 0), (2, 1)] {
        s.add_group(id, 100, Some(1), &mut b).unwrap();
        s.spawn_thread(
            spec(id, id, 4, LaneKind::Ready, cpu, None),
            &mut b,
            &NoopYield,
        )
        .unwrap();
    }
    s.dispatch_cpu(1, &mut b, &NoopYield).unwrap();
    let incumbent = s.thread(2).unwrap().clone();
    let deadline = s.compute_next_deadline(1).unwrap();
    let source = s.thread(1).unwrap().clone();
    assert_eq!(
        s.direct_dispatch_slot(1, 1, 0, 1, &mut b, &NoopYield),
        Err(SchedError::WrongState)
    );
    assert_eq!(s.thread(2).unwrap(), &incumbent);
    assert_eq!(s.compute_next_deadline(1).unwrap(), deadline);
    assert_eq!(s.thread(1).unwrap(), &source);
    assert_eq!(s.cpu(0).unwrap().local_threads.as_slice(), &[1]);
    // Retry on an ordinary CPU with the very same reservation.
    s.direct_dispatch_slot(2, 1, 0, 1, &mut b, &NoopYield)
        .unwrap();
    assert_eq!(s.cpu(2).unwrap().current, Some(1));
    SchedulerOracle::verify(&s).unwrap();
    // A bad running placement must fail before the timer publishes time.
    s.cpu_mut(2).unwrap().topology.leased_to = Some(2);
    assert_eq!(
        SchedulerOracle::verify(&s),
        Err(OracleFault::LeaseMismatch(1, 2))
    );
    assert_eq!(
        s.on_timer_tick(2, 7, &mut b, &NoopYield),
        Err(SchedError::WrongState)
    );
    assert_eq!(s.cpu(2).unwrap().now_ns, 0);
    s.cpu_mut(2).unwrap().topology.leased_to = None;
    assert_eq!(
        s.on_timer_tick(2, 7, &mut b, &NoopYield)
            .unwrap()
            .charged_ns,
        7
    );
    SchedulerOracle::verify(&s).unwrap();
}

/// A thread taken from another processor's queue is never lost when memory runs out, and a slot
/// that is in use or was in use since is not handed over.
fn check_remote_funding() {
    use fos_nucleus_sched::GroupSlotPool;
    let mut b = AllocBudget::unlimited();
    let topology = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut s = Scheduler::try_new(&topology, 8, &mut b).unwrap();
    s.add_group(1, 100, Some(2), &mut b).unwrap();
    s.spawn_thread(spec(1, 1, 4, LaneKind::Ready, 0, None), &mut b, &NoopYield)
        .unwrap();
    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    // Fill the queue, so that the running thread needs a new cell to return to it.
    let capacity = s.cpu(0).unwrap().local_threads.capacity() as u64;
    for id in 2..=capacity + 1 {
        s.spawn_thread(spec(id, 1, 4, LaneKind::Ready, 0, None), &mut b, &NoopYield)
            .unwrap();
    }
    let wanted = capacity + 2;
    let far = spec(wanted, 1, 4, LaneKind::Ready, 1, None);
    s.spawn_thread(far, &mut b, &NoopYield).unwrap();
    let free = s.group(1).unwrap().slots.slots.as_slice()[1];
    assert_eq!(free.occupant, None);
    let mut refused = 0;
    let taken = loop {
        let mut short = AllocBudget::fail_on(refused + 1);
        match s.direct_dispatch_slot(0, wanted, 1, free.generation, &mut short, &NoopYield) {
            Err(SchedError::OutOfMemory) => refused += 1,
            other => break other,
        }
        assert_eq!(s.cpu(1).unwrap().local_threads.as_slice(), &[wanted]);
        assert_eq!(s.cpu(0).unwrap().current, Some(1));
        SchedulerOracle::verify(&s).unwrap();
    };
    assert_ne!(refused, 0);
    assert!(matches!(taken, Ok(DispatchAction::Switch { to, .. }) if to == wanted));
    SchedulerOracle::verify(&s).unwrap();

    let mut pool = GroupSlotPool::try_new(Some(1), &mut b).unwrap();
    let (_, held) = pool.acquire_any(1).unwrap().unwrap();
    assert_eq!(pool.acquire_specific(0, held, 2), Err(SchedError::SlotBusy));
    let gone = pool.begin_relinquish(0, held, 1).unwrap();
    let free = pool.ack_relinquish(0, gone).unwrap();
    assert_eq!(
        pool.acquire_specific(0, held, 2),
        Err(SchedError::StaleSlotHandoff)
    );
    assert!(pool.acquire_specific(0, free, 2).is_ok());
}

fn check_occupied_slot() {
    check_remote_holder();
    check_remote_funding();
    let mut budget = AllocBudget::unlimited();
    let topology = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut s = Scheduler::try_new(&topology, 2, &mut budget).unwrap();
    s.add_group(1, 100, Some(1), &mut budget).unwrap();
    s.spawn_thread(
        spec(1, 1, 4, LaneKind::Ready, 0, None),
        &mut budget,
        &NoopYield,
    )
    .unwrap();
    s.dispatch_cpu(0, &mut budget, &NoopYield).unwrap();
    let original = s.group(1).unwrap().slots.slots.as_slice()[0];
    for (id, priority, lane, cpu) in [
        (2, 3, LaneKind::Ready, 0),
        (3, 4, LaneKind::Cancel, 0),
        (4, 7, LaneKind::Ready, 1),
    ] {
        s.spawn_thread(
            spec(id, 1, priority, lane, cpu, None),
            &mut budget,
            &NoopYield,
        )
        .unwrap();
    }
    s.set_pi_boost(2, Some(4)).unwrap();
    // CPU 1 cannot take CPU 0's unacknowledged slot.
    assert!(matches!(
        s.dispatch_cpu(1, &mut budget, &NoopYield),
        Ok(DispatchAction::Idle { .. })
    ));
    assert_eq!(
        s.dispatch_cpu(0, &mut AllocBudget::fail_on(1), &NoopYield),
        Err(SchedError::OutOfMemory)
    );
    assert_eq!(s.group(1).unwrap().slots.slots.as_slice()[0], original);
    assert_eq!(s.cpu(0).unwrap().current, Some(1));
    SchedulerOracle::verify(&s).unwrap();
    assert!(matches!(
        s.dispatch_cpu(0, &mut budget, &NoopYield),
        Ok(DispatchAction::Switch {
            from: Some(1),
            to: 2,
            ..
        })
    ));
    let held = s.group(1).unwrap().slots.slots.as_slice()[0];
    assert_eq!(held.occupant, Some(2));
    assert_ne!(held.generation, original.generation);
    // A poll cannot reverse the boost or freeze a cohort prematurely.
    assert!(matches!(
        s.dispatch_cpu(0, &mut budget, &NoopYield),
        Ok(DispatchAction::Continue { thread: 2, .. })
    ));
    assert!(!s.thread(3).unwrap().in_sweep());
    s.set_pi_boost(2, None).unwrap();
    assert_eq!(
        s.dispatch_cpu(0, &mut AllocBudget::fail_on(1), &NoopYield),
        Err(SchedError::OutOfMemory)
    );
    assert!(!s.thread(3).unwrap().in_sweep());
    s.mark_cancel(1, 7).unwrap();
    assert!(matches!(
        s.dispatch_cpu(0, &mut budget, &NoopYield),
        Ok(DispatchAction::Switch {
            from: Some(2),
            to: 1,
            lane: LaneKind::Cancel,
            ..
        })
    ));
    // It goes on with the turn that was cut short. The next one that begins starts a sweep.
    assert!(!s.thread(3).unwrap().in_sweep());
    let next = s.yield_current(0, 1, &mut budget, &NoopYield);
    assert!(
        matches!(next, Ok(DispatchAction::Switch { to: 1, .. })),
        "{next:?}"
    );
    assert!(s.thread(3).unwrap().in_sweep());
    assert_eq!(s.cpu(1).unwrap().local_threads.as_slice(), &[4]);
    SchedulerOracle::verify(&s).unwrap();
}

/// `fos-2pri`: Flood a one-slot group with cancels behind a PI-boosted lock holder;
/// verify holder progress first and bounded service of the frozen original cancel cohort
/// despite newly arriving higher-severity cancels.
#[test]
fn fos_2pri_one_slot_cancel_storm_holder_progress_and_frozen_cohort() {
    check_occupied_slot();
    check_thief_turns_of_both();
    check_storm();
    check_sweep_levels();
    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;
    let mut sched = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 16, &mut budget).unwrap();
    sched.add_group(1, 100, Some(1), &mut budget).unwrap();

    // Lock holder (tid 1) base prio 3, PI-boosted to 4 (same level as cancel flood).
    sched
        .spawn_thread(spec(1, 1, 3, LaneKind::Ready, 0, None), &mut budget, &hook)
        .unwrap();
    sched.set_pi_boost(1, Some(4)).unwrap();

    // Original cohort of 3 cancel threads (tids 10, 11, 12) at prio 4.
    for tid in 10..=12u64 {
        sched
            .spawn_thread(
                spec(tid, 1, 4, LaneKind::Cancel, 0, None),
                &mut budget,
                &hook,
            )
            .unwrap();
    }

    // 1. Boosted lock holder MUST run first despite cancel flood in the 1-slot group!
    let first = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(first, DispatchAction::Switch { to: 1, .. }));
    sched.set_pi_boost(1, None).unwrap();
    let _ = sched.block_current(0, false, &mut budget, &hook).unwrap();

    // 2. First cancel dispatch freezes cohort {10, 11, 12} and runs tid 10.
    let c1 = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(c1, DispatchAction::Switch { to: 10, .. }));
    let _ = sched.block_current(0, false, &mut budget, &hook).unwrap();

    // 3. Flood in a new high-severity cancel (tid 20, severity 9) mid-sweep!
    // It MUST NOT jump ahead of the frozen original cohort {11, 12}!
    let mut storm = spec(20, 1, 4, LaneKind::Cancel, 0, None);
    storm.cancel_severity = 9;
    sched.spawn_thread(storm, &mut budget, &hook).unwrap();
    // Repeating the request cannot move thread 11 behind 12 or 20.
    sched.mark_cancel(11, 1).unwrap();

    let c2 = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(c2, DispatchAction::Switch { to: 11, .. }));
    let _ = sched.block_current(0, false, &mut budget, &hook).unwrap();

    let c3 = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(c3, DispatchAction::Switch { to: 12, .. }));
    let _ = sched.block_current(0, false, &mut budget, &hook).unwrap();

    // 4. Only after original cohort completes does tid 20 enter the next sweep!
    let c4 = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(c4, DispatchAction::Switch { to: 20, .. }));
    SchedulerOracle::verify(&sched).unwrap();
    let order = [first, c1, c2, c3, c4].map(|act| match act {
        DispatchAction::Switch { to, .. } => Some(to),
        _ => None,
    });
    observed("sweep", format!("{order:?}"));
}

/// `FOS-INV-34`: A server thread running on a donated/adopted budget is NEVER throttled
/// when the caller's budget exhausts; caller is cancelled (`CostBudget`), server grace
/// is debited once, caller debt is recorded, and the oracle catches a seeded throttle.
#[test]
fn fos_inv_34_donated_budget_never_throttles_server_and_records_caller_debt() {
    check_exact_donation();
    check_throttle_releases_slot();
    check_refill();
    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;
    let mut sched = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 16, &mut budget).unwrap();
    sched.add_group(1, 100, None, &mut budget).unwrap();

    let mut srv = spec(50, 1, 5, LaneKind::Ready, 0, None);
    srv.budget = BudgetMode::Donated {
        caller_region: 7,
        caller_remaining_ns: 1_000_000,
        server_grace_ns: 2_000_000,
        caller_debt_ns: 0,
        call_cancelled: false,
    };
    sched.spawn_thread(srv, &mut budget, &hook).unwrap();
    let _ = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();

    // Tick consumes 2.5 ms: exhausts caller's 1 ms + charges 1.5 ms to server grace & debt.
    let outcome = sched
        .on_timer_tick(0, 2_500_000, &mut budget, &hook)
        .unwrap();
    assert_eq!(
        outcome.budget_event,
        BudgetEvent::DonatedCallCancelledCostBudget {
            server_thread: 50,
            caller_region: 7,
            grace_charged_ns: 1_500_000,
            debt_recorded_ns: 1_500_000,
        }
    );
    // Server thread is STILL running — NEVER throttled!
    assert!(matches!(
        sched.thread(50).unwrap().state,
        ThreadState::Running { cpu: 0, .. }
    ));
    assert!(!sched.group(1).unwrap().throttled);
    SchedulerOracle::verify(&sched).unwrap();

    // A sibling thread exhausting its Own budget in the same group throttles ONLY itself,
    // NEVER collateral-throttling the group or the Donated-budget server thread!
    let mut sibling = spec(51, 1, 6, LaneKind::Ready, 0, None);
    sibling.budget = BudgetMode::Own {
        remaining_ns: 500_000,
        exhaustion: ExhaustionPolicy::Throttle,
    };
    sched.spawn_thread(sibling, &mut budget, &hook).unwrap();
    let pre = sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    assert!(matches!(pre, DispatchAction::Switch { to: 51, .. }));
    let sib_tick = sched
        .on_timer_tick(0, 3_500_000, &mut budget, &hook)
        .unwrap();
    assert_eq!(
        sib_tick.budget_event,
        BudgetEvent::ThreadThrottled {
            thread: 51,
            group: 1,
        }
    );
    assert_eq!(sched.thread(51).unwrap().state, ThreadState::Throttled);
    assert!(!sched.group(1).unwrap().throttled);
    assert!(matches!(
        sib_tick.action,
        DispatchAction::Switch { to: 50, .. }
    ));
    SchedulerOracle::verify(&sched).unwrap();

    // Seeded negative control: forcing Throttled on a donated-budget thread trips FOS-INV-34 oracle!
    let before = sched.thread(50).unwrap();
    let server_running = matches!(before.state, ThreadState::Running { cpu: 0, .. });
    let BudgetMode::Donated {
        caller_remaining_ns,
        server_grace_ns,
        caller_debt_ns,
        call_cancelled,
        ..
    } = before.budget
    else {
        panic!("the donated budget changed kind");
    };
    let group_throttled = sched.group(1).unwrap().throttled;
    sched.thread_mut(50).unwrap().state = ThreadState::Throttled;
    let planted = SchedulerOracle::verify(&sched);
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        let BudgetEvent::DonatedCallCancelledCostBudget {
            server_thread,
            caller_region,
            grace_charged_ns,
            debt_recorded_ns,
        } = outcome.budget_event
        else {
            panic!("the caller was not cancelled on cost");
        };
        println!(
            "row=g1-observation {run} donation-cost 1 0 {server_thread},{caller_region},{grace_charged_ns},{debt_recorded_ns}"
        );
        println!(
            "row=g1-observation {run} donation 2 0 {server_running},{group_throttled},{caller_remaining_ns},{server_grace_ns},{caller_debt_ns},{call_cancelled}"
        );
        println!("row=g1-observation {run} donation-throttle 3 3 {planted:?}");
    }
    assert_eq!(planted, Err(OracleFault::DonatedBudgetThrottled(50)));

    // Regression checks:
    // 1. A running thread whose group becomes throttled must be displaced even with slice remaining.
    // 2. Blocking at slice_remaining_ns == 0 must replenish a fresh slice on wake instead of a 0 ns shot.
    let mut b_reg = AllocBudget::unlimited();
    let mut s_reg = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 4, &mut b_reg).unwrap();
    s_reg.add_group(1, 100, None, &mut b_reg).unwrap();
    s_reg.add_group(2, 100, None, &mut b_reg).unwrap();
    s_reg
        .spawn_thread(spec(1, 1, 6, LaneKind::Ready, 0, None), &mut b_reg, &hook)
        .unwrap();
    s_reg
        .spawn_thread(spec(2, 2, 2, LaneKind::Ready, 0, None), &mut b_reg, &hook)
        .unwrap();
    assert!(matches!(
        s_reg.dispatch_cpu(0, &mut b_reg, &hook).unwrap(),
        DispatchAction::Switch { to: 1, .. }
    ));
    s_reg.group_mut(1).unwrap().throttled = true;
    assert!(matches!(
        s_reg.dispatch_cpu(0, &mut b_reg, &hook).unwrap(),
        DispatchAction::Switch {
            from: Some(1),
            to: 2,
            ..
        }
    ));
    SchedulerOracle::verify(&s_reg).unwrap();
    // Exhaust thread 2's slice, block it, wake it, and verify it receives a full slice upon re-dispatch.
    let _ = s_reg
        .charge_running(0, fos_nucleus_sched::DEFAULT_TIMESLICE_NS)
        .unwrap();
    assert_eq!(s_reg.thread(2).unwrap().slice_remaining_ns, 0);
    let _ = s_reg.block_current(0, false, &mut b_reg, &hook).unwrap();
    assert_eq!(
        s_reg.thread(2).unwrap().slice_remaining_ns,
        fos_nucleus_sched::DEFAULT_TIMESLICE_NS
    );
    let _ = s_reg.wake_remote(2, &hook).unwrap();
    let redispatch = s_reg.dispatch_cpu(0, &mut b_reg, &hook).unwrap();
    assert!(matches!(
        redispatch,
        DispatchAction::Switch {
            to: 2,
            next_deadline_ns: Some(dl),
            ..
        } if dl == fos_nucleus_sched::DEFAULT_TIMESLICE_NS
    ));
    SchedulerOracle::verify(&s_reg).unwrap();
}

/// The same boundaries on the scheduler that the kernel runs. A thread that works for a caller is
/// never throttled: when the caller's time is spent it goes on with its reserve, and when that is
/// spent too it stops. (`FOS-INV-34`)
fn check_donation_in_core() {
    let donated = |caller_remaining_ns, server_grace_ns, caller_debt_ns, call_cancelled| {
        BudgetMode::Donated {
            caller_region: 7,
            caller_remaining_ns,
            server_grace_ns,
            caller_debt_ns,
            call_cancelled,
        }
    };
    let serves = |budget| {
        let s = shared_turns(1, &[100], Some(1));
        let server = ThreadSpec {
            budget,
            ..stays(1, 4, LaneKind::Ready, 0)
        };
        let spawned = s.core.spawn(&server, quiet(0, &s.mask));
        spawned.map(|_| s)
    };
    for budget in [
        donated(0, 3, 0, false),
        donated(5, 0, 0, false),
        donated(5, 3, 0, true),
    ] {
        let refused = serves(budget).err();
        assert_eq!(refused, Some(SchedError::BudgetExhausted), "{budget:?}");
    }
    let tick = |s: &mut SharedTurns, now_ns| {
        let (at, port) = (quiet(0, &s.mask), &mut s.ports[0]);
        let mut budget = AllocBudget::unlimited();
        let next = s.core.tick(port, now_ns, &mut budget, at).unwrap();
        if !matches!(next.action, DispatchAction::Continue { .. }) {
            s.core.switched(port, at).unwrap();
        }
        let runs = port.current().map(|t| t.id);
        (
            next.charged_ns,
            next.budget_event,
            runs,
            deadline_of(next.action),
        )
    };
    let cancelled = |grace| BudgetEvent::DonatedCallCancelledCostBudget {
        server_thread: 1,
        caller_region: 7,
        grace_charged_ns: grace,
        debt_recorded_ns: grace,
    };
    let spent = BudgetEvent::ThreadBudgetExhausted { thread: 1 };

    // Each interrupt comes when it is due. Then one comes late, and the next one far too late.
    let on_time = vec![
        (0, (0, BudgetEvent::None, Some(1), Some(5))),
        (5, (5, cancelled(0), Some(1), Some(8))),
        (6, (1, BudgetEvent::None, Some(1), Some(8))),
        (8, (2, spent, None, None)),
    ];
    let late = vec![
        (0, (0, BudgetEvent::None, Some(1), Some(5))),
        (7, (7, cancelled(2), Some(1), Some(8))),
        (20, (1, spent, None, None)),
    ];
    for steps in [on_time, late] {
        let mut s = serves(donated(5, 3, 0, false)).unwrap();
        for (now, expected) in steps {
            assert_eq!(tick(&mut s, now), expected, "at {now}");
        }
        let cell = s.core.cell_of(1).unwrap();
        let parked = cell.record.map(|t| (t.state, t.budget));
        let end = (ThreadState::Blocked, donated(0, 0, 3, true));
        assert_eq!(parked, Some(end));
        assert_eq!(s.core.slots_of(1).next().unwrap().0, None);
        let woken = s.core.wake(1, quiet(0, &s.mask));
        assert_eq!(woken, Err(SchedError::BudgetExhausted));
    }
}

fn check_exact_donation() {
    check_wide_donation();
    check_donation_in_core();
    let mut b = AllocBudget::unlimited();
    let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 2, &mut b).unwrap();
    s.add_group(1, 100, Some(1), &mut b).unwrap();
    let mut server = spec(1, 1, 4, LaneKind::Ready, 0, None);
    for (caller_remaining_ns, server_grace_ns, call_cancelled) in
        [(0, 3, false), (5, 0, false), (5, 3, true)]
    {
        server.budget = BudgetMode::Donated {
            caller_region: 7,
            caller_remaining_ns,
            server_grace_ns,
            caller_debt_ns: 0,
            call_cancelled,
        };
        assert_eq!(
            s.spawn_thread(server, &mut b, &NoopYield),
            Err(SchedError::BudgetExhausted)
        );
    }
    server.budget = BudgetMode::Donated {
        caller_region: 7,
        caller_remaining_ns: 5,
        server_grace_ns: 3,
        caller_debt_ns: 0,
        call_cancelled: false,
    };
    s.spawn_thread(server, &mut b, &NoopYield).unwrap();
    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    assert_eq!(s.compute_next_deadline(0), Ok(Some(5)));
    s.spawn_thread(spec(2, 1, 5, LaneKind::Ready, 0, None), &mut b, &NoopYield)
        .unwrap();
    // Cancellation happens before the first attempt at the switch. Each
    // refusal leaves an immediate retry, even though grace would last to 8.
    for _ in 0..2 {
        assert_eq!(
            s.on_timer_tick(0, 5, &mut AllocBudget::fail_on(1), &NoopYield),
            Err(SchedError::OutOfMemory)
        );
        assert_eq!(s.compute_next_deadline(0), Ok(Some(5)));
        assert_eq!(s.thread(1).unwrap().total_runtime_ns, 5);
        SchedulerOracle::verify(&s).unwrap();
    }
    let tick = s.on_timer_tick(0, 5, &mut b, &NoopYield).unwrap();
    assert_eq!(tick.charged_ns, 0);
    assert!(matches!(tick.action, DispatchAction::Switch { to: 2, .. }));
    assert_eq!(
        tick.budget_event,
        BudgetEvent::DonatedCallCancelledCostBudget {
            server_thread: 1,
            caller_region: 7,
            grace_charged_ns: 0,
            debt_recorded_ns: 0,
        }
    );
    assert_eq!(s.exit_current(0, &mut b, &NoopYield), Ok(2));
    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    assert_eq!(s.compute_next_deadline(0), Ok(Some(8)));
    for (now, charged) in [(5, 0), (6, 1), (6, 0)] {
        let tick = s.on_timer_tick(0, now, &mut b, &NoopYield).unwrap();
        assert_eq!(
            (tick.charged_ns, tick.budget_event),
            (charged, BudgetEvent::None)
        );
        assert_eq!(s.compute_next_deadline(0), Ok(Some(8)));
    }
    let tick = s.on_timer_tick(0, 12, &mut b, &NoopYield).unwrap();
    assert_eq!(tick.charged_ns, 2);
    assert_eq!(
        tick.budget_event,
        BudgetEvent::ThreadBudgetExhausted { thread: 1 }
    );
    assert!(matches!(
        tick.action,
        DispatchAction::Idle { from: Some(1), .. }
    ));
    assert_eq!(s.thread(1).unwrap().state, ThreadState::Blocked);
    assert!(matches!(
        s.thread(1).unwrap().budget,
        BudgetMode::Donated {
            caller_remaining_ns: 0,
            server_grace_ns: 0,
            caller_debt_ns: 3,
            call_cancelled: true,
            ..
        }
    ));
    assert!(s.group(1).unwrap().slots.has_free_slot());
    SchedulerOracle::verify(&s).unwrap();
}

fn check_wide_donation() {
    let mut b = AllocBudget::unlimited();
    let cpu = CpuTopology {
        capacity: 2048,
        ..CpuTopology::uniform(0, 0, 0)
    };
    let mut s = Scheduler::try_new(&[cpu], 2, &mut b).unwrap();
    s.add_group(1, 100, None, &mut b).unwrap();
    let mut server = spec(1, 1, 4, LaneKind::Ready, 0, None);
    server.budget = BudgetMode::Donated {
        caller_region: 7,
        caller_remaining_ns: u64::MAX,
        server_grace_ns: 1,
        caller_debt_ns: 0,
        call_cancelled: false,
    };
    s.spawn_thread(server, &mut b, &NoopYield).unwrap();
    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    // 2^63 wall ns at double speed spend the whole caller grant plus
    // exactly one grace unit. Only the public u64 total saturates.
    let tick = s.on_timer_tick(0, 1 << 63, &mut b, &NoopYield).unwrap();
    assert_eq!(tick.charged_ns, u64::MAX);
    assert!(matches!(
        tick.budget_event,
        BudgetEvent::DonatedCallCancelledCostBudget {
            grace_charged_ns: 1,
            debt_recorded_ns: 1,
            ..
        }
    ));
    assert_eq!(s.thread(1).unwrap().state, ThreadState::Blocked);
    SchedulerOracle::verify(&s).unwrap();
}

/// New budget brings a throttled thread back once. A refused refill changes nothing (§8.4).
fn check_refill() {
    let mut b = AllocBudget::unlimited();
    let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 2, &mut b).unwrap();
    s.add_group(1, 100, None, &mut b).unwrap();
    s.spawn_thread(spec(2, 1, 4, LaneKind::Ready, 0, None), &mut b, &NoopYield)
        .unwrap();
    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    s.block_current(0, false, &mut b, &NoopYield).unwrap();
    let mut poor = spec(1, 1, 4, LaneKind::Ready, 0, None);
    poor.budget = BudgetMode::Own {
        remaining_ns: 10,
        exhaustion: ExhaustionPolicy::Throttle,
    };
    s.spawn_thread(poor, &mut b, &NoopYield).unwrap();
    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    s.on_timer_tick(0, 10, &mut b, &NoopYield).unwrap();
    let throttled = s.thread(1).unwrap().clone();
    assert_eq!(throttled.state, ThreadState::Throttled);
    assert_eq!(s.wake_remote(1, &NoopYield), Err(SchedError::WrongState));

    // Two tickets of thread 2 fill the inbox.
    for _ in 0..2 {
        s.wake_remote(2, &NoopYield).unwrap();
    }
    for (id, grant, refusal) in [
        (1, 0, SchedError::InvalidCapacity),
        (1, 5, SchedError::InboxFull),
        (2, u64::MAX, SchedError::InvalidCapacity),
    ] {
        assert_eq!(s.refill_thread(id, grant, &NoopYield), Err(refusal));
    }
    assert_eq!(s.thread(1).unwrap(), &throttled);

    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    assert_eq!(s.cpu(0).unwrap().current, Some(2));
    assert_eq!(s.refill_thread(2, 1, &NoopYield), Ok(None));
    assert!(matches!(
        s.refill_thread(1, 5, &NoopYield),
        Ok(Some((0, false, _)))
    ));
    s.exit_current(0, &mut b, &NoopYield).unwrap();
    assert_eq!(
        s.refill_thread(2, 1, &NoopYield),
        Err(SchedError::WrongState)
    );
    s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
    assert_eq!(s.cpu(0).unwrap().current, Some(1));
    let spent = s.on_timer_tick(0, 17, &mut b, &NoopYield).unwrap();
    assert_eq!(spent.charged_ns, 5);
    assert_eq!(s.thread(1).unwrap().state, ThreadState::Throttled);
    SchedulerOracle::verify(&s).unwrap();
}

fn check_throttle_releases_slot() {
    let mut budget = AllocBudget::unlimited();
    let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 2, &mut budget).unwrap();
    s.add_group(1, 100, Some(1), &mut budget).unwrap();
    let mut first = spec(1, 1, 5, LaneKind::Ready, 0, None);
    first.budget = BudgetMode::Own {
        remaining_ns: 10,
        exhaustion: ExhaustionPolicy::Throttle,
    };
    s.spawn_thread(first, &mut budget, &NoopYield).unwrap();
    s.spawn_thread(
        spec(2, 1, 4, LaneKind::Ready, 0, None),
        &mut budget,
        &NoopYield,
    )
    .unwrap();
    s.dispatch_cpu(0, &mut budget, &NoopYield).unwrap();
    assert_eq!(
        s.on_timer_tick(0, 10, &mut AllocBudget::fail_on(1), &NoopYield),
        Err(SchedError::OutOfMemory)
    );
    assert_eq!(s.cpu(0).unwrap().current, Some(1));
    SchedulerOracle::verify(&s).unwrap();
    assert_eq!(s.compute_next_deadline(0), Ok(Some(10)));
    assert_eq!(
        s.dispatch_cpu(0, &mut budget, &NoopYield),
        Err(SchedError::WrongState)
    );
    assert_eq!(
        s.on_timer_tick(0, 11, &mut budget, &NoopYield),
        Err(SchedError::WrongState)
    );
    let outcome = s.on_timer_tick(0, 10, &mut budget, &NoopYield).unwrap();
    assert_eq!(outcome.charged_ns, 0);
    assert_eq!(
        outcome.budget_event,
        BudgetEvent::ThreadThrottled {
            thread: 1,
            group: 1
        }
    );
    assert_eq!(s.thread(1).unwrap().total_runtime_ns, 10);
    assert_eq!(s.thread(1).unwrap().state, ThreadState::Throttled);
    assert!(
        matches!(
            outcome.action,
            DispatchAction::Switch {
                from: Some(1),
                to: 2,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(
        s.group(1).unwrap().slots.slots.as_slice()[0].occupant,
        Some(2)
    );
    SchedulerOracle::verify(&s).unwrap();
}

/// Work stealing (§8.5): idle CPU steals in topology order, takes Cancel before Ready,
/// refuses pinned/leased/team threads, and preserves empty lock hold lists.
#[test]
fn work_stealing_respects_topology_cancel_first_and_unstealable_flags() {
    check_steal_order();
    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;
    let topo = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut sched = Scheduler::try_new(&topo, 16, &mut budget).unwrap();
    sched.add_group(1, 100, None, &mut budget).unwrap();

    // On CPU 0: pinned thread 1 (unstealable), ready thread 2, cancel thread 3.
    let mut pinned = spec(1, 1, 7, LaneKind::Ready, 0, None);
    pinned.pinned = true;
    sched.spawn_thread(pinned, &mut budget, &hook).unwrap();
    sched
        .spawn_thread(spec(2, 1, 4, LaneKind::Ready, 0, None), &mut budget, &hook)
        .unwrap();
    sched
        .spawn_thread(spec(3, 1, 4, LaneKind::Cancel, 0, None), &mut budget, &hook)
        .unwrap();

    // Idle CPU 1 steals from cache sibling CPU 0: skips pinned prio-7 thread 1,
    // picks Cancel thread 3 ahead of Ready thread 2!
    for nth in 1..=2 {
        assert_eq!(
            sched.dispatch_cpu(1, &mut AllocBudget::fail_on(nth), &hook),
            Err(SchedError::OutOfMemory)
        );
        assert_eq!(sched.cpu(0).unwrap().local_threads.as_slice(), &[1, 2, 3]);
        assert_eq!(sched.thread(3).unwrap().on_queue_cpu, Some(0));
        assert_eq!(sched.cpu(1).unwrap().current, None);
        SchedulerOracle::verify(&sched).unwrap();
    }
    let stolen = sched.dispatch_cpu(1, &mut budget, &hook).unwrap();
    assert!(matches!(
        stolen,
        DispatchAction::Switch {
            to: 3,
            lane: LaneKind::Cancel,
            ..
        }
    ));
    assert_eq!(sched.thread(1).unwrap().on_queue_cpu, Some(0));
    assert_eq!(sched.thread(3).unwrap().last_cpu, 1);
    SchedulerOracle::verify(&sched).unwrap();
}

fn check_return_order() {
    for lane in [LaneKind::Timed, LaneKind::Cancel, LaneKind::Ready] {
        let mut b = AllocBudget::unlimited();
        let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 2, &mut b).unwrap();
        s.add_group(1, 100, Some(1), &mut b).unwrap();
        s.spawn_thread(spec(1, 1, 4, lane, 0, Some(100)), &mut b, &NoopYield)
            .unwrap();
        s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
        // Arrive after the first dispatch, outside any frozen sweep.
        for id in [2, 3] {
            s.spawn_thread(spec(id, 1, 4, lane, 0, Some(100)), &mut b, &NoopYield)
                .unwrap();
        }
        for (caller, next) in [(1, 2), (2, 3), (3, 1)] {
            s.yield_current(0, caller, &mut b, &NoopYield).unwrap();
            assert_eq!(s.cpu(0).unwrap().current, Some(next), "{lane:?}");
            SchedulerOracle::verify(&s).unwrap();
        }
    }
}

fn check_steal_order() {
    let mut b = AllocBudget::unlimited();
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut s = Scheduler::try_new(&cpus, 4, &mut b).unwrap();
    s.add_group(1, 100, None, &mut b).unwrap();
    for (id, severity) in [(1, 1), (2, 6), (3, 2)] {
        let mut t = spec(id, 1, 4, LaneKind::Cancel, 0, None);
        t.cancel_severity = severity;
        s.spawn_thread(t, &mut b, &NoopYield).unwrap();
    }
    for cut in [1, 2] {
        assert_eq!(
            s.dispatch_cpu(1, &mut AllocBudget::fail_on(cut), &NoopYield),
            Err(SchedError::OutOfMemory)
        );
        assert!(!s.group(1).unwrap().cancel_cohort_open);
        assert_eq!(streak(&s, 0), 0);
        assert_eq!(s.cpu(0).unwrap().local_threads.as_slice(), &[1, 2, 3]);
    }
    for expected in [2, 3, 1, 4] {
        assert!(
            matches!(s.dispatch_cpu(1, &mut b, &NoopYield), Ok(DispatchAction::Switch { to, .. }) if to == expected)
        );
        if expected == 2 {
            assert!(s.thread(1).unwrap().in_sweep());
            assert!(s.thread(3).unwrap().in_sweep());
            let mut late = spec(4, 1, 4, LaneKind::Cancel, 0, None);
            late.cancel_severity = 7;
            s.spawn_thread(late, &mut b, &NoopYield).unwrap();
            // Strengthen a waiting request. A stale repeat neither
            // weakens it nor removes the waiter from this sweep.
            s.mark_cancel(3, 5).unwrap();
            s.mark_cancel(3, 0).unwrap();
            assert!(matches!(
                s.thread(3).unwrap().lane,
                fos_nucleus_sched::Lane::Cancel { severity: 5, .. }
            ));
        }
        assert_eq!(s.exit_current(1, &mut b, &NoopYield), Ok(expected));
        SchedulerOracle::verify(&s).unwrap();
    }
    // Removing the first item by swap puts the newest timed peer at
    // the front. Equal deadlines must still follow enqueue order.
    for id in [5, 6, 7] {
        s.spawn_thread(
            spec(id, 1, 4, LaneKind::Timed, 0, Some(10)),
            &mut b,
            &NoopYield,
        )
        .unwrap();
    }
    for id in [5, 6, 7] {
        s.dispatch_cpu(1, &mut b, &NoopYield).unwrap();
        assert_eq!(s.exit_current(1, &mut b, &NoopYield), Ok(id));
    }
}

fn streak(s: &Scheduler, cpu: usize) -> u32 {
    s.group(1).unwrap().queues.as_slice()[cpu].history.own[0][4]
}

/// Two CPUs of one cache domain drive a scheduler. A thread that gets a turn ends with it.
trait Turns {
    /// The thread waits in the queue of CPU 0.
    fn arrives(&mut self, new: ThreadSpec);
    fn comes(&mut self, id: u64, lane: LaneKind, severity: u8, pinned: bool) {
        self.arrives(waiting(id, lane, severity, pinned));
    }
    /// Another thread waits for a lock of this one.
    fn boosts(&mut self, id: u64, level: Option<u8>);
    /// Who gets the next turn on `cpu`.
    fn next(&mut self, cpu: usize) -> u64;
}

fn waiting(id: u64, lane: LaneKind, severity: u8, pinned: bool) -> ThreadSpec {
    ThreadSpec {
        cancel_severity: severity,
        pinned,
        ..spec(id, 1, 4, lane, 0, None)
    }
}

impl Turns for Scheduler<'_> {
    fn arrives(&mut self, new: ThreadSpec) {
        self.spawn_thread(new, &mut AllocBudget::unlimited(), &NoopYield)
            .unwrap();
    }

    fn boosts(&mut self, id: u64, level: Option<u8>) {
        self.set_pi_boost(id, level).unwrap();
    }

    fn next(&mut self, cpu: usize) -> u64 {
        let mut budget = AllocBudget::unlimited();
        self.dispatch_cpu(cpu, &mut budget, &NoopYield).unwrap();
        SchedulerOracle::verify(self).unwrap();
        self.exit_current(cpu, &mut budget, &NoopYield).unwrap()
    }
}

/// Between its turns each CPU runs a thread of a higher level. Otherwise CPU 0 would not take in
/// who has come, and a wake would go to CPU 1 at once.
struct SharedTurns {
    core: SchedCore,
    ports: Vec<CpuPort>,
    filler: u64,
    now: u64,
    /// When the CPU that looked last wants to look again.
    due: Option<u64>,
    mask: AtomicIrqMask,
}

fn quiet(cpu: usize, mask: &AtomicIrqMask) -> At<'_, AtomicIrqMask> {
    At {
        cpu,
        mask,
        hook: &NoopYield,
    }
}

impl SharedTurns {
    fn spawn(&mut self, cpu: usize, new: &ThreadSpec) {
        self.core.spawn(new, quiet(cpu, &self.mask)).unwrap();
        self.tick(cpu);
    }

    fn tick(&mut self, cpu: usize) {
        self.look(cpu, self.now + 1);
    }

    fn look(&mut self, cpu: usize, now_ns: u64) {
        self.now = now_ns;
        let (port, at) = (&mut self.ports[cpu], quiet(cpu, &self.mask));
        let mut budget = AllocBudget::unlimited();
        let next = self.core.tick(port, self.now, &mut budget, at).unwrap();
        self.due = deadline_of(next.action);
        // A CPU that had nothing to do and still has nothing saves no registers.
        if !matches!(
            next.action,
            DispatchAction::Continue { .. } | DispatchAction::Idle { from: None, .. }
        ) {
            self.core.switched(port, at).unwrap();
        }
    }

    fn ends(&mut self, cpu: usize) -> u64 {
        let at = quiet(cpu, &self.mask);
        self.core.exit(&mut self.ports[cpu], self.now, at).unwrap()
    }

    fn fill(&mut self, cpu: usize) {
        self.filler += 1;
        let mut filler = spec(self.filler, 1, 6, LaneKind::Ready, cpu, None);
        filler.pinned = true;
        self.spawn(cpu, &filler);
    }
}

impl Turns for SharedTurns {
    fn arrives(&mut self, new: ThreadSpec) {
        self.spawn(0, &new);
    }

    fn boosts(&mut self, id: u64, level: Option<u8>) {
        let at = quiet(0, &self.mask);
        self.core.set_pi_boost(id, level, at).unwrap();
        self.tick(0);
    }

    fn next(&mut self, cpu: usize) -> u64 {
        self.ends(cpu);
        self.tick(cpu);
        let id = self.ends(cpu);
        self.fill(cpu);
        id
    }
}

/// A thief must not cost the threads that it may not take their place (`FOS-INV-25`).
fn check_thief_turns(new: impl Fn() -> Box<dyn Turns>) {
    // A theft while 2 still waits in the sweep of 1. Who came later does not join that sweep.
    // Until it is over the thief takes who came first, and then thread 5 begins the next one.
    let mut s = new();
    s.comes(1, LaneKind::Cancel, 0, true);
    s.comes(2, LaneKind::Cancel, 0, true);
    assert_eq!(s.next(0), 1);
    s.comes(3, LaneKind::Cancel, 9, true);
    s.comes(4, LaneKind::Cancel, 1, false);
    s.comes(5, LaneKind::Cancel, 9, false);
    let order = [s.next(1), s.next(0), s.next(1), s.next(0)];
    assert_eq!(order, [4, 2, 5, 3]);

    // Ordinary thread 1 waits among cancellations, while a thief takes other ordinary ones.
    let mut s = new();
    s.comes(1, LaneKind::Ready, 0, true);
    for round in 0..u64::from(CANCEL_STREAK_LIMIT) {
        s.comes(100 + round, LaneKind::Cancel, 0, true);
        s.comes(200 + round, LaneKind::Ready, 0, false);
        assert_eq!([s.next(0), s.next(1)], [100 + round, 200 + round]);
    }
    s.comes(300, LaneKind::Cancel, 0, true);
    assert_eq!([s.next(0), s.next(0)], [1, 300]);

    // A thief takes a full streak of cancellations. The next turn of CPU 0 is still for one,
    // and the next theft is not.
    let mut s = new();
    s.comes(1, LaneKind::Ready, 0, false);
    s.comes(2, LaneKind::Cancel, 0, true);
    let last = 100 + u64::from(CANCEL_STREAK_LIMIT);
    for id in 100..=last {
        s.comes(id, LaneKind::Cancel, 0, false);
    }
    for id in 100..last {
        assert_eq!(s.next(1), id);
    }
    assert_eq!([s.next(0), s.next(1), s.next(1)], [2, 1, last]);

    // Cancellations of a higher level come and go. They do not use up the streak of this one,
    // and an ordinary thread up there does not restart it.
    let mut s = new();
    let upper = |id, lane| ThreadSpec {
        base_priority: 5,
        ..waiting(id, lane, 0, true)
    };
    s.comes(1, LaneKind::Ready, 0, true);
    for round in 0..u64::from(CANCEL_STREAK_LIMIT) {
        s.arrives(upper(100 + round, LaneKind::Cancel));
        s.comes(200 + round, LaneKind::Cancel, 0, true);
        s.arrives(upper(300 + round, LaneKind::Ready));
        let turns = [s.next(0), s.next(0), s.next(0)];
        assert_eq!(turns, [100 + round, 300 + round, 200 + round]);
    }
    for id in 400..400 + u64::from(CANCEL_STREAK_LIMIT) {
        s.arrives(upper(id, LaneKind::Cancel));
        assert_eq!(s.next(0), id);
    }
    s.comes(500, LaneKind::Cancel, 0, true);
    assert_eq!([s.next(0), s.next(0)], [1, 500]);
    s.comes(2, LaneKind::Ready, 0, true);
    s.comes(501, LaneKind::Cancel, 0, true);
    assert_eq!([s.next(0), s.next(0)], [501, 2]);
}

/// A thread that waits, as the rules of §8.2 and §8.3 see it.
#[derive(Clone, Copy, Debug)]
struct Waits {
    id: u64,
    lane: LaneKind,
    level: u8,
    /// The most that the thread's budget allows. It limits the level and no boost.
    ceiling: u8,
    boost: Option<u8>,
    severity: u8,
    deadline_ns: u64,
}

impl Waits {
    fn own(&self) -> u8 {
        self.level.min(self.ceiling)
    }

    fn effective(&self) -> u8 {
        self.boost.unwrap_or(0).max(self.own())
    }
}

const fn waits(id: u64, lane: LaneKind, level: u8, severity: u8, deadline_ms: u64) -> Waits {
    Waits {
        id,
        lane,
        level,
        ceiling: 7,
        boost: None,
        severity,
        deadline_ns: deadline_ms * 1_000_000,
    }
}

/// What a test saw, for the script of `fos-4r2k`, which has expectations of its own.
fn observed(name: &str, seen: impl core::fmt::Display) {
    if let Ok(run) = std::env::var("FOS_NUC03_RUN") {
        println!("wake {run} {name} {seen}");
    }
}

/// The turns of threads that all wait on one CPU, in one group, before the first turn. `threads`
/// is in the order in which they came. This is the text of the plan and knows no queue.
fn order_by_rules(threads: &[Waits]) -> Vec<u64> {
    let mut order = threads.to_vec();
    // The sort is stable, so whoever came first stays first among equals.
    order.sort_by_key(|t| {
        let holder = t.effective() > t.own();
        let lane = match t.lane {
            LaneKind::Cancel => (0, u64::from(u8::MAX - t.severity)),
            LaneKind::Timed => (1, t.deadline_ns),
            LaneKind::Ready => (2, 0),
        };
        (u8::MAX - t.effective(), !holder, lane)
    });
    order.iter().map(|t| t.id).collect()
}

/// Both schedulers with one CPU and one group.
fn one_cpu(slots: Option<usize>) -> [Box<dyn Turns>; 2] {
    let cpus = [CpuTopology::uniform(0, 0, 0)];
    let mut b = AllocBudget::unlimited();
    let mut whole = Scheduler::try_new(&cpus, 64, &mut b).unwrap();
    whole.add_group(1, 100, slots, &mut b).unwrap();
    let mut core = SchedCore::try_new(&cpus, 8, 512, &mut b).unwrap();
    core.add_group(1, 100, slots, &mut b).unwrap();
    let mut shared = SharedTurns {
        ports: vec![core.open_port(0, 0, &mut b).unwrap()],
        core,
        filler: 1000,
        now: 0,
        due: None,
        mask: AtomicIrqMask::new(false),
    };
    shared.fill(0);
    [Box::new(whole), Box::new(shared)]
}

/// Give both schedulers these threads. The answer is who has the turns, one after another.
fn turns_of(given: &[Waits], slots: Option<usize>) -> Vec<u64> {
    let [whole, shared] = one_cpu(slots).map(|mut s| {
        for t in given {
            s.arrives(ThreadSpec {
                cancel_severity: t.severity,
                budget_ceiling: t.ceiling,
                ..spec(t.id, 1, t.level, t.lane, 0, Some(t.deadline_ns))
            });
            if t.boost.is_some() {
                s.boosts(t.id, t.boost);
            }
        }
        given.iter().map(|_| s.next(0)).collect::<Vec<_>>()
    });
    assert_eq!(whole, shared, "the two schedulers differ for {given:?}");
    shared
}

/// The first turn that went to the wrong thread: its number, whose turn it was, and who had it.
fn first_wrong_turn(expected: &[u64], ran: &[u64]) -> Option<(usize, u64, u64)> {
    let mut turns = expected.iter().zip(ran).enumerate();
    turns.find_map(|(turn, (id, ran))| (id != ran).then_some((turn, *id, *ran)))
}

/// The same for each of the two schedulers.
fn wrong_turns(expected: &[u64], ran: &[Vec<u64>; 2]) -> [Option<(usize, u64, u64)>; 2] {
    ran.each_ref().map(|ran| first_wrong_turn(expected, ran))
}

/// The first turn at which the schedulers do not do what the rules want for `judged`.
fn first_fault(
    given: &[Waits],
    judged: &[Waits],
    slots: Option<usize>,
) -> Option<(usize, u64, u64)> {
    first_wrong_turn(&order_by_rules(judged), &turns_of(given, slots))
}

/// Who runs next, for every rule of the order at once. The order is written down by hand as well.
fn check_rule_order() {
    use LaneKind::{Cancel, Ready, Timed};
    let boosted = |t: Waits| Waits {
        boost: Some(4),
        ..t
    };
    let threads = [
        boosted(waits(1, Ready, 2, 0, 0)),
        waits(2, Ready, 4, 0, 0),
        waits(3, Timed, 4, 0, 9),
        waits(4, Timed, 4, 0, 3),
        waits(5, Cancel, 4, 1, 0),
        waits(6, Cancel, 4, 7, 0),
        waits(7, Cancel, 4, 7, 0),
        waits(8, Ready, 5, 0, 0),
        waits(9, Timed, 4, 0, 3),
        waits(10, Cancel, 3, 9, 0),
        boosted(waits(11, Timed, 2, 0, 5)),
        Waits {
            ceiling: 4,
            ..waits(12, Ready, 6, 0, 0)
        },
        Waits {
            ceiling: 3,
            boost: Some(5),
            ..waits(13, Ready, 6, 0, 0)
        },
    ];
    let turns = [Some(1), None].map(|slots| turns_of(&threads, slots));
    observed("order", format!("{turns:?}"));
    let order = [13, 8, 11, 1, 6, 7, 5, 4, 9, 3, 2, 12, 10];
    assert_eq!(order_by_rules(&threads), order);
    for slots in [Some(1), Some(2), None] {
        assert_eq!(first_fault(&threads, &threads, slots), None);
    }

    // The scheduler is told something else about one thread than the judge. The first wrong turn
    // must be found, and be the one that this difference makes.
    type Lie = (usize, fn(&mut Waits), (usize, u64, u64));
    let lies: [Lie; 8] = [
        (5, |t| t.lane = Ready, (4, 6, 7)),
        (3, |t| t.deadline_ns = 10_000_000, (7, 4, 9)),
        (0, |t| t.boost = None, (3, 1, 6)),
        (4, |t| t.severity = 9, (4, 6, 5)),
        (9, |t| t.level = 5, (1, 8, 10)),
        (1, |t| t.lane = Timed, (7, 4, 2)),
        (11, |t| t.ceiling = 7, (0, 13, 12)),
        (12, |t| t.boost = None, (0, 13, 8)),
    ];
    for (at, lie, wrong) in lies {
        let mut given = threads;
        lie(&mut given[at]);
        let found = first_fault(&given, &threads, Some(1));
        if at == 5 {
            observed("wrong-lane", format!("{found:?}"));
        }
        assert_eq!(found, Some(wrong), "{given:?}");
    }

    // Any other set. There are fewer cancellations than end a streak.
    let mut state = 0x9E37_79B9_u64;
    let mut below = move |n: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % n
    };
    for round in 0..200 {
        let threads: Vec<_> = (1..=2 + below(11))
            .map(|id| Waits {
                boost: (below(4) == 0).then_some(3 + below(3) as u8),
                ceiling: 3 + below(5) as u8,
                ..waits(
                    id,
                    [Cancel, Timed, Ready][below(3) as usize],
                    3 + below(3) as u8,
                    below(3) as u8,
                    1 + below(3),
                )
            })
            .collect();
        let slots = [None, Some(1), Some(2)][round % 3];
        let fault = first_fault(&threads, &threads, slots);
        assert_eq!(fault, None, "round {round}, {threads:?}");
    }
}

/// Whoever waits for a lock lends its level and no time (§8.3). Thread 3 holds the lock that thread 1
/// waits for. It runs before thread 2 only because of that, and its own budget and its own group pay.
/// When it has given the lock back, thread 1 pays for itself.
fn check_lent_level_costs_the_holder() {
    const HAS: u64 = 10_000_000;
    let mut bills = Vec::new();
    for mut s in loads(1, &[100, 100]) {
        let add = |s: &mut dyn Load, id, group, level| {
            let mut t = spec(id, group, level, LaneKind::Ready, 0, None);
            t.budget = BudgetMode::Own {
                remaining_ns: HAS,
                exhaustion: ExhaustionPolicy::Throttle,
            };
            s.add(t);
        };
        add(&mut *s, 1, 2, 5);
        assert_eq!(s.turn(0, 0), 1);
        assert_eq!(s.sleeps(), 1);
        add(&mut *s, 2, 2, 4);
        add(&mut *s, 3, 1, 3);
        assert_eq!(s.turn(0, 0), 2);
        s.lends(3, 5);
        assert_eq!(s.turn(0, 0), 3);
        assert_eq!(s.turn(0, 1_500_000), 3);
        let lent = (s.bill(3), s.bill(2));
        // Now nobody waits for it.
        s.lends(3, 0);
        s.wakes(1);
        assert_eq!(s.turn(0, 1_500_000), 1);
        assert_eq!(s.turn(0, 2_000_000), 1);
        bills.push([lent.0, lent.1, s.bill(1), s.bill(3)]);
    }
    observed("lent-level", format!("{bills:?}"));
    let due = [
        (8_500_000, 1_500_000),
        (HAS, 0),
        (9_500_000, 500_000),
        (8_500_000, 1_500_000),
    ];
    assert_eq!(bills, [due; 2]);
}

/// The holders of locks go first, but after a long run of theirs the others have a turn. That
/// one is whole: nobody of the same level ends it early. (`fos-dej1`)
fn check_holder_debt() {
    let limit = u64::from(CANCEL_STREAK_LIMIT);
    let ways = || {
        let slots = [Some(1), Some(2), None].into_iter();
        slots.flat_map(|slots| [LaneKind::Ready, LaneKind::Cancel].map(|lane| (slots, lane)))
    };
    for (slots, lane) in ways() {
        for (which, mut s) in ["Whole", "Shared"].into_iter().zip(one_cpu(slots)) {
            s.comes(1, LaneKind::Ready, 0, true);
            s.comes(2, LaneKind::Cancel, 0, true);
            for id in 10..=10 + limit {
                s.arrives(ThreadSpec {
                    base_priority: 3,
                    ..waiting(id, lane, 0, true)
                });
                s.boosts(id, Some(4));
            }
            let order: Vec<_> = (0..limit + 3).map(|_| s.next(0)).collect();
            if (slots, lane) == (Some(1), LaneKind::Ready) {
                observed(&format!("debt-{which}"), format!("{order:?}"));
            }
            let expected: Vec<_> = (10..10 + limit).chain([2, 10 + limit, 1]).collect();
            assert_eq!(order, expected, "slots {slots:?}, {lane:?}");
        }
    }

    // A holder, a cancelled thread and an ordinary one, and none of them ever stops. The turns
    // that the holder leaves go to the other two by the rule of the lanes, whatever the lane of
    // the holder: sixteen for the cancelled one, then one for the ordinary one. (`FOS-INV-25`)
    let row = limit + 1;
    for (slots, lane) in ways() {
        for mut s in loads_with(1, &[100], slots) {
            s.add(spec(1, 1, 4, LaneKind::Cancel, 0, None));
            s.add(spec(2, 1, 4, LaneKind::Ready, 0, None));
            s.add(spec(10, 1, 3, lane, 0, None));
            s.lends(10, 4);
            for turn in 0..2 * row * row {
                let has = match (turn % row == limit, turn / row % row == limit) {
                    (false, _) => 10,
                    (true, false) => 1,
                    (true, true) => 2,
                };
                // Whoever pays for the holder has a whole turn, whatever else it pays for.
                let begins = turn * DEFAULT_TIMESLICE_NS;
                let runs = [begins, begins + DEFAULT_TIMESLICE_NS / 4].map(|at| s.turn(0, at));
                assert_eq!(runs, [has; 2], "turn {turn}, slots {slots:?}, {lane:?}");
            }
        }
    }

    // One holder that never gives its boost back, and one ordinary thread.
    for (slots, lane) in ways() {
        for mut s in loads_with(1, &[100], slots) {
            s.add(spec(1, 1, 4, lane, 0, None));
            s.add(spec(10, 1, 3, LaneKind::Cancel, 0, None));
            s.lends(10, 4);
            for turn in 0..2 * (limit + 1) {
                let has = if turn % (limit + 1) == limit { 1 } else { 10 };
                let begins = turn * DEFAULT_TIMESLICE_NS;
                for part in 0..4 {
                    let runs = s.turn(0, begins + part * DEFAULT_TIMESLICE_NS / 4);
                    assert_eq!(
                        runs, has,
                        "turn {turn}, part {part}, slots {slots:?}, {lane:?}"
                    );
                }
            }
            // More urgent work does not wait for the end of such a turn.
            let begins = 2 * (limit + 1) * DEFAULT_TIMESLICE_NS;
            for turn in 0..limit {
                assert_eq!(s.turn(0, begins + turn * DEFAULT_TIMESLICE_NS), 10);
            }
            let begins = begins + limit * DEFAULT_TIMESLICE_NS;
            assert_eq!(s.turn(0, begins), 1);
            s.add(spec(3, 1, 5, LaneKind::Ready, 0, None));
            assert_eq!(s.turn(0, begins + DEFAULT_TIMESLICE_NS / 4), 3);
        }
    }
}

/// Whoever goes first sleeps after a moment, again and again, and takes the CPU back when it
/// wakes. So it cuts each turn of the others short. Such a turn goes on where it stopped, for as
/// many turns of the first one as if that one never slept, and then nobody cuts it any more. The
/// others take turns as if nobody were there. (`fos-dej1`)
fn check_turns_in_parts() {
    use LaneKind::{Cancel, Ready, Timed};
    const PART: u64 = 1000;
    let limit = u64::from(CANCEL_STREAK_LIMIT);
    let alone: fn(u64) -> u64 = |_| 1;
    let in_turn: fn(u64) -> u64 = |round| 1 + round % 2;
    // Sixteen for the cancelled one, then one for the ordinary one.
    let by_lane: fn(u64) -> u64 = |round| if round % 17 == 16 { 2 } else { 1 };
    let holder = spec(10, 1, 3, Ready, 0, None);
    let cancelled = spec(10, 1, 4, Cancel, 0, None);
    let cases: [(&ThreadSpec, &[LaneKind], _); 8] = [
        (&holder, &[Cancel], alone),
        (&holder, &[Ready], alone),
        (&holder, &[Cancel, Cancel], in_turn),
        (&holder, &[Timed, Timed], in_turn),
        (&holder, &[Ready, Ready], in_turn),
        (&holder, &[Cancel, Ready], by_lane),
        (&cancelled, &[Ready], alone),
        (&cancelled, &[Ready, Ready], in_turn),
    ];
    for (first, others, whose) in cases {
        let rounds = if others == [Cancel, Ready] { 35 } else { 5 };
        for slots in [Some(1), Some(2), None] {
            for mut s in loads_with(1, &[100], slots) {
                for (id, &lane) in (1..).zip(others) {
                    s.add(spec(id, 1, 4, lane, 0, Some(9_000_000)));
                }
                s.add(*first);
                if first.base_priority < 4 {
                    s.lends(10, 4);
                }
                let mut now = 0;
                for round in 0..rounds {
                    let at = format!("{first:?}, {others:?}, slots {slots:?}, round {round}");
                    let next = whose(round);
                    for turn in 1..=limit {
                        assert_eq!(s.turn(0, now), 10, "{at}, turn {turn}");
                        now += PART;
                        assert_eq!(s.turn(0, now), 10, "{at}, turn {turn}");
                        assert_eq!(s.sleeps(), 10, "{at}, turn {turn}");
                        assert_eq!(s.turn(0, now), next, "{at}, turn {turn}");
                        s.wakes(10);
                        now += PART;
                        let has = if turn == limit { next } else { 10 };
                        assert_eq!(s.turn(0, now), has, "{at}, turn {turn}");
                    }
                    // All parts together are one slice.
                    now += DEFAULT_TIMESLICE_NS - limit * PART - 1;
                    assert_eq!(s.turn(0, now), next, "{at}");
                    now += 1;
                }
            }
        }
    }
}

/// The same, but the holder has CPU 1 and wants the only slot back, which the others have on CPU 0.
fn check_slot_in_parts() {
    const PART: u64 = 1000;
    let limit = u64::from(CANCEL_STREAK_LIMIT);
    for lane in [LaneKind::Cancel, LaneKind::Ready] {
        let mut s = shared_turns(2, &[100], Some(1));
        s.add(stays(10, 3, LaneKind::Ready, 1));
        s.lends(10, 4);
        s.look(1, 0);
        s.add(stays(1, 4, lane, 0));
        s.add(stays(2, 4, lane, 0));
        let runs = |s: &SharedTurns, cpu: usize| s.ports[cpu].current().map(|t| t.id);
        let mut now = 0;
        for round in 0..5 {
            let next = 1 + round % 2;
            for turn in 1..=limit {
                let at = format!("{lane:?}, round {round}, turn {turn}");
                (0..2).for_each(|cpu| s.look(cpu, now));
                assert_eq!((runs(&s, 0), runs(&s, 1)), (None, Some(10)), "{at}");
                now += PART;
                s.look(1, now);
                assert_eq!(sleeps(&mut s, 1), 10, "{at}");
                [1, 0].into_iter().for_each(|cpu| s.look(cpu, now));
                assert_eq!((runs(&s, 0), runs(&s, 1)), (Some(next), None), "{at}");
                s.wakes(10);
                now += PART;
                [1, 0, 1].into_iter().for_each(|cpu| s.look(cpu, now));
                let has = if turn == limit {
                    (Some(next), None)
                } else {
                    (None, Some(10))
                };
                assert_eq!((runs(&s, 0), runs(&s, 1)), has, "{at}");
            }
            now += DEFAULT_TIMESLICE_NS - limit * PART - 1;
            s.look(0, now);
            assert_eq!(runs(&s, 0), Some(next), "{lane:?}, round {round}");
            now += 1;
        }
    }
}

/// More urgent work cuts a turn short. The thread keeps its place in the queue and in the sweep,
/// and whoever comes meanwhile goes after it.
fn check_place_after_a_cut() {
    use LaneKind::{Cancel, Ready, Timed};
    let quarter = DEFAULT_TIMESLICE_NS / 4;
    for lane in [Cancel, Timed, Ready] {
        let waits = |id, severity| ThreadSpec {
            cancel_severity: severity,
            ..spec(id, 1, 4, lane, 0, Some(9_000_000))
        };
        for (which, mut s) in loads(1, &[100]).into_iter().enumerate() {
            s.add(waits(1, 1));
            s.add(waits(2, 1));
            assert_eq!(s.turn(0, 0), 1, "{lane:?}, {which}");
            // It is cancelled more severely, but too late for this sweep.
            s.add(waits(3, 9));
            s.add(spec(9, 1, 5, Ready, 0, None));
            assert_eq!(s.turn(0, quarter), 9, "{lane:?}, {which}");
            assert_eq!(s.sleeps(), 9);
            let looks = [(1, 1), (4, 2), (8, 3), (12, 1)].map(|(begins, next)| {
                let before = s.turn(0, begins * quarter);
                (before, s.turn(0, (begins + 3) * quarter - 1), next)
            });
            let right = looks
                .iter()
                .all(|(one, two, next)| one == next && two == next);
            assert!(right, "{lane:?}, {which}: {looks:?}");
        }
    }
}

/// A group that has waited too long has a turn, and more urgent work cuts it short. It still has
/// the rest of it before the groups go on by their clocks.
fn check_floor_after_a_cut() {
    use LaneKind::Ready;
    let quarter = DEFAULT_TIMESLICE_NS / 4;
    for (which, mut s) in loads(2, &[100, 100]).into_iter().enumerate() {
        for (id, group, cpu) in [(1, 1, 0), (2, 2, 0), (3, 2, 1)] {
            s.add(ThreadSpec {
                group,
                ..stays(id, 4, Ready, cpu)
            });
        }
        // Thread 3 uses up the share of group 2, so thread 2 has only the turns of the floor.
        let mut slice = 0;
        let mut turns = 0;
        while turns < 3 {
            assert!(slice < 10_000, "thread 2 waits for ever, {which}");
            let runs = [0, 1].map(|cpu| s.turn(cpu, slice * DEFAULT_TIMESLICE_NS));
            assert_eq!(runs[1], 3);
            turns += u64::from(runs[0] == 2);
            slice += 1;
        }
        let begins = (slice - 1) * DEFAULT_TIMESLICE_NS;
        s.add(stays(9, 5, Ready, 0));
        assert_eq!(s.turn(0, begins + quarter), 9, "{which}");
        assert_eq!(s.sleeps(), 9);
        let rest = [quarter, 4 * quarter - 1, 4 * quarter].map(|at| s.turn(0, begins + at));
        assert_eq!(rest, [2, 2, 1], "{which}");
    }
}

/// The turn that pays the debt of a lock holder is cut short. It is still due, before the holder
/// has another one.
fn check_debt_after_a_cut() {
    use LaneKind::Ready;
    let limit = u64::from(CANCEL_STREAK_LIMIT);
    let quarter = DEFAULT_TIMESLICE_NS / 4;
    for (which, mut s) in loads(1, &[100]).into_iter().enumerate() {
        s.add(spec(1, 1, 4, Ready, 0, None));
        s.add(spec(10, 1, 3, Ready, 0, None));
        s.lends(10, 4);
        for turn in 0..limit {
            let runs = s.turn(0, turn * DEFAULT_TIMESLICE_NS);
            assert_eq!(runs, 10, "turn {turn}, {which}");
        }
        let begins = limit * DEFAULT_TIMESLICE_NS;
        assert_eq!(s.turn(0, begins), 1, "{which}");
        s.add(spec(9, 1, 5, Ready, 0, None));
        assert_eq!(s.turn(0, begins + quarter), 9, "{which}");
        assert_eq!(s.sleeps(), 9);
        let rest = [quarter, 4 * quarter - 1, 4 * quarter].map(|at| s.turn(0, begins + at));
        assert_eq!(rest, [1, 1, 10], "{which}");
    }

    // Cancelled thread 20 has used up its row too. The turn that pays both debts is safe from both
    // until it ends, also after a cut.
    for (which, mut s) in loads(1, &[100]).into_iter().enumerate() {
        s.add(spec(1, 1, 4, Ready, 0, None));
        s.add(spec(20, 1, 4, LaneKind::Cancel, 0, None));
        s.add(spec(10, 1, 3, Ready, 0, None));
        s.lends(10, 4);
        let mut begins = 0;
        for round in 0..=limit {
            for _ in 0..limit {
                assert_eq!(s.turn(0, begins), 10, "round {round}, {which}");
                begins += DEFAULT_TIMESLICE_NS;
            }
            let due = if round < limit { 20 } else { 1 };
            assert_eq!(s.turn(0, begins), due, "round {round}, {which}");
            begins += DEFAULT_TIMESLICE_NS;
        }
        begins -= DEFAULT_TIMESLICE_NS;
        s.add(spec(9, 1, 5, Ready, 0, None));
        assert_eq!(s.turn(0, begins + quarter), 9, "{which}");
        assert_eq!(s.sleeps(), 9);
        let rest = [quarter, 4 * quarter - 1, 4 * quarter].map(|at| s.turn(0, begins + at));
        assert_eq!(rest, [1, 1, 10], "{which}");
    }
}

/// A thread has waited too long on CPU 1, and CPU 0 takes it. If its turn there is cut short, it
/// has not waited any more, and the clocks say who goes on.
fn check_wait_after_a_theft() {
    use LaneKind::Ready;
    use fos_nucleus_sched::{CLOCK_TURN_LIMIT, GROUP_WAIT_NS};
    let wait = (GROUP_WAIT_NS / DEFAULT_TIMESLICE_NS).max(u64::from(CLOCK_TURN_LIMIT)) + 1;
    let quarter = DEFAULT_TIMESLICE_NS / 4;
    for (which, mut s) in loads(2, &[300, 100]).into_iter().enumerate() {
        for new in [
            stays(1, 4, Ready, 0),
            // It never runs, but because of it group 1 never sleeps.
            stays(4, 4, Ready, 1),
            ThreadSpec {
                group: 2,
                ..stays(3, 5, Ready, 1)
            },
            ThreadSpec {
                group: 2,
                ..spec(2, 2, 4, Ready, 1, None)
            },
        ] {
            s.add(new);
        }
        for slice in 0..=wait {
            let runs = [0, 1].map(|cpu| s.turn(cpu, slice * DEFAULT_TIMESLICE_NS));
            assert_eq!(runs, [1, 3], "slice {slice}, {which}");
        }
        let begins = wait * DEFAULT_TIMESLICE_NS;
        assert_eq!(s.sleeps(), 1);
        assert_eq!(s.turn(0, begins), 2, "CPU 0 takes it, {which}");
        s.wakes(1);
        s.add(stays(9, 5, Ready, 0));
        assert_eq!(s.turn(0, begins + 3 * quarter), 9, "{which}");
        assert_eq!(s.sleeps(), 9);
        assert_eq!(s.turn(0, begins + 3 * quarter), 1, "{which}");
    }
}

/// A thread runs because another one called it, and this turn is cut short. It goes on with the rest
/// of the turn, before those that waited already. It has waited since the call.
fn check_cut_after_a_call() {
    use LaneKind::Ready;
    use fos_nucleus_sched::{CLOCK_TURN_LIMIT, GROUP_WAIT_NS};
    let quarter = DEFAULT_TIMESLICE_NS / 4;
    let mut s = caller_and_server(1, None, stays(2, 4, Ready, 0));
    s.add(stays(3, 4, Ready, 0));
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    let begins = s.now;
    assert_eq!(calls(&mut s, 0, 2, begins + 1), Ok(true));
    s.add(stays(9, 5, Ready, 0));
    s.look(0, begins + quarter);
    assert_eq!(sleeps(&mut s, 0), 9);
    assert_eq!(looks(&mut s, 0), (Some(2), 0));
    let end = begins + DEFAULT_TIMESLICE_NS;
    assert_eq!(s.due, Some(end), "the turn that thread 1 had begun");
    s.look(0, end);
    assert_eq!(s.ports[0].current().map(|t| t.id), Some(3));

    // Group 2 has used its share on CPU 1, so the turn after the cut is one of group 1.
    let of_two = |new| ThreadSpec { group: 2, ..new };
    let mut s = caller_and_server(2, None, of_two(stays(2, 4, Ready, 0)));
    s.add(of_two(stays(4, 4, Ready, 1)));
    s.add(stays(3, 4, Ready, 0));
    let slices = (GROUP_WAIT_NS / DEFAULT_TIMESLICE_NS).max(2 * u64::from(CLOCK_TURN_LIMIT)) + 2;
    let begins = s.now;
    for slice in 0..=slices {
        (0..2).for_each(|cpu| s.look(cpu, begins + slice * DEFAULT_TIMESLICE_NS));
        assert_eq!(s.ports[1].current().map(|t| t.id), Some(4));
    }
    let caller = s.ports[0].current().unwrap().id;
    let begins = s.now;
    assert_eq!(calls(&mut s, 0, 2, begins + 1), Ok(true));
    s.add(stays(9, 5, Ready, 0));
    s.look(0, begins + 3 * quarter);
    assert_eq!(sleeps(&mut s, 0), 9);
    let next = if caller == 1 { 3 } else { 1 };
    assert_eq!(looks(&mut s, 0).0, Some(next));
}

/// The holder of a lock sleeps for a moment again and again and cuts the turn of a cancelled
/// thread short each time. That thread goes on before one that came after it had begun, however
/// severely the other one is cancelled.
fn check_newcomer_after_cuts() {
    const PART: u64 = 1000;
    for lane in [LaneKind::Cancel, LaneKind::Ready] {
        for (which, mut s) in loads(1, &[100]).into_iter().enumerate() {
            let cancelled = |id, severity| ThreadSpec {
                cancel_severity: severity,
                ..spec(id, 1, 4, LaneKind::Cancel, 0, None)
            };
            s.add(spec(10, 1, 3, lane, 0, None));
            s.lends(10, 4);
            assert_eq!(s.turn(0, 0), 10);
            assert_eq!(s.sleeps(), 10);
            s.add(cancelled(1, 1));
            assert_eq!(s.turn(0, 0), 1);
            s.add(cancelled(2, 9));
            let (mut now, mut ran, mut cuts) = (PART, PART, 0);
            // The holder has had one turn before the first cut.
            while cuts + 1 < CANCEL_STREAK_LIMIT {
                s.wakes(10);
                assert_eq!(s.turn(0, now), 10, "cut {cuts}, {lane:?}, {which}");
                now += PART;
                assert_eq!(s.turn(0, now), 10);
                assert_eq!(s.sleeps(), 10);
                cuts += 1;
                assert_eq!(s.turn(0, now), 1, "cut {cuts}, {lane:?}, {which}");
                now += PART;
                ran += PART;
            }
            // Now it owes the others a turn that it does not cut short.
            s.wakes(10);
            let rest = DEFAULT_TIMESLICE_NS - ran;
            let looks = [0, rest - 1, rest].map(|after| s.turn(0, now + after));
            assert_eq!(looks, [1, 1, 10], "{lane:?}, {which}");
            assert_eq!(s.sleeps(), 10);
            assert_eq!(s.turn(0, now + rest), 2, "{lane:?}, {which}");
        }
    }
}

/// A cancelled thread runs with a donated priority and gives it back within the turn. At its own
/// level it has no place in a sweep because of that, so a more severe cancellation goes first.
fn check_sweep_of_another_level() {
    const PART: u64 = 1000;
    for (which, mut s) in loads(1, &[100]).into_iter().enumerate() {
        let cancelled = |id, severity| ThreadSpec {
            cancel_severity: severity,
            ..spec(id, 1, 4, LaneKind::Cancel, 0, None)
        };
        s.add(cancelled(2, 0));
        s.lends(2, 5);
        s.add(cancelled(1, 9));
        assert_eq!(s.turn(0, 0), 2);
        s.lends(2, 0);
        s.add(spec(9, 1, 6, LaneKind::Ready, 0, None));
        assert_eq!(s.turn(0, PART), 9);
        assert_eq!(s.sleeps(), 9);
        assert_eq!(s.turn(0, PART), 1, "{which}");
    }
}

/// Each of two CPUs has the holder of a lock that has to stay there and sleeps now and then. A
/// third thread runs on either only until the holder there wakes. After as many cuts as in one
/// place it has a turn that nobody takes away, wherever it is then.
fn check_cuts_on_two_cpus() {
    use LaneKind::{Cancel, Ready};
    const PART: u64 = 1000;
    for lane in [Cancel, Ready] {
        for (which, mut s) in loads(2, &[100]).into_iter().enumerate() {
            for cpu in [0, 1] {
                s.add(stays(10 + cpu as u64, 3, Ready, cpu));
                s.lends(10 + cpu as u64, 4);
                assert_eq!(s.turn(cpu, 0), 10 + cpu as u64);
            }
            s.add(spec(1, 1, 4, lane, 1, None));
            assert_eq!(s.turn(1, 0), 11);
            let (mut now, mut ran, mut cuts) = (0, 0, 0);
            for cpu in [0, 1].into_iter().cycle() {
                let at = format!("cut {cuts}, {lane:?}, {which}");
                assert_eq!(s.sleeps_on(cpu), 10 + cpu as u64, "{at}");
                assert_eq!(s.turn(cpu, now), 1, "{at}");
                now += PART;
                ran += PART;
                s.wakes(10 + cpu as u64);
                if s.turn(cpu, now) == 1 {
                    let rest = DEFAULT_TIMESLICE_NS - ran;
                    assert_eq!(s.turn(cpu, now + rest - 1), 1, "{at}");
                    assert_eq!(s.turn(cpu, now + rest), 10 + cpu as u64, "{at}");
                    break;
                }
                cuts += 1;
                assert!(cuts <= CANCEL_STREAK_LIMIT, "{lane:?}, {which}");
                s.turn(1 - cpu, now);
            }
            assert_eq!(cuts, CANCEL_STREAK_LIMIT, "{lane:?}, {which}");
        }
    }
}

/// Two slots, a thread on CPU 0 and the holders of two locks on CPUs 1 and 2. Whenever the thread
/// has a slot, one of the holders wants it or sleeps for a moment, so that the other one starts a
/// new row. The thread still has a whole turn, after a number of theirs that can be worked out.
fn check_slot_debt_across_cpus() {
    const PART: u64 = 1000;
    let row = u64::from(CANCEL_STREAK_LIMIT) + 1;
    for lane in [LaneKind::Cancel, LaneKind::Ready] {
        let [_, mut s] = loads_with(3, &[100], Some(2));
        for id in [1, 2] {
            s.add(stays(id, 3, LaneKind::Ready, id as usize));
            s.lends(id, 4);
        }
        s.add(stays(10, 4, lane, 0));
        let (mut now, mut ran, mut turns) = (0, 0, 0);
        let mut asleep = None;
        while ran < DEFAULT_TIMESLICE_NS {
            let mut runs = [None; 3];
            for _ in 0..3 {
                runs = [0, 1, 2].map(|cpu| s.runs(cpu, now));
            }
            if runs[0].is_none() {
                now += DEFAULT_TIMESLICE_NS;
                turns += 1;
                assert!(
                    turns <= 2 * row * row,
                    "{lane:?}: {ran} ns in {turns} turns"
                );
                continue;
            }
            now += PART;
            ran += PART;
            if let Some(id) = asleep.take() {
                s.wakes(id);
            } else if let Some(id) = runs[1].or(runs[2]) {
                asleep = Some(s.sleeps_on(id as usize));
                assert_eq!(asleep, Some(id));
            }
        }
        println!("slot debt, {lane:?}: {turns} turns of the holders");
    }
}

/// A place in a sweep is one at a level. A thread keeps it when it goes to another level and when
/// its turn there is cut short. It loses it when it begins a turn at that level.
fn check_places_in_a_sweep() {
    const PART: u64 = 1000;
    let cancelled = |id, severity| ThreadSpec {
        cancel_severity: severity,
        ..spec(id, 1, 4, LaneKind::Cancel, 0, None)
    };
    // Threads 2 and 3 wait at level 5 when a sweep begins there with 3.
    let sweep_above = |s: &mut Box<dyn Load>, now| {
        for (id, severity) in [(3, 9), (2, 0)] {
            s.add(cancelled(id, severity));
            s.lends(id, 5);
        }
        assert_eq!(s.turn(0, now), 3);
    };
    for which in 0..2 {
        let new = || loads(1, &[100]).into_iter().nth(which).unwrap();

        let mut s = new();
        sweep_above(&mut s, 0);
        s.lends(2, 0);
        s.add(cancelled(1, 9));
        assert_eq!(s.sleeps(), 3);
        assert_eq!(s.turn(0, PART), 1, "2 has no place at level 4, {which}");

        let mut s = new();
        sweep_above(&mut s, 0);
        s.lends(2, 0);
        assert_eq!(s.turn(0, PART), 3);
        s.lends(2, 5);
        s.add(cancelled(4, 9));
        s.lends(4, 5);
        assert_eq!(s.sleeps(), 3);
        assert_eq!(s.turn(0, PART), 2, "it has its place again, {which}");

        // Now the sweep is one at level 4. Thread 2 begins a turn at level 5 and is cut short.
        let mut s = new();
        s.add(cancelled(1, 9));
        s.add(cancelled(2, 0));
        assert_eq!(s.turn(0, 0), 1);
        s.lends(2, 5);
        assert_eq!(s.turn(0, PART), 2);
        s.add(spec(9, 1, 6, LaneKind::Ready, 0, None));
        assert_eq!(s.turn(0, 2 * PART), 9);
        s.lends(2, 0);
        s.add(cancelled(3, 9));
        assert_eq!(s.sleeps(), 9);
        assert_eq!(s.turn(0, 2 * PART), 1, "{which}");
        let end = PART + DEFAULT_TIMESLICE_NS;
        assert_eq!(s.turn(0, end - 1), 1, "{which}");
        assert_eq!(s.turn(0, end), 2, "before 3, {which}");

        // It has begun a turn at level 5, so it has no place there any more.
        let mut s = new();
        s.add(cancelled(1, 9));
        assert_eq!(s.turn(0, 0), 1);
        sweep_above(&mut s, PART);
        assert_eq!(s.sleeps(), 3);
        assert_eq!(s.turn(0, PART), 2);
        s.lends(2, 0);
        assert_eq!(s.turn(0, 2 * PART), 1, "2 falls below 1, {which}");
        s.wakes(3);
        s.lends(2, 5);
        assert_eq!(s.turn(0, 2 * PART), 3, "{which}");
    }
}

/// What a turn pays at one level protects it only there, and a turn that began at another level
/// pays no debt of this one.
fn check_debts_of_another_level() {
    use LaneKind::{Cancel, Ready};
    const PART: u64 = 1000;
    const SLICE: u64 = DEFAULT_TIMESLICE_NS;
    let limit = u64::from(CANCEL_STREAK_LIMIT);
    for (which, mut s) in loads(1, &[100]).into_iter().enumerate() {
        s.add(spec(1, 1, 4, Ready, 0, None));
        s.add(spec(10, 1, 3, Ready, 0, None));
        s.lends(10, 4);
        for turn in 0..limit {
            assert_eq!(s.turn(0, turn * SLICE), 10, "turn {turn}, {which}");
        }
        assert_eq!(s.turn(0, limit * SLICE), 1, "{which}");
        s.add(spec(20, 1, 4, Cancel, 0, None));
        assert_eq!(s.turn(0, limit * SLICE + PART), 1, "a whole turn, {which}");
        s.lends(1, 5);
        s.lends(20, 5);
        assert_eq!(s.turn(0, limit * SLICE + 2 * PART), 20, "{which}");
    }
    for which in 0..4 {
        let mut s = loads(1, &[100]).into_iter().nth(which % 2).unwrap();
        // Thread 1 may have a donated priority at level 4 already.
        let donated = which >= 2;
        s.add(spec(1, 1, 4 - u8::from(donated), Ready, 0, None));
        if donated {
            s.lends(1, 4);
        }
        assert_eq!(s.turn(0, 0), 1);
        s.add(spec(20, 1, 4, Cancel, 0, None));
        s.lends(20, 5);
        for turn in 0..limit {
            assert_eq!(s.turn(0, PART + turn * SLICE), 20, "turn {turn}, {which}");
        }
        s.lends(1, 5);
        s.add(spec(30, 1, 4, Ready, 0, None));
        s.lends(30, 5);
        // Thread 1 goes on with a turn from level 4, and 30 has the one that is due.
        let end = (limit + 1) * SLICE;
        let next = [PART + limit * SLICE, end - 1, end, end + SLICE].map(|at| s.turn(0, at));
        assert_eq!(next, [1, 1, 30, 20], "{which}");
    }
}

/// While a turn waits to go on, others of its queue are stolen. None of them goes before it on
/// its own CPU, so it can still be cut short.
fn check_thefts_are_no_turns_of_others() {
    use LaneKind::Ready;
    const PART: u64 = 1000;
    for (which, mut s) in loads(2, &[100]).into_iter().enumerate() {
        s.add(stays(1, 4, Ready, 1));
        assert_eq!(s.turn(1, 0), 1);
        s.add(stays(10, 3, Ready, 1));
        s.lends(10, 4);
        assert_eq!(s.turn(1, PART), 10);
        for id in 20..20 + u64::from(CANCEL_STREAK_LIMIT) {
            s.add(spec(id, 1, 4, Ready, 1, None));
            assert_eq!(s.turn(1, PART), 10, "{which}");
            assert_eq!(s.turn(0, PART), id, "{which}");
            assert_eq!(s.sleeps(), id);
        }
        assert_eq!(s.sleeps_on(1), 10);
        assert_eq!(s.turn(1, PART), 1, "{which}");
        s.wakes(10);
        assert_eq!(s.turn(1, 2 * PART), 10, "{which}");
    }
}

/// How long a group has waited while its turn was cut short, and what the parts of a turn count.
fn check_wait_of_an_open_turn() {
    use LaneKind::Ready;
    use fos_nucleus_sched::{CLOCK_TURN_LIMIT, GROUP_WAIT_NS};
    const PART: u64 = 1000;
    const SLICE: u64 = DEFAULT_TIMESLICE_NS;
    let begins = u64::from(CLOCK_TURN_LIMIT + 2) * SLICE;
    for beside in [false, true] {
        for (which, mut s) in loads(1, &[100, 100]).into_iter().enumerate() {
            let at = format!("with thread 3: {beside}, {which}");
            s.add(spec(1, 1, 4, Ready, 0, None));
            if beside {
                s.add(spec(3, 1, 4, Ready, 0, None));
            }
            for now in (0..begins).step_by(SLICE as usize) {
                s.turn(0, now);
            }
            assert_eq!(s.turn(0, begins), 1, "{at}");
            // Group 2 comes after this turn has begun, and before it is cut short.
            assert_eq!(s.turn(0, begins + PART), 1, "{at}");
            s.add(spec(2, 2, 4, Ready, 0, None));
            assert_eq!(s.turn(0, begins + PART), 1, "{at}");
            s.add(spec(9, 1, 5, Ready, 0, None));
            assert_eq!(s.turn(0, begins + 2 * PART), 9, "{at}");
            let now = begins + 2 * PART + GROUP_WAIT_NS;
            assert_eq!(s.turn(0, now), 9, "{at}");
            assert_eq!(s.sleeps(), 9);
            // Group 1 has waited longer, and so it is until this turn ends, although it is cut
            // short again. After that the clocks choose, and they are for group 2.
            assert_eq!(s.turn(0, now), 1, "{at}");
            s.wakes(9);
            assert_eq!(s.turn(0, now + PART), 9, "{at}");
            assert_eq!(s.sleeps(), 9);
            let end = now + SLICE - 2 * PART;
            let next = [now + PART, end - 1, end].map(|at| s.turn(0, at));
            assert_eq!(next, [1, 1, 2], "{at}");
        }
    }
    // One turn in many parts counts once, so group 2 is not due although it waits for so long.
    for (which, mut s) in loads(1, &[300, 100, 100]).into_iter().enumerate() {
        s.add(spec(2, 2, 4, Ready, 0, None));
        assert_eq!(s.turn(0, 0), 2);
        s.add(spec(1, 1, 4, Ready, 0, None));
        assert_eq!(s.turn(0, PART), 2);
        assert_eq!(s.turn(0, SLICE), 1, "{which}");
        let mut now = SLICE;
        s.add(spec(9, 3, 5, Ready, 0, None));
        for _ in 0..CLOCK_TURN_LIMIT {
            now += PART;
            assert_eq!(s.turn(0, now), 9, "{which}");
            now += GROUP_WAIT_NS / u64::from(CLOCK_TURN_LIMIT);
            assert_eq!(s.turn(0, now), 9, "{which}");
            assert_eq!(s.sleeps(), 9);
            assert_eq!(s.turn(0, now), 1, "{which}");
            s.wakes(9);
        }
        assert_eq!(s.turn(0, now), 9, "{which}");
        assert_eq!(s.sleeps(), 9);
        assert_eq!(s.turn(0, now), 1, "{which}");
        let rest = SLICE - u64::from(CLOCK_TURN_LIMIT) * PART;
        assert_eq!(s.turn(0, now + rest), 1, "a new turn, {which}");
    }
}

/// CPU 0 has taken a thread from CPU 1, where many have come and gone. When it falls back to its
/// own level, it has come to CPU 0 before whoever comes then.
fn check_place_after_a_theft() {
    use LaneKind::Ready;
    for (which, mut s) in loads(2, &[100]).into_iter().enumerate() {
        s.add(stays(5, 6, Ready, 1));
        for _ in 0..8 {
            assert_eq!(s.turn(1, 0), 5);
            assert_eq!(s.sleeps_on(1), 5);
            s.wakes(5);
        }
        assert_eq!(s.turn(1, 0), 5);
        s.add(spec(2, 1, 3, Ready, 1, None));
        s.lends(2, 4);
        assert_eq!(s.turn(1, 0), 5);
        assert_eq!(s.turn(0, 0), 2, "{which}");
        s.lends(2, 0);
        s.add(stays(3, 3, Ready, 0));
        assert_eq!(s.turn(0, 1000), 2, "{which}");
    }
}

/// A thread that a call has started has a new place. When it falls back to its own level, those
/// that waited there before the call go first.
fn check_place_after_a_call() {
    use LaneKind::Ready;
    let mut s = shared_turns(1, &[100], None);
    s.add(stays(2, 3, Ready, 0));
    s.lends(2, 4);
    assert_eq!(looks(&mut s, 0), (Some(2), 0));
    assert_eq!(sleeps(&mut s, 0), 2);
    s.add(stays(1, 4, Ready, 0));
    s.add(stays(3, 3, Ready, 0));
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    let now = s.now + 1;
    assert_eq!(calls(&mut s, 0, 2, now), Ok(true));
    assert_eq!(looks(&mut s, 0), (Some(2), 0));
    takes_back(&s, 2);
    assert_eq!(looks(&mut s, 0).0, Some(3));
}

/// Every CPU looks until nothing changes, and somebody has the only slot.
fn has_the_slot(s: &mut SharedTurns) -> Option<u64> {
    let mut runs = Vec::new();
    for _ in 0..3 {
        runs = (0..s.ports.len()).map(|cpu| looks(s, cpu).0).collect();
    }
    let mut runs = runs.into_iter().flatten();
    let one = runs.next();
    assert_eq!(runs.next(), None, "beside {one:?}");
    one
}

/// The holder of a lock of a higher level takes the slot of a thread again and again. No equal
/// has gone before that thread, so an equal claim still cuts it short.
fn check_slot_claims_of_a_higher_level() {
    use LaneKind::Ready;
    let mut s = shared_turns(2, &[100], Some(1));
    s.add(stays(1, 4, Ready, 0));
    assert_eq!(has_the_slot(&mut s), Some(1));
    s.add(stays(2, 3, Ready, 1));
    for (level, turns) in [(5, CANCEL_STREAK_LIMIT), (4, 1)] {
        s.lends(2, level);
        for turn in 0..turns {
            let at = format!("level {level}, turn {turn}");
            assert_eq!(has_the_slot(&mut s), Some(2), "{at}");
            assert_eq!(sleeps(&mut s, 1), 2);
            assert_eq!(has_the_slot(&mut s), Some(1), "{at}");
            s.wakes(2);
        }
    }

    // Cancelled holders of its own level on two other CPUs share these claims. Each of the two
    // could go on, but so many equals have gone before thread 1 that none cuts it short any more.
    let mut s = shared_turns(3, &[100], Some(1));
    s.add(stays(1, 4, Ready, 0));
    assert_eq!(has_the_slot(&mut s), Some(1));
    for turn in 0..CANCEL_STREAK_LIMIT {
        let cpu = 1 + turn as usize % 2;
        let id = 1 + cpu as u64;
        if turn < 2 {
            s.add(stays(id, 3, LaneKind::Cancel, cpu));
            s.lends(id, 4);
        } else {
            s.wakes(id);
        }
        assert_eq!(has_the_slot(&mut s), Some(id), "turn {turn}");
        assert_eq!(sleeps(&mut s, cpu), id);
        assert_eq!(has_the_slot(&mut s), Some(1), "turn {turn}");
    }
    s.wakes(2);
    assert_eq!(has_the_slot(&mut s), Some(1));
    s.now += DEFAULT_TIMESLICE_NS;
    assert_eq!(has_the_slot(&mut s), Some(2));
}

/// Four CPUs and one slot. Who gets it next: the strongest claim, then the turn that a claim has
/// cut short, then the next CPU in turn. Thread 2 on CPU 1 holds a lock.
fn check_slots_in_turn() {
    use LaneKind::Ready;
    let new = |first_level| {
        let mut s = shared_turns(4, &[100], Some(1));
        s.add(stays(1, 4, Ready, 0));
        s.lends(1, first_level);
        assert_eq!(has_the_slot(&mut s), Some(1));
        s.add(stays(3, 4, Ready, 2));
        s.add(stays(4, 4, Ready, 3));
        assert_eq!(has_the_slot(&mut s), Some(1));
        s
    };
    let holder = |s: &mut SharedTurns| {
        s.add(stays(2, 3, Ready, 1));
        s.lends(2, 4);
    };
    let ends = |s: &mut SharedTurns| {
        s.now += DEFAULT_TIMESLICE_NS;
        has_the_slot(s)
    };

    let mut s = new(4);
    holder(&mut s);
    assert_eq!(has_the_slot(&mut s), Some(2));
    assert_eq!(sleeps(&mut s, 1), 2);
    assert_eq!(has_the_slot(&mut s), Some(1), "its turn is still open");
    let next = [ends(&mut s), ends(&mut s), ends(&mut s), ends(&mut s)];
    assert_eq!(next, [Some(3), Some(4), Some(1), Some(3)]);

    // CPU 0 is the last that gets the slot in turn. Then nobody wants it, and CPU 3 takes it.
    for (cpu, next) in [(2, Some(4)), (3, Some(1)), (0, None)] {
        sleeps(&mut s, cpu);
        assert_eq!(has_the_slot(&mut s), next);
    }
    s.wakes(4);
    assert_eq!(has_the_slot(&mut s), Some(4));
    s.wakes(1);
    s.wakes(3);
    assert_eq!(has_the_slot(&mut s), Some(4));
    s.wakes(2);
    assert_eq!(has_the_slot(&mut s), Some(2));
    assert_eq!(sleeps(&mut s, 1), 2);
    assert_eq!(has_the_slot(&mut s), Some(4));
    assert_eq!(ends(&mut s), Some(3), "behind CPU 0, not behind CPU 3");

    // Thread 14 on CPU 3 holds a lock too, and claims while the turn of thread 3 is open.
    s.wakes(2);
    assert_eq!(has_the_slot(&mut s), Some(2));
    s.add(stays(14, 3, Ready, 3));
    s.lends(14, 4);
    assert_eq!(has_the_slot(&mut s), Some(2));
    assert_eq!(sleeps(&mut s, 1), 2);
    assert_eq!(looks(&mut s, 1), (None, 1 << 3), "the claim goes first");
    assert_eq!(has_the_slot(&mut s), Some(14));
    assert_eq!(sleeps(&mut s, 3), 14);
    assert_eq!(has_the_slot(&mut s), Some(3));

    // Of two equal claims the one of the first CPU goes first, whichever came first.
    let mut s = new(4);
    s.add(stays(14, 3, Ready, 3));
    s.lends(14, 4);
    assert_eq!(looks(&mut s, 3), (None, 1));
    holder(&mut s);
    assert_eq!(looks(&mut s, 1), (None, 1));
    assert_eq!(has_the_slot(&mut s), Some(2));
    assert_eq!(sleeps(&mut s, 1), 2);
    assert_eq!(has_the_slot(&mut s), Some(14));

    // The claim comes just when the turn is over, and then nothing is left to go on with.
    let mut s = new(4);
    s.tick(0);
    let end = s.due.unwrap();
    holder(&mut s);
    s.look(1, end - 1);
    s.look(0, end);
    assert_eq!(has_the_slot(&mut s), Some(2));
    assert_eq!(sleeps(&mut s, 1), 2);
    assert_eq!(has_the_slot(&mut s), Some(3));

    // The same if the thread falls below the level at which it began, just when the claim comes.
    let mut s = new(5);
    holder(&mut s);
    assert_eq!(has_the_slot(&mut s), Some(1));
    takes_back(&s, 1);
    s.lends(2, 6);
    assert_eq!(looks(&mut s, 1), (None, 1));
    assert_eq!(looks(&mut s, 0), (None, 1 << 1));
    assert_eq!(has_the_slot(&mut s), Some(2));
    assert_eq!(sleeps(&mut s, 1), 2);
    assert_eq!(has_the_slot(&mut s), Some(3));
}

/// Three CPUs and one slot, and thread 1 waits alone on CPU 2. Threads 20, 21 and 22 hold locks,
/// are cancelled and run for a moment in between. In both schedules thread 1 once waited for ever.
fn check_wait_beside_claims() {
    use LaneKind::{Cancel, Ready};
    let limit = CANCEL_STREAK_LIMIT;
    let holds = |s: &mut SharedTurns, id, lane, cpu, level| {
        s.add(stays(id, 3, lane, cpu));
        s.lends(id, level);
    };
    let holder = |s: &mut SharedTurns, id, lane, cpu| holds(s, id, lane, cpu, 4);
    let moment = |s: &mut SharedTurns, id, cpu| {
        s.now += DEFAULT_TIMESLICE_NS / 2;
        s.wakes(id);
        if has_the_slot(s) == Some(id) {
            s.now += 1000;
            assert_eq!(sleeps(s, cpu), id);
            has_the_slot(s);
        }
    };
    let watch = |s: &mut SharedTurns, what: &str, most, between: &mut dyn FnMut(&mut _, u64)| {
        let (mut waits, mut longest, mut had) = (0, 0, 0);
        for _ in 0..30 * limit {
            let now = has_the_slot(s).unwrap();
            if now == 1 {
                (waits, had) = (0, had + 1);
            } else {
                waits += 1;
                longest = longest.max(waits);
                assert!(waits <= most, "{what}: {waits} turns of others");
                between(s, now);
            }
            s.now += DEFAULT_TIMESLICE_NS;
        }
        println!("{what}: {had} turns, {longest} turns of others at most");
    };

    // Threads 10 and 11 hold locks too and never stop. In one of three turns the CPU without the
    // slot claims it for a moment. So a turn that a claim has cut short is open again and again.
    let mut s = shared_turns(3, &[100], Some(1));
    for cpu in 0..2 {
        holder(&mut s, 10 + cpu, Ready, cpu as usize);
        holder(&mut s, 20 + cpu, Cancel, cpu as usize);
    }
    for _ in 0..2 {
        let id = has_the_slot(&mut s).unwrap();
        assert_eq!(sleeps(&mut s, id as usize - 20), id);
    }
    s.add(stays(1, 4, Ready, 2));
    let mut turn = 0;
    watch(&mut s, "beside open turns", 3 * limit, &mut |s, now| {
        turn += 1;
        if turn % 3 == 1 {
            let other = 1 - now % 10;
            moment(s, 20 + other, other as usize);
        }
    });

    // Thread 10 has no lock and a lower level, and claims cut its turn short each time. Whenever
    // thread 11 has had so many turns that its CPU owes one, thread 22 there begins another.
    let mut s = shared_turns(3, &[100], Some(1));
    holder(&mut s, 22, Cancel, 0);
    assert_eq!(has_the_slot(&mut s), Some(22));
    assert_eq!(sleeps(&mut s, 0), 22);
    s.add(stays(10, 3, Ready, 1));
    assert_eq!(has_the_slot(&mut s), Some(10));
    holder(&mut s, 11, Ready, 0);
    assert_eq!(has_the_slot(&mut s), Some(11));
    s.add(stays(1, 4, Ready, 2));
    let mut turns = 1;
    watch(&mut s, "beside a lower level", 3 * limit, &mut |s, now| {
        turns = if now == 11 { turns + 1 } else { 0 };
        if turns == limit {
            moment(s, 22, 0);
            turns = 1;
        }
    });

    // Two holders of higher levels on one CPU never stop, and one of them is cancelled. The claims
    // of each count at its own level, and one slot more comes in turn.
    let mut s = shared_turns(2, &[100], Some(1));
    s.add(stays(1, 4, Ready, 0));
    holds(&mut s, 10, Ready, 1, 6);
    holds(&mut s, 11, Cancel, 1, 5);
    watch(&mut s, "beside two levels", 2 * limit + 1, &mut |_, _| {});
}

/// A CPU gets no more than `CANCEL_STREAK_LIMIT` slots by claims at a level. After one that it
/// got in turn, or that nobody else wanted, it gets as many again.
fn check_claims_in_a_row() {
    use LaneKind::Ready;
    for (free, level) in [(false, 5), (true, 5), (false, 6), (false, 7)] {
        let mut s = shared_turns(2, &[100], Some(1));
        s.add(stays(1, 4, Ready, 0));
        assert_eq!(has_the_slot(&mut s), Some(1));
        let has_it = |s: &mut SharedTurns, turn| {
            assert_eq!(has_the_slot(s), Some(2), "free {free}, turn {turn}");
            assert_eq!(sleeps(s, 1), 2);
        };
        s.add(stays(2, 3, Ready, 1));
        s.lends(2, level);
        for round in 0..3 {
            for turn in 1..CANCEL_STREAK_LIMIT + u32::from(round == 0) {
                has_it(&mut s, turn);
                assert_eq!(has_the_slot(&mut s), Some(1));
                s.wakes(2);
            }
            if free {
                assert_eq!(sleeps(&mut s, 0), 1);
            } else {
                assert_eq!(has_the_slot(&mut s), Some(1), "round {round}");
                s.now += DEFAULT_TIMESLICE_NS;
            }
            has_it(&mut s, 0);
            if free {
                s.wakes(1);
            }
            assert_eq!(has_the_slot(&mut s), Some(1));
            s.wakes(2);
        }
    }
}

/// The holder of a lock sleeps for a moment in each of its turns, and the other thread uses that
/// time for turns that it ends itself. The holder owes as much as if it never slept.
fn check_debt_beside_sleepers() {
    const PART: u64 = 1000;
    let limit = u64::from(CANCEL_STREAK_LIMIT);
    for lane in [LaneKind::Cancel, LaneKind::Ready] {
        for (which, mut s) in loads(1, &[100]).into_iter().enumerate() {
            s.add(spec(1, 1, 4, lane, 0, None));
            s.add(spec(10, 1, 3, LaneKind::Ready, 0, None));
            s.lends(10, 4);
            let mut now = 0;
            for round in 0..3 {
                let at = format!("{lane:?}, round {round}, {which}");
                for turn in 1..limit {
                    for id in [10, 1] {
                        assert_eq!(s.turn(0, now), id, "{at}, turn {turn}");
                        now += PART;
                        assert_eq!(s.turn(0, now), id, "{at}, turn {turn}");
                        assert_eq!(s.sleeps(), id);
                    }
                    s.wakes(1);
                    s.wakes(10);
                }
                // In the last turn before the debt is due it uses up the rest of its slice.
                for id in [10, 1] {
                    assert_eq!(s.turn(0, now), id, "{at}");
                    now += DEFAULT_TIMESLICE_NS - (limit - 1) * PART;
                    assert_eq!(s.turn(0, now - 1), id, "{at}");
                }
            }
        }
    }
}

/// A thread that CPU 0 has taken from CPU 1 has its place among those of CPU 0, whatever its
/// number was over there.
fn check_cut_after_a_theft() {
    use LaneKind::Ready;
    let quarter = DEFAULT_TIMESLICE_NS / 4;
    for (which, mut s) in loads(2, &[100]).into_iter().enumerate() {
        // CPU 1 has given out many numbers.
        s.add(stays(1, 4, Ready, 1));
        for slice in 0..=20 {
            assert_eq!(s.turn(1, slice * DEFAULT_TIMESLICE_NS), 1);
        }
        let begins = 20 * DEFAULT_TIMESLICE_NS + 1;
        s.add(spec(2, 1, 4, Ready, 1, None));
        assert_eq!(s.turn(1, begins), 1, "{which}");
        assert_eq!(s.turn(0, begins), 2, "{which}");
        s.add(stays(3, 4, Ready, 0));
        s.add(stays(9, 5, Ready, 0));
        assert_eq!(s.turn(0, begins + quarter), 9, "{which}");
        assert_eq!(s.sleeps(), 9);
        let turns = [quarter, 4 * quarter - 1, 4 * quarter].map(|at| s.turn(0, begins + at));
        assert_eq!(turns, [2, 2, 3], "{which}");
    }
}

/// Who takes the CPU from a thread of the same level before its slice is over: only a cancellation,
/// and only from a `Ready` thread (§8.3). Everybody else waits, also for an earlier deadline.
fn check_displacement() {
    const LANES: [LaneKind; 3] = [LaneKind::Cancel, LaneKind::Timed, LaneKind::Ready];
    for (runs, comes) in LANES
        .iter()
        .flat_map(|&one| LANES.map(|other| (one, other)))
    {
        let takes = (runs, comes) == (LaneKind::Ready, LaneKind::Cancel);
        for mut s in loads(1, &[100]) {
            s.add(spec(1, 1, 4, runs, 0, Some(9_000_000)));
            assert_eq!(s.runs(0, 0), Some(1));
            s.add(spec(2, 1, 4, comes, 0, Some(3_000_000)));
            let got = s.runs(0, DEFAULT_TIMESLICE_NS / 4);
            let expected = Some(if takes { 2 } else { 1 });
            assert_eq!(got, expected, "{comes:?} comes while {runs:?} runs");
        }
    }
    // The holder of a lock takes it as well, whatever runs there, once somebody of this level
    // waits for the lock.
    for (runs, slots) in LANES.map(|lane| [(lane, None), (lane, Some(1))]).concat() {
        for mut s in loads_with(1, &[100], slots) {
            let looks = [0, 1, 2].map(|part| part * DEFAULT_TIMESLICE_NS / 4);
            s.add(spec(1, 1, 4, runs, 0, Some(9_000_000)));
            assert_eq!(s.runs(0, looks[0]), Some(1));
            s.add(spec(2, 1, 3, LaneKind::Ready, 0, None));
            assert_eq!(s.runs(0, looks[1]), Some(1));
            s.lends(2, 4);
            let got = s.runs(0, looks[2]);
            assert_eq!(got, Some(2), "a holder beside {runs:?}, slots {slots:?}");
        }
    }
}

/// One slot, 100 ready threads on CPU 0 and a cancellation on CPU 0 or 1. It gets the slot within
/// one slice, on whichever of them it waits. An ordinary thread in its place waits for the others.
fn check_cancel_among_ready() {
    let step = DEFAULT_TIMESLICE_NS / 4;
    let wait = |s: &mut Box<dyn Load>, lane, cpu| {
        let own = |id, lane, cpu| ThreadSpec {
            pinned: true,
            ..spec(id, 1, 4, lane, cpu, None)
        };
        (1..=100).for_each(|id| s.add(own(id, LaneKind::Ready, 0)));
        let look = |s: &mut Box<dyn Load>, now| [0, 1].map(|cpu| s.runs(cpu, now));
        assert_eq!(look(s, 0), [Some(1), None]);
        s.add(own(200, lane, cpu));
        (1..=500)
            .find(|steps| look(s, steps * step).contains(&Some(200)))
            .map(|steps| steps * step)
    };
    let waits = [
        (LaneKind::Cancel, 0),
        (LaneKind::Cancel, 1),
        (LaneKind::Ready, 0),
    ]
    .map(|(lane, cpu)| loads_with(2, &[100], Some(1)).map(|mut s| wait(&mut s, lane, cpu)));
    println!("waits in ns, Scheduler and SchedCore, by case: {waits:?}");
    let slice = DEFAULT_TIMESLICE_NS;
    let [here, there, ordinary] = waits;
    let steps = [here[0], here[1], there[1]].map(|ns| ns.map(|ns| ns / step));
    observed("cancel-steps", format!("{steps:?}"));
    let within = |ns: Option<u64>, most| ns.is_some_and(|ns| ns <= most);
    // It takes the CPU at the next look, not when the slice of the other one ends.
    assert!(here.iter().all(|&ns| within(ns, step)), "{here:?}");
    // One CPU drives `Scheduler`, so nothing there hands a slot to another one.
    assert!(within(there[1], slice), "{there:?}");
    assert!(
        ordinary
            .iter()
            .all(|ns| ns.is_none_or(|ns| ns > 50 * slice)),
        "{ordinary:?}"
    );
}

fn stays(id: u64, level: u8, lane: LaneKind, cpu: usize) -> ThreadSpec {
    ThreadSpec {
        pinned: true,
        ..spec(id, 1, level, lane, cpu, Some(9_000_000))
    }
}

/// Each of these has a CPU and a slot, threads 1, 2 and so on. Two more CPUs have nothing.
fn slots_taken(by: &[(u8, LaneKind)]) -> SharedTurns {
    let mut s = shared_turns(by.len() + 2, &[100, 100], Some(by.len()));
    for (cpu, &(level, lane)) in by.iter().enumerate() {
        let id = cpu as u64 + 1;
        s.add(stays(id, level, lane, cpu));
        assert_eq!(looks(&mut s, cpu), (Some(id), 0));
    }
    s
}

/// Who runs on this CPU after its next look, and which CPUs it interrupts.
fn looks(s: &mut SharedTurns, cpu: usize) -> (Option<u64>, CpuSet) {
    s.tick(cpu);
    let port = &mut s.ports[cpu];
    (port.current().map(|t| t.id), port.take_kicks())
}

/// Whoever waited for a lock of the thread has stopped.
fn takes_back(s: &SharedTurns, id: u64) {
    let at = quiet(0, &s.mask);
    s.core.set_pi_boost(id, None, at).unwrap();
}

/// The holder of a lock gets the slot of the weakest thread that has one, on whichever CPU, and
/// within that thread's turn. (`fos-dej1`)
fn check_slot_claims() {
    use LaneKind::{Cancel, Ready, Timed};
    let cases: [(&[(u8, LaneKind)], usize); 10] = [
        (&[(4, Ready)], 0),
        (&[(4, Timed)], 0),
        (&[(4, Cancel)], 0),
        (&[(4, Ready), (4, Ready)], 0),
        (&[(4, Timed), (4, Ready)], 1),
        (&[(4, Cancel), (4, Ready)], 1),
        (&[(4, Ready), (4, Cancel)], 0),
        (&[(4, Ready), (3, Cancel)], 1),
        (&[(5, Ready), (4, Cancel)], 1),
        (&[(5, Ready), (6, Ready), (4, Timed)], 2),
    ];
    let mut called = Vec::new();
    for (by, weakest) in cases {
        let here = by.len();
        let mut s = slots_taken(by);
        s.add(stays(9, 3, Ready, here));
        assert_eq!(looks(&mut s, here), (None, 0), "no lock, {by:?}");
        s.lends(9, 4);
        let claim = looks(&mut s, here);
        called.push(claim.1.trailing_zeros());
        assert_eq!(claim, (None, 1 << weakest), "{by:?}");
        for cpu in (0..here).filter(|cpu| *cpu != weakest) {
            let same = (Some(cpu as u64 + 1), 0);
            assert_eq!(looks(&mut s, cpu), same, "CPU {cpu}, {by:?}");
        }
        assert_eq!(looks(&mut s, weakest), (None, 1 << here), "{by:?}");
        assert_eq!(looks(&mut s, here), (Some(9), 0), "{by:?}");
    }
    observed("claims", format!("{called:?}"));

    // It takes nothing from a thread of a higher level or from another holder. Without a lock
    // not even a more urgent thread takes a slot of another CPU within a turn.
    for (level, boost, comes, lent) in [
        (5, None, (3, Cancel), Some(4)),
        (3, Some(4), (3, Ready), Some(4)),
        (4, None, (6, Cancel), None),
    ] {
        let mut s = slots_taken(&[(level, Ready)]);
        if let Some(boost) = boost {
            s.lends(1, boost);
            assert_eq!(looks(&mut s, 0), (Some(1), 0));
        }
        s.add(stays(9, comes.0, comes.1, 1));
        if let Some(lent) = lent {
            s.lends(9, lent);
        }
        assert_eq!(looks(&mut s, 1), (None, 0), "level {level}, {comes:?}");
        assert_eq!(looks(&mut s, 0), (Some(1), 0), "level {level}, {comes:?}");
    }

    // A slot that comes free goes to whoever claims one, before the next CPU in turn.
    let mut s = slots_taken(&[(6, Ready)]);
    s.add(stays(8, 5, Ready, 1));
    s.add(stays(9, 3, Ready, 2));
    s.lends(9, 4);
    assert_eq!([1, 2].map(|cpu| looks(&mut s, cpu)), [(None, 0); 2]);
    assert_eq!(s.ends(0), 1);
    assert_eq!(s.ports[0].take_kicks(), 1 << 2);
    assert_eq!(looks(&mut s, 2), (Some(9), 0));

    // The CPU of the holder has more urgent work of another group. Then it could not use a slot.
    for (level, claims) in [(5, false), (4, false), (3, true)] {
        let mut s = slots_taken(&[(4, Ready)]);
        s.add(ThreadSpec {
            group: 2,
            ..stays(8, level, Ready, 1)
        });
        assert_eq!(looks(&mut s, 1), (Some(8), 0));
        s.add(stays(9, 3, Ready, 1));
        s.lends(9, 4);
        assert_eq!(looks(&mut s, 1), (Some(8), CpuSet::from(claims)));
        if !claims {
            assert_eq!(looks(&mut s, 0), (Some(1), 0));
            assert_eq!(s.ends(1), 8);
            assert_eq!(looks(&mut s, 1), (None, 1));
        }
        let still = claims.then_some(8);
        assert_eq!(looks(&mut s, 0), (None, 1 << 1));
        assert_eq!(s.ports[1].current().map(|t| t.id), still);
        assert_eq!(looks(&mut s, 1), (Some(9), 0));
    }
}

/// Between the claim and the look that it asks for, either side can become another one.
fn check_claims_that_change() {
    use LaneKind::{Ready, Timed};
    // The thread that was the weakest is stronger now, so its CPU calls the next one.
    let mut s = slots_taken(&[(4, Ready), (4, Timed)]);
    s.add(stays(9, 3, Ready, 2));
    s.lends(9, 4);
    assert_eq!(looks(&mut s, 2), (None, 1));
    s.lends(1, 5);
    assert_eq!(looks(&mut s, 0), (Some(1), 1 << 1));
    assert_eq!(looks(&mut s, 1), (None, 1 << 2));
    assert_eq!(looks(&mut s, 2), (Some(9), 0));

    // The other holder has given its lock back. Its CPU finds the claim itself.
    let mut s = slots_taken(&[(3, Ready)]);
    s.lends(1, 4);
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    s.add(stays(9, 3, Ready, 1));
    s.lends(9, 4);
    assert_eq!(looks(&mut s, 1), (None, 0));
    takes_back(&s, 1);
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    assert_eq!(s.due, Some(s.now), "CPU 0 has to look again");
    assert_eq!(looks(&mut s, 0), (None, 1 << 1));
    assert_eq!(looks(&mut s, 1), (Some(9), 0));

    // The claim is gone before the other CPU looks.
    let mut s = slots_taken(&[(4, Ready)]);
    s.add(stays(9, 3, Ready, 1));
    s.lends(9, 4);
    assert_eq!(looks(&mut s, 1), (None, 1));
    takes_back(&s, 9);
    assert_eq!(looks(&mut s, 1), (None, 0));
    assert_eq!(looks(&mut s, 0), (Some(1), 0));

    // Two claims and two slots. The stronger one is first, and whoever has got its slot calls the
    // next CPU for the other one.
    let mut s = slots_taken(&[(4, Ready), (4, Ready)]);
    for (id, cpu, level) in [(8, 2, 4), (9, 3, 5)] {
        s.add(stays(id, 3, Ready, cpu));
        s.lends(id, level);
        assert_eq!(looks(&mut s, cpu), (None, 1));
    }
    assert_eq!(looks(&mut s, 0), (None, 1 << 3));
    assert_eq!(looks(&mut s, 3), (Some(9), 1 << 1));
    assert_eq!(looks(&mut s, 1), (None, 1 << 2));
    assert_eq!(looks(&mut s, 2), (Some(8), 0));
}

/// What a CPU said before it left its slot, got one or took other work counts no longer.
fn check_claims_of_the_past() {
    use LaneKind::Ready;
    let claims = |s: &mut SharedTurns| {
        s.add(stays(9, 3, Ready, 2));
        s.lends(9, 4);
        looks(s, 2)
    };
    // Thread 1 was the weakest. It has left its slot, which waits for a CPU or for the word that
    // it is empty. The claim goes to the CPU that still has a thread in one.
    let mut s = slots_taken(&[(3, Ready), (4, Ready)]);
    s.add(stays(8, 5, Ready, 3));
    assert_eq!(looks(&mut s, 3), (None, 0));
    assert_eq!(s.ends(0), 1);
    assert_eq!(s.ports[0].take_kicks(), 1 << 3);
    assert_eq!(claims(&mut s), (None, 1 << 1));

    let mut s = slots_taken(&[(3, Ready), (4, Ready)]);
    let at = quiet(0, &s.mask);
    let seen = s.core.wakes_of(1, at).unwrap();
    let left = s.core.block(&mut s.ports[0], s.now, seen, true, at);
    assert!(matches!(left, Ok((1, Some(_)))), "{left:?}");
    assert_eq!(claims(&mut s), (None, 1 << 1));

    // CPU 2 has got its slot and has not looked yet. Nobody else gives one up for it.
    let mut s = slots_taken(&[(3, Ready), (4, Ready)]);
    assert_eq!(claims(&mut s), (None, 1));
    assert_eq!(looks(&mut s, 0), (None, 1 << 2));
    assert_eq!(looks(&mut s, 1), (Some(2), 0));
    assert_eq!(looks(&mut s, 2), (Some(9), 0));

    // It claims a slot and then finds more urgent work on CPU 3, so it has to look again at once.
    let mut s = slots_taken(&[(4, Ready), (4, Ready)]);
    for (id, level, pinned) in [(20, 6, true), (21, 5, false)] {
        s.add(ThreadSpec {
            group: 2,
            pinned,
            ..stays(id, level, Ready, 3)
        });
        assert_eq!(looks(&mut s, 3).0, Some(20));
    }
    assert_eq!(claims(&mut s), (Some(21), 1));
    assert_eq!(s.due, Some(s.now), "CPU 2 has to look again");
    assert_eq!(looks(&mut s, 2), (Some(21), 0));
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
}

/// One slot, a holder on CPU 1 that never gives its boost back, and thread 1 on CPU 0. Thread 1
/// has a moment after each turn of the holder. With the last of them its slice is complete.
fn check_claim_debt() {
    const PARTS: u64 = 64;
    let mut s = slots_taken(&[(4, LaneKind::Ready)]);
    s.add(stays(9, 3, LaneKind::Ready, 1));
    s.lends(9, 4);
    let mut turns: Vec<(u64, u64)> = Vec::new();
    for part in 1..=5 * (u64::from(CANCEL_STREAK_LIMIT) + 1) * PARTS {
        let now = part * DEFAULT_TIMESLICE_NS / PARTS;
        for cpu in 0..2 {
            s.look(cpu, now);
        }
        let Some(has) = s.core.slots_of(1).next().unwrap().0 else {
            continue;
        };
        match turns.last_mut() {
            Some((id, parts)) if *id == has => *parts += 1,
            _ => turns.push((has, 1)),
        }
    }
    let (mut had, mut held, mut rounds) = (0, 0, Vec::new());
    for &(id, parts) in &turns {
        if id == 9 {
            held += 1;
            continue;
        }
        had += parts;
        if had >= PARTS - 1 {
            rounds.push((had, held));
            (had, held) = (0, 0);
        }
    }
    assert!(rounds.len() > 3, "{turns:?}");
    let right = |&(had, held): &(u64, u32)| had <= PARTS + 1 && held == CANCEL_STREAK_LIMIT;
    assert!(rounds.iter().all(right), "{rounds:?} {turns:?}");
}

/// A CPU says what it wants and then looks who has a slot, while the other one says what it has
/// and then looks who wants one. Whatever comes between the two steps, thread 9 gets the slot.
fn check_claim_and_seat() {
    for (first, point, ends, busy) in [
        (1, "sched_waits", false, false),
        (1, "sched_claims", false, false),
        (0, "sched_seat", false, false),
        (1, "sched_waits", true, false),
        (1, "sched_waits", false, true),
        (1, "sched_claims", false, true),
        (0, "sched_seat", false, true),
        (1, "sched_waits", true, true),
    ] {
        let mut s = slots_taken(&[(3, LaneKind::Ready)]);
        if busy {
            // CPU 1 has something to run meanwhile, but thread 9 goes before that.
            s.add(ThreadSpec {
                group: 2,
                ..stays(8, 3, LaneKind::Ready, 1)
            });
            assert_eq!(looks(&mut s, 1), (Some(8), 0));
        }
        s.lends(1, 4);
        assert_eq!(looks(&mut s, 0), (Some(1), 0));
        s.add(stays(9, 3, LaneKind::Ready, 1));
        // Neither CPU has looked since. Without its lock thread 1 is the weaker one. If it ends
        // instead, thread 9 needs a lock only to go before thread 8.
        if busy || !ends {
            s.lends(9, 4);
        }
        if !ends {
            takes_back(&s, 1);
        }
        let SharedTurns {
            core, ports, now, ..
        } = s;
        let ports: Vec<_> = ports.into_iter().map(std::cell::RefCell::new).collect();
        let masks = [(); 2].map(|()| AtomicIrqMask::new(false));
        let called = std::cell::Cell::new(0);
        let look = |cpu: usize, hook: &dyn YieldHook| {
            called.set(called.get() & !(1 << cpu));
            let (mask, mut port) = (&masks[cpu], ports[cpu].borrow_mut());
            let at = At { cpu, mask, hook };
            let next = core.tick(&mut port, now, &mut AllocBudget::unlimited(), at);
            let action = next.unwrap().action;
            if !matches!(
                action,
                DispatchAction::Continue { .. } | DispatchAction::Idle { from: None, .. }
            ) {
                core.switched(&mut port, at).unwrap();
            }
            let again = CpuSet::from(deadline_of(action) == Some(now)) << cpu;
            called.set(called.get() | port.take_kicks() | again);
        };
        let came = std::cell::Cell::new(false);
        let meanwhile = |at: &'static str| {
            if at == point && !came.replace(true) {
                if ends {
                    let gone = core.exit(&mut ports[0].borrow_mut(), now, quiet(0, &masks[0]));
                    assert_eq!(gone, Ok(1));
                }
                look(1 - first, &NoopYield);
            }
        };
        look(first, &Meanwhile(&meanwhile));
        assert!(came.get(), "nobody comes to {point}");
        for _ in 0..8 {
            if called.get() != 0 {
                look(called.get().trailing_zeros() as usize, &NoopYield);
            }
        }
        let runs = ports[1].borrow().current().map(|t| t.id);
        let case = format!("{point}, ends {ends}, busy {busy}");
        assert_eq!((called.get(), runs), (0, Some(9)), "{case}");
    }
}

/// Three cancellations wait before turn 0, and before each later turn a more severe one comes.
const STORM: [(u64, usize); 7] = [
    (10, 0),
    (11, 0),
    (12, 0),
    (20, 1),
    (21, 2),
    (22, 3),
    (23, 4),
];

/// One slot, and the holder of a lock on a lower level that a cancellation may wait for. Each of
/// `came` comes right before its turn. The first five turns.
fn storm(s: &mut Box<dyn Turns>, boost: Option<u8>, came: &[(u64, usize)]) -> Vec<u64> {
    s.arrives(ThreadSpec {
        base_priority: 3,
        ..waiting(1, LaneKind::Ready, 0, false)
    });
    s.boosts(1, boost);
    let mut turns = Vec::new();
    for turn in 0..5 {
        for (id, _) in came.iter().filter(|(_, before)| *before == turn) {
            let severity = if *id < 20 { 1 } else { 9 };
            s.comes(*id, LaneKind::Cancel, severity, false);
        }
        turns.push(s.next(0));
    }
    turns
}

/// The holder runs first, and those who waited when the sweep began run before all who came later.
fn check_storm() {
    // The holder has gone when thread 20 comes, so that one belongs to the sweep and leads it.
    let boosted = one_cpu(Some(1)).map(|mut s| storm(&mut s, Some(4), &STORM));
    let holder_first = [1, 20, 10, 11, 12];
    let wrong = wrong_turns(&holder_first, &boosted);
    observed("storm-wrong-turn", format!("{wrong:?}"));
    observed("storm", format!("{boosted:?}"));
    assert_eq!(boosted, [holder_first; 2]);
    // Without the boost the holder waits below the storm, and thread 20 comes within the sweep.
    let below = one_cpu(Some(1)).map(|mut s| storm(&mut s, None, &STORM));
    let cohort_first = [10, 11, 12, 20, 21];
    let wrong = wrong_turns(&cohort_first, &below);
    observed("storm-without-boost-wrong-turn", format!("{wrong:?}"));
    observed("storm-without-boost", format!("{below:?}"));
    assert_eq!(below, [cohort_first; 2]);

    // The schedulers are told something else than the judge, who has to name the first wrong turn.
    // When threads 11 and 12 come together with 20, the turns are those of a scheduler that lets 20
    // into the running sweep.
    let mut late = STORM;
    late[1].1 = 1;
    late[2].1 = 1;
    let joins = one_cpu(Some(1)).map(|mut s| storm(&mut s, None, &late));
    assert_eq!(joins, [[10, 20, 11, 12, 21]; 2]);
    let joins = wrong_turns(&cohort_first, &joins);
    observed("joins-the-sweep", format!("{joins:?}"));
    assert_eq!(joins, [Some((1, 11, 20)); 2]);
    // Nobody tells them that the holder has got the level of the one who waits for it.
    let holder = wrong_turns(&holder_first, &below);
    observed("holder-below", format!("{holder:?}"));
    assert_eq!(holder, [Some((0, 1, 10)); 2]);
}

/// A sweep belongs to one level. Below it nobody's place is fixed yet, so the most severe
/// cancellation goes first there, whenever it came.
fn check_sweep_levels() {
    let cancel = |id, level, severity| ThreadSpec {
        base_priority: level,
        ..waiting(id, LaneKind::Cancel, severity, false)
    };
    let turns = one_cpu(None).map(|mut s| {
        for t in [cancel(1, 4, 1), cancel(2, 3, 1)] {
            s.arrives(t);
        }
        let first = s.next(0);
        s.arrives(cancel(3, 3, 9));
        [first, s.next(0), s.next(0)]
    });
    observed("levels", format!("{turns:?}"));
    assert_eq!(turns, [[1, 3, 2]; 2]);
}

/// Both schedulers with two CPUs and one group.
fn two_cpus(slots: Option<usize>) -> [Box<dyn Turns>; 2] {
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut b = AllocBudget::unlimited();
    let mut whole = Scheduler::try_new(&cpus, 64, &mut b).unwrap();
    whole.add_group(1, 100, slots, &mut b).unwrap();
    let mut core = SchedCore::try_new(&cpus, 8, 512, &mut b).unwrap();
    core.add_group(1, 100, slots, &mut b).unwrap();
    let ports = [0, 1].map(|cpu| core.open_port(cpu, 0, &mut b).unwrap());
    let mut shared = SharedTurns {
        core,
        ports: ports.into(),
        filler: 1000,
        now: 0,
        due: None,
        mask: AtomicIrqMask::new(false),
    };
    shared.fill(0);
    shared.fill(1);
    [Box::new(whole), Box::new(shared)]
}

fn check_thief_turns_of_both() {
    for which in 0..2 {
        check_thief_turns(|| {
            let [whole, shared] = two_cpus(None);
            if which == 0 { whole } else { shared }
        });
    }
}

/// What a thief takes makes a run of its own. After a long one of lock holders it takes somebody
/// else, whatever the owner had before. (`fos-dej1`)
fn check_thief_debt() {
    let limit = u64::from(CANCEL_STREAK_LIMIT);
    let expected: Vec<_> = (10..10 + limit).chain([1, 10 + limit]).collect();
    for (slots, lane) in [Some(2), None]
        .into_iter()
        .flat_map(|slots| [LaneKind::Ready, LaneKind::Cancel].map(|lane| (slots, lane)))
    {
        for (which, mut s) in ["Whole", "Shared"].into_iter().zip(two_cpus(slots)) {
            s.comes(1, LaneKind::Cancel, 0, false);
            // Cancellations of holders say nothing about how long this one waits.
            s.comes(2, LaneKind::Ready, 0, false);
            for id in 10..=10 + limit {
                s.arrives(ThreadSpec {
                    base_priority: 3,
                    ..waiting(id, lane, 0, false)
                });
                s.boosts(id, Some(4));
            }
            let order: Vec<_> = (0..limit + 3).map(|_| s.next(1)).collect();
            let all = expected.iter().copied().chain([2]).collect::<Vec<_>>();
            assert_eq!(order, all, "{which}, slots {slots:?}, {lane:?}");
        }
    }

    // With one slot a theft is a turn of the owner, so the two CPUs make one run together.
    let mut b = AllocBudget::unlimited();
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut s = Scheduler::try_new(&cpus, 64, &mut b).unwrap();
    s.add_group(1, 100, Some(1), &mut b).unwrap();
    s.spawn_thread(spec(1, 1, 4, LaneKind::Cancel, 0, None), &mut b, &NoopYield)
        .unwrap();
    for id in 10..=10 + limit {
        s.spawn_thread(spec(id, 1, 3, LaneKind::Ready, 0, None), &mut b, &NoopYield)
            .unwrap();
        s.set_pi_boost(id, Some(4)).unwrap();
    }
    let turns = (0..limit + 2).map(|turn| {
        let cpu = turn as usize % 2;
        s.dispatch_cpu(cpu, &mut b, &NoopYield).unwrap();
        s.exit_current(cpu, &mut b, &NoopYield).unwrap()
    });
    assert_eq!(turns.collect::<Vec<_>>(), expected);
}

/// Two cancellations that never finish share CPU 0 with ordinary thread 3, while CPU 1 runs
/// ordinary threads of the same group. Their turns say nothing about how long thread 3 waits.
fn check_queue_streaks() {
    let mut b = AllocBudget::unlimited();
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut s = Scheduler::try_new(&cpus, 4, &mut b).unwrap();
    s.add_group(1, 100, None, &mut b).unwrap();
    for (id, lane, cpu) in [
        (1, LaneKind::Cancel, 0),
        (2, LaneKind::Cancel, 0),
        (3, LaneKind::Ready, 0),
        (4, LaneKind::Ready, 1),
        (5, LaneKind::Ready, 1),
    ] {
        let mut t = spec(id, 1, 4, lane, cpu, None);
        t.pinned = true;
        s.spawn_thread(t, &mut b, &NoopYield).unwrap();
    }
    let mut turns = Vec::new();
    for _ in 0..=CANCEL_STREAK_LIMIT {
        for cpu in [0, 1] {
            match s.cpu(cpu).unwrap().current {
                Some(id) => s.yield_current(cpu, id, &mut b, &NoopYield).unwrap(),
                None => s.dispatch_cpu(cpu, &mut b, &NoopYield).unwrap(),
            };
        }
        turns.push(s.cpu(0).unwrap().current);
        SchedulerOracle::verify(&s).unwrap();
    }
    let served = turns.iter().position(|&id| id == Some(3));
    assert_eq!(served, Some(CANCEL_STREAK_LIMIT as usize), "{turns:?}");
}

fn check_remote_streak() {
    let mut b = AllocBudget::unlimited();
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut s = Scheduler::try_new(&cpus, 4, &mut b).unwrap();
    s.add_group(1, 100, None, &mut b).unwrap();
    for id in 1..=u64::from(CANCEL_STREAK_LIMIT) + 1 {
        s.spawn_thread(
            spec(id, 1, 4, LaneKind::Cancel, 0, None),
            &mut b,
            &NoopYield,
        )
        .unwrap();
    }
    s.spawn_thread(spec(99, 1, 4, LaneKind::Ready, 0, None), &mut b, &NoopYield)
        .unwrap();
    for id in 1..=u64::from(CANCEL_STREAK_LIMIT) {
        s.dispatch_cpu(1, &mut b, &NoopYield).unwrap();
        assert_eq!(s.exit_current(1, &mut b, &NoopYield), Ok(id));
    }
    let stolen = |s: &Scheduler<'_>| s.group(1).unwrap().queues.as_slice()[0].history.stolen[0][4];
    assert_eq!(
        (stolen(&s), streak(&s, 0), streak(&s, 1)),
        (CANCEL_STREAK_LIMIT, 0, 0)
    );
    s.dispatch_cpu(1, &mut b, &NoopYield).unwrap();
    assert_eq!(s.cpu(1).unwrap().current, Some(99));
    assert_eq!((stolen(&s), streak(&s, 0), streak(&s, 1)), (0, 0, 0));
    // SCHED-1 regression: an equal-priority Cancel arriving mid-slice MUST NOT
    // immediately preempt the streak-breaking Ready thread before its slice expires!
    s.spawn_thread(
        spec(100, 1, 4, LaneKind::Cancel, 1, None),
        &mut b,
        &NoopYield,
    )
    .unwrap();
    assert!(matches!(
        s.dispatch_cpu(1, &mut b, &NoopYield),
        Ok(DispatchAction::Continue { thread: 99, .. })
    ));
    let mid_tick = s.on_timer_tick(1, 1, &mut b, &NoopYield).unwrap();
    assert!(matches!(
        mid_tick.action,
        DispatchAction::Continue { thread: 99, .. }
    ));
    // Once thread 99's timeslice expires, Cancel resumes cleanly.
    let end_tick = s
        .on_timer_tick(1, DEFAULT_TIMESLICE_NS, &mut b, &NoopYield)
        .unwrap();
    assert!(matches!(
        end_tick.action,
        DispatchAction::Switch {
            from: Some(99),
            to: 100,
            lane: LaneKind::Cancel,
            ..
        }
    ));
    SchedulerOracle::verify(&s).unwrap();
}

/// CPU 0 runs a thread of group 2 and takes in those of group 1, which has one slot. CPU 1 has
/// nothing to do and may take what the owner of the queue would run next, and nothing else.
fn check_one_slot_thief() {
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let new = || {
        let mut b = AllocBudget::unlimited();
        let mut core = SchedCore::try_new(&cpus, 8, 64, &mut b).unwrap();
        core.add_group(1, 100, Some(1), &mut b).unwrap();
        core.add_group(2, 100, None, &mut b).unwrap();
        let ports = [0, 1].map(|cpu| core.open_port(cpu, 0, &mut b).unwrap());
        SharedTurns {
            core,
            ports: ports.into(),
            filler: 0,
            now: 0,
            due: None,
            mask: AtomicIrqMask::new(false),
        }
    };
    let stays = |id, group, level| ThreadSpec {
        pinned: true,
        ..spec(id, group, level, LaneKind::Ready, 0, None)
    };
    let takes = |s: &mut SharedTurns| {
        s.tick(1);
        s.ports[1].current().map(|t| t.id)
    };

    // The holder of a lock goes before the cancellation that waits for it. If it has to stay, the
    // slot is left to it.
    for pinned in [false, true] {
        let mut s = new();
        s.spawn(0, &stays(100, 2, 6));
        s.spawn(
            0,
            &ThreadSpec {
                pinned,
                ..stays(1, 1, 2)
            },
        );
        s.boosts(1, Some(5));
        s.spawn(0, &spec(2, 1, 5, LaneKind::Cancel, 0, None));
        assert_eq!(takes(&mut s), (!pinned).then_some(1));
        if pinned {
            // Another group has work that may go there.
            s.spawn(0, &spec(3, 2, 2, LaneKind::Ready, 0, None));
            assert_eq!(takes(&mut s), Some(3));
            assert_eq!((s.ends(1), s.ends(0)), (3, 100));
            s.tick(0);
            assert_eq!(s.ends(0), 1);
        } else {
            assert_eq!(s.ends(1), 1);
        }
        assert_eq!(takes(&mut s), Some(2));
    }

    // What a thief takes counts as a turn of the owner, so both together end a long run of
    // cancellations, or of threads with a lock. Then thread 1 has its turn, and it cannot have
    // that on CPU 1.
    for holders in [false, true] {
        let mut s = new();
        let first = 10..=10 + u64::from(CANCEL_STREAK_LIMIT);
        s.spawn(0, &stays(100, 2, 6));
        for id in first.clone() {
            if holders {
                s.spawn(0, &spec(id, 1, 3, LaneKind::Ready, 0, None));
                s.boosts(id, Some(4));
            } else {
                s.spawn(0, &spec(id, 1, 4, LaneKind::Cancel, 0, None));
            }
        }
        s.spawn(0, &stays(1, 1, 4));
        assert_eq!(s.ends(0), 100);
        let mut served = Vec::new();
        for _ in 0..CANCEL_STREAK_LIMIT / 2 {
            s.tick(0);
            served.push(s.ends(0));
        }
        s.spawn(0, &stays(101, 2, 6));
        while let Some(id) = takes(&mut s) {
            served.push(id);
            assert_eq!(s.ends(1), id);
        }
        let before = first.clone().take(CANCEL_STREAK_LIMIT as usize);
        assert_eq!(served, before.collect::<Vec<_>>(), "holders {holders}");
        assert_eq!(s.ends(0), 101);
        s.tick(0);
        assert_eq!(s.ends(0), 1);
        assert_eq!(takes(&mut s), first.last());
    }
}

fn check_remote_holder() {
    check_pinned_winner();
    check_one_slot_thief();
    let mut b = AllocBudget::unlimited();
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut s = Scheduler::try_new(&cpus, 4, &mut b).unwrap();
    s.add_group(1, 100, Some(1), &mut b).unwrap();
    s.spawn_thread(spec(1, 1, 2, LaneKind::Ready, 0, None), &mut b, &NoopYield)
        .unwrap();
    s.set_pi_boost(1, Some(5)).unwrap();
    s.spawn_thread(spec(2, 1, 5, LaneKind::Cancel, 0, None), &mut b, &NoopYield)
        .unwrap();
    s.dispatch_cpu(1, &mut b, &NoopYield).unwrap();
    assert_eq!(s.cpu(1).unwrap().current, Some(1));
    assert_eq!(
        s.group(1).unwrap().slots.slots.as_slice()[0].occupant,
        Some(1)
    );
    assert_eq!(s.cpu(0).unwrap().local_threads.as_slice(), &[2]);
    SchedulerOracle::verify(&s).unwrap();
}

fn check_pinned_winner() {
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    for boost in [true, false] {
        let mut b = AllocBudget::unlimited();
        let mut s = Scheduler::try_new(&cpus, 4, &mut b).unwrap();
        s.add_group(1, 100, Some(1), &mut b).unwrap();
        s.add_group(2, 100, None, &mut b).unwrap();
        let mut pinned = spec(1, 1, 4, LaneKind::Ready, 0, None);
        pinned.pinned = true;
        s.spawn_thread(pinned, &mut b, &NoopYield).unwrap();
        if boost {
            s.set_pi_boost(1, Some(5)).unwrap();
        } else {
            let queues = &mut s.group_mut(1).unwrap().queues;
            queues.get_mut(0).unwrap().history.own[0][4] = CANCEL_STREAK_LIMIT;
        }
        let priority = if boost { 5 } else { 4 };
        s.spawn_thread(
            spec(2, 1, priority, LaneKind::Cancel, 0, None),
            &mut b,
            &NoopYield,
        )
        .unwrap();
        s.spawn_thread(spec(3, 2, 2, LaneKind::Ready, 0, None), &mut b, &NoopYield)
            .unwrap();
        // A stolen sibling would block the pinned winner on its only slot.
        s.dispatch_cpu(1, &mut b, &NoopYield).unwrap();
        assert_eq!(s.cpu(1).unwrap().current, Some(3));
        assert!(!s.group(1).unwrap().cancel_cohort_open);
        assert_eq!(s.exit_current(1, &mut b, &NoopYield), Ok(3));
        assert!(matches!(
            s.dispatch_cpu(1, &mut b, &NoopYield),
            Ok(DispatchAction::Idle { .. })
        ));
        s.dispatch_cpu(0, &mut b, &NoopYield).unwrap();
        assert_eq!(s.exit_current(0, &mut b, &NoopYield), Ok(1));
        s.dispatch_cpu(1, &mut b, &NoopYield).unwrap();
        assert_eq!(s.cpu(1).unwrap().current, Some(2));
        SchedulerOracle::verify(&s).unwrap();
    }
}

/// Each group asks for its own place in every list. With room to spare in the lists, the
/// second one would ask for less than the first.
fn check_group_room() {
    let cpus = [0, 1, 2].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
    let mut b = AllocBudget::unlimited();
    let mut core = SchedCore::try_new(&cpus, 2, 8, &mut b).unwrap();
    let mut before = b.allocations;
    let asked = [1, 2, 3, 4, 5].map(|id| {
        core.add_group(id, 100, None, &mut b).unwrap();
        b.allocations - std::mem::replace(&mut before, b.allocations)
    });
    // The groups themselves, and three lists for each CPU.
    assert_eq!(asked, [1 + 3 * cpus.len(); 5]);
}

/// Fallible allocation rollback (`AllocBudget`) and DEC-19 double-runqueue lock refusal.
#[test]
fn fallible_allocation_failure_and_double_runqueue_lock_order_refusals() {
    check_own_locks();
    check_port_retry();
    check_group_room();
    let mut zero = AllocBudget::fail_on(1);
    assert_eq!(
        Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 16, &mut zero).err(),
        Some(SchedError::OutOfMemory)
    );

    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;
    let topo = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut sched = Scheduler::try_new(&topo, 16, &mut budget).unwrap();
    // Acquiring two RunQueue locks simultaneously MUST fail closed via CpuLockState!
    let err = sched
        .probe_double_runqueue_lock(0, 1, &mut budget, &hook)
        .unwrap_err();
    observed("two-queues", format!("{err:?}"));
    assert_eq!(
        err,
        SchedError::LockOrder(SyncError::LockContextRefused(LockClass::RunQueue(1))),
        "expected LockContextRefused(RunQueue(1)), got {err:?}"
    );
    // And verify the lock hold list was cleanly unwound.
    SchedulerOracle::verify(&sched).unwrap();
    assert_eq!(sched.cpu(0).unwrap().lock_state.hold_count(), 0);
    assert!(matches!(LockClass::RunQueue(0), LockClass::RunQueue(0)));

    // A full queue needs a new cell before the caller can relinquish its
    // only vCPU slot. Fail that allocation after acquiring the queue lock.
    sched.add_group(1, 100, Some(1), &mut budget).unwrap();
    sched
        .spawn_thread(spec(1, 1, 4, LaneKind::Ready, 0, None), &mut budget, &hook)
        .unwrap();
    sched.dispatch_cpu(0, &mut budget, &hook).unwrap();
    let capacity = sched.cpu(0).unwrap().local_threads.capacity();
    assert!(capacity > 0);
    for id in 2..=capacity as u64 + 1 {
        sched
            .spawn_thread(spec(id, 1, 4, LaneKind::Ready, 0, None), &mut budget, &hook)
            .unwrap();
    }
    let state = sched.thread(1).unwrap().state;
    let deadline = sched.cpu(0).unwrap().slice_deadline_ns;
    assert_eq!(
        sched.yield_current(0, 1, &mut AllocBudget::fail_on(2), &hook),
        Err(SchedError::OutOfMemory)
    );
    let rq = sched.cpu(0).unwrap();
    assert_eq!(rq.current, Some(1));
    assert_eq!(rq.slice_deadline_ns, deadline);
    assert_eq!(rq.local_threads.len(), capacity);
    assert_eq!(rq.lock_state.hold_count(), 0);
    assert_eq!(sched.thread(1).unwrap().state, state);
    assert!(!sched.group(1).unwrap().slots.has_free_slot());
    SchedulerOracle::verify(&sched).unwrap();
    assert!(matches!(
        sched.yield_current(0, 1, &mut budget, &hook),
        Ok(DispatchAction::Switch {
            from: Some(1),
            to: 2,
            ..
        })
    ));
    SchedulerOracle::verify(&sched).unwrap();

    // SCHED-2 regression: OOM inside work-stealing after current exhausts its budget
    // must NOT prematurely clear `current` leaving `current == None && !idle` or losing `from`.
    {
        let mut s2 = Scheduler::try_new(&topo, 4, &mut budget).unwrap();
        s2.add_group(1, 100, Some(1), &mut budget).unwrap();
        let mut t1 = spec(1, 1, 4, LaneKind::Ready, 0, None);
        t1.budget = BudgetMode::Own {
            remaining_ns: 10,
            exhaustion: ExhaustionPolicy::Fail,
        };
        s2.spawn_thread(t1, &mut budget, &hook).unwrap();
        s2.spawn_thread(spec(2, 1, 4, LaneKind::Ready, 1, None), &mut budget, &hook)
            .unwrap();
        s2.dispatch_cpu(0, &mut budget, &hook).unwrap();
        // Exhaust t1's budget at t=10 with OOM on steal lock acquisition (`fail_on(1)`).
        assert_eq!(
            s2.on_timer_tick(0, 10, &mut AllocBudget::fail_on(1), &hook),
            Err(SchedError::OutOfMemory)
        );
        // CPU 0 MUST still hold t1 as current (never stranded with current=None && idle=false).
        assert_eq!(s2.cpu(0).unwrap().current, Some(1));
        assert!(!s2.cpu(0).unwrap().idle);
        SchedulerOracle::verify(&s2).unwrap();
        // Retrying the tick with budget delivers the pending exhaustion event,
        // transfers the single group slot atomically, and preserves `from: Some(1)`.
        let retry = s2.on_timer_tick(0, 10, &mut budget, &hook).unwrap();
        assert_eq!(
            retry.budget_event,
            BudgetEvent::ThreadBudgetExhausted { thread: 1 }
        );
        assert!(matches!(
            retry.action,
            DispatchAction::Switch {
                from: Some(1),
                to: 2,
                ..
            }
        ));
        SchedulerOracle::verify(&s2).unwrap();
    }
    verify_n35_sched_hardening();

    // `NUC.10 G1` (`fos-2d5ua`): Per-CPU hierarchical 256-slot timer wheel, near-deadline heap,
    // overflow heap, O(1) generation-stamped cancel, slack coalescing, and tickless idle synthesis!
    use fos_nucleus_collections::FallibleVec;
    use fos_nucleus_sched::timer::{
        CpuTimerWheel, FiredTimer, NEAR_HORIZON_NS, TimerError, WHEEL_TICK_NS,
    };

    let mut oom_budget = AllocBudget::fail_on(1);
    assert_eq!(
        CpuTimerWheel::try_new(0, &mut oom_budget).err(),
        Some(TimerError::OutOfMemory)
    );

    let mut wheel = CpuTimerWheel::try_new(1_000, &mut budget).unwrap();
    // Idle CPU with zero armed timers and no slice/timed deadline produces None (no periodic tick!).
    assert!(wheel.is_idle());
    assert_eq!(wheel.next_shot_ns(None, None), None);
    assert_eq!(
        wheel.next_shot_ns(Some(500_000), Some(900_000)),
        Some(500_000)
    );

    // Arm timers across ALL tiers: near-deadline heap, wheel L0/L1/L2, and overflow heap!
    let t_near_a = wheel.arm(1, 10, 2_000_000, 1_500_000, &mut budget).unwrap(); // [2ms, 3.5ms]
    let t_near_b = wheel.arm(1, 11, 3_000_000, 500_000, &mut budget).unwrap(); // [3ms, 3.5ms] -> coalesces at 3ms!
    let t_cancel = wheel.arm(1, 12, 2_500_000, 0, &mut budget).unwrap(); // O(1) cancelled!
    let t_l0 = wheel
        .arm(2, 20, 50 * WHEEL_TICK_NS, 0, &mut budget)
        .unwrap();
    let t_l1 = wheel
        .arm(2, 21, 500 * WHEEL_TICK_NS, 0, &mut budget)
        .unwrap();
    let t_overflow = wheel
        .arm(3, 30, 10_000_000_000_000_000, 0, &mut budget)
        .unwrap();
    assert_eq!(wheel.active_count(), 6);

    // O(1) cancel frees slot and bumps generation; re-cancel fails StaleHandle; slot reuse bumps gen!
    wheel.cancel(t_cancel).unwrap();
    let again = wheel.cancel(t_cancel);
    let t_reused = wheel
        .arm(2, 22, 60 * WHEEL_TICK_NS, 0, &mut budget)
        .unwrap();
    assert_eq!(t_reused.slot, t_cancel.slot);
    assert!(t_reused.generation > t_cancel.generation);
    let reused = wheel.cancel(t_cancel);
    observed(
        "stale-timer",
        format!("{:?} {:?}", again.as_ref().err(), reused.as_ref().err()),
    );
    assert_eq!(again, Err(TimerError::StaleHandle));
    assert_eq!(reused, Err(TimerError::StaleHandle));

    // Slack coalescing: t_near_a ([2ms, 3.5ms]) and t_near_b ([3ms, 3.5ms]) share wake target 3_000_000!
    let coalesced_shot = wheel.next_shot_ns(None, None).unwrap();
    assert_eq!(coalesced_shot, 3_000_000);
    assert!((2_000_000..=3_500_000).contains(&coalesced_shot));
    const {
        assert!(NEAR_HORIZON_NS == 4_000_000);
    }

    // Advance to coalesced shot -> fires BOTH t_near_a and t_near_b in one batch, NEVER fires t_cancel!
    let mut fired: FallibleVec<FiredTimer> = FallibleVec::new();
    let n1 = wheel
        .advance_to(coalesced_shot, &mut fired, &mut budget)
        .unwrap();
    assert_eq!(n1, 2);
    assert_eq!(fired.as_slice()[0].handle, t_near_a);
    assert_eq!(fired.as_slice()[1].handle, t_near_b);
    assert!(
        fired
            .as_slice()
            .iter()
            .all(|f| f.fired_at_ns >= f.deadline_ns)
    );
    wheel.verify_invariants().unwrap();

    // Advance through L0 + L1 wheel tiers!
    let n2 = wheel
        .advance_to(500 * WHEEL_TICK_NS, &mut fired, &mut budget)
        .unwrap();
    assert_eq!(n2, 3);
    let keys: Vec<u64> = fired.as_slice()[2..].iter().map(|f| f.key).collect();
    assert_eq!(keys, vec![20, 22, 21]);
    let _ = (t_l0, t_l1);

    // Region teardown cancels overflow timer cleanly -> idle CPU returns None!
    assert_eq!(wheel.cancel_region(3), 1);
    assert_eq!(wheel.cancel(t_overflow), Err(TimerError::StaleHandle));
    assert!(wheel.is_idle());
    assert_eq!(wheel.next_shot_ns(None, None), None);
    assert_eq!(
        wheel.advance_to(100, &mut fired, &mut budget),
        Err(TimerError::ClockRegression)
    );
    wheel.verify_invariants().unwrap();

    // `NUC.22 G1` (`fos-2dvpp`: `fos-832a`, `fos-4ml9`): Ports (level vs edge double-toggle
    // sequential parity) + `wait`/`wake`/`requeue` (private vs shared isolation, `as_clone` CoW,
    // exact-once timeout-vs-wake settlement, owner priority donation)!
    use fos_nucleus_sched::port::{
        PortTable, Signals, SyncPrimError, TriggerMode, WaitKey, WaitOutcome, WaitTable,
    };

    // 1. `fos-832a`: Toggle readiness TWICE before consumption -> compare level vs edge packets!
    let mut pt = PortTable::new();
    let (ev_lvl, gen_lvl) = pt.create_event(&mut budget).unwrap();
    let (ev_edge, gen_edge) = pt.create_event(&mut budget).unwrap();
    let (ev_drop, gen_drop) = pt.create_event(&mut budget).unwrap();
    pt.bind(
        ev_lvl,
        gen_lvl,
        100,
        Signals::READABLE,
        TriggerMode::LevelTriggered,
        &mut budget,
    )
    .unwrap();
    pt.bind(
        ev_edge,
        gen_edge,
        200,
        Signals::READABLE,
        TriggerMode::EdgeTriggered,
        &mut budget,
    )
    .unwrap();
    pt.bind(
        ev_drop,
        gen_drop,
        300,
        Signals::READABLE,
        TriggerMode::LevelTriggered,
        &mut budget,
    )
    .unwrap();

    // Toggle ev_lvl & ev_edge ON -> OFF -> ON (twice before consumption!)
    for (slot, g) in [(ev_lvl, gen_lvl), (ev_edge, gen_edge)] {
        pt.update_signals(slot, g, Signals::READABLE, Signals::NONE)
            .unwrap();
        pt.update_signals(slot, g, Signals::NONE, Signals::READABLE)
            .unwrap();
        pt.update_signals(slot, g, Signals::READABLE, Signals::NONE)
            .unwrap();
    }
    // Toggle ev_drop ON -> OFF before consumption: LevelTriggered must NOT deliver false readiness!
    pt.update_signals(ev_drop, gen_drop, Signals::READABLE, Signals::NONE)
        .unwrap();
    pt.update_signals(ev_drop, gen_drop, Signals::NONE, Signals::READABLE)
        .unwrap();

    // Edge binding fires with exact `edge_count == 2` and clears on consume!
    let p_edge = pt.port_wait().unwrap();
    assert_eq!(p_edge.key, 200);
    assert_eq!(p_edge.trigger, TriggerMode::EdgeTriggered);
    assert_eq!(p_edge.edge_count, 2);
    assert_eq!(p_edge.observed, Signals::READABLE);

    // Level binding fires ONCE with live level and continues firing while level holds!
    let p_lvl1 = pt.port_wait().unwrap();
    assert_eq!(p_lvl1.key, 100);
    assert_eq!(p_lvl1.trigger, TriggerMode::LevelTriggered);
    let p_lvl2 = pt.port_wait().unwrap();
    assert_eq!(p_lvl2.key, 100);
    assert!(p_lvl2.seq > p_lvl1.seq);
    // Clearing level silences level binding; ev_drop (toggled back OFF) never fired!
    pt.update_signals(ev_lvl, gen_lvl, Signals::NONE, Signals::READABLE)
        .unwrap();
    assert_eq!(pt.port_wait(), Err(SyncPrimError::WouldBlock));
    // Stale generation refused after close!
    pt.close_object(ev_lvl, gen_lvl).unwrap();
    assert_eq!(
        pt.update_signals(ev_lvl, gen_lvl, Signals::READABLE, Signals::NONE),
        Err(SyncPrimError::StaleObjectGeneration)
    );

    // 2. `fos-4ml9`: Requeue shared waiters beside a private waiter at the same VA; `as_clone` CoW
    // isolation; race timeout and wake -> exact-once settlement!
    let mut wt = WaitTable::try_new(&mut budget).unwrap();
    let vaddr = 0x7000_1000u64;
    let priv_as1 = WaitKey::Private {
        address_space_id: 1,
        vaddr,
    };
    let priv_as2_clone = WaitKey::Private {
        address_space_id: 2,
        vaddr,
    };
    let shared_src = WaitKey::Shared {
        memory_object_id: 9,
        offset: 0x1000,
    };
    let shared_dst = WaitKey::Shared {
        memory_object_id: 9,
        offset: 0x2000,
    };

    // Mismatched expected word returns WouldBlockValueChanged immediately (no lost wake!).
    assert_eq!(
        wt.wait(1, priv_as1, 0, 1, None, None, &mut budget),
        Err(SyncPrimError::WouldBlockValueChanged)
    );
    // Simultaneous private waiter (as1), CoW-cloned private waiter (as2), and 3 shared waiters!
    let w_priv1 = wt
        .wait(10, priv_as1, 5, 5, Some(500), Some((99, 6)), &mut budget)
        .unwrap();
    let w_priv2 = wt
        .wait(11, priv_as2_clone, 5, 5, Some(500), None, &mut budget)
        .unwrap();
    let w_sh1 = wt
        .wait(20, shared_src, 5, 5, Some(400), None, &mut budget)
        .unwrap();
    let w_sh2 = wt
        .wait(21, shared_src, 5, 5, Some(100), None, &mut budget)
        .unwrap(); // expires at t=100!
    let w_sh3 = wt
        .wait(22, shared_src, 5, 5, Some(600), None, &mut budget)
        .unwrap();
    assert_eq!(wt.active_donation(w_priv1).unwrap(), Some((99, 6)));

    // Identical requeue key and stale mapping generation MUST fail closed before any effect!
    let mut woken: FallibleVec<u64> = FallibleVec::new();
    assert_eq!(
        wt.wake_and_requeue(
            shared_src,
            true,
            shared_src,
            true,
            1,
            1,
            50,
            &mut woken,
            &mut budget
        ),
        Err(SyncPrimError::IdenticalRequeueKey)
    );
    assert_eq!(
        wt.wake_and_requeue(
            shared_src,
            true,
            shared_dst,
            false,
            1,
            1,
            50,
            &mut woken,
            &mut budget
        ),
        Err(SyncPrimError::StaleMappingGeneration)
    );

    // At t=150: w_sh2 is EXPIRED (deadline 100 <= 150) -> settles as TimedOut (NOT Woken!),
    // w_sh1 is Woken, w_sh3 is requeued to shared_dst preserving deadline=600,
    // and BOTH private waiters at the same VA remain completely untouched!
    let (n_woken, n_requeued) = wt
        .wake_and_requeue(
            shared_src,
            true,
            shared_dst,
            true,
            1,
            2,
            150,
            &mut woken,
            &mut budget,
        )
        .unwrap();
    assert_eq!((n_woken, n_requeued), (1, 1));
    assert_eq!(woken.as_slice(), &[20]);
    assert_eq!(wt.waiter_outcome(w_sh1).unwrap(), Some(WaitOutcome::Woken));
    assert_eq!(
        wt.waiter_outcome(w_sh2).unwrap(),
        Some(WaitOutcome::TimedOut)
    );
    // Racing timeout/wake after settlement returns AlreadySettled (exact-once settlement!).
    assert_eq!(
        wt.settle_timeout(w_sh1, 999),
        Err(SyncPrimError::AlreadySettled)
    );
    assert_eq!(
        wt.settle_timeout(w_sh2, 999),
        Err(SyncPrimError::AlreadySettled)
    );
    // Requeued waiter moved to shared_dst with preserved deadline!
    assert_eq!(wt.waiter_key(w_sh3).unwrap(), shared_dst);
    assert_eq!(wt.waiter_deadline(w_sh3).unwrap(), Some(600));
    assert_eq!(wt.waiter_outcome(w_priv1).unwrap(), None);
    assert_eq!(wt.waiter_outcome(w_priv2).unwrap(), None);

    // Waking priv_as1 wakes ONLY as1 (not as2 CoW clone) and clears owner priority donation!
    let mut w_p1: FallibleVec<u64> = FallibleVec::new();
    assert_eq!(
        wt.wake(priv_as1, 4, 200, &mut w_p1, &mut budget).unwrap(),
        1
    );
    assert_eq!(w_p1.as_slice(), &[10]);
    assert_eq!(wt.active_donation(w_priv1).unwrap(), None);
    assert_eq!(wt.waiter_outcome(w_priv2).unwrap(), None);

    // Waking shared_dst wakes requeued w_sh3; cancel settles w_priv2 cleanly!
    let mut w_dst: FallibleVec<u64> = FallibleVec::new();
    assert_eq!(
        wt.wake(shared_dst, 4, 200, &mut w_dst, &mut budget)
            .unwrap(),
        1
    );
    assert_eq!(w_dst.as_slice(), &[22]);
    assert_eq!(wt.settle_cancel(w_priv2).unwrap(), 11);
    assert_eq!(wt.active_waiters(), 0);
    wt.verify_invariants().unwrap();
}

fn timer_regions(budget: &mut AllocBudget) -> RegionRuntime {
    let mut regions = RegionRuntime::new_cost(8, 4096, budget).unwrap();
    for id in 1..=2 {
        assert_eq!(
            regions.step(RegionOp::Carve(0, 4), budget),
            Ok(RegionReply::Child(id))
        );
    }
    regions
}

/// The kernel can keep its regions elsewhere. Then it says itself when one closes.
fn check_timers_without_a_tree() {
    use fos_nucleus_sched::port::TriggerMode;

    let mut b = AllocBudget::unlimited();
    let mut regions = timer_regions(&mut b);
    let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut b).unwrap();
    assert_eq!(s.take_timer_packet(0, 7), Ok(None));
    s.arm_timer(0, 7, 1, 3, 0, &mut b).unwrap();
    s.arm_timer(0, 8, 2, 3, 0, &mut b).unwrap();
    let later = periodic(3, 5);
    s.arm_periodic_timer(0, 8, 3, later, &mut b).unwrap();
    assert_eq!(s.compute_next_deadline(0), Ok(Some(3)));
    s.on_timer_tick(0, 3, &mut b, &NoopYield).unwrap();
    // Region 8 closes with an unread packet, a later edge and one that is already there.
    assert_eq!(s.cancel_region_timers(8), 2);
    assert_eq!(s.take_timer_packet(0, 8), Ok(None));
    let packet = s.take_timer_packet(0, 7).unwrap().unwrap();
    assert_eq!((packet.key, packet.trigger), (1, TriggerMode::OneShot));
    assert_eq!(s.take_timer_packet(0, 7), Ok(None));
    assert_eq!(s.compute_next_deadline(0), Ok(None));
    s.on_timer_tick(0, u64::MAX, &mut b, &NoopYield).unwrap();
    // A tree that comes later does not know whose timers there are.
    let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut b).unwrap();
    s.arm_timer(0, 1, 1, 3, 0, &mut b).unwrap();
    assert_eq!(s.bind_regions(&mut regions), Err(SchedError::WrongState));
}

fn check_timer_ports() {
    use fos_nucleus_sched::timer::TimerError;
    let mut budget = AllocBudget::unlimited();
    let topology = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut regions = timer_regions(&mut budget);
    let mut sched = Scheduler::try_new(&topology, 8, &mut budget).unwrap();
    sched.bind_regions(&mut regions).unwrap();
    assert_eq!(
        sched.arm_timer(0, 3, 11, 3, 4, &mut budget),
        Err(SchedError::Region(RegionError::NoRegion))
    );
    sched.add_group(1, 100, None, &mut budget).unwrap();
    sched
        .spawn_thread(
            spec(1, 1, 4, LaneKind::Ready, 0, None),
            &mut budget,
            &NoopYield,
        )
        .unwrap();
    let first = sched.arm_timer(0, 1, 11, 3, 4, &mut budget).unwrap();
    let other = sched.arm_timer(1, 2, 22, 7, 0, &mut budget).unwrap();
    assert_ne!(first, other);
    sched.arm_timer(0, 1, 12, 7, 0, &mut budget).unwrap();
    assert!(matches!(
        sched.dispatch_cpu(0, &mut budget, &NoopYield).unwrap(),
        DispatchAction::Switch {
            next_deadline_ns: Some(7),
            ..
        }
    ));
    assert_eq!(sched.compute_next_deadline(2), Err(SchedError::InvalidCpu));
    assert_eq!(
        sched.on_timer_tick(0, 7, &mut AllocBudget::fail_on(1), &NoopYield),
        Err(SchedError::OutOfMemory)
    );
    assert_eq!(sched.cpu(0).unwrap().now_ns, 0);
    assert_eq!(sched.thread(1).unwrap().total_runtime_ns, 0);
    assert_eq!(sched.take_timer_packet(0, 1), Ok(None));
    assert_eq!(sched.compute_next_deadline(0), Ok(Some(7)));
    let tick = sched.on_timer_tick(0, 7, &mut budget, &NoopYield).unwrap();
    assert_eq!(tick.charged_ns, 7);
    assert_eq!(
        tick.action,
        DispatchAction::Continue {
            thread: 1,
            lane: LaneKind::Ready,
            next_deadline_ns: Some(DEFAULT_TIMESLICE_NS),
        }
    );
    assert_eq!(sched.take_timer_packet(1, 2), Ok(None));
    assert_eq!(sched.take_timer_packet(0, 2), Ok(None));
    assert_eq!(
        sched.cancel_timer(first),
        Err(SchedError::Timer(TimerError::StaleHandle))
    );
    // Keep old packets unread across slot reuse and arm an already-due
    // deadline. Repeating the tick must not fire previous slots twice.
    sched.arm_timer(0, 2, 13, 1, 0, &mut budget).unwrap();
    assert_eq!(sched.compute_next_deadline(0), Ok(Some(7)));
    sched.on_timer_tick(0, 7, &mut budget, &NoopYield).unwrap();
    for (seq, key) in [(1, 11), (2, 12)] {
        let packet = sched.take_timer_packet(0, 1).unwrap().unwrap();
        assert_eq!((packet.seq, packet.key), (seq, key));
    }
    sched.arm_timer(0, 1, 14, 9, 0, &mut budget).unwrap();
    // Region 2 has an unread signal on CPU 0 and a live timer on CPU 1.
    assert_eq!(sched.cancel_region_timers(2), 2);
    assert_eq!(sched.cancel_region_timers(2), 0);
    assert_eq!(sched.compute_next_deadline(1), Ok(None));
    assert_eq!(sched.take_timer_packet(0, 2), Ok(None));
    assert_eq!(sched.compute_next_deadline(0), Ok(Some(9)));
    sched.on_timer_tick(0, 9, &mut budget, &NoopYield).unwrap();
    let last = sched.take_timer_packet(0, 1).unwrap().unwrap();
    assert_eq!((last.seq, last.key), (4, 14));
    assert_eq!(sched.take_timer_packet(0, 1), Ok(None));
    assert_eq!(sched.thread(1).unwrap().total_runtime_ns, 9);
    check_region_cutoffs(&mut sched, &mut budget);

    for fail_at in 1..=12 {
        let mut regions = timer_regions(&mut budget);
        let mut s = Scheduler::try_new(&topology[..1], 8, &mut budget).unwrap();
        s.bind_regions(&mut regions).unwrap();
        let arm = |s: &mut Scheduler, b: &mut AllocBudget| s.arm_timer(0, 1, 99, 9_000_000, 0, b);
        match arm(&mut s, &mut AllocBudget::fail_on(fail_at)) {
            Ok(timer) => {
                s.cancel_timer(timer).unwrap();
                assert_eq!(s.compute_next_deadline(0), Ok(None));
                return;
            }
            Err(e) => assert_eq!(e, SchedError::OutOfMemory),
        }
        assert_eq!(s.compute_next_deadline(0), Ok(None));
        assert_eq!(s.cancel_region_timers(1), 0);
        let timer = arm(&mut s, &mut budget).unwrap();
        s.cancel_timer(timer).unwrap();
        s.on_timer_tick(0, 9_000_000, &mut budget, &NoopYield)
            .unwrap();
        assert_eq!(s.take_timer_packet(0, 1), Ok(None));
    }
    panic!("first arm never completed");
}

fn periodic(first_deadline_ns: u64, period_ns: u64) -> fos_nucleus_sched::timer::PeriodicTimer {
    fos_nucleus_sched::timer::PeriodicTimer {
        first_deadline_ns,
        period_ns: period_ns.try_into().unwrap(),
        slack_ns: 0,
    }
}

fn check_periodic_ports() {
    use fos_nucleus_sched::port::{PortPacket, Signals, TriggerMode};
    use fos_nucleus_sched::timer::TimerError;

    let mut b = AllocBudget::unlimited();
    let mut regions = timer_regions(&mut b);
    let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut b).unwrap();
    let mut timer = periodic(3, 5);
    timer.slack_ns = 4;
    s.bind_regions(&mut regions).unwrap();
    let original = s.arm_periodic_timer(0, 1, 9, timer, &mut b).unwrap();
    s.arm_timer(0, 1, 9, 7, 0, &mut b).unwrap();
    assert_eq!(s.compute_next_deadline(0), Ok(Some(7)));
    s.on_timer_tick(0, 7, &mut b, &NoopYield).unwrap();
    assert_eq!(s.compute_next_deadline(0), Ok(Some(8)));
    // The first packet is unread. Edges at 8, 13 and 18 move it after the
    // one-shot, even though the two keys are identical.
    for now in [20, 20] {
        s.on_timer_tick(0, now, &mut b, &NoopYield).unwrap();
        assert_eq!(s.compute_next_deadline(0), Ok(Some(23)));
    }
    s.cancel_timer(original).unwrap();
    let replacement = s
        .arm_periodic_timer(0, 1, 9, periodic(21, 3), &mut b)
        .unwrap();
    let stale = Err(SchedError::Timer(TimerError::StaleHandle));
    assert_eq!(s.cancel_timer(original), stale);
    s.on_timer_tick(0, 25, &mut b, &NoopYield).unwrap();
    for (seq, edge_count, trigger) in [
        (2, 1, TriggerMode::OneShot),
        (5, 4, TriggerMode::EdgeTriggered),
        (7, 2, TriggerMode::EdgeTriggered),
    ] {
        assert_eq!(
            s.take_timer_packet(0, 1),
            Ok(Some(PortPacket {
                key: 9,
                observed: Signals::SIGNALLED,
                seq,
                edge_count,
                trigger,
            }))
        );
    }
    assert_eq!(s.take_timer_packet(0, 1), Ok(None));
    s.on_timer_tick(0, 27, &mut b, &NoopYield).unwrap();
    assert_eq!(s.cancel_region_timers(1), 1);
    assert_eq!(s.cancel_timer(replacement), stale);
    assert_eq!(s.take_timer_packet(0, 1), Ok(None));
    assert_eq!(s.compute_next_deadline(0), Ok(None));

    // A clock leap must not require one loop or allocation per missed edge.
    let fast = s
        .arm_periodic_timer(0, 2, 9, periodic(28, 1), &mut b)
        .unwrap();
    let span = u64::from(u32::MAX) + 10;
    s.on_timer_tick(0, 27 + span, &mut b, &NoopYield).unwrap();
    let packet = s.take_timer_packet(0, 2).unwrap().unwrap();
    assert_eq!((packet.seq, packet.edge_count), (8 + span, span));
    assert_eq!(s.compute_next_deadline(0), Ok(Some(28 + span)));
    s.cancel_timer(fast).unwrap();

    let huge = s
        .arm_periodic_timer(0, 2, 9, periodic(0, 1), &mut b)
        .unwrap();
    assert_eq!(
        s.on_timer_tick(0, u64::MAX - 1, &mut b, &NoopYield),
        Err(SchedError::Timer(TimerError::SequenceExhausted))
    );
    assert_eq!(s.cpu(0).unwrap().now_ns, 27 + span);
    assert_eq!(s.regions().unwrap().now(), 27 + span);
    assert_eq!(s.take_timer_packet(0, 2), Ok(None));
    s.cancel_timer(huge).unwrap();
    let end = s
        .arm_periodic_timer(0, 2, 9, periodic(u64::MAX - 1, 5), &mut b)
        .unwrap();
    s.on_timer_tick(0, u64::MAX - 1, &mut b, &NoopYield)
        .unwrap();
    assert_eq!(s.take_timer_packet(0, 2).unwrap().unwrap().seq, 9 + span);
    assert_eq!(s.cancel_timer(end), stale);
    assert_eq!(s.compute_next_deadline(0), Ok(None));
}

// Refuse each funding point before a sample that both retires a child
// and promotes, fires and renews a sibling. No ticket or edge may be lost.
fn check_cutoff_retry() {
    use fos_nucleus_sched::timer::{TimerError, WHEEL_TICK_NS};

    let at = 8 * WHEEL_TICK_NS;
    let period = (1_u64 << 32) * WHEEL_TICK_NS;
    for finalizer in [false, true] {
        let mut completed = false;
        for cut in 1..=16 {
            let mut b = AllocBudget::unlimited();
            let mut regions = RegionRuntime::new_cost(4, 4096, &mut b).unwrap();
            let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut b).unwrap();
            s.bind_regions(&mut regions).unwrap();
            let grant = Budget {
                deadline: at,
                ..Budget::cost(1)
            };
            s.region_step(RegionOp::CarveBudget(0, grant), &mut b)
                .unwrap();
            s.region_step(RegionOp::Carve(0, 1), &mut b).unwrap();
            let child = s.arm_timer(0, 1, 7, at, 0, &mut b).unwrap();
            let sibling = s
                .arm_periodic_timer(0, 2, 7, periodic(at, period), &mut b)
                .unwrap();
            let run = finalizer.then(|| {
                let work = FinalizerWork {
                    region: 0,
                    group: None,
                    work_ns: 1,
                    window: 0,
                    pinned: false,
                };
                let ticket = s.reserve_finalizer(0, work, &mut b).unwrap();
                s.close_finalizer(ticket, 1).unwrap();
                s.next_finalizer(0).unwrap().unwrap()
            });
            let sample = |s: &mut Scheduler, b: &mut AllocBudget| match run {
                Some(run) => s.finalizer_ran(0, run, at, true, b),
                None => {
                    let tick = s.on_timer_tick(0, at, b, &NoopYield)?;
                    assert!(matches!(tick.action, DispatchAction::Idle { .. }));
                    Ok(())
                }
            };
            match sample(&mut s, &mut AllocBudget::fail_on(cut)) {
                Ok(()) => {
                    assert!(cut > 1);
                    completed = true;
                }
                Err(err) => {
                    assert_eq!(err, SchedError::OutOfMemory);
                    assert_eq!(s.cpu(0).unwrap().now_ns, 0);
                    assert_eq!(s.regions().unwrap().now(), 0);
                    assert_eq!(s.compute_next_deadline(0), Ok(Some(at)));
                    assert_eq!(s.take_timer_packet(0, 1), Ok(None));
                    assert_eq!(s.take_timer_packet(0, 2), Ok(None));
                    sample(&mut s, &mut b).unwrap();
                }
            }
            assert_eq!(s.regions().unwrap().now(), at);
            assert_eq!(
                s.cancel_timer(child),
                Err(SchedError::Timer(TimerError::StaleHandle))
            );
            assert_eq!(s.cancel_region_timers(1), 0);
            let packet = s.take_timer_packet(0, 2).unwrap().unwrap();
            assert_eq!((packet.key, packet.seq, packet.edge_count), (7, 1, 1));
            assert_eq!(s.take_timer_packet(0, 2), Ok(None));
            assert_eq!(s.compute_next_deadline(0), Ok(Some(at + period)));
            s.cancel_timer(sibling).unwrap();
            assert_eq!(s.compute_next_deadline(0), Ok(None));
            if completed {
                break;
            }
        }
        assert!(completed, "never funded sample, finalizer={finalizer}");
    }

    // Excess edges must refuse for an open owner and be discarded at
    // its grant cutoff. The first refusal cannot close the
    // child early or spend sequence numbers on its behalf.
    let mut b = AllocBudget::unlimited();
    let mut regions = RegionRuntime::new_cost(2, 4096, &mut b).unwrap();
    let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut b).unwrap();
    s.bind_regions(&mut regions).unwrap();
    let grant = Budget {
        deadline: 2,
        ..Budget::cost(1)
    };
    s.region_step(RegionOp::CarveBudget(0, grant), &mut b)
        .unwrap();
    s.arm_timer(0, 1, 7, 2, 0, &mut b).unwrap();
    s.arm_periodic_timer(0, 0, 7, periodic(0, 1), &mut b)
        .unwrap();
    assert_eq!(
        s.on_timer_tick(0, u64::MAX - 1, &mut b, &NoopYield),
        Err(SchedError::Timer(TimerError::SequenceExhausted))
    );
    assert_eq!(s.regions().unwrap().now(), 0);
    assert_eq!(s.take_timer_packet(0, 1), Ok(None));
    s.on_timer_tick(0, 1, &mut b, &NoopYield).unwrap();
    let packet = s.take_timer_packet(0, 0).unwrap().unwrap();
    assert_eq!((packet.seq, packet.edge_count), (2, 2));
    let mut fixed = AllocBudget::fail_on(1);
    s.on_timer_tick(0, u64::MAX, &mut fixed, &NoopYield)
        .unwrap();
    assert_eq!(fixed.allocations, 0);
    for id in [0, 1] {
        assert_eq!(s.cancel_region_timers(id), 0);
        assert_eq!(
            s.take_timer_packet(0, id),
            Err(SchedError::Region(RegionError::Closing))
        );
    }
    assert_eq!(s.compute_next_deadline(0), Ok(None));
}

fn check_periodic_rearm_refusals() {
    use fos_nucleus_sched::timer::WHEEL_TICK_NS;

    let mut b = AllocBudget::unlimited();
    let short = 9 * WHEEL_TICK_NS;
    let long = (1u64 << 32) * WHEEL_TICK_NS;
    for fail_at in 1..=16 {
        let mut regions = timer_regions(&mut b);
        let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut b).unwrap();
        s.bind_regions(&mut regions).unwrap();
        // Force multiple renewals into each of a single bucket and overflow.
        for key in 0..16 {
            let interval = if key % 2 == 0 { short } else { long };
            s.arm_periodic_timer(0, 1, key, periodic(5, interval), &mut b)
                .unwrap();
        }
        let attempt = s.on_timer_tick(0, 5, &mut AllocBudget::fail_on(fail_at), &NoopYield);
        let refused = attempt == Err(SchedError::OutOfMemory);
        if refused {
            assert_eq!(s.cpu(0).unwrap().now_ns, 0);
            assert_eq!(s.regions().unwrap().now(), 0);
            assert_eq!(s.take_timer_packet(0, 1), Ok(None));
            assert_eq!(s.compute_next_deadline(0), Ok(Some(5)));
            s.on_timer_tick(0, 5, &mut b, &NoopYield).unwrap();
        } else {
            attempt.unwrap();
        }
        for key in 0..16 {
            let packet = s.take_timer_packet(0, 1).unwrap().unwrap();
            assert_eq!(
                (packet.key, packet.seq, packet.edge_count),
                (key, key + 1, 1)
            );
        }
        assert_eq!(s.take_timer_packet(0, 1), Ok(None));
        assert_eq!(s.compute_next_deadline(0), Ok(Some(5 + short)));
        s.on_timer_tick(0, 5 + short, &mut b, &NoopYield).unwrap();
        for key in (0..16).step_by(2) {
            assert_eq!(s.take_timer_packet(0, 1).unwrap().unwrap().key, key);
        }
        assert_eq!(s.take_timer_packet(0, 1), Ok(None));
        assert_eq!(s.cancel_region_timers(1), 16);
        if !refused {
            assert!(fail_at > 1, "no fallible rearm exercised");
            return;
        }
    }
    panic!("no fully funded periodic rearm");
}

fn check_periodic_owner_expiry() {
    use fos_nucleus_sched::timer::TimerError;

    let mut b = AllocBudget::unlimited();
    let mut regions = timer_regions(&mut b);
    let topology = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut s = Scheduler::try_new(&topology, 8, &mut b).unwrap();
    s.bind_regions(&mut regions).unwrap();
    let grant = Budget {
        deadline: 15,
        ..Budget::cost(1)
    };
    assert_eq!(
        s.region_step(RegionOp::CarveBudget(1, grant), &mut b),
        Ok(RegionReply::Child(3))
    );
    assert_eq!(
        s.region_step(RegionOp::Carve(3, 1), &mut b),
        Ok(RegionReply::Child(4))
    );
    let timer = periodic(5, 5);
    let local = s.arm_periodic_timer(0, 3, 7, timer, &mut b).unwrap();
    let remote = s.arm_periodic_timer(1, 4, 7, timer, &mut b).unwrap();
    let sibling = s.arm_periodic_timer(0, 2, 7, timer, &mut b).unwrap();
    for cpu in 0..=1 {
        s.on_timer_tick(cpu, 10, &mut b, &NoopYield).unwrap();
        assert_eq!(s.compute_next_deadline(cpu), Ok(Some(15)));
    }
    // Both closing owners have two pending edges and one due exactly
    // at the cutoff. Neither their packets nor the next renewal may survive.
    s.on_timer_tick(0, 15, &mut b, &NoopYield).unwrap();
    for (cpu, owner, handle) in [(0, 3, local), (1, 4, remote)] {
        assert_eq!(
            s.cancel_timer(handle),
            Err(SchedError::Timer(TimerError::StaleHandle))
        );
        assert_eq!(s.cancel_region_timers(owner), 0);
        assert_eq!(
            s.arm_periodic_timer(cpu, owner, 7, timer, &mut b),
            Err(SchedError::Region(RegionError::Closing))
        );
    }
    assert_eq!(s.compute_next_deadline(1), Ok(None));
    let packet = s.take_timer_packet(0, 2).unwrap().unwrap();
    assert_eq!((packet.key, packet.edge_count, packet.seq), (7, 3, 5));
    assert_eq!(s.compute_next_deadline(0), Ok(Some(20)));
    s.cancel_timer(sibling).unwrap();
    assert_eq!(s.compute_next_deadline(0), Ok(None));
    s.regions().unwrap().verify_invariants().unwrap();
}

fn check_region_cutoffs(sched: &mut Scheduler, budget: &mut AllocBudget) {
    let grant = Budget {
        deadline: 17,
        ..Budget::cost(1)
    };
    assert_eq!(
        sched.region_step(RegionOp::CarveBudget(2, grant), budget),
        Ok(RegionReply::Child(3))
    );
    assert_eq!(
        sched.region_step(RegionOp::Carve(3, 1), budget),
        Ok(RegionReply::Child(4))
    );
    let remote = sched.arm_timer(1, 4, 42, 25, 0, budget).unwrap();
    sched.arm_timer(0, 3, 42, 14, 0, budget).unwrap();
    sched.arm_timer(0, 4, 42, 17, 0, budget).unwrap();
    sched.arm_timer(0, 1, 42, 17, 0, budget).unwrap();
    sched.on_timer_tick(0, 14, budget, &NoopYield).unwrap();
    assert_eq!(sched.take_timer_packet(0, 1), Ok(None));
    assert_eq!(sched.compute_next_deadline(0), Ok(Some(17)));
    sched.on_timer_tick(0, 17, budget, &NoopYield).unwrap();
    assert_eq!(sched.compute_next_deadline(1), Ok(None));
    assert_eq!(
        sched.cancel_timer(remote),
        Err(SchedError::Timer(
            fos_nucleus_sched::timer::TimerError::StaleHandle
        ))
    );
    for id in [3, 4] {
        let account = sched.regions().unwrap().core.account(id).unwrap();
        assert_eq!(account.first_cancel, Some(CancelKind::Deadline));
        assert_eq!(sched.cancel_region_timers(id), 0);
        assert_eq!(
            sched.take_timer_packet(0, id),
            Err(SchedError::Region(RegionError::Closing))
        );
        assert_eq!(
            sched.arm_timer(0, id, 8, 18, 0, budget),
            Err(SchedError::Region(RegionError::Closing))
        );
    }
    let sibling = sched.take_timer_packet(0, 1).unwrap().unwrap();
    assert_eq!((sibling.key, sibling.seq), (42, 6));
    // An older sample on the other CPU cannot wind back the region tree.
    sched.on_timer_tick(1, 11, budget, &NoopYield).unwrap();
    assert_eq!(sched.regions().unwrap().now(), 17);
    sched
        .region_step(RegionOp::DrainUntil(4, 20), budget)
        .unwrap();
    assert_eq!(sched.compute_next_deadline(0), Ok(Some(20)));
    sched.on_timer_tick(0, 20, budget, &NoopYield).unwrap();
    assert_eq!(
        sched.region_step(RegionOp::Finalize(4), budget),
        Err(SchedError::Region(RegionError::ForcedFinalizationRequired))
    );
    sched.regions().unwrap().verify_invariants().unwrap();
}

/// A timer in a used slot has its own slack, and one that is already due is due now.
fn check_used_timer_slot() {
    use fos_nucleus_collections::FallibleVec;
    use fos_nucleus_sched::timer::CpuTimerWheel;
    let mut b = AllocBudget::unlimited();
    let mut wheel = CpuTimerWheel::try_new(0, &mut b).unwrap();
    let old = wheel.arm(1, 1, 1_000, 5_000, &mut b).unwrap();
    wheel.cancel(old).unwrap();
    let exact = wheel.arm(1, 2, 2_000, 0, &mut b).unwrap();
    assert_eq!(exact.slot, old.slot);
    wheel.arm(1, 3, 4_000, 0, &mut b).unwrap();
    assert_eq!(wheel.next_shot_ns(None, None), Some(2_000));
    let mut out = FallibleVec::new();
    assert_eq!(wheel.advance_to(5_000, &mut out, &mut b), Ok(2));
    assert_eq!(wheel.now_ns(), 5_000);
    wheel.arm(1, 4, 100, 0, &mut b).unwrap();
    assert_eq!(wheel.next_shot_ns(None, None), Some(5_000));
}

fn check_reclaimed_timer_destinations() {
    check_used_timer_slot();
    use fos_nucleus_collections::FallibleVec;
    use fos_nucleus_sched::timer::{CpuTimerWheel, WHEEL_TICK_NS};

    // Promotion into a full near heap must recover space before requesting
    // new funding. Keep one genuine deadline behind cancelled earlier ones.
    let mut b = AllocBudget::unlimited();
    let mut wheel = CpuTimerWheel::try_new(0, &mut b).unwrap();
    let mut out = FallibleVec::try_with_capacity(2, &mut b).unwrap();
    let survivor = wheel.arm(1, 1, 4, 0, &mut b).unwrap();
    for _ in 0..3 {
        let old = wheel.arm(1, 2, 1, 0, &mut b).unwrap();
        wheel.cancel(old).unwrap();
    }
    let at = 8 * WHEEL_TICK_NS;
    let promoted = wheel.arm(1, 3, at, 0, &mut b).unwrap();
    let mut fixed = AllocBudget::fail_on(1);
    assert_eq!(wheel.advance_to(at, &mut out, &mut fixed), Ok(2));
    assert_eq!(fixed.allocations, 0);
    let handles: Vec<_> = out.as_slice().iter().map(|entry| entry.handle).collect();
    assert_eq!(handles, [survivor, promoted]);
    wheel.verify_invariants().unwrap();

    // Removing the cancelled root swaps the largest key to the front.
    // Rebuild both heap types before the next peek, even with tied deadlines.
    let period = (1_u64 << 32) * WHEEL_TICK_NS;
    for base in [0, period] {
        let mut wheel = CpuTimerWheel::try_new(0, &mut b).unwrap();
        let root = wheel.arm(1, 0, base, 0, &mut b).unwrap();
        for key in 1..8 {
            wheel.arm(1, key, base + key / 2, 0, &mut b).unwrap();
        }
        wheel.cancel(root).unwrap();
        wheel.arm(1, 8, base + 4, 0, &mut fixed).unwrap();
        wheel.verify_invariants().unwrap();
        out.clear();
        assert_eq!(wheel.advance_to(base + 4, &mut out, &mut b), Ok(8));
        assert!(out.as_slice().iter().map(|e| e.key).eq(1..=8));
    }

    // The earliest overflow entry is live. Promotion cannot pop the stale
    // entries behind it. A periodic renewal can still use their space.
    let mut regions = timer_regions(&mut b);
    let mut s = Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut b).unwrap();
    s.bind_regions(&mut regions).unwrap();
    let first = s.arm_timer(0, 1, 1, period, 0, &mut b).unwrap();
    let warm = s
        .arm_periodic_timer(0, 1, 2, periodic(1, period), &mut b)
        .unwrap();
    s.on_timer_tick(0, 1, &mut b, &NoopYield).unwrap();
    assert_eq!(s.take_timer_packet(0, 1).unwrap().unwrap().key, 2);
    s.cancel_timer(warm).unwrap();
    for key in 3..=4 {
        let old = s.arm_timer(0, 1, key, period + key, 0, &mut b).unwrap();
        s.cancel_timer(old).unwrap();
    }
    let next = s
        .arm_periodic_timer(0, 1, 5, periodic(2, period), &mut b)
        .unwrap();
    s.on_timer_tick(0, 2, &mut fixed, &NoopYield).unwrap();
    assert_eq!(fixed.allocations, 0);
    assert_eq!(s.take_timer_packet(0, 1).unwrap().unwrap().key, 5);
    assert_eq!(s.compute_next_deadline(0), Ok(Some(period)));
    s.cancel_timer(first).unwrap();
    assert_eq!(s.compute_next_deadline(0), Ok(Some(period + 2)));
    s.cancel_timer(next).unwrap();
    assert_eq!(s.compute_next_deadline(0), Ok(None));
}

fn check_timer_retries() {
    use fos_nucleus_collections::FallibleVec;
    use fos_nucleus_sched::timer::{CpuTimerWheel, TimerError, WHEEL_TICK_NS};

    let mut budget = AllocBudget::unlimited();
    let beyond = (1_u64 << 32) * WHEEL_TICK_NS;
    let mut wheel = CpuTimerWheel::try_new(0, &mut budget).unwrap();
    let overflow = wheel.arm(1, 7, beyond, 0, &mut budget).unwrap();
    let mut fired = FallibleVec::new();
    assert_eq!(
        wheel.advance_to(beyond, &mut fired, &mut AllocBudget::fail_on(1)),
        Err(TimerError::OutOfMemory)
    );
    assert_eq!(wheel.advance_to(beyond, &mut fired, &mut budget), Ok(1));
    assert_eq!(fired.as_slice()[0].handle, overflow);
    assert!(wheel.is_idle());

    // An unrelated future bucket needs no new storage on an idle tick.
    let future = wheel
        .arm(3, 55, beyond + 50 * WHEEL_TICK_NS, 0, &mut budget)
        .unwrap();
    let mut no_growth = AllocBudget::fail_on(1);
    assert_eq!(
        wheel.advance_to(beyond + 1, &mut fired, &mut no_growth),
        Ok(0)
    );
    assert_eq!(no_growth.allocations, 0);
    assert_eq!(wheel.cancel_region(3), 1);
    assert_eq!(wheel.cancel(future), Err(TimerError::StaleHandle));

    // Refuse each successive allocation until the whole operation fits.
    // The model is a sorted list independent of the wheel's tier selection.
    for fail_at in 1..=32 {
        let mut wheel = CpuTimerWheel::try_new(0, &mut budget).unwrap();
        let mut out = FallibleVec::try_with_capacity(1, &mut budget).unwrap();
        let first = wheel.arm(1, 0, 0, 0, &mut budget).unwrap();
        wheel.advance_to(0, &mut out, &mut budget).unwrap();
        let cancelled = wheel
            .arm(1, 1, 255 * WHEEL_TICK_NS, 0, &mut budget)
            .unwrap();
        wheel.cancel(cancelled).unwrap();
        let mut model = Vec::new();
        for (i, tick) in [
            1_u64 << 32,
            256,
            255,
            256,
            1,
            0,
            1 << 16,
            1 << 24,
            2,
            3,
            4,
            256,
            256,
            256,
        ]
        .into_iter()
        .enumerate()
        {
            let deadline = tick * WHEEL_TICK_NS;
            let handle = wheel.arm(2, i as u64, deadline, 0, &mut budget).unwrap();
            model.push((deadline, handle, i as u64));
        }
        model.sort_by_key(|(deadline, handle, _)| (*deadline, handle.slot));
        assert_eq!(wheel.cancel(cancelled), Err(TimerError::StaleHandle));
        let result = wheel.advance_to(beyond, &mut out, &mut AllocBudget::fail_on(fail_at));
        if result == Err(TimerError::OutOfMemory) {
            assert_eq!(out.len(), 1, "partial delivery at allocation {fail_at}");
            assert_eq!(wheel.now_ns(), 0);
            assert_eq!(wheel.active_count(), model.len());
            wheel.verify_invariants().unwrap();
            assert_eq!(
                wheel.advance_to(beyond, &mut out, &mut budget),
                Ok(model.len())
            );
        } else {
            assert_eq!(result, Ok(model.len()));
        }
        assert_eq!(out.as_slice()[0].handle, first);
        let observed: Vec<_> = out.as_slice()[1..]
            .iter()
            .map(|t| (t.deadline_ns, t.handle, t.key))
            .collect();
        assert_eq!(observed, model, "retry at allocation {fail_at}");
        assert_eq!(wheel.advance_to(beyond, &mut out, &mut budget), Ok(0));
        assert!(wheel.is_idle());
        if result.is_ok() {
            return;
        }
    }
    panic!("timer allocation campaign never reached successful delivery");
}

/// Two sources that stay ready are served in turn, and an edge that was told is not told again.
fn check_port_turns() {
    use fos_nucleus_sched::port::{PortTable, Signals, TriggerMode};
    let mut budget = AllocBudget::unlimited();
    let mask = Signals::READABLE.union(Signals::WRITABLE);
    let mut port = PortTable::new();
    let (obj, generation) = port.create_event(&mut budget).unwrap();
    for key in [1, 2] {
        let level = TriggerMode::LevelTriggered;
        port.bind(obj, generation, key, mask, level, &mut budget)
            .unwrap();
    }
    port.update_signals(obj, generation, Signals::READABLE, Signals::NONE)
        .unwrap();
    let served = [(); 4].map(|()| port.port_wait().unwrap().key);
    assert_eq!(served, [1, 2, 1, 2]);

    let mut port = PortTable::new();
    let (obj, generation) = port.create_event(&mut budget).unwrap();
    let edge = TriggerMode::EdgeTriggered;
    port.bind(obj, generation, 1, mask, edge, &mut budget)
        .unwrap();
    for (set, clear) in [
        (Signals::READABLE, Signals::NONE),
        (Signals::WRITABLE, Signals::READABLE),
    ] {
        port.update_signals(obj, generation, set, clear).unwrap();
        assert_eq!(port.port_wait().unwrap().observed, set);
    }
}

fn check_port_retry() {
    check_port_turns();
    use fos_nucleus_sched::port::{PortTable, Signals, SyncPrimError, TriggerMode};
    let mut budget = AllocBudget::unlimited();
    let mut port = PortTable::new();
    let (slot, generation) = port.create_event(&mut budget).unwrap();
    port.update_signals(slot, generation, Signals::READABLE, Signals::NONE)
        .unwrap();
    let bind = |port: &mut PortTable, b: &mut AllocBudget| {
        port.bind(
            slot,
            generation,
            17,
            Signals::READABLE,
            TriggerMode::OneShot,
            b,
        )
    };
    assert_eq!(
        bind(&mut port, &mut AllocBudget::fail_on(1)),
        Err(SyncPrimError::OutOfMemory)
    );
    assert_eq!(port.port_wait(), Err(SyncPrimError::WouldBlock));
    bind(&mut port, &mut budget).unwrap();
    let packet = port.port_wait().unwrap();
    assert_eq!((packet.seq, packet.key, packet.edge_count), (1, 17, 1));
    assert_eq!(port.port_wait(), Err(SyncPrimError::WouldBlock));
    port.bind(
        slot,
        generation,
        18,
        Signals::WRITABLE,
        TriggerMode::LevelTriggered,
        &mut budget,
    )
    .unwrap();
    port.update_signals(slot, generation, Signals::WRITABLE, Signals::NONE)
        .unwrap();
    let level = port.port_wait().unwrap();
    assert_eq!((level.seq, level.key, level.edge_count), (2, 18, 0));

    // Two toggles before consumption must not move the first one-shot
    // behind another binding or merge a later assertion into it.
    let mut port = PortTable::new();
    let (obj, generation) = port.create_event(&mut budget).unwrap();
    let mask = Signals::READABLE.union(Signals::WRITABLE);
    for (key, mode) in [(1, TriggerMode::OneShot), (2, TriggerMode::EdgeTriggered)] {
        port.bind(obj, generation, key, mask, mode, &mut budget)
            .unwrap();
    }
    port.update_signals(obj, generation, Signals::READABLE, Signals::NONE)
        .unwrap();
    port.update_signals(obj, generation, Signals::WRITABLE, Signals::READABLE)
        .unwrap();
    let first = port.port_wait().unwrap();
    assert_eq!(
        (first.key, first.seq, first.edge_count, first.observed),
        (1, 1, 1, Signals::READABLE)
    );
    let edges = port.port_wait().unwrap();
    assert_eq!(
        (edges.key, edges.seq, edges.edge_count, edges.observed),
        (2, 3, 2, mask)
    );
    assert_eq!(port.port_wait(), Err(SyncPrimError::WouldBlock));
    port.bind(obj, generation, 1, mask, TriggerMode::OneShot, &mut budget)
        .unwrap();
    let rebound = port.port_wait().unwrap();
    assert_eq!(
        (rebound.key, rebound.seq, rebound.observed),
        (1, 4, Signals::WRITABLE)
    );
}

fn check_wait_retries() {
    use fos_nucleus_collections::FallibleVec;
    use fos_nucleus_sched::port::{SyncPrimError, WaitKey, WaitOutcome, WaitTable};
    let key = |id, offset| WaitKey::Shared {
        memory_object_id: id,
        offset,
    };
    let src = key(9, 0);
    let mut budget = AllocBudget::unlimited();
    let mut plain = WaitTable::try_new(&mut budget).unwrap();
    let mut prefix = FallibleVec::try_with_capacity(1, &mut budget).unwrap();
    prefix.try_push(42, &mut budget).unwrap();
    for id in 1..=5 {
        plain.wait(id, src, 1, 1, None, None, &mut budget).unwrap();
    }
    assert_eq!(
        plain.wake(
            src,
            usize::MAX,
            0,
            &mut prefix,
            &mut AllocBudget::fail_on(1)
        ),
        Err(SyncPrimError::OutOfMemory)
    );
    assert_eq!(prefix.as_slice(), &[42]);
    assert_eq!(plain.active_waiters(), 5);
    plain.verify_invariants().unwrap();
    assert_eq!(
        plain.wake(src, usize::MAX, 0, &mut prefix, &mut budget),
        Ok(5)
    );
    assert_eq!(prefix.as_slice(), &[42, 1, 2, 3, 4, 5]);

    assert_ne!(src.bucket_index(), key(10, 0).bucket_index());
    assert_eq!(src.bucket_index(), key(9, 4096).bucket_index());
    for dst in [key(10, 0), key(9, 4096)] {
        for fail_at in 1..=8 {
            let mut table = WaitTable::try_new(&mut budget).unwrap();
            let mut out = FallibleVec::new();
            let mut tickets = Vec::new();
            for id in 0..8 {
                let deadline = if id == 0 { 10 } else { 50 };
                tickets.push(
                    table
                        .wait(id, src, 1, 1, Some(deadline), Some((99, 3)), &mut budget)
                        .unwrap(),
                );
            }
            table.wait(99, dst, 1, 1, None, None, &mut budget).unwrap();
            let run = |t: &mut WaitTable, ids: &mut FallibleVec<u64>, b: &mut AllocBudget| {
                t.wake_and_requeue(src, true, dst, true, 1, 5, 10, ids, b)
            };
            let result = run(&mut table, &mut out, &mut AllocBudget::fail_on(fail_at));
            if result == Err(SyncPrimError::OutOfMemory) {
                assert_eq!(
                    table.active_waiters(),
                    9,
                    "partial settlement at allocation {fail_at}"
                );
                assert!(out.is_empty());
                assert_eq!(out.capacity(), 0);
                for &ticket in &tickets {
                    assert_eq!(table.waiter_key(ticket), Ok(src));
                    assert_eq!(table.waiter_outcome(ticket), Ok(None));
                    assert_eq!(table.active_donation(ticket), Ok(Some((99, 3))));
                }
                table.verify_invariants().unwrap();
                assert_eq!(run(&mut table, &mut out, &mut budget), Ok((1, 5)));
            } else {
                assert_eq!(result, Ok((1, 5)));
            }
            assert_eq!(
                table.waiter_outcome(tickets[0]),
                Ok(Some(WaitOutcome::TimedOut))
            );
            assert_eq!(table.waiter_deadline(tickets[2]), Ok(Some(50)));
            assert_eq!(table.active_donation(tickets[2]), Ok(Some((99, 3))));
            assert_eq!(
                table.settle_cancel(tickets[1]),
                Err(SyncPrimError::AlreadySettled)
            );
            assert_eq!(table.settle_cancel(tickets[3]), Ok(3));
            table.verify_invariants().unwrap();
            assert_eq!(
                table.wake(dst, usize::MAX, 20, &mut out, &mut budget),
                Ok(5)
            );
            assert_eq!(
                table.wake(src, usize::MAX, 20, &mut out, &mut budget),
                Ok(1)
            );
            assert_eq!(out.as_slice(), &[1, 99, 2, 4, 5, 6, 7]);
            assert_eq!(table.active_waiters(), 0);
            table.verify_invariants().unwrap();
            if result.is_ok() {
                break;
            }
            assert!(fail_at < 8, "requeue allocation campaign never succeeded");
        }
    }
}

fn verify_n35_sched_hardening() {
    use fos_nucleus_sched::port::{SyncPrimError, WaitKey, WaitTable};

    let mut budget = AllocBudget::unlimited();
    let hook = NoopYield;
    let topo = [CpuTopology::uniform(0, 0, 0)];

    // Bug 2.1a: Lower-priority Lane::Timed behind a running Ready thread must NOT
    // emit a zero-delta tickless timer storm at `deadline_ns <= now_ns`.
    {
        let mut s = Scheduler::try_new(&topo, 8, &mut budget).unwrap();
        s.add_group(1, 100, None, &mut budget).unwrap();
        s.spawn_thread(spec(1, 1, 5, LaneKind::Ready, 0, None), &mut budget, &hook)
            .unwrap();
        s.spawn_thread(
            spec(2, 1, 3, LaneKind::Timed, 0, Some(1_000)),
            &mut budget,
            &hook,
        )
        .unwrap();
        let d0 = s.dispatch_cpu(0, &mut budget, &hook).unwrap();
        assert_eq!(
            d0,
            DispatchAction::Switch {
                from: None,
                to: 1,
                lane: LaneKind::Ready,
                next_deadline_ns: Some(DEFAULT_TIMESLICE_NS),
            }
        );
        let tick = s.on_timer_tick(0, 1_000, &mut budget, &hook).unwrap();
        assert!(matches!(
            tick.action,
            DispatchAction::Continue {
                thread: 1,
                next_deadline_ns: Some(dl),
                ..
            } if dl > 1_000
        ));
        SchedulerOracle::verify(&s).unwrap();
    }

    // Bug 2.2: Bound Scheduler refuses spawning into non-existent/closed regions AND
    // refuses Finalize/Close while a region still owns live threads or cleanup that is not done.
    {
        let mut regions = timer_regions(&mut budget);
        let mut s = Scheduler::try_new(&topo, 8, &mut budget).unwrap();
        s.bind_regions(&mut regions).unwrap();
        s.add_group(1, 100, None, &mut budget).unwrap();
        // Non-existent home_region must be rejected.
        let mut bad_spec = spec(1, 1, 4, LaneKind::Ready, 0, None);
        bad_spec.home_region = 99;
        assert_eq!(
            s.spawn_thread(bad_spec, &mut budget, &hook),
            Err(SchedError::Region(RegionError::NoRegion))
        );
        // Spawn a live thread in region 1; Finalize/Close must refuse with RegionError::Busy.
        s.spawn_thread(spec(1, 1, 4, LaneKind::Ready, 0, None), &mut budget, &hook)
            .unwrap();
        s.region_step(RegionOp::Cancel(1), &mut budget).unwrap();
        s.region_step(RegionOp::Drain(1), &mut budget).unwrap();
        assert_eq!(
            s.region_step(RegionOp::Finalize(1), &mut budget),
            Err(SchedError::Region(RegionError::Busy))
        );
        // Spawning into a non-Open (Draining/Closing) region must also fail.
        assert!(matches!(
            s.spawn_thread(spec(2, 1, 4, LaneKind::Ready, 0, None), &mut budget, &hook),
            Err(SchedError::Region(_))
        ));
        // Once thread 1 exits, Finalize succeeds, but cleanup of region 1 still blocks Close!
        s.dispatch_cpu(0, &mut budget, &hook).unwrap();
        s.exit_current(0, &mut budget, &hook).unwrap();
        s.region_step(RegionOp::Finalize(1), &mut budget).unwrap();
        let work = FinalizerWork {
            region: 1,
            group: Some(1),
            work_ns: 10,
            window: 0,
            pinned: false,
        };
        let ticket = s.reserve_finalizer(0, work, &mut budget).unwrap();
        s.close_finalizer(ticket, 6).unwrap();
        assert_eq!(
            s.region_step(RegionOp::Close(1), &mut budget),
            Err(SchedError::Region(RegionError::Busy))
        );
        let run = s.next_finalizer(0).unwrap().unwrap();
        s.finalizer_ran(0, run, 10, true, &mut budget).unwrap();
        s.region_step(RegionOp::Close(1), &mut budget).unwrap();
        SchedulerOracle::verify(&s).unwrap();
    }

    // Bug 2.3: WaitTable::settle_timeout returns AlreadySettled (not WouldBlock) when
    // called before the deadline on an already-cancelled/woken waiter.
    {
        let mut wt = WaitTable::try_new(&mut budget).unwrap();
        let key = WaitKey::Private {
            address_space_id: 1,
            vaddr: 0x5000,
        };
        let ticket = wt.wait(7, key, 1, 1, Some(100), None, &mut budget).unwrap();
        assert_eq!(wt.settle_cancel(ticket), Ok(7));
        assert_eq!(
            wt.settle_timeout(ticket, 50),
            Err(SyncPrimError::AlreadySettled)
        );
        wt.verify_invariants().unwrap();
    }
}

#[test]
fn fos_gmu0o_3_2_smp_scheduler_topology_migration_steal_linearizability_and_faults() {
    use fos_nucleus_sched::smp::{DiscoveredCpu, SMP_OBJECT_COUNT, SmpFault, SmpScheduler};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    // 1. Topology-to-run-queue mapping with offline CPU tolerated & recorded + unique lock IDs.
    let sched = Arc::new(SmpScheduler::new_static());
    let topo_with_offline = [
        DiscoveredCpu {
            logical_id: 0,
            hw_id: 0,
            cache_domain: 0,
            numa_node: 0,
            capacity: 1024,
            online: true,
        },
        DiscoveredCpu {
            logical_id: 1,
            hw_id: 2,
            cache_domain: 0,
            numa_node: 0,
            capacity: 1024,
            online: true,
        },
        DiscoveredCpu {
            logical_id: 2,
            hw_id: 4,
            cache_domain: 1,
            numa_node: 1,
            capacity: 1024,
            online: false,
        },
        DiscoveredCpu {
            logical_id: 3,
            hw_id: 6,
            cache_domain: 1,
            numa_node: 1,
            capacity: 1024,
            online: true,
        },
    ];
    let map = sched
        .configure_topology(&topo_with_offline)
        .expect("map 4-CPU topology with 1 offline");
    assert_eq!(map.configured_cpus, 4);
    assert_eq!(map.online_cpus, 3);
    assert_eq!(map.offline_cpus, 1);
    assert_eq!(map.unique_queue_locks, 4);
    assert_ne!(sched.queue_lock_id(0), sched.queue_lock_id(1));
    assert_ne!(sched.queue_lock_id(1), sched.queue_lock_id(2));
    assert_ne!(sched.queue_lock_id(2), sched.queue_lock_id(3));

    let submitted = sched
        .submit_work_program(2, 4, SmpFault::None)
        .expect("submit 3-online workload");
    assert_eq!(submitted, 24);
    let clock = Arc::new(AtomicU64::new(1000));
    let mut handles = Vec::new();
    for cpu in [0usize, 1, 3] {
        let s = Arc::clone(&sched);
        let clk = Arc::clone(&clock);
        handles.push(std::thread::spawn(move || {
            s.run_cpu_loop(
                cpu,
                20_000,
                || clk.fetch_add(1, Ordering::AcqRel),
                std::thread::yield_now,
            );
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let summary = sched.summary();
    assert!(
        summary.passed(),
        "3-online / 1-offline SMP run must pass: {summary:?}"
    );
    assert_eq!(summary.offline_cpus, 1);
    assert_eq!(summary.offline_dispatches, 0);
    assert_eq!(summary.active_online_cpus, 3);
    assert_eq!(summary.work_completed, submitted);
    assert_eq!(summary.shared_counter, submitted);
    assert_eq!(summary.reg_corruptions, 0);
    assert_eq!(summary.double_queue_violations, 0);
    assert_eq!(summary.linearizable_objects, SMP_OBJECT_COUNT);
    assert!(
        summary.migrations >= 3,
        "forced migrations must happen across online CPUs"
    );

    // 2. Clean 1-CPU, 2-CPU, 4-CPU, and 8-CPU runs (real OS threads competing on sharded locks).
    for ncpus in [1usize, 2, 4, 8] {
        let cpus: Vec<DiscoveredCpu> = (0..ncpus)
            .map(|c| DiscoveredCpu {
                logical_id: c,
                hw_id: c as u32,
                cache_domain: (c / 2) as u32,
                numa_node: (c / 4) as u32,
                capacity: 1024,
                online: true,
            })
            .collect();
        sched.configure_topology(&cpus).unwrap();
        let want = sched.submit_work_program(2, 4, SmpFault::None).unwrap();
        let clk = Arc::new(AtomicU64::new(1));
        let mut hs = Vec::new();
        for c in 0..ncpus {
            let s = Arc::clone(&sched);
            let k = Arc::clone(&clk);
            hs.push(std::thread::spawn(move || {
                s.run_cpu_loop(
                    c,
                    30_000,
                    || k.fetch_add(1, Ordering::AcqRel),
                    std::thread::yield_now,
                );
            }));
        }
        for h in hs {
            h.join().unwrap();
        }
        let sum = sched.summary();
        assert!(sum.passed(), "{ncpus}-CPU run must pass: {sum:?}");
        assert_eq!(sum.active_online_cpus, ncpus);
        assert_eq!(sum.work_completed, want);
        assert_eq!(sum.shared_counter, want);
        if ncpus >= 2 {
            assert!(sum.migrations > 0);
        }
    }

    // 3. Seeded fault controls (fos-gmu0o.3.2): DroppedWake, DoubleQueued, UnlockedSharedCounter.
    let two = [
        DiscoveredCpu::uniform(0, 0, true),
        DiscoveredCpu::uniform(1, 1, true),
    ];

    // 3a. DroppedWake -> dropped_wakes > 0 and incomplete work!
    sched.configure_topology(&two).unwrap();
    let want_dw = sched
        .submit_work_program(2, 4, SmpFault::DroppedWake)
        .unwrap();
    let clk_dw = Arc::new(AtomicU64::new(1));
    let mut hs_dw = Vec::new();
    for c in 0..2 {
        let s = Arc::clone(&sched);
        let k = Arc::clone(&clk_dw);
        hs_dw.push(std::thread::spawn(move || {
            s.run_cpu_loop(
                c,
                500,
                || k.fetch_add(1, Ordering::AcqRel),
                std::thread::yield_now,
            );
        }));
    }
    for h in hs_dw {
        h.join().unwrap();
    }
    let sum_dw = sched.summary();
    assert!(!sum_dw.passed(), "DroppedWake must fail");
    assert!(sum_dw.dropped_wakes >= 1);
    assert!(sum_dw.work_completed < want_dw);

    // 3b. DoubleQueued -> double_queue_violations > 0!
    sched.configure_topology(&two).unwrap();
    sched
        .submit_work_program(2, 4, SmpFault::DoubleQueued)
        .unwrap();
    let clk_dq = Arc::new(AtomicU64::new(1));
    let mut hs_dq = Vec::new();
    for c in 0..2 {
        let s = Arc::clone(&sched);
        let k = Arc::clone(&clk_dq);
        hs_dq.push(std::thread::spawn(move || {
            s.run_cpu_loop(
                c,
                5_000,
                || k.fetch_add(1, Ordering::AcqRel),
                std::thread::yield_now,
            );
        }));
    }
    for h in hs_dq {
        h.join().unwrap();
    }
    let sum_dq = sched.summary();
    assert!(!sum_dq.passed(), "DoubleQueued must fail");
    assert!(sum_dq.double_queue_violations >= 1);

    // 3c. UnlockedSharedCounter -> shared_counter != work_submitted!
    sched.configure_topology(&two).unwrap();
    let want_uc = sched
        .submit_work_program(2, 4, SmpFault::UnlockedSharedCounter)
        .unwrap();
    let clk_uc = Arc::new(AtomicU64::new(1));
    let mut hs_uc = Vec::new();
    for c in 0..2 {
        let s = Arc::clone(&sched);
        let k = Arc::clone(&clk_uc);
        hs_uc.push(std::thread::spawn(move || {
            s.run_cpu_loop(
                c,
                5_000,
                || k.fetch_add(1, Ordering::AcqRel),
                std::thread::yield_now,
            );
        }));
    }
    for h in hs_uc {
        h.join().unwrap();
    }
    let sum_uc = sched.summary();
    if let Ok(run) = std::env::var("FOS_NUC03_RUN") {
        println!(
            "wake {run} dropped {} {}",
            sum_dw.dropped_wakes,
            want_dw - sum_dw.work_completed
        );
        println!("wake {run} double {}", sum_dq.double_queue_violations);
        println!(
            "wake {run} counter {} {}",
            sum_uc.work_completed == want_uc,
            sum_uc.shared_counter < want_uc
        );
    }
    assert!(!sum_uc.passed(), "UnlockedSharedCounter must fail");
    assert_eq!(sum_uc.work_completed, want_uc);
    assert!(sum_uc.shared_counter < want_uc);
}

/// Host threads that act as CPUs on one [`SchedCore`] (`fos-8jmrg`).
struct Machine {
    core: SchedCore,
    /// Inter-processor interrupts. Nothing else wakes an idle CPU.
    kicked: Vec<AtomicBool>,
    /// How many can still do something, and above that how often one fell asleep.
    awake: AtomicU64,
    live: AtomicU64,
    /// The registers of each thread. The words order nothing by themselves, so
    /// what a CPU saves reaches the next one only if the scheduler sees to it.
    saved: Vec<AtomicU64>,
    /// Whose turn it is in each pair of threads.
    turns: Vec<AtomicU64>,
    runtime_ns: AtomicU64,
    /// CPU time that threads gave each other, and what arrived.
    granted_ns: AtomicU64,
    arrived_ns: AtomicU64,
}

const BEGINS_WITH_NS: u64 = 1 << 40;
const FELL_ASLEEP: u64 = 1 << 32;

impl Machine {
    fn kick(&self, cpus: CpuSet) {
        for (cpu, kicked) in self.kicked.iter().enumerate() {
            if cpus >> cpu & 1 != 0 {
                kicked.store(true, Ordering::SeqCst);
            }
        }
    }

    fn falls_asleep(&self) {
        self.awake.fetch_add(FELL_ASLEEP - 1, Ordering::SeqCst);
    }

    /// Everybody sleeps, no interrupt is on its way, and there is work.
    fn lost(&self) -> bool {
        let before = self.awake.load(Ordering::SeqCst);
        before.is_multiple_of(FELL_ASLEEP)
            && !self
                .kicked
                .iter()
                .any(|kicked| kicked.load(Ordering::SeqCst))
            && self.awake.load(Ordering::SeqCst) == before
            && self.live.load(Ordering::SeqCst) != 0
    }

    fn sleep(&self, cpu: usize) {
        self.falls_asleep();
        while !self.kicked[cpu].load(Ordering::SeqCst) && self.live.load(Ordering::SeqCst) != 0 {
            assert!(!self.lost(), "everybody sleeps, and there is work");
            std::thread::yield_now();
        }
        self.awake.fetch_add(1, Ordering::SeqCst);
    }

    /// One CPU, from its first dispatch until no thread is left. In a pair, each
    /// thread takes `rounds` turns and sleeps in between.
    fn run(&self, mut port: CpuPort, rounds: u64) {
        let mask = AtomicIrqMask::new(false);
        let at = At {
            cpu: port.cpu(),
            mask: &mask,
            hook: &HostYield,
        };
        let _alarm = Alarm(&self.live);
        let mut budget = AllocBudget::unlimited();
        let (mut now, mut registers, mut gives_up, mut ended) = (0, 0, false, None);
        while self.live.load(Ordering::SeqCst) != 0 {
            self.kicked[at.cpu].store(false, Ordering::SeqCst);
            now += DEFAULT_TIMESLICE_NS / 3;
            let next = if gives_up {
                self.core.yield_current(&mut port, now, &mut budget, at)
            } else {
                self.core.tick(&mut port, now, &mut budget, at)
            };
            let (from, to, deadline) = match next.unwrap().action {
                DispatchAction::Switch {
                    from,
                    to,
                    next_deadline_ns,
                    ..
                } => (from, Some(to), next_deadline_ns),
                DispatchAction::Idle {
                    from,
                    next_deadline_ns,
                } => (from, None, next_deadline_ns),
                _ => (None, None, None),
            };
            if let Some(from) = from {
                self.saved[from as usize].store(registers, Ordering::Relaxed);
            }
            if from.is_some() || to.is_some() {
                self.core.switched(&mut port, at).unwrap();
            }
            if let Some(to) = to {
                registers = self.saved[to as usize].load(Ordering::Relaxed);
            }
            self.kick(port.take_kicks());
            if let Some(tid) = ended.take() {
                let record = self.core.reap(tid, at).unwrap();
                self.runtime_ns
                    .fetch_add(record.total_runtime_ns, Ordering::Relaxed);
                let BudgetMode::Own { remaining_ns, .. } = record.budget else {
                    panic!("thread {tid} lost its own budget");
                };
                let had = remaining_ns + record.total_runtime_ns;
                self.arrived_ns
                    .fetch_add(had - BEGINS_WITH_NS, Ordering::Relaxed);
                self.live.fetch_sub(1, Ordering::SeqCst);
            }

            let Some(tid) = port.current().map(|t| t.id) else {
                if deadline.is_none() {
                    self.sleep(at.cpu);
                }
                continue;
            };
            let (other, turn) = (tid ^ 1, &self.turns[tid as usize / 2]);
            let seen = self.core.wakes_of(tid, at).unwrap();
            let whose = turn.load(Ordering::Relaxed);
            if whose % 2 != tid % 2 {
                match self.core.block(&mut port, now, seen, false, at) {
                    Ok(_) | Err(SchedError::WakePending) => {}
                    Err(err) => panic!("thread {tid} cannot block: {err:?}"),
                }
            } else {
                registers += 1;
                // The other thread may be on any CPU, on its way to one, or gone.
                let grant = 1 + tid + registers;
                if let Ok(cpu) = self.core.refill(other, grant, at) {
                    self.granted_ns.fetch_add(grant, Ordering::Relaxed);
                    self.kick(cpu.map_or(0, |cpu| 1 << cpu));
                }
                turn.store(whose + 1, Ordering::Relaxed);
                match self.core.wake(other, at) {
                    Ok(cpu) => self.kick(cpu.map_or(0, |cpu| 1 << cpu)),
                    // It has taken its last turn.
                    Err(SchedError::WrongState | SchedError::InvalidThread) => {}
                    Err(err) => panic!("nobody can wake thread {other}: {err:?}"),
                }
                if registers == rounds {
                    assert_eq!(self.core.exit(&mut port, now, at), Ok(tid));
                    ended = Some(tid);
                }
            }
            self.kick(port.take_kicks());
            gives_up = registers % 3 == 1;
        }
    }
}

struct HostYield;

impl YieldHook for HostYield {
    fn yield_at(&self, point: &'static str) {
        if point == "irq_spin_wait" {
            std::thread::yield_now();
        }
    }
}

/// A CPU that fails ends the run of the others.
struct Alarm<'a>(&'a AtomicU64);

impl Drop for Alarm<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.store(0, Ordering::SeqCst);
        }
    }
}

/// Three CPUs dispatch, steal, block and wake at the same time. No thread, wake,
/// saved register or nanosecond gets lost, with and without a limit on the
/// group's virtual CPUs. Miri runs this with the reorderings that Rust allows.
#[test]
fn fos_8jmrg_cpus_that_run_at_once_lose_no_thread_wake_or_register() {
    const CPUS: usize = 3;
    const ROUNDS: u64 = 4;
    let (mut saved, mut turns, mut left, mut time) = (vec![], vec![], vec![], vec![]);
    for (cap, threads) in [(None, 6), (Some(1), 4), (Some(2), 6)] {
        let mut budget = AllocBudget::unlimited();
        let topologies: Vec<_> = (0..CPUS)
            .map(|cpu| CpuTopology::uniform(cpu, cpu / 2, 0))
            .collect();
        let mut core = SchedCore::try_new(&topologies, 8, threads, &mut budget).unwrap();
        core.add_group(1, 100, cap, &mut budget).unwrap();
        let ports: Vec<_> = (0..CPUS)
            .map(|cpu| core.open_port(cpu, 0, &mut budget).unwrap())
            .collect();
        let words = |count| (0..count).map(|_| AtomicU64::new(0)).collect::<Vec<_>>();
        let mut machine = Machine {
            core,
            kicked: (0..CPUS).map(|_| AtomicBool::new(false)).collect(),
            awake: AtomicU64::new(CPUS as u64 + 1),
            live: AtomicU64::new(threads as u64),
            saved: words(threads),
            turns: words(threads / 2),
            runtime_ns: AtomicU64::new(0),
            granted_ns: AtomicU64::new(0),
            arrived_ns: AtomicU64::new(0),
        };
        std::thread::scope(|scope| {
            let machine = &machine;
            for port in ports {
                scope.spawn(move || machine.run(port, ROUNDS));
            }
            // A device interrupt starts them, while the CPUs already run. In
            // each pair the one that waits comes first.
            let _alarm = Alarm(&machine.live);
            let mask = AtomicIrqMask::new(false);
            for tid in (0..threads as u64).map(|tid| tid ^ 1) {
                let spec = ThreadSpec {
                    budget: BudgetMode::Own {
                        remaining_ns: BEGINS_WITH_NS,
                        exhaustion: ExhaustionPolicy::Throttle,
                    },
                    ..spec(tid, 1, 4, LaneKind::Ready, tid as usize % CPUS, None)
                };
                let at = At {
                    cpu: 0,
                    mask: &mask,
                    hook: &HostYield,
                };
                let kick = machine.core.spawn(&spec, at).unwrap();
                machine.kick(kick.map_or(0, |cpu| 1 << cpu));
            }
            machine.falls_asleep();
        });
        let read = |words: &mut Vec<AtomicU64>| -> Vec<u64> {
            words.iter_mut().map(|word| *word.get_mut()).collect()
        };
        saved.push(read(&mut machine.saved));
        turns.push(read(&mut machine.turns));
        let core = &mut machine.core;
        // Ready threads, threads in the table, taken slots, and threads that the group counts.
        left.push([
            (0..CPUS).map(|cpu| core.ready_on(cpu).len()).sum::<usize>(),
            (0..threads as u64)
                .filter(|&tid| core.cell_of(tid).is_some())
                .count(),
            core.slots_of(1).filter(|(of, _)| of.is_some()).count(),
            core.members_of(1).sum::<usize>(),
        ]);
        let granted = *machine.granted_ns.get_mut();
        assert!(granted != 0);
        // What the group is charged beyond the time of its threads, and what arrived beyond the
        // grants.
        time.push((
            core.total_service_ns(1).unwrap() as i64 - *machine.runtime_ns.get_mut() as i64,
            *machine.arrived_ns.get_mut() as i64 - granted as i64,
        ));
    }
    observed("registers", format!("{saved:?}"));
    observed("turns", format!("{turns:?}"));
    observed("left", format!("{left:?}"));
    observed("time", format!("{time:?}"));
    assert_eq!(saved, [6, 4, 6].map(|threads| vec![ROUNDS; threads]));
    assert_eq!(turns, [3, 2, 3].map(|pairs| vec![2 * ROUNDS; pairs]));
    assert_eq!(left, [[0; 4]; 3]);
    assert_eq!(time, [(0, 0); 3]);
}

/// A CPU that has just said something at this step stands still there until the other CPU has
/// read it, or for some time.
struct StandsStill<'a> {
    step: &'static str,
    said: &'a AtomicBool,
    read: &'a AtomicBool,
    turns: usize,
}

/// Says at its end that a CPU is done, also if a check of it fails. Else the other one would wait for
/// ever, and nobody would see the failure.
struct AtEnd<'a>(&'a AtomicBool);

impl Drop for AtEnd<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl YieldHook for StandsStill<'_> {
    fn yield_at(&self, point: &'static str) {
        if point == self.step {
            self.said.store(true, Ordering::Relaxed);
            for _ in 0..self.turns {
                if self.read.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::yield_now();
            }
        }
    }
}

/// CPU 1 takes a thread that CPU 0 has preempted, or wakes one that has blocked
/// there. It gets the thread only once its registers are saved, and reads what
/// was saved, although CPU 0 does nothing after it has said so. In the last round CPU 0
/// says so before it has saved them, and CPU 1 has to read something else.
#[test]
fn fos_8jmrg_the_next_cpu_reads_the_registers_that_the_last_one_saved() {
    const SAVED: u64 = 7;
    let to = |got: Result<TickOutcome, SchedError>| match got.unwrap().action {
        DispatchAction::Switch { to, .. } => Some(to),
        _ => None,
    };
    let (mut early_looks, mut reads) = (Vec::new(), Vec::new());
    for (blocks, early, says_first) in [
        (true, true, false),
        (false, false, false),
        (true, false, false),
        (false, false, true),
    ] {
        let mut budget = AllocBudget::unlimited();
        let topologies = [0, 1].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
        let mut core = SchedCore::try_new(&topologies, 8, 4, &mut budget).unwrap();
        core.add_group(1, 100, None, &mut budget).unwrap();
        let mut here = core.open_port(0, 0, &mut budget).unwrap();
        let mut there = core.open_port(1, 0, &mut budget).unwrap();
        let mask = AtomicIrqMask::new(false);
        let at = At {
            cpu: 0,
            mask: &mask,
            hook: &HostYield,
        };
        for tid in [1, 2] {
            let mine = spec(tid, 1, 4, LaneKind::Ready, 0, None);
            let pinned = tid == 2;
            core.spawn(&ThreadSpec { pinned, ..mine }, at).unwrap();
        }
        assert_eq!(to(core.tick(&mut here, 1, &mut budget, at)), Some(1));
        core.switched(&mut here, at).unwrap();
        let second = if blocks {
            let seen = core.wakes_of(1, at).unwrap();
            core.block(&mut here, 2, seen, false, at).unwrap();
            core.tick(&mut here, 2, &mut budget, at)
        } else {
            core.yield_current(&mut here, 2, &mut budget, at)
        };
        assert_eq!(to(second), Some(2));

        let next = At { cpu: 1, ..at };
        // The registers are still on CPU 0, so an idle CPU 1 gets nothing.
        early_looks.push(to(core.tick(&mut there, 2, &mut budget, next)));
        if early {
            let woken = core.wake(1, at);
            let then = to(core.tick(&mut there, 2, &mut budget, next));
            observed("early-wake", format!("{woken:?} {then:?}"));
            assert_eq!(woken, Ok(None), "woken away from its registers");
            assert_eq!(then, None);
            // Nobody has said that they are saved.
            let unsaid = core.tick(&mut here, 2, &mut budget, at);
            observed("switch-not-said", format!("{:?}", unsaid.as_ref().err()));
            assert_eq!(unsaid, Err(SchedError::WrongState));
            continue;
        }

        let saved = AtomicU64::new(0);
        let [said, read, gone] = [(); 3].map(|()| AtomicBool::new(false));
        let registers = std::thread::scope(|scope| {
            let (core, saved, said, read, gone) = (&core, &saved, &said, &read, &gone);
            let _gone = AtEnd(gone);
            let comes = move || {
                assert!(!gone.load(Ordering::Relaxed), "CPU 0 has stopped");
                std::thread::yield_now();
            };
            let other = scope.spawn(move || {
                let _has_read = AtEnd(read);
                let mask = AtomicIrqMask::new(false);
                let at = At {
                    cpu: 1,
                    mask: &mask,
                    hook: &HostYield,
                };
                let mut budget = AllocBudget::unlimited();
                while !said.load(Ordering::Relaxed) {
                    comes();
                }
                if blocks {
                    core.wake(1, at).unwrap();
                }
                while to(core.tick(&mut there, 2, &mut budget, at)) != Some(1) {
                    comes();
                }
                core.switched(&mut there, at).unwrap();
                let registers = saved.load(Ordering::Relaxed);
                if says_first {
                    // Here what CPU 0 saves after this must not be read. The other rounds get no
                    // more order than the scheduler gives.
                    fence(Ordering::Release);
                }
                registers
            });
            if !says_first {
                saved.store(SAVED, Ordering::Relaxed);
            }
            let still = At {
                hook: &StandsStill {
                    step: "sched_switched",
                    said,
                    read,
                    turns: if says_first { usize::MAX } else { 500 },
                },
                ..at
            };
            core.switched(&mut here, still).unwrap();
            if says_first {
                fence(Ordering::Acquire);
            }
            saved.store(SAVED, Ordering::Relaxed);
            // A wake that has not seen the change yet goes to CPU 0, which passes it on.
            while !other.is_finished() {
                core.tick(&mut here, 2, &mut budget, at).unwrap();
                std::thread::yield_now();
            }
            other.join().unwrap()
        });
        reads.push(registers);
    }
    observed("looks-too-early", format!("{early_looks:?}"));
    assert_eq!(early_looks, [None; 4]);
    let said_before_saved = reads.pop();
    observed("read", format!("{reads:?}"));
    observed("said-before-saved", format!("{said_before_saved:?}"));
    assert_eq!(reads, [SAVED; 2], "read before CPU 0 saved them");
    assert_eq!(said_before_saved, Some(0));
}

/// Two CPUs, one after the other, and what each of them saw. The second gets no more order from
/// the first than the scheduler itself gives.
fn one_then_the_other<A: Send, B>(
    first: impl FnOnce() -> A + Send,
    second: impl FnOnce() -> B,
) -> (A, B) {
    let done = &AtomicBool::new(false);
    std::thread::scope(|scope| {
        let other = scope.spawn(move || {
            let saw = first();
            done.store(true, Ordering::Relaxed);
            saw
        });
        while !done.load(Ordering::Relaxed) && !other.is_finished() {
            std::thread::yield_now();
        }
        let saw = second();
        (other.join().unwrap(), saw)
    })
}

/// The CPU of a lock holder claims a slot and then looks whose thread is the weakest. The one
/// whose thread has become weaker says that and then looks who claims its slot. The first of the
/// two stands still in between while the other makes its whole call. It has to see what that one
/// has said, and gets no more order from it than the scheduler gives. (`fos-dej1`)
fn check_claim_crosses_seat(claims_first: bool) -> (bool, CpuSet) {
    let mut s = slots_taken(&[(3, LaneKind::Ready)]);
    s.lends(1, 4);
    assert_eq!(looks(&mut s, 0), (Some(1), 0));
    s.add(stays(9, 3, LaneKind::Ready, 1));
    s.lends(9, 4);
    takes_back(&s, 1);
    let SharedTurns {
        core,
        mut ports,
        now,
        ..
    } = s;
    let [here, there, ..] = ports.as_mut_slice() else {
        unreachable!("there are three CPUs");
    };
    let masks = [(); 2].map(|()| AtomicIrqMask::new(false));
    // Whether the CPU has to look again at once, and which ones it interrupts.
    let look = |port: &mut CpuPort, hook: &dyn YieldHook| {
        let cpu = port.cpu();
        let at = At {
            cpu,
            mask: &masks[cpu],
            hook,
        };
        let next = core.tick(port, now, &mut AllocBudget::unlimited(), at)?;
        let again = deadline_of(next.action) == Some(now);
        Ok::<_, SchedError>((again, port.take_kicks()))
    };
    let (first, second, step, sees) = if claims_first {
        // CPU 1 sees that the thread of CPU 0 is weaker.
        (there, here, "sched_claims", (false, 1))
    } else {
        // CPU 0 sees the claim.
        (here, there, "sched_seat", (true, 0))
    };
    let (said, read) = (&AtomicBool::new(false), &AtomicBool::new(false));
    std::thread::scope(|scope| {
        let look = &look;
        let other = scope.spawn(move || {
            let _has_read = AtEnd(read);
            while !said.load(Ordering::Relaxed) {
                std::thread::yield_now();
            }
            look(second, &HostYield)
        });
        let still = StandsStill {
            step,
            said,
            read,
            turns: usize::MAX,
        };
        let got = look(first, &still);
        let stood = said.swap(true, Ordering::Relaxed);
        assert!(other.join().unwrap().is_ok());
        assert_eq!((&got, stood), (&Ok(sees), true), "{step}");
        got.unwrap()
    })
}

/// A CPU says that it has nothing to run and then looks into its inbox. A waker
/// posts and then looks what the CPU runs. The same holds for a CPU that waits
/// for a slot and one that leaves it. Whoever comes second has to see the first.
#[test]
fn fos_8jmrg_of_two_cpus_that_cross_the_second_sees_the_first() {
    let to = |got: Result<TickOutcome, SchedError>| match got.unwrap().action {
        DispatchAction::Switch { to, .. } => Some(to),
        _ => None,
    };
    let first_saw = [false, true].map(check_claim_crosses_seat);
    observed("claim-and-seat", format!("{first_saw:?}"));
    for (cap, first) in [(None, 0), (None, 1), (Some(1), 0), (Some(1), 1)] {
        let mut budget = AllocBudget::unlimited();
        let topologies = [0, 1].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
        let mut core = SchedCore::try_new(&topologies, 8, 4, &mut budget).unwrap();
        core.add_group(1, 100, cap, &mut budget).unwrap();
        let mut here = core.open_port(0, 0, &mut budget).unwrap();
        let mut there = core.open_port(1, 0, &mut budget).unwrap();
        let masks = [(); 2].map(|()| AtomicIrqMask::new(false));
        let at = |cpu: usize| At {
            cpu,
            mask: &masks[cpu],
            hook: &HostYield,
        };
        let pinned = |tid, cpu| ThreadSpec {
            pinned: true,
            ..spec(tid, 1, 4, LaneKind::Ready, cpu, None)
        };
        let core = &core;
        core.spawn(&pinned(1, 0), at(0)).unwrap();
        assert_eq!(to(core.tick(&mut here, 1, &mut budget, at(0))), Some(1));
        core.switched(&mut here, at(0)).unwrap();
        let stop = move |port: &mut CpuPort, tid| {
            let seen = core.wakes_of(tid, at(0)).unwrap();
            core.block(port, 2, seen, false, at(0)).unwrap();
        };
        let dispatch = |port: &mut CpuPort| {
            let mut budget = AllocBudget::unlimited();
            to(core.tick(port, 2, &mut budget, at(port.cpu())))
        };

        match (cap, first) {
            (None, 0) => {
                let saw = one_then_the_other(
                    || {
                        stop(&mut here, 1);
                        let next = dispatch(&mut here);
                        core.switched(&mut here, at(0)).unwrap();
                        next
                    },
                    || core.wake(1, at(1)),
                );
                observed("sleeps-then-woken", format!("{saw:?}"));
                assert_eq!(saw, (None, Ok(Some(0))), "CPU 0 sleeps on");
            }
            (None, _) => {
                core.spawn(&pinned(2, 0), at(0)).unwrap();
                stop(&mut here, 1);
                assert_eq!(dispatch(&mut here), Some(2));
                core.switched(&mut here, at(0)).unwrap();
                let saw = one_then_the_other(
                    || core.wake(1, at(1)),
                    || {
                        stop(&mut here, 2);
                        dispatch(&mut here)
                    },
                );
                observed("woken-then-sleeps", format!("{saw:?}"));
                assert_eq!(saw, (Ok(None), Some(1)), "CPU 0 falls asleep");
            }
            (_, 0) => {
                core.spawn(&pinned(2, 1), at(1)).unwrap();
                let saw = one_then_the_other(
                    || {
                        stop(&mut here, 1);
                        here.take_kicks()
                    },
                    || dispatch(&mut there),
                );
                observed("leaves-then-wants", format!("{saw:?}"));
                assert_eq!(saw, (0, Some(2)), "CPU 1 falls asleep");
            }
            _ => {
                core.spawn(&pinned(2, 1), at(1)).unwrap();
                let saw = one_then_the_other(
                    || dispatch(&mut there),
                    || {
                        stop(&mut here, 1);
                        here.take_kicks()
                    },
                );
                observed("wants-then-leaves", format!("{saw:?}"));
                assert_eq!(saw, (None, 1 << 1), "CPU 1 waits on");
            }
        }
    }
}

/// A CPU says that it is idle and then looks for a thread to take. The one that has a thread
/// for it says that its registers are saved and then looks who is idle.
#[test]
fn fos_gmu0o_3_11_an_idle_cpu_and_a_free_thread_find_each_other() {
    for sleeps_first in [false, true] {
        let mut budget = AllocBudget::unlimited();
        let topologies = [0, 1].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
        let mut core = SchedCore::try_new(&topologies, 8, 4, &mut budget).unwrap();
        core.add_group(1, 100, None, &mut budget).unwrap();
        let mut here = core.open_port(0, 0, &mut budget).unwrap();
        let mut there = core.open_port(1, 0, &mut budget).unwrap();
        let masks = [(); 2].map(|()| AtomicIrqMask::new(false));
        let at = |cpu: usize| At {
            cpu,
            mask: &masks[cpu],
            hook: &HostYield,
        };
        let core = &core;
        let to = |port: &mut CpuPort| {
            let mut budget = AllocBudget::unlimited();
            match core
                .tick(port, 1, &mut budget, at(port.cpu()))
                .unwrap()
                .action
            {
                DispatchAction::Switch { to, .. } => Some(to),
                _ => None,
            }
        };
        core.spawn(&spec(1, 1, 4, LaneKind::Ready, 0, None), at(0))
            .unwrap();
        assert_eq!(to(&mut here), Some(1));
        core.switched(&mut here, at(0)).unwrap();
        let urgent = ThreadSpec {
            pinned: true,
            ..spec(2, 1, 5, LaneKind::Ready, 0, None)
        };
        core.spawn(&urgent, at(0)).unwrap();
        assert_eq!(to(&mut here), Some(2));

        let leaves = || {
            core.switched(&mut here, at(0)).unwrap();
            here.take_kicks()
        };
        if sleeps_first {
            let saw = one_then_the_other(|| to(&mut there), leaves);
            observed("sleeps-then-called", format!("{saw:?}"));
            assert_eq!(saw, (None, 1 << 1), "CPU 1 sleeps on");
        } else {
            let saw = one_then_the_other(leaves, || to(&mut there));
            observed("free-then-found", format!("{saw:?}"));
            assert_eq!(saw, (0, Some(1)), "CPU 1 falls asleep");
        }
    }
}

/// A slot waits for a CPU, and that CPU has got something more urgent to run.
/// The next one that waits gets the slot.
#[test]
fn fos_8jmrg_a_cpu_that_does_not_use_its_slot_passes_it_on() {
    let mut budget = AllocBudget::unlimited();
    let topologies = [0, 1, 2].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
    let mut core = SchedCore::try_new(&topologies, 8, 4, &mut budget).unwrap();
    core.add_group(1, 100, Some(1), &mut budget).unwrap();
    core.add_group(2, 100, None, &mut budget).unwrap();
    let mut ports = [0, 1, 2].map(|cpu| core.open_port(cpu, 0, &mut budget).unwrap());
    let mask = AtomicIrqMask::new(false);
    let at = |cpu| At {
        cpu,
        mask: &mask,
        hook: &HostYield,
    };
    let pinned = |tid, group, prio, cpu| ThreadSpec {
        pinned: true,
        ..spec(tid, group, prio, LaneKind::Ready, cpu, None)
    };
    let dispatch = |port: &mut CpuPort, now_ns| {
        let mut budget = AllocBudget::unlimited();
        let got = core.tick(port, now_ns, &mut budget, at(port.cpu()));
        let DispatchAction::Switch { to, .. } = got.unwrap().action else {
            return (None, port.take_kicks());
        };
        core.switched(port, at(port.cpu())).unwrap();
        (Some(to), port.take_kicks())
    };

    let mut first = Vec::new();
    for (cpu, port) in ports.iter_mut().enumerate() {
        core.spawn(&pinned(cpu as u64 + 1, 1, 4, cpu), at(cpu))
            .unwrap();
        first.push(dispatch(port, 1));
    }
    observed("one-slot", format!("{first:?}"));
    assert_eq!(first, [(Some(1), 0), (None, 0), (None, 0)]);
    let seen = core.wakes_of(1, at(0)).unwrap();
    core.block(&mut ports[0], 2, seen, false, at(0)).unwrap();
    let called = ports[0].take_kicks();
    core.spawn(&pinned(4, 2, 5, 1), at(1)).unwrap();
    let [near, far] = [1, 2].map(|cpu| dispatch(&mut ports[cpu], 2));
    observed("passed-on", format!("{called} {near:?} {far:?}"));
    assert_eq!(called, 1 << 1, "the slot is for CPU 1");
    assert_eq!(near, (Some(4), 1 << 2), "CPU 1 keeps it");
    assert_eq!(far, (Some(3), 0), "CPU 2 has no slot");
    check_free_slots();
    check_held_queue();
    check_missed_call();
    check_swallowed_call();
    check_wake_in_a_slice();
    check_idle_without_memory();
}

/// What waits is offered to somebody who may take it, and only then does a CPU go to sleep.
#[test]
fn fos_62ijz_no_idle_cpu_beside_a_thread_that_it_may_take() {
    check_two_nodes();
    check_one_call_for_all();
    check_leased_cpu();
    check_offer_without_memory();
    check_hidden_wake();
}

/// The CPUs of a group without a free slot leave one another alone, and a slot that becomes
/// free leads to one call that somebody answers.
#[test]
fn fos_t1lof_a_full_group_keeps_nobody_awake() {
    check_full_group();
    check_busy_helper();
    check_two_helpers();
}

/// The thread on CPU 3 leaves the only slot of its group, at once or in two steps. Other
/// CPUs with a thread of the group run something more urgent. An idle CPU has to use the
/// slot, in whatever order the interrupts come.
fn check_free_slots() {
    let new = |id, group, prio, cpu, pinned| ThreadSpec {
        pinned,
        ..spec(id, group, prio, LaneKind::Ready, cpu, None)
    };
    let left = new(3, 1, 4, 3, true);
    let elsewhere = [
        left,
        new(10, 2, 5, 0, true),
        new(1, 1, 4, 0, false),
        new(12, 2, 5, 2, true),
        new(2, 1, 4, 2, true),
    ];
    let own = [left, new(4, 1, 4, 3, true)];
    // Afterwards CPU 3 has something else to do.
    let both = [&elsewhere[..], &[own[1], new(13, 2, 3, 3, true)]].concat();
    for (threads, keeps) in [
        (&elsewhere[..], &[false][..]),
        (&elsewhere[..], &[true]),
        (&own[..], &[true]),
        (&both[..], &[false, true]),
    ] {
        // Which of the interrupted CPUs comes next, and of how many.
        let mut order: Vec<(usize, usize)> = Vec::new();
        let mut orders = 0;
        loop {
            leave_slot_in_order(threads, keeps, &mut order);
            orders += 1;
            while let Some((choice, of)) = order.pop() {
                if choice + 1 < of {
                    order.push((choice + 1, of));
                    break;
                }
            }
            if order.is_empty() {
                break;
            }
        }
        println!(
            "Simulated: a slot is left, {} threads, keeps {keeps:?}: {orders} orders",
            threads.len()
        );
    }
}

/// One order of [`check_free_slots`]. What `order` does not say yet is the first choice.
fn leave_slot_in_order(threads: &[ThreadSpec], keeps: &[bool], order: &mut Vec<(usize, usize)>) {
    /// Not a CPU: CPU 3 confirms that the thread has left the slot.
    const CONFIRMS: usize = 4;
    let mut budget = AllocBudget::unlimited();
    let topologies = [0, 1, 2, 3].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
    let mut core = SchedCore::try_new(&topologies, 8, 8, &mut budget).unwrap();
    core.add_group(1, 100, Some(1), &mut budget).unwrap();
    core.add_group(2, 100, None, &mut budget).unwrap();
    let mut ports = [0, 1, 2, 3].map(|cpu| core.open_port(cpu, 0, &mut budget).unwrap());
    let mask = AtomicIrqMask::new(false);
    for thread in threads {
        core.spawn(thread, quiet(thread.initial_cpu, &mask))
            .unwrap();
    }
    let mut runs = [None; 4];
    // The answer is who has to dispatch now.
    let dispatch = |port: &mut CpuPort, runs: &mut [Option<u64>; 4]| {
        let (cpu, mut budget) = (port.cpu(), AllocBudget::unlimited());
        let action = core.tick(port, 1, &mut budget, quiet(cpu, &mask));
        let action = action.unwrap().action;
        let next = port.current().map(|t| t.id);
        if runs[cpu] != next {
            runs[cpu] = next;
            core.switched(port, quiet(cpu, &mask)).unwrap();
        }
        let again = CpuSet::from(deadline_of(action) == Some(1)) << cpu;
        port.take_kicks() | again
    };
    for cpu in [3, 0, 2, 1] {
        dispatch(&mut ports[cpu], &mut runs);
    }
    assert_eq!((runs[3], runs[1]), (Some(3), None));

    let mut step = 0;
    for &keep in keeps {
        // In some orders another CPU has got the slot.
        let Some(id) = runs[3].filter(|id| *id < 10) else {
            break;
        };
        let seen = core.wakes_of(id, quiet(3, &mask)).unwrap();
        let left = core.block(&mut ports[3], 1, seen, keep, quiet(3, &mask));
        let mut token = left.unwrap().1;
        let mut called = 1 << 3 | ports[3].take_kicks() | CpuSet::from(keep) << CONFIRMS;
        while called != 0 {
            if step == order.len() {
                order.push((0, called.count_ones() as usize));
            }
            let mut each = (0..=CONFIRMS).filter(|who| called >> who & 1 != 0);
            let who = each.nth(order[step].0).unwrap();
            called &= !(1 << who);
            called |= match ports.get_mut(who) {
                Some(port) => dispatch(port, &mut runs),
                None => core.ack_slot_relinquish(token.take().unwrap(), 3).unwrap(),
            };
            step += 1;
            assert!(step < 64, "they call each other for ever: {order:?}");
        }
        assert!(
            runs.iter().flatten().any(|id| *id < 10),
            "the slot is free and nobody uses it, keeps {keeps:?}, {order:?}: {runs:?}"
        );
    }
}

/// Something else happens at a point inside a call.
struct Meanwhile<'a>(&'a dyn Fn(&'static str));

impl YieldHook for Meanwhile<'_> {
    fn yield_at(&self, point: &'static str) {
        (self.0)(point);
    }
}

/// CPU 0 takes a thread of its own from spawn to exit, steals thread 3 from CPU `robbed`, takes
/// out the one that has ended and balances the groups. At each lock that it holds meanwhile, CPU 1
/// wakes a thread of its own, runs it and lets it sleep. The answer is how often CPU 1 has done
/// that after each step of CPU 0, and the first step in which it had to wait for a lock.
/// With `common` it also asks for the lock of the other thread, as if both CPUs needed it.
fn own_locks(common: bool, robbed: usize) -> (Vec<(&'static str, u32)>, Option<&'static str>) {
    use fos_nucleus_sched::BALANCE_INTERVAL_NS;
    let mut s = shared_turns(3, &[100], None);
    s.add(stays(2, 4, LaneKind::Ready, 1));
    s.add(stays(4, 4, LaneKind::Ready, 2));
    s.add(spec(3, 1, 3, LaneKind::Ready, robbed, None));
    for cpu in [1, 2] {
        s.tick(cpu);
        assert_eq!(s.ports[cpu].current().map(|t| t.id), Some(2 * cpu as u64));
    }
    assert_eq!(sleeps(&mut s, 1), 2);
    let SharedTurns {
        core,
        mut ports,
        now,
        ..
    } = s;
    ports.truncate(2);
    let now = std::cell::Cell::new(now);
    let tick = |port: &mut CpuPort, at: At<'_, AtomicIrqMask>| {
        let mut budget = AllocBudget::unlimited();
        let next = core.tick(port, now.get(), &mut budget, at).unwrap();
        if !matches!(next.action, DispatchAction::Continue { .. }) {
            core.switched(port, at).unwrap();
        }
        port.current().map(|t| t.id)
    };
    let sleeps = |port: &mut CpuPort, at: At<'_, AtomicIrqMask>| {
        let id = port.current().unwrap().id;
        let seen = core.wakes_of(id, at).unwrap();
        core.block(port, now.get(), seen, false, at).unwrap();
        core.wake(id, at).unwrap();
    };
    let second = std::cell::RefCell::new((ports.pop().unwrap(), 0));
    let first = &mut ports[0];
    let masks = [0, 1].map(|_| AtomicIrqMask::new(false));
    let waits = std::cell::Cell::new(false);
    // CPU 0 stands still while CPU 1 goes on, so a wait for its lock would never end.
    let gives_up = |point: &'static str| {
        if point == "irq_spin_wait" {
            waits.set(true);
            std::panic::resume_unwind(Box::new("CPU 1 waits"));
        }
    };
    let theirs = At {
        cpu: 1,
        mask: &masks[1],
        hook: &Meanwhile(&gives_up),
    };
    core.wake(2, theirs).unwrap();
    let balanced = std::cell::Cell::new(0);
    let meanwhile = |point: &'static str| {
        balanced.set(balanced.get() + u32::from(point == "sched_pass"));
        // The last two are the queue of the CPU that is robbed, and a step of the balancing.
        if !["sched_held", "sched_steal_held", "sched_pass"].contains(&point) || waits.get() {
            return;
        }
        let turn = std::panic::AssertUnwindSafe(|| {
            let (port, turns) = &mut *second.borrow_mut();
            if common {
                let got = core.set_pi_boost(1, None, theirs);
                assert!(
                    matches!(got, Ok(_) | Err(SchedError::InvalidThread)),
                    "{got:?}"
                );
            }
            assert_eq!(tick(port, theirs), Some(2));
            sleeps(port, theirs);
            *turns += 1;
        });
        if let Err(why) = std::panic::catch_unwind(turn)
            && !waits.get()
        {
            std::panic::resume_unwind(why);
        }
    };
    let own = At {
        cpu: 0,
        mask: &masks[0],
        hook: &Meanwhile(&meanwhile),
    };
    let mut held = Vec::new();
    let mut waited = None;
    let mut steps = |done: &'static str| {
        held.push((done, second.borrow().1));
        if waits.get() {
            waited = waited.or(Some(done));
        }
    };
    core.spawn(&stays(1, 4, LaneKind::Ready, 0), own).unwrap();
    steps("spawn");
    assert_eq!(tick(first, own), Some(1));
    steps("tick");
    sleeps(first, own);
    steps("sleep and wake");
    assert_eq!(tick(first, own), Some(1));
    steps("tick again");
    assert_eq!(core.exit(first, now.get(), own), Ok(1));
    steps("exit");
    assert_eq!(tick(first, own), Some(3));
    steps("steal");
    assert_eq!(core.reap(1, own).unwrap().id, 1);
    steps("reap");
    assert_eq!(balanced.get(), 0);
    now.set(now.get() + BALANCE_INTERVAL_NS);
    assert_eq!(tick(first, own), Some(3));
    assert_eq!(balanced.get(), 3, "CPU 0 looks at each of the three CPUs");
    steps("balance");
    (held, waited)
}

/// No two run queues have a lock in common: CPU 1 never waits while CPU 0 holds one, unless it is
/// CPU 1 that is robbed. A thief holds the queue from which it takes, and no other.
fn check_own_locks() {
    let (held, waited) = own_locks(false, 2);
    observed("own-locks", format!("{held:?} {waited:?}"));
    assert_eq!(waited, None, "{held:?}");
    let grows = held.is_sorted_by(|(_, before), (_, after)| before < after);
    assert!(held[0].1 > 0 && grows, "{held:?}");
    let (held, waited) = own_locks(false, 1);
    observed("robbed", format!("{waited:?}"));
    assert_eq!(waited, Some("steal"), "{held:?}");
    // With a lock in common it has to wait, and that has to be seen.
    let (held, waited) = own_locks(true, 2);
    observed("lock-in-common", format!("{waited:?}"));
    assert_eq!(waited, Some("spawn"), "{held:?}");
}

/// CPU 2 is called for a thread. CPU 1 has the queue just then, and takes nothing because
/// it is too far away. CPU 2 must not go to sleep.
fn check_held_queue() {
    let mut budget = AllocBudget::unlimited();
    let topologies = [(0, 0), (1, 1), (2, 0)].map(|(cpu, at)| CpuTopology::uniform(cpu, at, at));
    let mut core = SchedCore::try_new(&topologies, 8, 4, &mut budget).unwrap();
    core.add_group(1, 100, None, &mut budget).unwrap();
    let ports = [0, 1, 2].map(|cpu| core.open_port(cpu, 0, &mut budget).unwrap());
    let [mut owner, mut far, mut near] = ports;
    let mask = AtomicIrqMask::new(false);
    for (id, prio, pinned) in [(10, 5, true), (1, 4, false), (2, 4, false)] {
        let thread = ThreadSpec {
            pinned,
            ..spec(id, 1, prio, LaneKind::Ready, 0, None)
        };
        core.spawn(&thread, quiet(0, &mask)).unwrap();
    }
    let tick = |port: &mut CpuPort, at: At<'_, AtomicIrqMask>| {
        let action = core.tick(port, 1, &mut AllocBudget::unlimited(), at);
        let action = action.unwrap().action;
        if !matches!(action, DispatchAction::Idle { from: None, .. }) {
            core.switched(port, at).unwrap();
        }
        (port.current().map(|t| t.id), deadline_of(action))
    };
    assert_eq!(tick(&mut near, quiet(2, &mask)), (None, None));
    assert_eq!(tick(&mut owner, quiet(0, &mask)).0, Some(10));
    assert_eq!(owner.take_kicks(), 1 << 2, "two threads are ready");

    let others = std::cell::RefCell::new((owner, near, None));
    let meanwhile = |point: &'static str| {
        let (owner, near, slept) = &mut *others.borrow_mut();
        if point == "sched_steal" && owner.current().is_some_and(|t| t.id == 10) {
            let seen = core.wakes_of(10, quiet(0, &mask)).unwrap();
            core.block(owner, 1, seen, false, quiet(0, &mask)).unwrap();
            assert_eq!(tick(owner, quiet(0, &mask)).0, Some(1));
        } else if point == "sched_steal_held" && slept.is_none() {
            *slept = Some(tick(near, quiet(2, &mask)));
        }
    };
    let own_mask = AtomicIrqMask::new(false);
    let at = At {
        cpu: 1,
        mask: &own_mask,
        hook: &Meanwhile(&meanwhile),
    };
    assert_eq!(tick(&mut far, at).0, None, "one thread stays on its node");
    let (_, mut near, slept) = others.into_inner();
    let then = tick(&mut near, quiet(2, &mask)).0;
    observed("held-queue", format!("{slept:?} {then:?}"));
    assert_eq!(slept, Some((None, Some(1))), "CPU 2 has to look again");
    assert_eq!(then, Some(2));
}

/// CPU 0 runs the pinned thread 10, and CPUs 1 and 2 have none.
struct TwoIdle {
    core: SchedCore,
    mask: AtomicIrqMask,
    /// How many CPUs each node has.
    per_node: usize,
}

impl TwoIdle {
    fn new() -> (Self, [CpuPort; 3]) {
        let mut budget = AllocBudget::unlimited();
        let topologies = [0, 1, 2].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
        let mut core = SchedCore::try_new(&topologies, 8, 4, &mut budget).unwrap();
        core.add_group(1, 100, None, &mut budget).unwrap();
        core.add_finalizer_places(2, &mut budget).unwrap();
        let mut ports = [0, 1, 2].map(|cpu| core.open_port(cpu, 0, &mut budget).unwrap());
        let mask = AtomicIrqMask::new(true);
        let all = Self {
            core,
            mask,
            per_node: 3,
        };
        all.pin(10, 0);
        let runs = ports.each_mut().map(|port| all.tick(port, all.at(port)));
        assert_eq!(runs, [Some(10), None, None]);
        (all, ports)
    }

    fn at(&self, port: &CpuPort) -> At<'_, AtomicIrqMask> {
        quiet(port.cpu(), &self.mask)
    }

    fn tick(&self, port: &mut CpuPort, at: At<'_, AtomicIrqMask>) -> Option<u64> {
        let mut budget = AllocBudget::unlimited();
        self.core.tick(port, 1, &mut budget, at).unwrap();
        if port.is_switching() {
            self.core.switched(port, at).unwrap();
        }
        port.current().map(|t| t.id)
    }

    /// What the CPU does now: a thread, or a slice for a region. And whom it calls. A test that
    /// fails shows all these steps.
    fn goes_on(&self, port: &mut CpuPort) -> (Option<u64>, Option<usize>, CpuSet) {
        let thread = self.tick(port, self.at(port));
        let run = self.core.next_finalizer(port, self.at(port)).unwrap();
        let (region, calls) = (run.map(|run| run.region), port.take_kicks());
        let slots: Vec<_> = self.core.slots_of(1).map(|(thread, _)| thread).collect();
        println!(
            "CPU {} of node {}: thread {thread:?}, cleans region {region:?}, calls {:?}, idle {:?}, \
             slots of group 1 {slots:?}",
            port.cpu(),
            port.cpu() / self.per_node,
            self.places(calls),
            self.places(self.core.idle_cpus()),
        );
        (thread, region, calls)
    }

    /// Each of these CPUs, with its node.
    fn places(&self, cpus: CpuSet) -> Vec<(usize, usize)> {
        let cpus = (0..64).filter(|cpu| cpus >> cpu & 1 != 0);
        cpus.map(|cpu| (cpu, cpu / self.per_node)).collect()
    }

    /// A thread for this CPU alone.
    fn pin(&self, id: u64, cpu: usize) {
        let new = ThreadSpec {
            pinned: true,
            ..spec(id, 1, 5, LaneKind::Ready, cpu, None)
        };
        let woken = self.core.spawn(&new, quiet(cpu, &self.mask));
        assert_eq!(woken, Ok(Some(cpu)));
    }

    /// Two regions of CPU 0 to clean, or a thread there that any CPU may take.
    fn leave_some(&self, cleans: bool) {
        if cleans {
            self.close(1, 0);
            self.close(2, 0);
        } else {
            let ready = spec(1, 1, 4, LaneKind::Ready, 0, None);
            self.core.spawn(&ready, quiet(0, &self.mask)).unwrap();
        }
    }

    fn close(&self, region: usize, cpu: usize) {
        let work = FinalizerWork {
            region,
            group: None,
            work_ns: 1_000,
            window: 1,
            pinned: false,
        };
        let at = quiet(cpu, &self.mask);
        let ticket = self.core.reserve_finalizer(work, cpu, 1, at);
        let closed = self.core.close_finalizer(ticket.unwrap(), 0, 1, at);
        assert_eq!(closed, Ok(1 << cpu));
        println!("region {region} waits for its cleanup on CPU {cpu}");
    }
}

/// CPU 0 calls CPU 1 for a second thread or a second cleanup. CPU 1 has already been woken for a
/// thread or a cleanup of its own. Then it is CPU 1 that calls CPU 2.
fn check_swallowed_call() {
    for (cleans, cleans_too) in [(false, false), (true, false), (true, true)] {
        let (all, [mut busy, mut near, mut free]) = TwoIdle::new();
        all.leave_some(cleans);
        if cleans_too {
            all.close(3, 1);
        } else {
            all.pin(20, 1);
        }
        let first = cleans.then_some(1);
        assert_eq!(all.goes_on(&mut busy), (Some(10), first, 1 << 1));
        let own = if cleans_too {
            (None, Some(3))
        } else {
            (Some(20), None)
        };
        assert_eq!(all.goes_on(&mut near), (own.0, own.1, 1 << 2));
        let rest = if cleans {
            (None, Some(2))
        } else {
            (Some(1), None)
        };
        assert_eq!(all.goes_on(&mut free), (rest.0, rest.1, 0));
    }
    // Whoever does what it was called for, and leaves nothing, calls nobody.
    for cleans in [false, true] {
        let (all, [mut busy, mut near, _free]) = TwoIdle::new();
        all.leave_some(cleans);
        assert_eq!(all.goes_on(&mut busy).2, 1 << 1);
        let got = if cleans {
            (None, Some(2))
        } else {
            (Some(1), None)
        };
        assert_eq!(all.goes_on(&mut near), (got.0, got.1, 0));
    }
}

/// A thread wakes for a CPU without one that is in the middle of a slice. Another CPU gets it.
fn check_wake_in_a_slice() {
    let (all, [_busy, mut near, mut free]) = TwoIdle::new();
    let mut budget = AllocBudget::unlimited();
    all.close(3, 1);
    assert_eq!(all.goes_on(&mut near), (None, Some(3), 0));
    let at = quiet(1, &all.mask);
    all.core.pass_call_on(&mut near, &mut budget, at).unwrap();
    assert_eq!(near.take_kicks(), 0, "nothing waits");

    let new = spec(1, 1, 4, LaneKind::Ready, 1, None);
    assert_eq!(all.core.spawn(&new, at), Ok(Some(1)));
    all.core.pass_call_on(&mut near, &mut budget, at).unwrap();
    assert_eq!(near.take_kicks(), 1 << 2);
    assert_eq!(all.goes_on(&mut free), (Some(1), None, 0));

    // Whoever closes a region tells the CPU that has it. Nobody calls that CPU for it again.
    let (all, [_busy, mut near, _free]) = TwoIdle::new();
    all.close(3, 1);
    assert_eq!(all.goes_on(&mut near), (None, Some(3), 0));
    all.close(4, 2);
    let at = quiet(1, &all.mask);
    all.core.pass_call_on(&mut near, &mut budget, at).unwrap();
    assert_eq!(near.take_kicks(), 0, "CPU 2 knows of its region");
}

/// CPU 1 has no memory for the threads that come, and those that it has may not run, because the
/// only slot of their group is taken. It sleeps, and others can still call it.
fn check_idle_without_memory() {
    let mut budget = AllocBudget::unlimited();
    let topologies = [0, 1].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
    let mut core = SchedCore::try_new(&topologies, 32, 32, &mut budget).unwrap();
    core.add_group(1, 100, Some(1), &mut budget).unwrap();
    core.add_group(2, 100, None, &mut budget).unwrap();
    let mut busy = core.open_port(0, 0, &mut budget).unwrap();
    let mut short = core.open_port(1, 0, &mut budget).unwrap();
    let mask = AtomicIrqMask::new(true);
    let comes = |id, group, prio, cpu, pinned| {
        let new = ThreadSpec {
            pinned,
            ..spec(id, group, prio, LaneKind::Ready, cpu, None)
        };
        core.spawn(&new, quiet(cpu, &mask)).unwrap();
    };
    comes(1, 1, 5, 0, true);
    core.tick(&mut busy, 1, &mut budget, quiet(0, &mask))
        .unwrap();
    core.switched(&mut busy, quiet(0, &mask)).unwrap();
    for id in 2..=9 {
        comes(id, 1, 4, 1, true);
    }
    let mut none = AllocBudget::fail_from(1);
    let refused = core.tick(&mut short, 1, &mut none, quiet(1, &mask));
    assert_eq!(refused, Err(SchedError::OutOfMemory));
    assert!(short.current().is_none() && !short.is_switching());

    comes(10, 2, 4, 0, false);
    core.tick(&mut busy, 1, &mut budget, quiet(0, &mask))
        .unwrap();
    assert_eq!(busy.take_kicks(), 1 << 1);
    let mut none = AllocBudget::fail_from(1);
    let got = core.tick(&mut short, 1, &mut none, quiet(1, &mask));
    let DispatchAction::Switch { from: None, to, .. } = got.unwrap().action else {
        panic!("CPU 1 does not take the thread that it was called for");
    };
    assert_eq!(to, 10);
}

/// CPUs with two groups, of which the first one may have a limit of one slot.
fn some_cpus<const N: usize>(per_node: usize, cap: Option<usize>) -> (TwoIdle, [CpuPort; N]) {
    let mut budget = AllocBudget::unlimited();
    let topologies: [_; N] =
        std::array::from_fn(|cpu| CpuTopology::uniform(cpu, cpu / per_node, cpu / per_node));
    let mut core = SchedCore::try_new(&topologies, 32, 32, &mut budget).unwrap();
    core.add_group(1, 100, cap, &mut budget).unwrap();
    core.add_group(2, 100, None, &mut budget).unwrap();
    core.add_finalizer_places(2, &mut budget).unwrap();
    let ports = std::array::from_fn(|cpu| core.open_port(cpu, 0, &mut budget).unwrap());
    let mask = AtomicIrqMask::new(true);
    let all = TwoIdle {
        core,
        mask,
        per_node,
    };
    (all, ports)
}

impl TwoIdle {
    fn comes(&self, id: u64, group: u64, prio: u8, cpu: usize, pinned: bool) {
        let new = ThreadSpec {
            pinned,
            ..spec(id, group, prio, LaneKind::Ready, cpu, None)
        };
        self.core.spawn(&new, quiet(cpu, &self.mask)).unwrap();
        println!("thread {id} of group {group} waits on CPU {cpu}, for it alone: {pinned}");
    }

    /// Each thread that is ready and may move while a slot of its group is free, with the first
    /// CPU of its node that has nothing to do. When everybody who was called has come, there is
    /// none.
    fn waits_in_vain(&mut self, ports: &[CpuPort]) -> Vec<(u64, usize)> {
        let node = |cpu: usize| cpu / self.per_node;
        let mut found = Vec::new();
        for cpu in 0..ports.len() {
            let free = |port: &&CpuPort| port.current().is_none() && node(port.cpu()) == node(cpu);
            let Some(near) = ports.iter().find(free).map(CpuPort::cpu) else {
                continue;
            };
            let ready = self.core.ready_on(cpu).iter().filter(|t| !t.pinned);
            let ready: Vec<_> = ready.map(|t| (t.id, t.group)).collect();
            for (id, group) in ready {
                let mut slots = self.core.slots_of(group).peekable();
                if slots.peek().is_none() || slots.any(|(thread, _)| thread.is_none()) {
                    found.push((id, near));
                }
            }
        }
        found
    }
}

/// Threads wait on CPU 0 and on CPU 3, which are on different nodes. CPU 4 passes on a call. CPU 2
/// may take the thread of CPU 0. The one of CPU 3 may go there only if it is not alone. As long as
/// nobody answers, both threads wait in vain, and that has to be seen.
fn check_two_nodes() {
    let mut called = Vec::new();
    for alone in [true, false] {
        let (mut all, mut ports) = some_cpus::<6>(3, None);
        for (cpu, port) in ports.iter_mut().enumerate() {
            if cpu % 3 == 0 {
                all.comes(10 + cpu as u64, 2, 5, cpu, true);
            }
            assert_eq!(all.tick(port, all.at(port)).is_some(), cpu % 3 == 0);
            assert_eq!(port.take_kicks(), 0);
        }
        all.comes(1, 1, 4, 0, false);
        all.comes(2, 1, 4, 3, false);
        if !alone {
            all.comes(3, 1, 4, 3, false);
        }
        assert_eq!(all.goes_on(&mut ports[0]), (Some(10), None, 1 << 1));
        assert_eq!(all.goes_on(&mut ports[3]), (Some(13), None, 1 << 4));
        all.comes(14, 2, 5, 4, true);
        let calls = 1 << 2 | CpuSet::from(alone) << 5;
        let got = all.goes_on(&mut ports[4]);
        called.push(got.2);
        assert_eq!(got, (Some(14), None, calls), "alone on its node: {alone}");
        if alone {
            let unanswered = all.waits_in_vain(&ports);
            observed("calls-unanswered", format!("{unanswered:?}"));
            assert_eq!(unanswered, [(1, 1), (2, 5)]);
            assert_eq!(all.goes_on(&mut ports[5]), (Some(2), None, 0));
            assert_eq!(all.goes_on(&mut ports[2]), (Some(1), None, 0));
            let answered = all.waits_in_vain(&ports);
            observed("calls-answered", format!("{answered:?}"));
            assert!(answered.is_empty(), "{answered:?}");
        }
    }
    observed("two-nodes", format!("{called:?}"));
}

/// A thread waits on CPU 0 and a cleanup on CPU 1, or the other way round. CPU 2 passes on a
/// call. One CPU is enough, because it looks everywhere.
fn check_one_call_for_all() {
    let mut called = Vec::new();
    for cleans in [0, 1] {
        let (all, mut ports) = some_cpus::<6>(6, None);
        all.comes(10, 2, 5, 0, true);
        all.comes(11, 2, 5, 1, true);
        for port in &mut ports {
            assert_eq!(all.goes_on(port).2, 0);
        }
        all.close(1, cleans);
        all.close(2, cleans);
        all.comes(1, 1, 4, 1 - cleans, false);
        for (cpu, called) in [(0, 2), (1, 3)] {
            assert_eq!(all.goes_on(&mut ports[cpu]).2, 1 << called);
        }
        all.comes(12, 2, 5, 2, true);
        let got = all.goes_on(&mut ports[2]);
        called.push(got.2);
        assert_eq!(got, (Some(12), None, 1 << 4), "cleanup on CPU {cleans}");
    }
    observed("one-call", format!("{called:?}"));
}

/// CPU 0 is leased to the group of its two threads. CPU 1 may not take the second one and is
/// not woken for it.
fn check_leased_cpu() {
    let mut budget = AllocBudget::unlimited();
    let mut topologies = [0, 1].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
    topologies[0].leased_to = Some(1);
    let mut core = SchedCore::try_new(&topologies, 8, 4, &mut budget).unwrap();
    core.add_group(1, 100, None, &mut budget).unwrap();
    let [mut busy, mut free] = [0, 1].map(|cpu| core.open_port(cpu, 0, &mut budget).unwrap());
    let mask = AtomicIrqMask::new(true);
    let all = TwoIdle {
        core,
        mask,
        per_node: 2,
    };
    assert_eq!(all.goes_on(&mut free), (None, None, 0));
    all.comes(1, 1, 5, 0, false);
    all.comes(2, 1, 4, 0, false);
    let got = [all.goes_on(&mut busy), all.goes_on(&mut free)];
    observed("leased", format!("{got:?}"));
    assert_eq!(got, [(Some(1), None, 0), (None, None, 0)]);
}

/// CPU 0 has memory for some of the threads that come. CPU 1 gets one of those at once.
fn check_offer_without_memory() {
    let (all, [mut busy, mut free]) = some_cpus(2, None);
    all.comes(10, 2, 5, 0, true);
    assert_eq!(all.goes_on(&mut busy), (Some(10), None, 0));
    assert_eq!(all.goes_on(&mut free), (None, None, 0));
    for id in 1..=9 {
        all.comes(id, 1, 4, 0, false);
    }
    let mut none = AllocBudget::fail_from(1);
    let refused = all.core.tick(&mut busy, 1, &mut none, quiet(0, &all.mask));
    assert_eq!(refused, Err(SchedError::OutOfMemory));
    assert_eq!(busy.current().map(|t| t.id), Some(10));
    let (called, next) = (busy.take_kicks(), all.goes_on(&mut free).0);
    observed("offer-without-memory", format!("{called} {next:?}"));
    assert_eq!(called, 1 << 1, "nobody hears of who has come in");
    assert_eq!(next, Some(1));
}

/// The waker of thread 1 has claimed its place in the inbox of CPU 0 and not published it. An
/// urgent wake comes behind it. CPU 0 does not see that one, so it has to look again at once.
fn check_hidden_wake() {
    let (all, [busy, _waker, _urgent]) = some_cpus(3, None);
    let busy = std::cell::RefCell::new(busy);
    all.comes(10, 2, 5, 0, true);
    assert_eq!(all.goes_on(&mut busy.borrow_mut()), (Some(10), None, 0));
    let looked = std::cell::Cell::new(None);
    let meanwhile = |point: &'static str| {
        if point == "inbox_push_commit" {
            let new = spec(2, 1, 6, LaneKind::Ready, 0, None);
            assert_eq!(all.core.spawn(&new, quiet(2, &all.mask)), Ok(Some(0)));
            let mut budget = AllocBudget::unlimited();
            let got = all
                .core
                .tick(&mut busy.borrow_mut(), 1, &mut budget, quiet(0, &all.mask));
            looked.set(Some(got.unwrap().action));
        }
    };
    let own_mask = AtomicIrqMask::new(true);
    let at = At {
        cpu: 1,
        mask: &own_mask,
        hook: &Meanwhile(&meanwhile),
    };
    let new = spec(1, 1, 4, LaneKind::Ready, 0, None);
    assert_eq!(all.core.spawn(&new, at), Ok(None), "CPU 0 runs more urgent");
    let Some(DispatchAction::Continue {
        thread: 10,
        next_deadline_ns,
        ..
    }) = looked.take()
    else {
        panic!("the thread behind the unpublished place cannot run yet");
    };
    let next = all.goes_on(&mut busy.borrow_mut()).0;
    observed("hidden-wake", format!("{next_deadline_ns:?} {next:?}"));
    assert_eq!(next_deadline_ns, Some(1), "CPU 0 has to look again at once");
    assert_eq!(next, Some(2));
}

/// CPU 2 has the only slot. CPUs 0 and 1 are idle, and each has a ready thread of that group.
/// They must not call each other. When the slot is free, one of them gets it.
fn check_full_group() {
    let (all, mut ports) = some_cpus::<3>(3, Some(1));
    all.comes(5, 1, 4, 2, true);
    assert_eq!(all.goes_on(&mut ports[2]), (Some(5), None, 0));
    all.comes(1, 1, 4, 0, false);
    all.comes(2, 1, 4, 1, false);
    let mut calls = 0;
    for _ in 0..8 {
        for port in &mut ports[..2] {
            let (thread, _, kicks) = all.goes_on(port);
            assert_eq!(thread, None, "there is no slot");
            calls += kicks.count_ones();
        }
    }
    assert!(
        calls <= 2,
        "two idle CPUs have called each other {calls} times"
    );
    let at = all.at(&ports[2]);
    all.core.exit(&mut ports[2], 1, at).unwrap();
    let (thread, _, kicks) = all.goes_on(&mut ports[2]);
    observed(
        "full-group",
        format!("{calls} {thread:?} {}", kicks.count_ones()),
    );
    assert_eq!((thread, kicks.count_ones()), (None, 1));
    let next = kicks.trailing_zeros() as usize;
    let got = all.goes_on(&mut ports[next]).0;
    observed("free-slot", format!("{next} {got:?}"));
    assert_eq!(got, Some(next as u64 + 1));
}

/// Thread 1 waits on CPU 0 for the only slot, which CPU 3 has. CPU 1 has looked for it, CPU 2 is
/// idle since before. When the slot is free, CPU 1 is called and has a thread of its own by then.
/// So CPU 2 has to come. As long as it does not, thread 1 waits in vain, and that has to be seen.
fn check_busy_helper() {
    let (mut all, mut ports) = some_cpus::<4>(4, Some(1));
    all.comes(10, 2, 5, 0, true);
    all.comes(5, 1, 5, 3, true);
    let runs = ports.each_mut().map(|port| all.goes_on(port).0);
    assert_eq!(runs, [Some(10), None, None, Some(5)]);
    all.comes(1, 1, 4, 0, false);
    assert_eq!(all.goes_on(&mut ports[0]), (Some(10), None, 1 << 1));
    assert_eq!(all.goes_on(&mut ports[1]), (None, None, 0), "no slot");

    all.comes(31, 2, 4, 3, true);
    let at = all.at(&ports[3]);
    all.core.exit(&mut ports[3], 1, at).unwrap();
    all.comes(11, 2, 5, 1, true);
    assert_eq!(all.goes_on(&mut ports[3]), (Some(31), None, 1 << 1));
    assert_eq!(all.goes_on(&mut ports[1]), (Some(11), None, 1 << 2));
    let unanswered = all.waits_in_vain(&ports);
    let next = all.goes_on(&mut ports[2]).0;
    let answered = all.waits_in_vain(&ports);
    observed("call-unanswered", format!("{unanswered:?}"));
    observed("call-answered", format!("{next:?} {answered:?}"));
    assert_eq!(unanswered, [(1, 2)]);
    assert_eq!((next, answered), (Some(1), vec![]));
}

/// Two idle CPUs have looked for a slot and found none. The dispatch that frees one calls one of them,
/// and that one uses it. The other one would find nothing.
fn check_two_helpers() {
    let (mut all, mut ports) = some_cpus::<4>(4, Some(1));
    all.comes(10, 2, 5, 0, true);
    all.comes(5, 1, 5, 3, true);
    let runs = ports.each_mut().map(|port| all.goes_on(port).0);
    assert_eq!(runs, [Some(10), None, None, Some(5)]);
    all.comes(1, 1, 4, 0, false);
    assert_eq!(all.goes_on(&mut ports[0]), (Some(10), None, 1 << 1));
    for cpu in [1, 2] {
        assert_eq!(all.goes_on(&mut ports[cpu]), (None, None, 0), "no slot");
    }

    all.comes(31, 2, 4, 3, true);
    let at = all.at(&ports[3]);
    all.core.exit(&mut ports[3], 1, at).unwrap();
    let (thread, _, kicks) = all.goes_on(&mut ports[3]);
    assert_eq!(thread, Some(31));
    let called = ports.get_mut(kicks.trailing_zeros() as usize);
    let next = called.and_then(|port| all.goes_on(port).0);
    let unanswered = all.waits_in_vain(&ports);
    observed(
        "two-helpers",
        format!("{} {next:?} {unanswered:?}", kicks.count_ones()),
    );
    assert_eq!((kicks.count_ones(), next), (1, Some(1)));
    assert_eq!(unanswered, []);
}

/// CPU 0 has a second thread or a second cleanup and calls CPU 1, which has just got a thread of
/// its own. Then CPU 2 has to come.
fn check_missed_call() {
    for cleans in [false, true] {
        let (all, [mut busy, near, _free]) = TwoIdle::new();
        let (core, mask) = (&all.core, &all.mask);
        all.leave_some(cleans);
        let near = std::cell::RefCell::new(near);
        let meanwhile = |point: &'static str| {
            let near = &mut *near.borrow_mut();
            if point == "sched_call" && near.current().is_none() {
                all.pin(20, 1);
                assert_eq!(all.tick(near, quiet(1, mask)), Some(20));
            }
        };
        let own_mask = AtomicIrqMask::new(true);
        let at = At {
            cpu: 0,
            mask: &own_mask,
            hook: &Meanwhile(&meanwhile),
        };
        assert_eq!(all.tick(&mut busy, at), Some(10));
        let run = core.next_finalizer(&mut busy, at).unwrap();
        assert_eq!(run.is_some(), cleans);
        assert_eq!(busy.take_kicks(), 1 << 2, "cleans: {cleans}");
    }
}

/// Two CPUs want the last slot of a group at the same time. One of them gets it. With one slot
/// more, as if the first had not counted, this has to see both of them run.
#[test]
fn fos_8jmrg_two_cpus_that_want_the_last_slot_get_it_once() {
    let last = two_cpus_want_slots(1);
    observed("last-slot", format!("{last:?}"));
    let one_more = two_cpus_want_slots(2);
    observed("one-slot-more", format!("{one_more:?}"));
    assert_eq!(last, [1; 12], "threads in one slot");
    assert_eq!(one_more, [2; 12]);
}

/// How many of two CPUs run a thread of a group with so many slots, in each of twelve rounds.
fn two_cpus_want_slots(cap: usize) -> [usize; 12] {
    [(); 12].map(|()| {
        let mut budget = AllocBudget::unlimited();
        let topologies = [0, 1].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
        let mut core = SchedCore::try_new(&topologies, 8, 4, &mut budget).unwrap();
        core.add_group(1, 100, Some(cap), &mut budget).unwrap();
        let ports = [0, 1].map(|cpu| core.open_port(cpu, 0, &mut budget).unwrap());
        let core = &core;
        let arrived = &AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let cpus = ports.map(|mut port| {
                scope.spawn(move || {
                    let mask = AtomicIrqMask::new(false);
                    let cpu = port.cpu();
                    let at = At {
                        cpu,
                        mask: &mask,
                        hook: &HostYield,
                    };
                    let pinned = ThreadSpec {
                        pinned: true,
                        ..spec(cpu as u64 + 1, 1, 4, LaneKind::Ready, cpu, None)
                    };
                    core.spawn(&pinned, at).unwrap();
                    let mut budget = AllocBudget::unlimited();
                    arrived.fetch_add(1, Ordering::Relaxed);
                    while arrived.load(Ordering::Relaxed) < 2 {
                        std::hint::spin_loop();
                    }
                    let got = core.tick(&mut port, 1, &mut budget, at).unwrap().action;
                    usize::from(matches!(got, DispatchAction::Switch { .. }))
                })
            });
            cpus.map(|cpu| cpu.join().unwrap()).iter().sum()
        })
    })
}

/// Threads come and go in a table that is full. Whoever is still there is found,
/// also behind the place of one that has gone.
#[test]
fn fos_8jmrg_a_thread_that_goes_hides_no_other() {
    const LIVE: u64 = 6;
    let mut budget = AllocBudget::unlimited();
    let topology = [CpuTopology::uniform(0, 0, 0)];
    let mut core = SchedCore::try_new(&topology, 8, LIVE as usize, &mut budget).unwrap();
    core.add_group(1, 100, None, &mut budget).unwrap();
    let mut port = core.open_port(0, 0, &mut budget).unwrap();
    let mask = AtomicIrqMask::new(false);
    let at = At {
        cpu: 0,
        mask: &mask,
        hook: &NoopYield,
    };
    let comes = |tid| core.spawn(&spec(tid, 1, 4, LaneKind::Ready, 0, None), at);
    let mut live: Vec<u64> = (0..LIVE).collect();
    for &tid in &live {
        comes(tid).unwrap();
    }
    core.tick(&mut port, 1, &mut budget, at).unwrap();
    core.switched(&mut port, at).unwrap();
    // How often one that is there was found, was refused a second time, and one that had gone
    // was not found.
    let (mut found, mut twice, mut none) = (0, 0, 0);
    for new in LIVE..60 {
        let gone = core.exit(&mut port, new, at).unwrap();
        core.tick(&mut port, new, &mut budget, at).unwrap();
        core.switched(&mut port, at).unwrap();
        core.reap(gone, at).unwrap();
        live.retain(|&tid| tid != gone);
        assert_eq!(live.len() as u64, LIVE - 1);
        for &tid in &live {
            assert!(core.wakes_of(tid, at).is_ok(), "{tid} after {gone} left");
            assert_eq!(comes(tid), Err(SchedError::DuplicateId));
            (found, twice) = (found + 1, twice + 1);
        }
        assert_eq!(core.wakes_of(gone, at), Err(SchedError::InvalidThread));
        none += 1;
        comes(new).unwrap();
        live.push(new);
    }
    observed("found-twice-gone", format!("{found} {twice} {none}"));
    // 54 threads go, and each time five others are there.
    assert_eq!((found, twice, none), (270, 270, 54));
}

/// A thread has blocked, and there is no memory to take in who has come. The CPU
/// cannot go back to that thread, so it goes on with what it has and looks again
/// at once. A CPU that has nobody to leave is refused and stays as it was.
#[test]
fn fos_8jmrg_a_cpu_leaves_a_blocked_thread_without_any_memory() {
    let mut budget = AllocBudget::unlimited();
    let topology = [CpuTopology::uniform(0, 0, 0)];
    let mut core = SchedCore::try_new(&topology, 32, 32, &mut budget).unwrap();
    core.add_group(1, 100, None, &mut budget).unwrap();
    let mut port = core.open_port(0, 0, &mut budget).unwrap();
    let mask = AtomicIrqMask::new(false);
    let at = At {
        cpu: 0,
        mask: &mask,
        hook: &NoopYield,
    };
    let comes = |tid| {
        let new = spec(tid, 1, 4, LaneKind::Ready, 0, None);
        core.spawn(&new, at).unwrap()
    };
    // A queue starts with room for eight.
    for tid in 1..=8 {
        comes(tid);
    }
    // Seven of them come in without memory. The CPU has no thread, so it takes one of these
    // and looks again at once.
    let short = core.tick(&mut port, 1, &mut AllocBudget::fail_from(1), at);
    assert_eq!(
        short.unwrap().action,
        DispatchAction::Switch {
            from: None,
            to: 1,
            lane: LaneKind::Ready,
            next_deadline_ns: Some(1),
        }
    );
    core.switched(&mut port, at).unwrap();

    for tid in 9..=17 {
        comes(tid);
    }
    let refused = core.tick(&mut port, 2, &mut AllocBudget::fail_on(1), at);
    let stays = port.current().map(|t| t.id);
    observed("refused", format!("{:?} {stays:?}", refused.as_ref().err()));
    assert_eq!(refused, Err(SchedError::OutOfMemory));
    assert_eq!(stays, Some(1));

    let seen = core.wakes_of(1, at).unwrap();
    core.block(&mut port, 3, seen, false, at).unwrap();
    let left = core.tick(&mut port, 3, &mut AllocBudget::fail_on(1), at);
    let DispatchAction::Switch {
        from: Some(1),
        to,
        next_deadline_ns: Some(3),
        ..
    } = left.unwrap().action
    else {
        panic!("{left:?}");
    };
    core.switched(&mut port, at).unwrap();

    // Nobody got lost: each of them runs and ends.
    let mut ran = vec![to];
    while core.exit(&mut port, 4, at).is_ok() {
        core.tick(&mut port, 4, &mut budget, at).unwrap();
        core.switched(&mut port, at).unwrap();
        ran.extend(port.current().map(|t| t.id));
    }
    ran.sort_unstable();
    observed("ran", format!("{ran:?}"));
    assert_eq!(ran, (2..=17).collect::<Vec<_>>());
}
