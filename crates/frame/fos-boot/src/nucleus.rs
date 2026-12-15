//! Safe composition of the existing Nucleus runtimes at the BSP boundary.
//! Neither Frame nor Nucleus needs a dependency on the other one's internals.

use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};
pub use fos_frame_aarch64::vectors::{UserEntry, UserImage, UserStep, UserTrap};
use fos_frame_sync::{AllocBudget, NoopYield};
use fos_nucleus_region::{Budget, ROOT_REGION, RegionError, RegionOp, RegionReply, RegionRuntime};
use fos_nucleus_sched::{
    BudgetMode, CpuTopology, DEFAULT_TIMESLICE_NS, DispatchAction, ExhaustionPolicy, LaneKind,
    Scheduler, ThreadSpec, ThreadState,
};

const PAGE: usize = fos_frame_mm::PAGE as usize;
pub const HEAP_SIZE: usize = 64 * PAGE;

/// Whole-page bootstrap allocations in the reserved image. A single CAS
/// publishes the entire run, including for a grow that crosses a page.
#[derive(Default)]
pub struct PageRuns(AtomicU64);

impl PageRuns {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    fn mask(bytes: usize) -> Option<u64> {
        if !(1..=HEAP_SIZE).contains(&bytes) {
            return None;
        }
        Some(u64::MAX >> (64 - bytes.div_ceil(PAGE)))
    }

    pub fn take(&self, bytes: usize, align: usize) -> Option<usize> {
        if align > PAGE || !align.is_power_of_two() {
            return None;
        }
        let mask = Self::mask(bytes)?;
        let mut busy = self.0.load(Ordering::Acquire);
        loop {
            let first = (0..=mask.leading_zeros()).find(|i| busy & (mask << i) == 0)?;
            match self.0.compare_exchange(
                busy,
                busy | (mask << first),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(first as usize * PAGE),
                Err(actual) => busy = actual,
            }
        }
    }

    /// The allocator supplies the original offset and layout on deallocation.
    pub fn release(&self, offset: usize, bytes: usize) {
        if offset.is_multiple_of(PAGE)
            && offset < HEAP_SIZE
            && bytes <= HEAP_SIZE - offset
            && let Some(mask) = Self::mask(bytes)
        {
            self.0
                .fetch_and(!(mask << (offset / PAGE)), Ordering::Release);
        }
    }

    pub fn empty(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }
}

/// Each return from Frame represents one IRQ observed on the selected stack.
/// The ordinal belongs to that stack, not the scheduler. The timer advances
/// logical deadlines. No assumption about the host's clock frequency is made.
pub fn run(
    free_pages: usize,
    resume: &mut dyn FnMut(usize) -> Result<u64, &'static str>,
    out: &mut dyn Write,
    fail_at: Option<usize>,
    user: Option<&mut UserEntry<'_>>,
) -> Result<(), &'static str> {
    const REGION: &str = "reason=nucleus_region";
    const SCHED: &str = "reason=nucleus_schedule";
    const ACCOUNT: &str = "reason=nucleus_accounting";
    const TURNS: u64 = 4;
    const CPU: u64 = TURNS * DEFAULT_TIMESLICE_NS;
    if free_pages == 0 {
        return Err("reason=nucleus_no_memory");
    }
    let mut budget = AllocBudget {
        allocations: 0,
        fail_at,
    };
    let calls = if user.is_some() { 2 } else { 0 };
    let grant = Budget {
        cpu: CPU + 3 + calls, // Root, object and handle each reserve a teardown unit.
        memory_guarantee: free_pages as u64,
        memory_limit: free_pages as u64,
        priority_ceiling: 7,
        ..Budget::cost(64)
    };
    let mut root =
        RegionRuntime::with_budget(grant, true, PAGE as u32, &mut budget).map_err(|_| REGION)?;
    let RegionReply::Handle(mailbox) = root
        .step(RegionOp::Create(ROOT_REGION, 0), &mut budget)
        .map_err(|_| REGION)?
    else {
        return Err(REGION);
    };
    let mut sched =
        Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut budget).map_err(|_| SCHED)?;
    sched
        .add_group(1, 100, None, &mut budget)
        .map_err(|_| SCHED)?;
    let thread = |id| ThreadSpec {
        id,
        home_region: ROOT_REGION,
        group: 1,
        base_priority: 4,
        budget_ceiling: grant.priority_ceiling,
        lane: LaneKind::Ready,
        deadline_ns: None,
        cancel_severity: 0,
        initial_cpu: 0,
        home_node: 0,
        pinned: true,
        budget: BudgetMode::Own {
            remaining_ns: if id == 3 { calls } else { CPU },
            exhaustion: ExhaustionPolicy::Fail,
        },
    };
    for id in 1..=2 {
        sched
            .spawn_thread(thread(id), &mut budget, &NoopYield)
            .map_err(|_| SCHED)?;
    }
    let mut action = sched
        .dispatch_cpu(0, &mut budget, &NoopYield)
        .map_err(|_| SCHED)?;
    let mut visits = [0u64; 2];
    let mut previous = 0;
    for turn in 1..=TURNS {
        let DispatchAction::Switch {
            to,
            lane: LaneKind::Ready,
            next_deadline_ns: Some(deadline),
            ..
        } = action
        else {
            return Err(SCHED);
        };
        if !(1..=2).contains(&to) || deadline != turn * DEFAULT_TIMESLICE_NS {
            return Err(SCHED);
        }
        let index = (to - 1) as usize;
        let ordinal = resume(index)?;
        visits[index] += 1;
        if ordinal != visits[index] || to != (turn - 1) % 2 + 1 {
            return Err("reason=nucleus_resume");
        }
        if root
            .step(RegionOp::Read(mailbox), &mut budget)
            .map_err(|_| REGION)?
            != RegionReply::Value(previous)
        {
            return Err(REGION);
        }
        previous = (to << 32) | ordinal;
        root.step(RegionOp::Write(mailbox, previous), &mut budget)
            .map_err(|_| REGION)?;
        let tick = sched
            .on_timer_tick(0, deadline, &mut budget, &NoopYield)
            .map_err(|_| SCHED)?;
        if tick.charged_ns != DEFAULT_TIMESLICE_NS {
            return Err(ACCOUNT);
        }
        root.step(
            RegionOp::SpendCpu(ROOT_REGION, tick.charged_ns),
            &mut budget,
        )
        .map_err(|_| ACCOUNT)?;
        action = tick.action;
    }
    for id in 1..=2 {
        if sched
            .exit_current(0, &mut budget, &NoopYield)
            .map_err(|_| SCHED)?
            != id
        {
            return Err(SCHED);
        }
        let thread = sched.thread(id).map_err(|_| SCHED)?;
        if thread.state != ThreadState::Exited || thread.total_runtime_ns != CPU / 2 {
            return Err(ACCOUNT);
        }
        action = sched
            .dispatch_cpu(0, &mut budget, &NoopYield)
            .map_err(|_| SCHED)?;
    }
    if root.step(RegionOp::Read(mailbox), &mut budget) != Ok(RegionReply::Value(previous))
        || root.step(RegionOp::Release(mailbox), &mut budget) != Ok(RegionReply::Done)
        || root.step(RegionOp::Read(mailbox), &mut budget) != Err(RegionError::Stale)
    {
        return Err(REGION);
    }
    if !matches!(action, DispatchAction::Idle { .. }) {
        return Err(SCHED);
    }
    let workers = sched.threads_slice().len();
    if let Some(enter) = user {
        enter(UserStep::Isolation)?;
        sched
            .spawn_thread(thread(3), &mut budget, &NoopYield)
            .map_err(|_| SCHED)?;
        let mut dispatch = sched
            .dispatch_cpu(0, &mut budget, &NoopYield)
            .map_err(|_| SCHED)?;
        for step in [UserStep::Start, UserStep::Return] {
            if !matches!(
                dispatch,
                DispatchAction::Switch {
                    to: 3,
                    lane: LaneKind::Ready,
                    ..
                }
            ) || sched.thread(3).map_err(|_| SCHED)?.home_region != ROOT_REGION
            {
                return Err(SCHED);
            }
            enter(step)?;
            root.step(RegionOp::SpendCpu(ROOT_REGION, 1), &mut budget)
                .map_err(|_| ACCOUNT)?;
            if step == UserStep::Start {
                dispatch = sched
                    .yield_current(0, 3, &mut budget, &NoopYield)
                    .map_err(|_| SCHED)?;
            }
        }
        if sched.exit_current(0, &mut budget, &NoopYield) != Ok(3)
            || sched.thread(3).map_err(|_| SCHED)?.state != ThreadState::Exited
            || !matches!(
                sched.dispatch_cpu(0, &mut budget, &NoopYield),
                Ok(DispatchAction::Idle { .. })
            )
        {
            return Err(SCHED);
        }
    }
    if !matches!(root.accounts(), [r] if r.cpu_spent == CPU + calls && r.cpu_free == 1 && r.cpu_protected == Some(2))
        || root.verify_invariants().is_err()
    {
        return Err(ACCOUNT);
    }
    let turns = visits[0] + visits[1];
    write!(
        out,
        " root={} workers={} turns={turns} resumes={} idle=1",
        root.accounts().len(),
        workers,
        turns - 2
    )
    .map_err(|_| "reason=nucleus_marker")?;
    if calls != 0 {
        write!(out, " el0=1 isolated=1 svc={calls} returned=1 exited=1")
            .map_err(|_| "reason=nucleus_marker")?;
    }
    Ok(())
}
