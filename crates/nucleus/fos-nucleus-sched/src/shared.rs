//! The scheduler that several CPUs run at the same time (`fos-8jmrg`,
//! `docs/spec/sched.md`, "State and its owners").
//!
//! There is no lock over all of it (DEC-19). A CPU works on its own [`CpuPort`]
//! and takes one lock at a time for what other CPUs can reach. The rules are
//! those of [`crate::Scheduler`], by the same functions.

use core::cmp::Reverse;
use core::mem;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

use fos_frame_sync::{AllocBudget, IrqMask, IrqSpinMutex, IrqSpinMutexGuard, MpscInbox, YieldHook};
use fos_nucleus_collections::FallibleVec;

use crate::finalizers::{FinalizerLane, FinalizerRun, FinalizerTicket, FinalizerWork};
use crate::timer::TimerError;
use crate::{
    Ahead, BALANCE_INTERVAL_NS, BudgetEvent, BudgetMode, CANCEL_STREAK_LIMIT, CpuId, CpuLoad,
    CpuTopology, DEFAULT_TIMESLICE_NS, DispatchAction, Floor, GroupId, GroupTurn, MAX_CPUS,
    MAX_PRIORITY, NOMINAL_CAPACITY, PRIORITY_LEVELS, QueueChoice, SEND_AFTER_NS, SchedError,
    SlotId, SlotRelinquishToken, Streaks, ThreadId, ThreadRecord, ThreadSpec, ThreadState,
    TickOutcome, Turn, TurnHistory, VRUNTIME_SCALE, WAKE_THREAD_MASK, balance_room, claim_of,
    count_turn, distance, even_share, hold_of, limit_credit, pack_wake_ticket, pick, place_wake,
    preempts, sees, share_of, unpack_wake_ticket,
};

/// The lock of a CPU's run queue has this id plus the number of the CPU.
pub const QUEUE_LOCK_BASE: u64 = 0x4E55_4330_3310_0000;
/// The lock of a thread's cell has this id plus the place of the cell.
pub const CELL_LOCK_BASE: u64 = 0x4E55_4330_4000_0000;
/// The lock of a CPU's finalizers has this id plus the number of the CPU.
pub const FINALIZER_LOCK_BASE: u64 = 0x4E55_4330_3312_0000;
const ROSTER_LOCK: u64 = 0x4E55_4330_3311_0000;
const BALANCE_LOCK: u64 = 0x4E55_4330_3311_0001;

/// How often a dispatch looks again because another CPU changed something. After
/// that it takes what it has and asks for the next dispatch at once.
const ROUNDS: usize = 8;

/// One bit for each CPU.
pub type CpuSet = u128;

/// Where a call runs: its CPU, the interrupt mask of that CPU and the lab's hook.
pub struct At<'a, M: IrqMask> {
    pub cpu: CpuId,
    pub mask: &'a M,
    pub hook: &'a dyn YieldHook,
}

impl<M: IrqMask> Clone for At<'_, M> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<M: IrqMask> Copy for At<'_, M> {}

/// A set of CPUs that all of them change.
#[derive(Default)]
struct CpuBits([AtomicU64; 2]);

/// The first CPU of this set in turn behind `after`, which is the last in turn itself.
fn next_behind(after: CpuId, cpus: CpuSet) -> Option<CpuId> {
    let first = (after + 1) % MAX_CPUS;
    let steps = cpus.rotate_right(first as u32).trailing_zeros() as usize;
    (cpus != 0).then_some((first + steps) % MAX_CPUS)
}

impl CpuBits {
    fn read(&self) -> CpuSet {
        let [low, high] = self.0.each_ref().map(|word| word.load(Ordering::Relaxed));
        CpuSet::from(low) | CpuSet::from(high) << 64
    }

    fn add(&self, cpu: CpuId) {
        self.0[cpu / 64].fetch_or(1 << (cpu % 64), Ordering::Relaxed);
    }

    /// Take these CPUs out. The answer is those that were in it.
    fn take(&self, cpus: CpuSet) -> CpuSet {
        let taken = |word: usize| {
            let bits = (cpus >> (64 * word)) as u64;
            if self.0[word].load(Ordering::Relaxed) & bits == 0 {
                return 0;
            }
            self.0[word].fetch_and(!bits, Ordering::Relaxed) & bits
        };
        CpuSet::from(taken(0)) | CpuSet::from(taken(1)) << 64
    }

    /// Take out the next one after this CPU, which is not taken itself.
    fn take_next(&self, after: CpuId) -> Option<CpuId> {
        loop {
            let next = next_behind(after, self.read() & !(1 << after))?;
            if self.take(1 << next) != 0 {
                return Some(next);
            }
        }
    }
}

const FREE: u64 = 0;
/// A thread left the slot and its CPU has not confirmed that yet.
const LEAVING: u64 = u64::MAX;
/// With the number of a CPU: the slot waits for that one.
const RESERVED: u64 = 1 << 63;

/// A virtual CPU of a group (DEC-60). Whoever changes `occupant` from [`FREE`],
/// or has a slot reserved for it, has the slot. Only the one who has it changes
/// its generation.
struct Slot {
    /// The thread, plus one.
    occupant: AtomicU64,
    generation: AtomicU64,
    /// How strongly that thread holds the slot, plus one, above the number of its CPU. That CPU
    /// writes it once it has made its choice, and 0 before it leaves the slot.
    seat: AtomicU64,
}

/// A CPU asks for a slot for the holder of a lock.
#[derive(Default)]
struct Claim {
    /// How strong the holder is that would run there, had it a slot, plus one. Only that CPU
    /// writes it.
    strength: AtomicU64,
    /// Slots that the CPU got for its claims at each level since it last got one in turn.
    /// Whoever gives it a slot writes this, or the CPU itself if it finds a free one.
    row: [AtomicU32; PRIORITY_LEVELS],
}

impl Claim {
    /// The CPU has got a slot that it was next in turn for, or that nobody else wants.
    fn starts(&self) {
        for level in &self.row {
            level.store(0, Ordering::Relaxed);
        }
    }

    /// The level of the thread that claims now.
    fn level(&self) -> Option<&AtomicU32> {
        let strength = self.strength.load(Ordering::Relaxed).checked_sub(1)?;
        self.row.get(strength as usize / 4)
    }
}

struct GroupShared {
    id: GroupId,
    weight: u64,
    cap: Option<usize>,
    slots: FallibleVec<Slot>,
    /// CPUs with a ready thread of this group that found no slot.
    waiting: CpuBits,
    /// CPUs that lost their slot to a claim within a turn, and have not got one back for it. A
    /// slot that such a CPU claims leaves the mark, also if the turn ends with that slot.
    cut: CpuBits,
    /// The CPU that last got a slot because it was next in turn.
    served: AtomicUsize,
    /// What each CPU claims, if the group has a cap.
    claims: FallibleVec<Claim>,
    /// Idle CPUs that could take a ready thread of this group from another CPU, had
    /// there been a slot.
    helpers: CpuBits,
    /// Machine clock at the last balancing pass, low half first.
    clock_ns: [AtomicU64; 2],
    /// At the last pass it had more to come than the CPUs where it has threads
    /// can give it.
    short: AtomicBool,
}

impl GroupShared {
    fn has_slot_for(&self, cpu: CpuId) -> bool {
        self.cap.is_none()
            || self.slots.as_slice().iter().any(|slot| {
                let occupant = slot.occupant.load(Ordering::Relaxed);
                occupant == FREE || occupant == RESERVED | cpu as u64
            })
    }

    /// Take a slot for this thread, if the group counts them. `None` means that
    /// all are taken.
    fn enter(&self, tid: ThreadId, cpu: CpuId) -> Option<Option<(SlotId, u64)>> {
        if self.cap.is_none() {
            return Some(None);
        }
        let mut slots = [RESERVED | cpu as u64, FREE].into_iter().flat_map(|from| {
            self.slots
                .as_slice()
                .iter()
                .enumerate()
                .map(move |s| (from, s))
        });
        let (from, (id, slot)) = slots.find(|(from, (_, slot))| {
            slot.occupant.load(Ordering::Relaxed) == *from
                && slot
                    .occupant
                    .compare_exchange(*from, tid + 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
        })?;
        // Whoever gave it back found nobody else that waits.
        if from == FREE
            && let Some(claim) = self.claims.get(cpu)
        {
            claim.starts();
        }
        Some(Some((id, slot.next_generation(1))))
    }

    /// The CPU with the strongest claim, and that claim. Whoever has been given a slot since
    /// does not wait any more, and its claim counts no longer.
    fn claimed(&self) -> Option<(CpuId, u64)> {
        let waiting = self.waiting.read();
        let claims = self.claims.as_slice().iter();
        let claims = claims
            .map(|claim| claim.strength.load(Ordering::Relaxed))
            .enumerate();
        claims
            .filter(|&(cpu, claim)| claim != 0 && waiting & (1 << cpu) != 0)
            .max_by_key(|&(cpu, claim)| (claim, Reverse(cpu)))
    }

    /// If the strongest claim is stronger than the weakest thread in a slot: the claim, and the
    /// CPU of that thread.
    fn pressed(&self) -> Option<(u64, CpuId)> {
        let (_, claim) = self.claimed()?;
        let slots = self.slots.as_slice().iter();
        let seats = slots.map(|slot| slot.seat.load(Ordering::Relaxed));
        let seat = seats.filter(|&seat| seat != 0).min()?;
        (claim > seat >> 32).then_some((claim, seat as u32 as CpuId))
    }

    /// The next CPU to get a slot that `giver` does not need: the one with the strongest claim,
    /// or else one that lost its slot to a claim within a turn, or else the next in turn. And
    /// whether that is for its claim. It does not wait any more.
    fn next_waiting(&self, giver: CpuId) -> Option<(CpuId, bool)> {
        let claimed = self.claimed().map(|(to, _)| to).filter(|&to| to != giver);
        if let Some(to) = claimed.filter(|&to| self.waiting.take(1 << to) != 0) {
            return Some((to, true));
        }
        // In turn behind the last one that was, and not behind the giver: that one may have
        // claimed its slot, and those behind it would come before others that have waited longer.
        let last = self.served.load(Ordering::Relaxed);
        loop {
            let waiting = self.waiting.read() & !(1 << giver);
            let cut = next_behind(last, waiting & self.cut.read());
            let next = cut.or_else(|| next_behind(last, waiting))?;
            if self.waiting.take(1 << next) != 0 {
                return Some((next, false));
            }
        }
    }

    /// This CPU has a slot from [`Self::next_waiting`]. Without a claim it has got one back, or
    /// it was next in turn. Only in that last case it may claim as many as before: a slot that
    /// it gets back is owed for a turn that it had, and the others have waited all the time.
    fn serves(&self, cpu: CpuId, claimed: bool) {
        let claim = self.claims.get(cpu);
        if claimed {
            if let Some(level) = claim.and_then(Claim::level) {
                level.fetch_add(1, Ordering::Relaxed);
            }
        } else if self.cut.take(1 << cpu) == 0 {
            if let Some(claim) = claim {
                claim.starts();
            }
            self.served.store(cpu, Ordering::Relaxed);
        }
    }

    /// Whoever has this slot does not need it any more. It goes to the next CPU that waits for
    /// one, and the answer is that CPU. It has to dispatch, and there it uses the slot or passes
    /// it on.
    fn give_back(&self, slot: &Slot, cpu: CpuId) -> CpuSet {
        if let Some((next, claimed)) = self.next_waiting(cpu) {
            self.serves(next, claimed);
            let reserved = RESERVED | next as u64;
            slot.occupant.store(reserved, Ordering::Release);
            return 1 << next;
        }
        slot.occupant.store(FREE, Ordering::Release);
        // A CPU that begins to wait says so and then looks at the slots again.
        // With a full fence between the two steps on each side, one of the two
        // sees the other.
        fence(Ordering::SeqCst);
        self.next_waiting(cpu).map_or(0, |(next, claimed)| {
            let reserved = RESERVED | next as u64;
            let taken = slot.occupant.compare_exchange(
                FREE,
                reserved,
                Ordering::Release,
                Ordering::Relaxed,
            );
            // If someone was faster, that CPU looks and waits again, and keeps its place.
            if taken.is_ok() {
                self.serves(next, claimed);
            }
            1 << next
        })
    }

    /// An idle CPU has found no slot. It enters itself as a helper and looks once more, in
    /// the order that [`Self::give_back`] relies on. The answer is whether there is one now.
    fn gets_helper(&self, cpu: CpuId) -> bool {
        if self.helpers.read() >> cpu & 1 != 0 {
            return false;
        }
        self.helpers.add(cpu);
        fence(Ordering::SeqCst);
        self.has_slot_for(cpu)
    }

    /// If a slot is free now, an idle CPU that wanted one has to look again. It calls the
    /// next one if it does not use the slot either.
    fn call_helper(&self, cpu: CpuId) -> CpuSet {
        let free = |slot: &Slot| slot.occupant.load(Ordering::Relaxed) == FREE;
        if self.helpers.read() == 0 || !self.slots.as_slice().iter().any(free) {
            return 0;
        }
        self.helpers.take_next(cpu).map_or(0, |next| 1 << next)
    }
}

impl Slot {
    fn next_generation(&self, steps: u64) -> u64 {
        let next = self.generation.load(Ordering::Relaxed) + steps;
        self.generation.store(next, Ordering::Relaxed);
        next
    }
}

/// One CPU's account of a group.
#[derive(Default)]
struct GroupPart {
    /// Nominal service there. Only that CPU adds to it.
    service_ns: AtomicU64,
    /// By how much it has moved the clock of the group forward, because the
    /// group came back to work. Only that CPU adds to it.
    raised_ns: AtomicU64,
    /// Threads of the group that are ready or running there.
    members: AtomicUsize,
    /// Those with a ticket in the inbox there. Changes under the lock of the thread's cell.
    coming: AtomicUsize,
    // What the last balancing pass found, and what it gave.
    noted_service_ns: AtomicU64,
    noted_raised_ns: AtomicU64,
    share: AtomicU64,
    /// The service of the last passes, each counting half of the one after it.
    recent_ns: AtomicU64,
}

impl GroupPart {
    /// The threads that are there or on their way.
    fn all(&self) -> usize {
        self.members.load(Ordering::Relaxed) + self.coming.load(Ordering::Relaxed)
    }
}

/// How many threads are ready on a CPU. Changes under the lock of its queue.
#[derive(Default)]
struct ReadyCount {
    all: AtomicUsize,
    /// Those that a thief may move.
    spare: AtomicUsize,
}

impl ReadyCount {
    /// Whether a CPU at this distance may take a thread. The only one that is
    /// ready stays on its node (§8.5).
    fn has_some_for(&self, far: u8) -> bool {
        self.spare.load(Ordering::Relaxed) != 0 && (far < 2 || self.all.load(Ordering::Relaxed) > 1)
    }
}

/// What is ready on one CPU, behind the lock of that CPU's queue.
struct RunQueue {
    ready: FallibleVec<ThreadRecord>,
    /// Per group.
    history: FallibleVec<TurnHistory>,
    /// Turns since the last one of an overdue group, for each priority level.
    clock_turns: Streaks,
}

impl RunQueue {
    /// Only the CPU of the queue does this, and it has made room before.
    fn put(&mut self, t: ThreadRecord, count: &ReadyCount) {
        count.all.fetch_add(1, Ordering::Relaxed);
        count
            .spare
            .fetch_add(usize::from(t.is_stealable()), Ordering::Relaxed);
        self.ready
            .try_push(t, &mut AllocBudget::unlimited())
            .expect("the CPU of this queue made room for the thread before");
    }

    fn take(&mut self, tid: ThreadId, count: &ReadyCount) -> Option<ThreadRecord> {
        let at = self.ready.as_slice().iter().position(|t| t.id == tid)?;
        let t = self.ready.try_swap_remove(at).ok()?;
        count.all.fetch_sub(1, Ordering::Relaxed);
        count
            .spare
            .fetch_sub(usize::from(t.is_stealable()), Ordering::Relaxed);
        Some(t)
    }

    fn find(&self, tid: ThreadId) -> Option<&ThreadRecord> {
        self.ready.as_slice().iter().find(|t| t.id == tid)
    }

    /// This thread has been chosen out of this queue and begins its turn or goes on with it. The
    /// answer is whether that counts as a turn of its group.
    fn starts(
        &mut self,
        group: usize,
        winner: &mut ThreadRecord,
        choice: &QueueChoice,
        theft: bool,
        now_ns: u64,
    ) -> bool {
        let chosen = (winner.group, winner.effective_priority());
        for at in 0..self.ready.len() {
            if let Some(t) = self.ready.get_mut(at) {
                sees(t, chosen, choice.start_sweep, !theft);
            }
        }
        let history = self.history.get_mut(group);
        history.is_some_and(|history| history.starts(winner, theft, choice.overdue, now_ns))
    }
}

const IDLE: u64 = 0;
/// No port has been opened for this CPU, so nothing goes there.
const OFFLINE: u64 = u64::MAX;

/// What other CPUs can reach of a CPU.
struct CpuShared {
    topology: CpuTopology,
    inbox: MpscInbox,
    queue: IrqSpinMutex<RunQueue>,
    count: ReadyCount,
    finalizers: IrqSpinMutex<FinalizerLane>,
    /// Closed regions that wait there. Changes under that lock.
    unclean: AtomicUsize,
    /// How long slices of cleanup have taken on this CPU, for whatever lane.
    cleaned_ns: AtomicU64,
    /// What runs, or is about to: [`IDLE`], [`OFFLINE`] or the priority plus one.
    runs: AtomicU64,
    /// The thread whose registers are on this CPU, plus one. It is not saved.
    loaded: AtomicU64,
    parts: FallibleVec<GroupPart>,
}

/// What other CPUs asked for while a thread was not in its cell.
#[derive(Clone, Copy, Default)]
struct Requests {
    boost: Option<Option<u8>>,
    cancel: Option<u8>,
    refill_ns: u64,
}

impl Requests {
    fn and(self, later: Self) -> Result<Self, SchedError> {
        Ok(Self {
            boost: later.boost.or(self.boost),
            cancel: self.cancel.max(later.cancel),
            refill_ns: self
                .refill_ns
                .checked_add(later.refill_ns)
                .ok_or(SchedError::InvalidCapacity)?,
        })
    }

    fn apply(self, t: &mut ThreadRecord, next_seq: &mut u64) {
        if let Some(boost) = self.boost {
            t.pi_boost = boost;
        }
        if let Some(severity) = self.cancel {
            t.cancel(severity, next_seq);
        }
        if let BudgetMode::Own { remaining_ns, .. } = &mut t.budget {
            *remaining_ns = remaining_ns.saturating_add(self.refill_ns);
        }
    }
}

/// The place of a thread that is not on a CPU, and its letter box when it is.
#[derive(Default)]
struct CellState {
    record: Option<ThreadRecord>,
    /// The CPU whose queue or port has the record.
    on: Option<CpuId>,
    /// Wakes so far. Whoever blocks names the count that it saw.
    wake_gen: u64,
    /// The ticket that announces a wake or requests. A ticket at another place
    /// is out of date.
    ticket: Option<(CpuId, usize)>,
    requests: Requests,
    own_budget: bool,
}

impl CellState {
    /// The record comes in or leaves. Whoever moves it takes the requests along.
    fn moves_to(&mut self, on: Option<CpuId>) -> Requests {
        self.on = on;
        self.ticket = None;
        mem::take(&mut self.requests)
    }
}

/// A thread was here. A search goes on behind it.
const GONE: u64 = u64::MAX;

struct ThreadCell {
    /// [`FREE`], [`GONE`] or the thread plus one.
    id: AtomicU64,
    state: IrqSpinMutex<CellState>,
}

type CellGuard<'a, M> = IrqSpinMutexGuard<'a, CellState, M>;
type QueueGuard<'a, M> = IrqSpinMutexGuard<'a, RunQueue, M>;

#[derive(Clone, Copy, Default)]
struct GroupAccount {
    clock_ns: u128,
    remainder: u64,
    /// Fraction of the weight that no CPU has yet.
    credit: u64,
}

/// What the balancing pass keeps for itself. One CPU at a time has it.
struct Balance {
    accounts: FallibleVec<GroupAccount>,
    order: FallibleVec<(u128, usize)>,
    demand: FallibleVec<u64>,
}

/// What a CPU knows of a group's clock since the last pass that it took over.
#[derive(Clone, Copy, Default)]
struct GroupView {
    clock_ns: u128,
    share: u64,
    service_ns: u64,
    raised_ns: u64,
}

/// What belongs to one CPU alone. A call that acts for a CPU proves it with this.
pub struct CpuPort {
    cpu: CpuId,
    now_ns: u64,
    current: Option<ThreadRecord>,
    /// The thread whose registers are on the CPU.
    loaded: Option<ThreadId>,
    /// The last dispatch named another thread, and `switched` has not come yet.
    switching: bool,
    /// Listed as a CPU that could take work.
    idle: bool,
    /// Something came in that the last look did not see.
    again: bool,
    /// Another CPU has called this one as idle, and what it called for may still wait.
    called: bool,
    event: BudgetEvent,
    charged_ns: u64,
    next_seq: u64,
    version: u64,
    views: FallibleVec<GroupView>,
    fresh: FallibleVec<GroupView>,
    kicks: CpuSet,
    /// When this CPU last looked for a thread that is better off elsewhere.
    looked_ns: u64,
    /// The group that it looked at then.
    sends: usize,
    sent: Option<(ThreadId, CpuId)>,
}

impl CpuPort {
    pub fn cpu(&self) -> CpuId {
        self.cpu
    }

    pub fn now_ns(&self) -> u64 {
        self.now_ns
    }

    pub fn current(&self) -> Option<&ThreadRecord> {
        self.current.as_ref()
    }

    /// Whether the last dispatch named another thread and [`SchedCore::switched`] has not come yet.
    pub fn is_switching(&self) -> bool {
        self.switching
    }

    /// The CPUs that have to be interrupted after the last calls.
    #[must_use]
    pub fn take_kicks(&mut self) -> CpuSet {
        mem::take(&mut self.kicks)
    }

    /// The thread that the last dispatch sent to another CPU, and that CPU.
    pub fn take_sent(&mut self) -> Option<(ThreadId, CpuId)> {
        self.sent.take()
    }

    fn slot(&self) -> Option<(GroupId, SlotId, u64)> {
        let t = self.current.as_ref()?;
        match t.state {
            ThreadState::Running {
                slot: Some((id, generation)),
                ..
            } => Some((t.group, id, generation)),
            _ => None,
        }
    }
}

/// How one look at the queue of a CPU ended.
enum Look {
    /// Something changed. Nothing is done yet.
    Again,
    /// The port has a thread to run.
    Runs,
    /// There is nothing to run here.
    Empty,
}

/// See the module and `docs/spec/sched.md`.
pub struct SchedCore {
    cpus: FallibleVec<CpuShared>,
    /// In the order of their ids. Fixed once a port is open.
    groups: FallibleVec<GroupShared>,
    cells: FallibleVec<ThreadCell>,
    thread_capacity: usize,
    /// The number of threads, for whoever adds one or takes one out. No
    /// dispatch, wake or request needs it.
    roster: IrqSpinMutex<usize>,
    /// CPUs that found no work anywhere.
    idle: CpuBits,
    balance: IrqSpinMutex<Option<Balance>>,
    /// Odd while a balancing pass writes.
    version: AtomicU64,
    last_pass_ns: AtomicU64,
}

impl SchedCore {
    pub fn try_new(
        topologies: &[CpuTopology],
        inbox_capacity: usize,
        thread_capacity: usize,
        budget: &mut AllocBudget,
    ) -> Result<Self, SchedError> {
        if topologies.is_empty() || topologies.len() > MAX_CPUS {
            return Err(SchedError::InvalidCpuCount);
        }
        if !(1..=1 << 24).contains(&thread_capacity) {
            return Err(SchedError::InvalidCapacity);
        }
        let mut cpus = FallibleVec::try_with_capacity(topologies.len(), budget)?;
        for (cpu, &topology) in topologies.iter().enumerate() {
            if topology.cpu != cpu || topology.capacity == 0 {
                return Err(SchedError::InvalidCpu);
            }
            budget.charge()?;
            let inbox = MpscInbox::try_new(inbox_capacity)?;
            let queue = RunQueue {
                ready: FallibleVec::try_with_capacity(8, budget)?,
                history: FallibleVec::new(),
                clock_turns: [0; PRIORITY_LEVELS],
            };
            let shared = CpuShared {
                topology,
                inbox,
                queue: IrqSpinMutex::new(QUEUE_LOCK_BASE + cpu as u64, queue),
                count: ReadyCount::default(),
                finalizers: IrqSpinMutex::new(
                    FINALIZER_LOCK_BASE + cpu as u64,
                    FinalizerLane::new(cpu),
                ),
                unclean: AtomicUsize::new(0),
                cleaned_ns: AtomicU64::new(0),
                runs: AtomicU64::new(OFFLINE),
                loaded: AtomicU64::new(FREE),
                parts: FallibleVec::new(),
            };
            cpus.try_push(shared, budget)?;
        }
        // At most half full, so that a search ends soon.
        let places = (2 * thread_capacity).next_power_of_two();
        let mut cells = FallibleVec::try_with_capacity(places, budget)?;
        for place in 0..places {
            let state = IrqSpinMutex::new(CELL_LOCK_BASE + place as u64, CellState::default());
            let id = AtomicU64::new(FREE);
            cells.try_push(ThreadCell { id, state }, budget)?;
        }
        Ok(Self {
            cpus,
            groups: FallibleVec::new(),
            cells,
            thread_capacity,
            roster: IrqSpinMutex::new(ROSTER_LOCK, 0),
            idle: CpuBits::default(),
            balance: IrqSpinMutex::new(BALANCE_LOCK, None),
            version: AtomicU64::new(0),
            last_pass_ns: AtomicU64::new(0),
        })
    }

    /// Groups come before the first port. A refusal changes nothing.
    pub fn add_group(
        &mut self,
        id: GroupId,
        weight: u64,
        cap: Option<usize>,
        budget: &mut AllocBudget,
    ) -> Result<(), SchedError> {
        if weight == 0 || cap.is_some_and(|slots| slots == 0 || slots > MAX_CPUS) {
            return Err(SchedError::InvalidCapacity);
        }
        if self.balance.get_mut().is_some() {
            return Err(SchedError::WrongState);
        }
        let place = match self.groups.as_slice().binary_search_by_key(&id, |g| g.id) {
            Ok(_) => return Err(SchedError::DuplicateId),
            Err(place) => place,
        };
        let mut slots = FallibleVec::try_with_capacity(cap.unwrap_or(0), budget)?;
        for _ in 0..cap.unwrap_or(0) {
            let slot = Slot {
                occupant: AtomicU64::new(FREE),
                generation: AtomicU64::new(1),
                seat: AtomicU64::new(0),
            };
            slots.try_push(slot, budget)?;
        }
        let claimants = cap.map_or(0, |_| self.cpus.len());
        let mut claims = FallibleVec::try_with_capacity(claimants, budget)?;
        for _ in 0..claimants {
            claims.try_push(Claim::default(), budget)?;
        }
        // Every CPU has its own part of these lists, so room to spare would add up.
        self.groups.try_reserve_exact(1, budget)?;
        for cpu in 0..self.cpus.len() {
            let shared = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            shared.parts.try_reserve_exact(1, budget)?;
            let history = &mut shared.queue.get_mut().history;
            history.try_reserve_exact(1, budget)?;
            let finalizers = shared.finalizers.get_mut();
            finalizers.admits_group(weight, 0, budget)?;
        }
        let group = GroupShared {
            id,
            weight,
            cap,
            slots,
            waiting: CpuBits::default(),
            cut: CpuBits::default(),
            served: AtomicUsize::new(0),
            claims,
            helpers: CpuBits::default(),
            clock_ns: Default::default(),
            short: AtomicBool::new(false),
        };
        self.groups.try_insert(place, group, budget)?;
        for cpu in 0..self.cpus.len() {
            let shared = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            let part = GroupPart::default();
            shared.parts.try_insert(place, part, budget)?;
            let history = &mut shared.queue.get_mut().history;
            history.try_insert(place, TurnHistory::NONE, budget)?;
            shared.finalizers.get_mut().add_group(id, weight, 0);
        }
        Ok(())
    }

    /// Each CPU can accept the cleanup of so many more regions. Without this it accepts none.
    pub fn add_finalizer_places(
        &mut self,
        count: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), SchedError> {
        for cpu in 0..self.cpus.len() {
            let shared = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            shared.finalizers.get_mut().add_places(count, budget)?;
        }
        Ok(())
    }

    /// The port of a CPU that starts now, at this time. Each CPU has one.
    pub fn open_port(
        &mut self,
        cpu: CpuId,
        now_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<CpuPort, SchedError> {
        let (cpus, groups) = (self.cpus.len(), self.groups.len());
        let shared = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
        if *shared.runs.get_mut() != OFFLINE {
            return Err(SchedError::WrongState);
        }
        let mut views = FallibleVec::try_with_capacity(groups, budget)?;
        let mut fresh = FallibleVec::try_with_capacity(groups, budget)?;
        for _ in 0..groups {
            views.try_push(GroupView::default(), budget)?;
            fresh.try_push(GroupView::default(), budget)?;
        }
        if self.balance.get_mut().is_none() {
            let mut accounts = FallibleVec::try_with_capacity(groups, budget)?;
            for _ in 0..groups {
                accounts.try_push(GroupAccount::default(), budget)?;
            }
            *self.balance.get_mut() = Some(Balance {
                accounts,
                order: FallibleVec::try_with_capacity(groups, budget)?,
                demand: FallibleVec::try_with_capacity(cpus, budget)?,
            });
        }
        *shared.runs.get_mut() = IDLE;
        Ok(CpuPort {
            cpu,
            now_ns,
            current: None,
            loaded: None,
            switching: false,
            idle: false,
            again: false,
            called: false,
            event: BudgetEvent::None,
            charged_ns: 0,
            next_seq: 1,
            version: 0,
            views,
            fresh,
            kicks: 0,
            looked_ns: now_ns,
            sends: 0,
            sent: None,
        })
    }

    // Finding things.

    fn cpu(&self, cpu: CpuId) -> Result<&CpuShared, SchedError> {
        self.cpus.get(cpu).ok_or(SchedError::InvalidCpu)
    }

    fn group(&self, id: GroupId) -> Option<(usize, &GroupShared)> {
        let groups = self.groups.as_slice();
        let place = groups.binary_search_by_key(&id, |g| g.id).ok()?;
        Some((place, &groups[place]))
    }

    /// The places where a thread can be, the most likely one first.
    fn places(&self, tid: ThreadId) -> impl Iterator<Item = &ThreadCell> {
        let cells = self.cells.as_slice();
        let mixed = tid.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
        let start = mixed as usize & (cells.len() - 1);
        cells[start..].iter().chain(&cells[..start])
    }

    /// The cell of a thread, locked.
    fn cell<'a, M: IrqMask>(
        &'a self,
        tid: ThreadId,
        at: At<'a, M>,
    ) -> Result<CellGuard<'a, M>, SchedError> {
        let cell = self
            .places(tid)
            .take_while(|cell| cell.id.load(Ordering::Acquire) != FREE)
            .find(|cell| cell.id.load(Ordering::Acquire) == tid + 1)
            .ok_or(SchedError::InvalidThread)?;
        let state = locked(&cell.state, at);
        // Another thread can have the place by now, or this one be on its way in or out.
        if cell.id.load(Ordering::Acquire) != tid + 1
            || (state.record.is_none() && state.on.is_none())
        {
            return Err(SchedError::InvalidThread);
        }
        Ok(state)
    }

    // What any CPU may do, also in an interrupt. Each answers with the CPU that
    // has to be interrupted, if any. When it is the caller's own, the caller
    // dispatches as soon as it can.

    /// Add a thread. It starts on `spec.initial_cpu`.
    pub fn spawn<M: IrqMask>(
        &self,
        spec: &ThreadSpec,
        at: At<'_, M>,
    ) -> Result<Option<CpuId>, SchedError> {
        if spec.id > WAKE_THREAD_MASK {
            return Err(SchedError::InvalidThread);
        }
        if spec.base_priority > MAX_PRIORITY || spec.budget_ceiling > MAX_PRIORITY {
            return Err(SchedError::InvalidPriority);
        }
        if !self.cpu(spec.initial_cpu)?.topology.admits(spec.group) {
            return Err(SchedError::WrongState);
        }
        self.group(spec.group).ok_or(SchedError::InvalidGroup)?;
        if !spec.budget.admissible() {
            return Err(SchedError::BudgetExhausted);
        }
        let cell = self.enlist(spec.id, at)?;
        let record = spec.record(0);
        let priority = record.effective_priority();
        let mut state = locked(&cell.state, at);
        *state = CellState {
            wake_gen: record.wake_gen,
            record: Some(record),
            own_budget: matches!(spec.budget, BudgetMode::Own { .. }),
            ..CellState::default()
        };
        let posted = self.announce_to(spec.initial_cpu, spec.id, &mut state, at);
        if posted.is_err() {
            state.record = None;
        }
        drop(state);
        if posted.is_err() {
            self.strike(cell, at);
        }
        posted.map(|()| self.kick_for(spec.initial_cpu, priority, at))
    }

    /// Take out a thread that has exited. Its stack is free only after that.
    pub fn reap<M: IrqMask>(
        &self,
        tid: ThreadId,
        at: At<'_, M>,
    ) -> Result<ThreadRecord, SchedError> {
        let mut state = self.cell(tid, at)?;
        let gone = state.record.take_if(|t| {
            t.state == ThreadState::Exited
                && self
                    .cpu(t.last_cpu)
                    .is_ok_and(|cpu| cpu.loaded.load(Ordering::Acquire) != t.id + 1)
        });
        drop(state);
        let record = gone.ok_or(SchedError::WrongState)?;
        if let Some(cell) = self
            .places(tid)
            .find(|cell| cell.id.load(Ordering::Acquire) == tid + 1)
        {
            self.strike(cell, at);
        }
        Ok(record)
    }

    /// How often the thread was woken. Read it, then check what to wait for,
    /// then [`Self::block`] with it.
    pub fn wakes_of<M: IrqMask>(&self, tid: ThreadId, at: At<'_, M>) -> Result<u64, SchedError> {
        Ok(self.cell(tid, at)?.wake_gen)
    }

    /// Wake a thread (§8.5). One that has not blocked yet will not.
    pub fn wake<M: IrqMask>(
        &self,
        tid: ThreadId,
        at: At<'_, M>,
    ) -> Result<Option<CpuId>, SchedError> {
        let mut cell = self.cell(tid, at)?;
        let state = &mut *cell;
        let mut woken = None;
        if let Some(t) = &mut state.record {
            match t.state {
                ThreadState::Exited => return Err(SchedError::WrongState),
                ThreadState::Blocked => match t.budget.exhausted_state() {
                    // It runs once its budget is filled up.
                    Some(ThreadState::Throttled) => t.state = ThreadState::Throttled,
                    Some(_) => return Err(SchedError::BudgetExhausted),
                    None => woken = Some((self.place(t)?, t.effective_priority())),
                },
                _ => {}
            }
        }
        if let Some((cpu, _)) = woken {
            self.announce_to(cpu, tid, state, at)?;
            if let Some(t) = &mut state.record {
                t.state = ThreadState::Ready;
            }
        }
        state.wake_gen += 1;
        drop(cell);
        Ok(woken.and_then(|(cpu, priority)| self.kick_for(cpu, priority, at)))
    }

    /// Set or clear a donated priority (§8.3).
    pub fn set_pi_boost<M: IrqMask>(
        &self,
        tid: ThreadId,
        boost: Option<u8>,
        at: At<'_, M>,
    ) -> Result<Option<CpuId>, SchedError> {
        if boost.is_some_and(|level| level > MAX_PRIORITY) {
            return Err(SchedError::InvalidPriority);
        }
        let request = Requests {
            boost: Some(boost),
            ..Requests::default()
        };
        self.request(tid, request, at)
    }

    /// Move a thread into the `Cancel` lane (§8.2).
    pub fn mark_cancel<M: IrqMask>(
        &self,
        tid: ThreadId,
        severity: u8,
        at: At<'_, M>,
    ) -> Result<Option<CpuId>, SchedError> {
        let request = Requests {
            cancel: Some(severity),
            ..Requests::default()
        };
        self.request(tid, request, at)
    }

    /// Add CPU time to a thread's own budget (§8.4). A throttled thread becomes
    /// ready again.
    pub fn refill<M: IrqMask>(
        &self,
        tid: ThreadId,
        grant_ns: u64,
        at: At<'_, M>,
    ) -> Result<Option<CpuId>, SchedError> {
        if grant_ns == 0 {
            return Err(SchedError::InvalidCapacity);
        }
        let request = Requests {
            refill_ns: grant_ns,
            ..Requests::default()
        };
        self.request(tid, request, at)
    }

    /// Change a thread. If a CPU has it, that CPU does it at its next dispatch.
    /// A refusal changes nothing.
    fn request<M: IrqMask>(
        &self,
        tid: ThreadId,
        request: Requests,
        at: At<'_, M>,
    ) -> Result<Option<CpuId>, SchedError> {
        let mut cell = self.cell(tid, at)?;
        let state = &mut *cell;
        if request.refill_ns != 0 && !state.own_budget {
            return Err(SchedError::WrongState);
        }
        let Some(t) = &mut state.record else {
            let on = state.on.ok_or(SchedError::InvalidThread)?;
            let requests = state.requests.and(request)?;
            if state.ticket.is_none() {
                self.announce_to(on, tid, state, at)?;
            }
            state.requests = requests;
            return Ok(Some(on));
        };
        if t.state == ThreadState::Exited {
            return Err(SchedError::WrongState);
        }
        let mut changed = t.clone();
        // It gets its place in a lane when a queue takes it in.
        request.apply(&mut changed, &mut 0);
        let mut woken = None;
        if changed.state == ThreadState::Throttled && changed.budget.active_ns() != 0 {
            changed.state = ThreadState::Ready;
            let cpu = self.place(&changed)?;
            self.announce_to(cpu, tid, state, at)?;
            woken = Some((cpu, changed.effective_priority()));
        }
        state.record = Some(changed);
        drop(cell);
        Ok(woken.and_then(|(cpu, priority)| self.kick_for(cpu, priority, at)))
    }

    /// Confirm on this CPU that a thread has left its slot (`fos-5gru`). The
    /// answer is who has to dispatch now: the CPU that gets the slot, or an idle one,
    /// and this CPU too if it has looked for a slot since the thread left.
    pub fn ack_slot_relinquish(
        &self,
        (group, id, generation): SlotRelinquishToken,
        cpu: CpuId,
    ) -> Result<CpuSet, SchedError> {
        self.cpu(cpu)?;
        let (_, group) = self.group(group).ok_or(SchedError::InvalidGroup)?;
        let slot = group.slots.get(id).ok_or(SchedError::InvalidCapacity)?;
        if slot.occupant.load(Ordering::Acquire) != LEAVING
            || slot
                .generation
                .compare_exchange(
                    generation,
                    generation + 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_err()
        {
            return Err(SchedError::StaleSlotHandoff);
        }
        let others = group.give_back(slot, cpu) | group.call_helper(cpu);
        let looked = group.waiting.read() | group.helpers.read();
        Ok(others | (looked & (1 << cpu)))
    }

    /// Nominal service of a group on all CPUs.
    pub fn total_service_ns(&self, group: GroupId) -> Result<u64, SchedError> {
        let (place, _) = self.group(group).ok_or(SchedError::InvalidGroup)?;
        let parts = self
            .cpus
            .as_slice()
            .iter()
            .map(|cpu| &cpu.parts.as_slice()[place]);
        Ok(parts.fold(0, |sum, part| {
            sum.saturating_add(part.service_ns.load(Ordering::Relaxed))
        }))
    }

    /// Where a wake of this thread goes (§8.5).
    fn place(&self, t: &ThreadRecord) -> Result<CpuId, SchedError> {
        // Nobody else can load registers that are not saved yet.
        if self.cpu(t.last_cpu)?.loaded.load(Ordering::Acquire) == t.id + 1 {
            return Ok(t.last_cpu);
        }
        let loads = self.cpus.as_slice().iter().map(|cpu| {
            let runs = cpu.runs.load(Ordering::Relaxed);
            CpuLoad {
                topology: cpu.topology,
                idle: runs == IDLE,
                priority: runs
                    .checked_sub(1)
                    .map(|p| u8::try_from(p).unwrap_or(u8::MAX)),
            }
        });
        place_wake(t, loads)
    }

    /// Put a ticket for this thread into the inbox of a CPU. A thread that no CPU has goes
    /// there with it.
    fn announce_to<M: IrqMask>(
        &self,
        cpu: CpuId,
        tid: ThreadId,
        state: &mut CellState,
        at: At<'_, M>,
    ) -> Result<(), SchedError> {
        let to = self.cpu(cpu)?;
        if to.runs.load(Ordering::Relaxed) == OFFLINE {
            return Err(SchedError::InvalidCpu);
        }
        let ticket = pack_wake_ticket(tid, state.wake_gen)?;
        state.ticket = Some((cpu, to.inbox.post(ticket, at.hook)?));
        if let Some((place, _)) = state.record.as_ref().and_then(|t| self.group(t.group)) {
            let part = &to.parts.as_slice()[place];
            part.coming.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Whether a CPU has to be interrupted for a thread of this priority that is
    /// now in its inbox. See [`Self::says`] for the other side.
    fn kick_for<M: IrqMask>(&self, cpu: CpuId, priority: u8, at: At<'_, M>) -> Option<CpuId> {
        at.hook.yield_at("sched_posted");
        fence(Ordering::SeqCst);
        let runs = self.cpus.get(cpu)?.runs.load(Ordering::Relaxed);
        (runs == IDLE || runs < u64::from(priority) + 1).then_some(cpu)
    }

    /// Give a new thread a cell. Nobody finds it there before it has a record.
    fn enlist<M: IrqMask>(&self, tid: ThreadId, at: At<'_, M>) -> Result<&ThreadCell, SchedError> {
        let mut live = locked(&self.roster, at);
        let mut place = None;
        for cell in self.places(tid) {
            let id = cell.id.load(Ordering::Acquire);
            if id == tid + 1 {
                return Err(SchedError::DuplicateId);
            }
            if id == GONE || id == FREE {
                place = place.or(Some(cell));
            }
            if id == FREE {
                break;
            }
        }
        let cell = place
            .filter(|_| *live < self.thread_capacity)
            .ok_or(SchedError::ThreadTableFull)?;
        cell.id.store(tid + 1, Ordering::Release);
        *live += 1;
        Ok(cell)
    }

    /// Give a cell back that has no record any more.
    fn strike<M: IrqMask>(&self, cell: &ThreadCell, at: At<'_, M>) {
        let mut live = locked(&self.roster, at);
        cell.id.store(GONE, Ordering::Release);
        *live = live.saturating_sub(1);
        // No search has to pass a place with nothing behind it.
        let cells = self.cells.as_slice();
        let free = |place: usize| {
            let next = &cells[(place + 1) & (cells.len() - 1)];
            next.id.load(Ordering::Acquire) == FREE
                && cells[place]
                    .id
                    .compare_exchange(GONE, FREE, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
        };
        let mut place = (cell.state.raw().lock_id() - CELL_LOCK_BASE) as usize;
        while free(place) {
            place = place.wrapping_sub(1) & (cells.len() - 1);
        }
    }

    // Finalizers (§8.2, `fos-lwt2`). The rules are those of `FinalizerLane`.

    /// Time for the cleanup of a region that opens: on its own CPU, or on the nearest one that
    /// has some left. Pinned work can only go to its own CPU.
    pub fn reserve_finalizer<M: IrqMask>(
        &self,
        work: FinalizerWork,
        home: CpuId,
        now_ns: u64,
        at: At<'_, M>,
    ) -> Result<FinalizerTicket, SchedError> {
        let here = &self.cpu(home)?.topology;
        let near = |far: u8| {
            let others = self.cpus.as_slice().iter();
            others.filter(move |cpu| {
                cpu.topology.cpu != home && !work.pinned && distance(here, &cpu.topology) == far
            })
        };
        let mut refusal = SchedError::InvalidCpu;
        let own = self.cpus.get(home).into_iter();
        for (step, cpu) in own.chain((0..=2).flat_map(near)).enumerate() {
            let lent = work.group.is_some_and(|group| !cpu.topology.admits(group));
            let got = if lent || cpu.runs.load(Ordering::Relaxed) == OFFLINE {
                Err(SchedError::InvalidCpu)
            } else {
                locked(&cpu.finalizers, at).reserve(work, now_ns)
            };
            match got {
                Ok(ticket) => return Ok(ticket),
                Err(why @ (SchedError::InvalidCapacity | SchedError::InvalidGroup)) => {
                    return Err(why);
                }
                Err(why) if step == 0 => refusal = why,
                Err(_) => {}
            }
        }
        Err(refusal)
    }

    /// The region needs no cleanup.
    pub fn release_finalizer<M: IrqMask>(
        &self,
        ticket: FinalizerTicket,
        at: At<'_, M>,
    ) -> Result<(), SchedError> {
        let owner = self.cpu(ticket.cpu)?;
        locked(&owner.finalizers, at).release(ticket)?;
        Ok(())
    }

    /// The work of an open region goes to another CPU. That one has time for it first. A
    /// refusal leaves the old ticket as it was. One caller at a time moves or closes a region.
    pub fn move_finalizer<M: IrqMask>(
        &self,
        ticket: FinalizerTicket,
        to: CpuId,
        now_ns: u64,
        at: At<'_, M>,
    ) -> Result<FinalizerTicket, SchedError> {
        let work = locked(&self.cpu(ticket.cpu)?.finalizers, at).held(ticket)?;
        if work.pinned || to == ticket.cpu {
            return Err(SchedError::WrongState);
        }
        let only_there = FinalizerWork {
            pinned: true,
            ..work
        };
        let there = self.reserve_finalizer(only_there, to, now_ns, at)?;
        locked(&self.cpu(to)?.finalizers, at).unpin(there);
        self.release_finalizer(ticket, at)?;
        Ok(there)
    }

    /// The region closes. `priority` is the highest among the region, the closer and those
    /// who wait for the end. The answer is who has to be interrupted: the CPU that has the
    /// work. That one calls for help if it needs some.
    pub fn close_finalizer<M: IrqMask>(
        &self,
        ticket: FinalizerTicket,
        priority: u8,
        now_ns: u64,
        at: At<'_, M>,
    ) -> Result<CpuSet, SchedError> {
        let owner = self.cpu(ticket.cpu)?;
        let mut lane = locked(&owner.finalizers, at);
        lane.close(ticket, priority, now_ns)?;
        owner.unclean.store(lane.waiting(), Ordering::Relaxed);
        Ok(1 << ticket.cpu)
    }

    /// Someone of this priority waits for the cleanup. The answer is who has to look.
    pub fn raise_finalizer<M: IrqMask>(
        &self,
        ticket: FinalizerTicket,
        priority: u8,
        at: At<'_, M>,
    ) -> Result<CpuSet, SchedError> {
        locked(&self.cpu(ticket.cpu)?.finalizers, at).raise(ticket, priority)?;
        Ok(1 << ticket.cpu)
    }

    /// A slice of cleanup for this CPU to run now. The thread that it has stays here and does not
    /// pay for it. Ask after each dispatch and after [`Self::switched`], and then
    /// [`CpuPort::take_kicks`]. After the slice report [`Self::finalizer_ran`] and dispatch
    /// again. A CPU without a thread helps another one.
    pub fn next_finalizer<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        at: At<'_, M>,
    ) -> Result<Option<FinalizerRun>, SchedError> {
        let run = self.find_slice(port, at)?;
        // Without a slice this CPU has looked everywhere.
        if mem::take(&mut port.called) && run.is_some() {
            self.call_another(port, at);
        }
        Ok(run)
    }

    fn find_slice<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        at: At<'_, M>,
    ) -> Result<Option<FinalizerRun>, SchedError> {
        let me = self.cpu(port.cpu)?;
        if port.switching {
            return Err(SchedError::WrongState);
        }
        let level = port.current.as_ref().map(ThreadRecord::effective_priority);
        if me.unclean.load(Ordering::Relaxed) != 0 {
            let mut lane = locked(&me.finalizers, at);
            let run = lane.next(port.now_ns, level);
            self.leave_cleanup(port, me, lane, at);
            if run.is_some() {
                return Ok(run);
            }
        }
        if level.is_some() || me.topology.leased_to.is_some() {
            return Ok(None);
        }
        let here = &me.topology;
        let near = |far: u8| {
            let others = self.cpus.as_slice().iter();
            others.filter(move |cpu| {
                cpu.topology.cpu != here.cpu
                    && cpu.unclean.load(Ordering::Relaxed) != 0
                    && distance(here, &cpu.topology) == far
            })
        };
        for owner in (0..=2).flat_map(near) {
            at.hook.yield_at("sched_help");
            let mut lane = locked(&owner.finalizers, at);
            let run = lane.next_for_idle(port.now_ns);
            self.leave_cleanup(port, owner, lane, at);
            if run.is_some() {
                return Ok(run);
            }
        }
        Ok(None)
    }

    /// When this CPU has to ask [`Self::next_finalizer`] again for its own lane. A dispatch has
    /// that in its next look. This is for a caller whose dispatch got no memory.
    pub fn next_cleanup_ns<M: IrqMask>(
        &self,
        port: &CpuPort,
        at: At<'_, M>,
    ) -> Result<Option<u64>, SchedError> {
        let me = self.cpu(port.cpu)?;
        if me.unclean.load(Ordering::Relaxed) == 0 {
            return Ok(None);
        }
        let level = port.current.as_ref().map(ThreadRecord::effective_priority);
        Ok(locked(&me.finalizers, at).next_look_ns(port.now_ns, level))
    }

    /// This CPU has gone to another thread. What its lane has for others does not wait until it
    /// looks there again.
    pub fn share_cleanup<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        at: At<'_, M>,
    ) -> Result<(), SchedError> {
        let me = self.cpu(port.cpu)?;
        if me.unclean.load(Ordering::Relaxed) != 0 {
            let lane = locked(&me.finalizers, at);
            self.leave_cleanup(port, me, lane, at);
        }
        Ok(())
    }

    /// This CPU has taken from the lane of `owner` what it does now. If more is left that
    /// others may do, it calls the nearest CPU without a thread. The answer is whether one comes.
    fn leave_cleanup<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        owner: &CpuShared,
        lane: IrqSpinMutexGuard<'_, FinalizerLane, M>,
        at: At<'_, M>,
    ) -> CpuSet {
        owner.unclean.store(lane.waiting(), Ordering::Relaxed);
        let more = lane.has_work_for_others();
        drop(lane);
        if !more {
            return 0;
        }
        at.hook.yield_at("sched_unclean");
        self.call_idle(port, at, owner, |_| true)
    }

    /// The time that slices of cleanup have taken on this CPU.
    pub fn cleaned_ns(&self, cpu: CpuId) -> Result<u64, SchedError> {
        Ok(self.cpu(cpu)?.cleaned_ns.load(Ordering::Relaxed))
    }

    /// The slice is over after `ran_ns`. `done` means that the region is clean. The answer is
    /// who has to be interrupted: the CPU that has the rest of the work, if this one helped.
    pub fn finalizer_ran<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        run: FinalizerRun,
        ran_ns: u64,
        done: bool,
        at: At<'_, M>,
    ) -> Result<CpuSet, SchedError> {
        let owner = self.cpu(run.ticket.cpu)?;
        let mut lane = locked(&owner.finalizers, at);
        lane.ran(run, ran_ns, done)?;
        owner.unclean.store(lane.waiting(), Ordering::Relaxed);
        drop(lane);
        self.cpu(port.cpu)?
            .cleaned_ns
            .fetch_add(ran_ns, Ordering::Relaxed);
        port.now_ns = port.now_ns.saturating_add(ran_ns);
        let helped = run.ticket.cpu != port.cpu;
        Ok(CpuSet::from(helped && !done) << run.ticket.cpu)
    }

    // What a CPU does for itself.

    /// The time is `now_ns`: pay for the running thread, take in what has
    /// arrived and choose what runs next (§8.10). A timer calls this, an
    /// interrupt from another CPU does, and so does a thread that has blocked.
    pub fn tick<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        now_ns: u64,
        budget: &mut AllocBudget,
        at: At<'_, M>,
    ) -> Result<TickOutcome, SchedError> {
        self.advance(port, now_ns)?;
        self.balance(now_ns, at);
        self.switch(port, false, budget, at)
    }

    /// The same for a thread that gives up the rest of its slice.
    pub fn yield_current<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        now_ns: u64,
        budget: &mut AllocBudget,
        at: At<'_, M>,
    ) -> Result<TickOutcome, SchedError> {
        self.advance(port, now_ns)?;
        self.switch(port, true, budget, at)
    }

    /// The running thread waits for a wake. `seen` is the count from
    /// [`Self::wakes_of`]. If a wake came since, the thread keeps running. With
    /// `keep_slot` its slot stays taken until [`Self::ack_slot_relinquish`]. Call
    /// [`Self::tick`] for the next thread.
    pub fn block<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        now_ns: u64,
        seen: u64,
        keep_slot: bool,
        at: At<'_, M>,
    ) -> Result<(ThreadId, Option<SlotRelinquishToken>), SchedError> {
        self.advance(port, now_ns)?;
        self.put_away(port, ThreadState::Blocked, Some(seen), keep_slot, at)
    }

    /// The running thread waits for a wake as after [`Self::block`], and `to` is woken. If `to`
    /// slept on this CPU and nothing here goes before it, it runs at once, without a choice and
    /// without the queue (§8.6). It goes on with the turn of the caller and with its slot, if
    /// that is of its group. So threads that call each other keep the CPU from the others for no
    /// longer than a single one could.
    ///
    /// The answer is that of a dispatch. If there is none, `to` is awake in the ordinary way:
    /// call [`Self::tick`] for the next thread. After a refusal the running thread goes on. If
    /// that is because a wake came for it (`WakePending`), `to` is awake all the same.
    pub fn switch_to<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        now_ns: u64,
        to: ThreadId,
        seen: u64,
        budget: &mut AllocBudget,
        at: At<'_, M>,
    ) -> Result<Option<TickOutcome>, SchedError> {
        self.advance(port, now_ns)?;
        let me = self.cpu(port.cpu)?;
        let caller = port.current.as_ref().ok_or(SchedError::WrongState)?;
        let (group, level) = (caller.group, caller.effective_priority());
        let (rest_ns, turn) = (caller.slice_remaining_ns, caller.turn);
        let over = rest_ns == 0 || caller.budget.active_ns() == 0;
        // For `to`, if it has to wait here beside the caller.
        self.make_room(me, budget, at)?;
        let taken = self.rouse(port, me, to, at)?;
        if taken.is_none() {
            port.kicks |= self.wake(to, at)?.map_or(0, |cpu| 1 << cpu);
        }
        let away = self.put_away(port, ThreadState::Blocked, Some(seen), true, at);
        let mut left = away.as_ref().ok().and_then(|(_, left)| *left);
        if let Some(mut t) = taken {
            let priority = t.effective_priority();
            // At another level others were promised a turn, and not by that of the caller.
            let same = (t.group, priority) == (group, level);
            let new = Turn::new(priority, None, false);
            t.turn = turn.filter(|_| same).or(Some(new));
            let goes = away.is_ok() && !over && !self.outranked(me, &t, at);
            let slot = goes.then(|| self.slot_after(&t, &mut left, port.cpu));
            if let Some(slot) = slot.flatten() {
                t.slice_remaining_ns = rest_ns;
                t.lane.requeue(&mut port.next_seq);
                t.ready_since_ns = port.now_ns;
                self.enters_group(port, me, &t, t.group != group, &locked(&me.queue, at));
                port.runs(t, slot);
                // Whatever has come in since the last dispatch waits for the next one.
                port.again |= !self.says(me, u64::from(priority) + 1, at);
                self.confirm_left(port, left);
                let queue = locked(&me.queue, at);
                self.wait_for_slots(port, &queue, at);
                self.claim_slots(port, &queue, at);
                drop(queue);
                self.take_seat(port, at);
                return self.outcome(port, me, at).map(Some);
            }
            // It has no turn after all.
            t.ends_turn();
            self.join(port, me, t, at);
            if away.is_err() {
                let own = self.kick_for(port.cpu, priority, at);
                port.kicks |= own.map_or(0, |cpu| 1 << cpu);
            }
        }
        self.confirm_left(port, left);
        away.map(|_| None)
    }

    /// Wake a thread that slept on this CPU and may run here, and take it out of its cell.
    /// `None` if it does not sleep, or not here.
    fn rouse<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        me: &CpuShared,
        tid: ThreadId,
        at: At<'_, M>,
    ) -> Result<Option<ThreadRecord>, SchedError> {
        let mut cell = self.cell(tid, at)?;
        // Its registers are saved, because the caller has been loaded here since.
        let here = |t: &mut ThreadRecord| {
            t.state == ThreadState::Blocked
                && t.last_cpu == port.cpu
                && t.budget.active_ns() != 0
                && me.topology.admits(t.group)
        };
        let Some(mut t) = cell.record.take_if(here) else {
            return Ok(None);
        };
        cell.wake_gen += 1;
        t.wake_gen = cell.wake_gen;
        let requests = cell.moves_to(Some(port.cpu));
        drop(cell);
        requests.apply(&mut t, &mut port.next_seq);
        Ok(Some(t))
    }

    /// Whether a thread that is ready here would take the CPU from this one at once.
    fn outranked<M: IrqMask>(&self, me: &CpuShared, t: &ThreadRecord, at: At<'_, M>) -> bool {
        let queue = locked(&me.queue, at);
        queue
            .ready
            .as_slice()
            .iter()
            .any(|other| preempts(other, t))
    }

    /// The slot in which `t` goes on: the one that was just left, if that is of its group, or
    /// else a free one. `None` if its group has none for it.
    fn slot_after(
        &self,
        t: &ThreadRecord,
        left: &mut Option<SlotRelinquishToken>,
        cpu: CpuId,
    ) -> Option<Option<(SlotId, u64)>> {
        let (_, group) = self.group(t.group)?;
        if let Some((_, id, _)) = left.take_if(|(own, ..)| *own == t.group) {
            let slot = group.slots.get(id)?;
            // As if its CPU had confirmed that it is empty and `t` had entered it.
            let generation = slot.next_generation(2);
            slot.occupant.store(t.id + 1, Ordering::Release);
            return Some(Some((id, generation)));
        }
        group.enter(t.id, cpu)
    }

    /// The slot that a thread of this CPU has left is empty, and goes to whoever waits for it.
    fn confirm_left(&self, port: &mut CpuPort, left: Option<SlotRelinquishToken>) {
        if let Some(token) = left {
            port.kicks |= self.ack_slot_relinquish(token, port.cpu).unwrap_or(0);
        }
    }

    /// The running thread ends. Call [`Self::tick`] for the next one.
    pub fn exit<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        now_ns: u64,
        at: At<'_, M>,
    ) -> Result<ThreadId, SchedError> {
        self.advance(port, now_ns)?;
        let (tid, _) = self.put_away(port, ThreadState::Exited, None, false, at)?;
        Ok(tid)
    }

    /// The registers of the thread that ran before are saved, and the CPU goes
    /// on with what the last dispatch named. From now on other CPUs may take the
    /// thread. No dispatch before that.
    pub fn switched<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        at: At<'_, M>,
    ) -> Result<(), SchedError> {
        let me = self.cpu(port.cpu)?;
        if !port.switching {
            return Err(SchedError::WrongState);
        }
        port.switching = false;
        port.loaded = port.current.as_ref().map(|t| t.id);
        let loaded = port.loaded.map_or(FREE, |tid| tid + 1);
        me.loaded.store(loaded, Ordering::Release);
        at.hook.yield_at("sched_switched");
        self.leave_rest(port, me, at);
        Ok(())
    }

    /// Pay for the running thread up to `now_ns` (§8.4).
    fn advance(&self, port: &mut CpuPort, now_ns: u64) -> Result<(), SchedError> {
        let me = self.cpu(port.cpu)?;
        if port.switching {
            return Err(SchedError::WrongState);
        }
        let elapsed = now_ns
            .checked_sub(port.now_ns)
            .ok_or(TimerError::ClockRegression)?;
        port.now_ns = now_ns;
        let Some(t) = &mut port.current else {
            return Ok(());
        };
        let (service, charged, event) = t.charge(elapsed, me.topology.capacity);
        if matches!(event, BudgetEvent::RegionCancelledCostBudget { .. }) {
            t.cancel(1, &mut port.next_seq);
        }
        if event != BudgetEvent::None {
            port.event = event;
        }
        port.charged_ns = port.charged_ns.saturating_add(charged);
        if let Some((place, _)) = self.group(t.group) {
            let part = &me.parts.as_slice()[place];
            let counted = u64::try_from(service).unwrap_or(u64::MAX);
            let sum = part.service_ns.load(Ordering::Relaxed);
            part.service_ns
                .store(sum.saturating_add(counted), Ordering::Relaxed);
        }
        Ok(())
    }

    /// Choose what runs next and hand over to it.
    ///
    /// An interrupt does this on the stack of the thread that it stopped. So the steps
    /// with much on the stack are calls of their own, and only one of them is there at a time.
    fn switch<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        gives_up: bool,
        budget: &mut AllocBudget,
        at: At<'_, M>,
    ) -> Result<TickOutcome, SchedError> {
        let me = self.cpu(port.cpu)?;
        self.leave_idle(port);
        port.again = false;
        let mut short = None;
        for round in 1..=ROUNDS {
            let last = round == ROUNDS;
            short = self.drain(port, me, budget, at).err();
            if let Some(err) = short {
                // The caller goes on with its thread as before. Without one this CPU goes on
                // with who is here.
                if port.current.is_some() {
                    self.take_seat(port, at);
                    self.leave_rest(port, me, at);
                    return Err(err);
                }
                port.again = true;
            }
            self.take_over_clocks(port, me);
            match self.look(port, me, gives_up, last, at) {
                Look::Again => continue,
                Look::Runs => break,
                Look::Empty => {}
            }
            if self.steal(port, me, at) {
                break;
            }
            // Say that this CPU is idle, then look once more. Whoever has work
            // for it looks in the other order.
            // What it has no memory for stays in the inbox and does not keep it awake.
            let quiet = self.says(me, IDLE, at) || short.is_some();
            self.enter_idle(port, me);
            if port.idle && quiet && self.steal(port, me, at) {
                self.leave_idle(port);
                break;
            }
            if quiet {
                break;
            }
            self.leave_idle(port);
            port.again |= last;
        }
        self.take_seat(port, at);
        self.pass_on_slots(port);
        self.send_on(port, me, at);
        match short {
            Some(err) if port.current.is_none() && port.loaded.is_none() => Err(err),
            _ => self.outcome(port, me, at),
        }
    }

    /// What the caller has to do now that the choice is made, and until when.
    fn outcome<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        me: &CpuShared,
        at: At<'_, M>,
    ) -> Result<TickOutcome, SchedError> {
        let from = port.loaded;
        let next = port.current.as_ref().map(|t| {
            let slice = t.wall_slice_ns(me.topology.capacity);
            (t.id, t.lane.kind(), port.now_ns.saturating_add(slice))
        });
        let cleanup = self.next_cleanup_ns(port, at)?;
        let soon = |deadline_ns: Option<u64>| {
            if port.again {
                Some(port.now_ns)
            } else {
                deadline_ns.into_iter().chain(cleanup).min()
            }
        };
        let action = match next {
            Some((thread, lane, end)) if from == Some(thread) => DispatchAction::Continue {
                thread,
                lane,
                next_deadline_ns: soon(Some(end)),
            },
            Some((to, lane, end)) => DispatchAction::Switch {
                from,
                to,
                lane,
                next_deadline_ns: soon(Some(end)),
            },
            None => DispatchAction::Idle {
                from,
                next_deadline_ns: soon(None),
            },
        };
        port.switching = next.map(|(tid, ..)| tid) != from;
        if !port.switching {
            self.leave_rest(port, me, at);
        }
        Ok(TickOutcome {
            action,
            budget_event: mem::replace(&mut port.event, BudgetEvent::None),
            charged_ns: mem::take(&mut port.charged_ns),
        })
    }

    /// From now on others may call this CPU for work. Look for some after this.
    fn enter_idle(&self, port: &mut CpuPort, me: &CpuShared) {
        if me.topology.leased_to.is_none() {
            self.idle.add(port.cpu);
            port.idle = true;
            fence(Ordering::SeqCst);
        }
    }

    fn leave_idle(&self, port: &mut CpuPort) {
        if mem::take(&mut port.idle) {
            // Whoever calls an idle CPU takes it out of the set.
            port.called |= self.idle.take(1 << port.cpu) == 0;
            for group in self.groups.as_slice() {
                group.helpers.take(1 << port.cpu);
            }
        }
    }

    /// Say what this CPU runs from now on, then look whether something has come
    /// in. A waker posts first and then reads what runs. With a full fence
    /// between the two steps on each side, one of the two sees the other. A place
    /// that is not published yet counts, because it hides those behind it.
    fn says<M: IrqMask>(&self, me: &CpuShared, runs: u64, at: At<'_, M>) -> bool {
        me.runs.store(runs, Ordering::Relaxed);
        at.hook.yield_at("sched_says");
        fence(Ordering::SeqCst);
        me.inbox.is_empty()
    }

    /// Take in the woken threads and the requests that have arrived. Without
    /// memory the ticket stays the first one.
    #[inline(never)]
    fn drain<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        me: &CpuShared,
        budget: &mut AllocBudget,
        at: At<'_, M>,
    ) -> Result<(), SchedError> {
        self.make_room(me, budget, at)?;
        while let Some((place, ticket)) = me.inbox.front() {
            self.make_room(me, budget, at)?;
            let (tid, _) = unpack_wake_ticket(ticket);
            self.receive(port, me, tid, place, at);
            // This CPU alone takes tickets out, so it is still the first one.
            let _ticket = me.inbox.pop(at.hook);
        }
        Ok(())
    }

    /// Room for one more thread and for the running one. Only this CPU puts
    /// threads into its queue, so room that is there stays.
    fn make_room<M: IrqMask>(
        &self,
        me: &CpuShared,
        budget: &mut AllocBudget,
        at: At<'_, M>,
    ) -> Result<(), SchedError> {
        let queue = locked(&me.queue, at);
        let (len, capacity) = (queue.ready.len(), queue.ready.capacity());
        drop(queue);
        if capacity - len >= 2 {
            return Ok(());
        }
        let mut other = FallibleVec::try_with_capacity(2 * len + 2, budget)?;
        let mut queue = locked(&me.queue, at);
        mem::swap(&mut queue.ready, &mut other);
        while let Some(t) = other.pop() {
            queue
                .ready
                .try_push(t, &mut AllocBudget::unlimited())
                .expect("the new storage has more room than the old one");
        }
        // The old storage goes back after the lock.
        drop(queue);
        Ok(())
    }

    /// A ticket at this place names this thread.
    fn receive<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        me: &CpuShared,
        tid: ThreadId,
        place: usize,
        at: At<'_, M>,
    ) {
        let Ok(mut cell) = self.cell(tid, at) else {
            return;
        };
        if cell.ticket != Some((port.cpu, place)) {
            return;
        }
        if let Some(mut t) = cell.record.take() {
            t.wake_gen = cell.wake_gen;
            let requests = cell.moves_to(Some(port.cpu));
            if let Some((place, _)) = self.group(t.group) {
                let part = &me.parts.as_slice()[place];
                part.coming.fetch_sub(1, Ordering::Relaxed);
            }
            drop(cell);
            requests.apply(&mut t, &mut port.next_seq);
            self.join(port, me, t, at);
            return;
        }
        drop(cell);
        if let Some(t) = port.current.as_mut().filter(|t| t.id == tid) {
            let requests = self.requests_of(tid, at);
            requests.apply(t, &mut port.next_seq);
            return;
        }
        // Take the thread out first and the requests after that. If a thief was
        // faster, they are his.
        let taken = locked(&me.queue, at).take(tid, &me.count);
        if let Some(mut t) = taken {
            let requests = self.requests_of(tid, at);
            requests.apply(&mut t, &mut port.next_seq);
            locked(&me.queue, at).put(t, &me.count);
        }
    }

    /// The requests for a thread that this CPU has.
    fn requests_of<M: IrqMask>(&self, tid: ThreadId, at: At<'_, M>) -> Requests {
        self.cell(tid, at)
            .map(|mut cell| cell.moves_to(Some(at.cpu)))
            .unwrap_or_default()
    }

    /// A woken thread enters the queue.
    fn join<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        me: &CpuShared,
        mut t: ThreadRecord,
        at: At<'_, M>,
    ) {
        t.lane.requeue(&mut port.next_seq);
        t.state = ThreadState::Ready;
        t.last_cpu = port.cpu;
        t.on_queue_cpu = Some(port.cpu);
        t.ready_since_ns = port.now_ns;
        let mut queue = locked(&me.queue, at);
        self.enters_group(port, me, &t, true, &queue);
        queue.put(t, &me.count);
    }

    /// A woken thread counts for its group on this CPU. If the group had nothing to do on any
    /// CPU, it starts no further back than the groups that have work here at this priority, so
    /// that sleep gives no credit (§8.3). With `came` false it has not slept: the thread takes
    /// the place of one that left just now.
    fn enters_group(
        &self,
        port: &CpuPort,
        me: &CpuShared,
        t: &ThreadRecord,
        came: bool,
        queue: &RunQueue,
    ) {
        let Some((place, _)) = self.group(t.group) else {
            return;
        };
        let part = &me.parts.as_slice()[place];
        let mut cpus = self.cpus.as_slice().iter();
        let slept = came
            && cpus.all(|cpu| cpu.parts.as_slice()[place].members.load(Ordering::Relaxed) == 0);
        let others = queue.ready.as_slice().iter().chain(&port.current);
        let first = others
            .filter(|o| slept && o.group != t.group)
            .filter(|o| o.effective_priority() == t.effective_priority())
            .filter_map(|o| self.clock(port, me, self.group(o.group)?.0))
            .min();
        if let (Some(first), Some(clock)) = (first, self.clock(port, me, place)) {
            let behind = u64::try_from(first.saturating_sub(clock)).unwrap_or(u64::MAX);
            let raised = part.raised_ns.load(Ordering::Relaxed);
            part.raised_ns
                .store(raised.saturating_add(behind), Ordering::Relaxed);
        }
        part.members.fetch_add(1, Ordering::Relaxed);
    }

    /// Look at the queue of this CPU once, and switch if another thread wins.
    #[inline(never)]
    fn look<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        me: &CpuShared,
        gives_up: bool,
        last: bool,
        at: At<'_, M>,
    ) -> Look {
        let current = port.current.as_ref();
        let ends = current
            .is_none_or(|t| gives_up || t.slice_remaining_ns == 0 || t.budget.active_ns() == 0);
        // The holder of a lock takes the slot within a turn, which cuts the turn short.
        let cut_at = self.gives_way(port);
        let over = ends || cut_at.is_some();
        let fell = current.is_some_and(ThreadRecord::has_fallen);
        let chooses = over || fell;
        let held = port.slot();
        // At the end of a turn, a CPU that waits for a slot of the group gets it.
        let gives = held.filter(|_| over).is_some_and(|(id, ..)| {
            self.group(id)
                .is_some_and(|(_, group)| group.waiting.read() & !(1 << port.cpu) != 0)
        });
        let keeps = held.filter(|_| !gives);
        let open = |group: &GroupShared| {
            keeps.is_some_and(|(own, ..)| own == group.id) || group.has_slot_for(port.cpu)
        };

        let mut queue = locked(&me.queue, at);
        let returning = port
            .current
            .as_ref()
            .filter(|t| chooses && t.budget.active_ns() != 0);
        let facts = |t: &ThreadRecord| {
            let level = t.effective_priority();
            let (place, group) = self.group(t.group)?;
            let history = queue.history.get(place)?;
            Some(GroupTurn {
                id: t.group,
                one_slot: group.cap == Some(1),
                holders_first: history.holders_first(false, level),
                open: open(group),
                vruntime_ns: self.clock(port, me, place)?,
                total_service_ns: me.parts.get(place)?.service_ns.load(Ordering::Relaxed),
                cancel_streaks: history.streaks(false, level),
                last_turn_ns: history.last_turn_ns(level),
            })
        };
        let floor = chooses.then_some(Floor {
            now_ns: port.now_ns,
            clock_turns: queue.clock_turns,
        });
        let mut choice = pick(
            queue.ready.as_slice().iter().chain(returning),
            self.groups.as_slice().iter().map(|group| group.id),
            facts,
            returning.map(|t| {
                let seq = if ends {
                    port.next_seq
                } else {
                    t.lane.enqueue_seq()
                };
                (t.id, seq)
            }),
            None,
            floor,
        );
        if !chooses {
            choice = choice.filter(|choice| {
                let both = queue.find(choice.tid).zip(port.current.as_ref());
                both.is_some_and(|(cand, cur)| preempts(cand, cur))
            });
        }
        let winner = choice
            .as_ref()
            .and_then(|choice| queue.find(choice.tid))
            .or(port
                .current
                .as_ref()
                .filter(|_| choice.is_some() || !chooses));
        if let Some(t) = winner
            && !self.says(me, u64::from(t.effective_priority()) + 1, at)
        {
            if !last {
                return Look::Again;
            }
            port.again = true;
        }

        // A slot of its group for the winner. The running thread keeps its own,
        // or leaves it to a sibling.
        let mut slot = None;
        let mut left = held;
        if let Some(chosen) = &choice
            && let Some((_, group)) = winner.and_then(|t| self.group(t.group))
        {
            match keeps.filter(|(own, ..)| *own == group.id) {
                Some((_, id, generation)) => {
                    let own = port.current.as_ref().is_some_and(|t| t.id == chosen.tid);
                    slot = Some((id, generation));
                    if !own && let Some(shared) = group.slots.get(id) {
                        // As if it had left the slot and the other had entered it.
                        slot = Some((id, shared.next_generation(3)));
                        shared.occupant.store(chosen.tid + 1, Ordering::Release);
                    }
                    left = None;
                }
                None => match group.enter(chosen.tid, port.cpu) {
                    Some(entered) => slot = entered,
                    // Another CPU was faster.
                    None if !last => return Look::Again,
                    None => {
                        port.again = true;
                        choice = None;
                    }
                },
            }
        }
        if choice.is_none() && !chooses {
            self.claim_slots(port, &queue, at);
            return Look::Runs;
        }

        // From here on nothing can refuse.
        let mut winner = None;
        let mut stopped = None;
        if let Some(mut t) = port.current.take() {
            if t.budget.active_ns() == 0 {
                stopped = Some(t);
            } else {
                if ends {
                    t.lane.requeue(&mut port.next_seq);
                    t.slice_remaining_ns = DEFAULT_TIMESLICE_NS;
                    t.ready_since_ns = port.now_ns;
                    t.ends_turn();
                } else if t.has_fallen() {
                    t.turn = None;
                } else if cut_at == Some(t.effective_priority())
                    && let Some(turn) = &mut t.turn
                {
                    // Its slot goes to an equal on another CPU.
                    turn.passed = turn.passed.saturating_add(1);
                }
                if choice.as_ref().is_some_and(|choice| choice.tid == t.id) {
                    winner = Some(t);
                } else {
                    t.state = ThreadState::Ready;
                    t.on_queue_cpu = Some(port.cpu);
                    queue.put(t, &me.count);
                }
            }
        }
        if let Some(choice) = &choice
            && let Some(mut t) = winner.or_else(|| queue.take(choice.tid, &me.count))
        {
            let place = self.group(t.group).map_or(usize::MAX, |(place, _)| place);
            if queue.starts(place, &mut t, choice, false, port.now_ns) {
                count_turn(
                    &mut queue.clock_turns,
                    t.effective_priority(),
                    choice.overdue,
                );
            }
            port.runs(t, slot);
        }
        if let Some(left) = left {
            // The turn is still open, so this CPU gets the slot back before the next in turn.
            if cut_at.is_some()
                && !ends
                && !fell
                && let Some((_, group)) = self.group(left.0)
            {
                group.cut.add(port.cpu);
            }
            self.leave_slot(port, left);
        }
        let missed = self.wait_for_slots(port, &queue, at);
        self.claim_slots(port, &queue, at);
        drop(queue);
        let back = stopped.is_some_and(|t| self.stop(port, me, t, at)) || missed;
        if port.current.is_some() {
            Look::Runs
        } else if back && !last {
            Look::Again
        } else {
            port.again |= back;
            Look::Empty
        }
    }

    /// Say for which groups this CPU has a ready thread and no slot, then look
    /// once more. The answer is whether it runs nothing although it could.
    fn wait_for_slots<M: IrqMask>(
        &self,
        port: &CpuPort,
        queue: &QueueGuard<'_, M>,
        at: At<'_, M>,
    ) -> bool {
        let own = port.slot().map(|(id, ..)| id);
        let mut missed = false;
        let counted = |group: &&GroupShared| group.cap.is_some();
        for group in self.groups.as_slice().iter().filter(counted) {
            let ready =
                own != Some(group.id) && queue.ready.as_slice().iter().any(|t| t.group == group.id);
            if !ready {
                group.waiting.take(1 << port.cpu);
                continue;
            }
            if !group.has_slot_for(port.cpu) {
                at.hook.yield_at("sched_waits");
                group.waiting.add(port.cpu);
                fence(Ordering::SeqCst);
            }
            missed |= port.current.is_none() && group.has_slot_for(port.cpu);
        }
        missed
    }

    /// Claim a slot for the holder of a lock that this CPU would run at once (§8.3), unless it
    /// has got so many at that level that another CPU has to come first. The CPU with the
    /// weakest thread in a slot of the group has to look, if the claim is stronger.
    /// Its thread may just have become weaker, and then it finds this claim itself: each side
    /// says what it has and then reads what the other one said, with a full fence in between.
    fn claim_slots<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        queue: &QueueGuard<'_, M>,
        at: At<'_, M>,
    ) {
        let own = port.slot().map(|(id, ..)| id);
        for (place, group) in self.groups.as_slice().iter().enumerate() {
            let Some(claim) = group.claims.get(port.cpu) else {
                continue;
            };
            let may = |t: &&ThreadRecord| {
                let level = t.effective_priority();
                let history = queue.history.get(place);
                let row = claim.row.get(usize::from(level));
                own != Some(group.id)
                    && row.is_some_and(|row| row.load(Ordering::Relaxed) < CANCEL_STREAK_LIMIT)
                    && t.group == group.id
                    && t.is_boosted()
                    && history.is_some_and(|turns| turns.holders_first(false, level))
                    && port.current.as_ref().is_none_or(|cur| preempts(t, cur))
            };
            let ready = queue.ready.as_slice().iter().filter(may);
            let strongest = ready.map(|t| u64::from(claim_of(t)) + 1).max().unwrap_or(0);
            if strongest == 0 {
                // Most CPUs claim nothing, so they only read here.
                if claim.strength.load(Ordering::Relaxed) != 0 {
                    claim.strength.store(0, Ordering::Relaxed);
                }
                continue;
            }
            at.hook.yield_at("sched_waits");
            group.waiting.add(port.cpu);
            claim.strength.store(strongest, Ordering::Relaxed);
            at.hook.yield_at("sched_claims");
            fence(Ordering::SeqCst);
            if group.has_slot_for(port.cpu) {
                port.again = true;
            } else if let Some((_, weakest)) = group.pressed() {
                port.kicks |= 1 << weakest;
            }
        }
    }

    /// If the running thread has to leave its slot to the holder of a lock now: the priority
    /// level of that one.
    fn gives_way(&self, port: &CpuPort) -> Option<u8> {
        let (_, group) = self.group(port.slot()?.0)?;
        let (claim, weakest) = group.pressed()?;
        let holds = u64::from(hold_of(port.current.as_ref()?)) + 1;
        (weakest == port.cpu && claim > holds).then_some(((claim - 1) / 4) as u8)
    }

    /// Say how strongly the running thread holds its slot, if that is new. A claim may have come
    /// that knows only what was there before, so look for one after that, see [`Self::claim_slots`].
    fn take_seat<M: IrqMask>(&self, port: &mut CpuPort, at: At<'_, M>) {
        let held = port.slot().and_then(|(id, slot, _)| {
            let (_, group) = self.group(id)?;
            Some((group, group.slots.get(slot)?))
        });
        let Some(((group, slot), t)) = held.zip(port.current.as_ref()) else {
            return;
        };
        let seat = (u64::from(hold_of(t)) + 1) << 32 | port.cpu as u64;
        if slot.seat.swap(seat, Ordering::Relaxed) == seat {
            return;
        }
        at.hook.yield_at("sched_seat");
        fence(Ordering::SeqCst);
        match group.pressed() {
            Some((_, weakest)) if weakest == port.cpu => port.again = true,
            Some((_, weakest)) => port.kicks |= 1 << weakest,
            None => {}
        }
    }

    fn leave_slot(&self, port: &mut CpuPort, (id, slot, _): (GroupId, SlotId, u64)) {
        if let Some((_, group)) = self.group(id)
            && let Some(slot) = group.slots.get(slot)
        {
            slot.seat.store(0, Ordering::Relaxed);
            slot.next_generation(2);
            port.kicks |= group.give_back(slot, port.cpu);
        }
    }

    /// A slot that waits for this CPU and that it does not use goes to the next. If
    /// none waits, an idle CPU can use it for a thread that is ready elsewhere.
    fn pass_on_slots(&self, port: &mut CpuPort) {
        for group in self.groups.as_slice() {
            for slot in group.slots.as_slice() {
                if slot.occupant.load(Ordering::Acquire) == RESERVED | port.cpu as u64 {
                    port.kicks |= group.give_back(slot, port.cpu);
                }
            }
            let helper = group.call_helper(port.cpu);
            if helper != 0 {
                // It is out of the set, as after any other call, and by that it knows of this one.
                self.idle.take(helper);
                port.kicks |= helper;
            }
        }
    }

    /// The budget of the thread that ran is spent. It waits in its cell, unless a
    /// refill has come. Then it goes back into the queue, and the answer is true.
    fn stop<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        me: &CpuShared,
        mut t: ThreadRecord,
        at: At<'_, M>,
    ) -> bool {
        t.slice_remaining_ns = DEFAULT_TIMESLICE_NS;
        t.ends_turn();
        // Not `expect`: that prints the error by `Debug`, which can call itself in `core`, and
        // the kernel's stack check (`FRM.03`) refuses an image with such a call.
        let Ok(mut cell) = self.cell(t.id, at) else {
            unreachable!("a thread that ran keeps its cell until someone reaps it");
        };
        let requests = cell.moves_to(None);
        requests.apply(&mut t, &mut port.next_seq);
        if let Some(state) = t.budget.exhausted_state() {
            t.state = state;
            t.wake_gen = cell.wake_gen;
            self.leaves_group(me, t.group);
            cell.record = Some(t);
            return false;
        }
        cell.on = Some(port.cpu);
        drop(cell);
        t.lane.requeue(&mut port.next_seq);
        t.state = ThreadState::Ready;
        t.on_queue_cpu = Some(port.cpu);
        t.ready_since_ns = port.now_ns;
        locked(&me.queue, at).put(t, &me.count);
        true
    }

    /// The running thread goes into its cell in this state.
    fn put_away<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        to: ThreadState,
        seen: Option<u64>,
        keep_slot: bool,
        at: At<'_, M>,
    ) -> Result<(ThreadId, Option<SlotRelinquishToken>), SchedError> {
        let me = self.cpu(port.cpu)?;
        let held = port.slot();
        let tid = port.current.as_ref().ok_or(SchedError::WrongState)?.id;
        let mut cell = self.cell(tid, at)?;
        if seen.is_some_and(|seen| seen != cell.wake_gen) {
            return Err(SchedError::WakePending);
        }
        let mut t = port.current.take().ok_or(SchedError::WrongState)?;
        let requests = cell.moves_to(None);
        requests.apply(&mut t, &mut port.next_seq);
        t.state = to;
        t.wake_gen = cell.wake_gen;
        t.ends_turn();
        if t.slice_remaining_ns == 0 {
            t.slice_remaining_ns = DEFAULT_TIMESLICE_NS;
        }
        self.leaves_group(me, t.group);
        cell.record = Some(t);
        drop(cell);
        let mut token = None;
        if let Some((group, id, generation)) = held {
            if keep_slot && let Some(slot) = self.group(group).and_then(|(_, g)| g.slots.get(id)) {
                token = Some((group, id, slot.next_generation(1)));
                slot.seat.store(0, Ordering::Relaxed);
                slot.occupant.store(LEAVING, Ordering::Release);
            } else {
                self.leave_slot(port, (group, id, generation));
            }
        }
        Ok((tid, token))
    }

    fn leaves_group(&self, me: &CpuShared, group: GroupId) {
        if let Some((place, _)) = self.group(group) {
            let part = &me.parts.as_slice()[place];
            part.members.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Take a ready thread from another CPU, the nearest first (§8.5). The other
    /// queue is free again before this one touches anything of its own (DEC-19).
    /// A CPU that has said that it is idle must not miss anything: it dispatches
    /// again if someone else had the queue or was faster at a slot.
    #[inline(never)]
    fn steal<M: IrqMask>(&self, port: &mut CpuPort, me: &CpuShared, at: At<'_, M>) -> bool {
        if me.topology.leased_to.is_some() {
            return false;
        }
        for tier in 0..3 {
            for other in self.cpus.as_slice() {
                if other.topology.cpu == port.cpu
                    || other.topology.leased_to.is_some()
                    || distance(&me.topology, &other.topology) != tier
                    || !other.count.has_some_for(tier)
                {
                    continue;
                }
                if self.steal_from(port, me, other, tier, at) {
                    return true;
                }
            }
        }
        false
    }

    fn steal_from<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        me: &CpuShared,
        other: &CpuShared,
        tier: u8,
        at: At<'_, M>,
    ) -> bool {
        at.hook.yield_at("sched_steal");
        let Some(mut queue) = other.queue.try_lock(at.cpu, at.mask) else {
            port.again |= port.idle;
            return false;
        };
        at.hook.yield_at("sched_steal_held");
        // Threads may have left since the look without the lock.
        if !other.count.has_some_for(tier) {
            return false;
        }
        let loaded = other.loaded.load(Ordering::Acquire);
        let movable = |t: &ThreadRecord| t.is_stealable() && t.id + 1 != loaded;
        let (cpu, idle) = (port.cpu, port.idle);
        let facts = |t: &ThreadRecord| {
            let (place, group) = self.group(t.group)?;
            let history = queue.history.get(place)?;
            let (theft, level) = (group.cap != Some(1), t.effective_priority());
            Some(GroupTurn {
                id: t.group,
                one_slot: group.cap == Some(1),
                holders_first: history.holders_first(theft, level),
                open: group.has_slot_for(cpu) || idle && group.gets_helper(cpu),
                vruntime_ns: 0,
                total_service_ns: 0,
                cancel_streaks: history.streaks(theft, level),
                last_turn_ns: 0,
            })
        };
        let Some(choice) = pick(
            queue.ready.as_slice().iter(),
            self.groups.as_slice().iter().map(|group| group.id),
            facts,
            None,
            Some(&movable),
            None,
        ) else {
            return false;
        };
        let Some((place, group)) = queue.find(choice.tid).and_then(|t| self.group(t.group)) else {
            return false;
        };
        let Some(slot) = group.enter(choice.tid, port.cpu) else {
            port.again |= port.idle;
            return false;
        };
        let Some(mut t) = queue.take(choice.tid, &other.count) else {
            return false;
        };
        queue.starts(place, &mut t, &choice, group.cap != Some(1), port.now_ns);
        me.parts.as_slice()[place]
            .members
            .fetch_add(1, Ordering::Relaxed);
        self.leaves_group(other, group.id);
        drop(queue);

        // Its place was one in the other queue.
        t.lane.requeue(&mut port.next_seq);
        t.ready_since_ns = port.now_ns;
        self.requests_of(t.id, at).apply(&mut t, &mut port.next_seq);
        let priority = t.effective_priority();
        port.runs(t, slot);
        port.again |= !self.says(me, u64::from(priority) + 1, at);
        // What this CPU claims is from before it had this thread.
        let claims = |group: &GroupShared| {
            let claim = group.claims.get(port.cpu);
            claim.is_some_and(|claim| claim.strength.load(Ordering::Relaxed) != 0)
        };
        port.again |= self.groups.as_slice().iter().any(claims);
        self.offer(port, other, at);
        true
    }

    /// Send a ready thread to another CPU (§8.3), in one of two cases:
    ///
    /// - A group that gets its share on other CPUs gets no turn here, whatever it has
    ///   ready. One of its threads goes to the CPU that serves the group best for each
    ///   of its threads. A thread that has to stay gets a turn as in [`Floor`].
    /// - A group cannot get its share because its threads are on too few CPUs. One of
    ///   several that are here goes to a CPU that has none of them.
    ///
    /// One look for each interval, and one group for each look.
    #[inline(never)]
    fn send_on<M: IrqMask>(&self, port: &mut CpuPort, me: &CpuShared, at: At<'_, M>) {
        let now_ns = port.now_ns;
        let Some(level) = port.current.as_ref().map(ThreadRecord::effective_priority) else {
            return;
        };
        if now_ns.saturating_sub(port.looked_ns) < BALANCE_INTERVAL_NS
            || me.topology.leased_to.is_some()
        {
            return;
        }
        port.looked_ns = now_ns;
        let views = port.views.as_slice();
        let parts = || me.parts.as_slice().iter().zip(views);
        let present = parts().filter(|(part, _)| part.members.load(Ordering::Relaxed) != 0);
        let shares: u128 = present.map(|(_, view)| u128::from(view.share)).sum();
        let too_long = |place: usize, since: u64| {
            // In a round among all that are here, a group waits for the others.
            let share = views.get(place).map_or(1, |view| view.share.max(1));
            let round = u128::from(DEFAULT_TIMESLICE_NS) * shares / u128::from(share);
            let limit = u128::from(SEND_AFTER_NS).max(2 * round);
            u128::from(now_ns.saturating_sub(since)) >= limit
        };

        let queue = locked(&me.queue, at);
        let neglected = |place: &usize| {
            let history = queue.history.get(*place);
            let last = history.map(|history| history.last_turn_ns(level));
            let members = me.parts.get(*place).map(|part| &part.members);
            members.is_some_and(|members| members.load(Ordering::Relaxed) != 0)
                && last.is_some_and(|since| too_long(*place, since))
        };
        let crowded = |place: &usize| {
            let part = me.parts.get(*place);
            self.groups.get(*place).is_some_and(|group| {
                group.short.load(Ordering::Relaxed) && group.has_slot_for(port.cpu)
            }) && part.is_some_and(|part| part.members.load(Ordering::Relaxed) > 1)
        };
        let count = self.groups.len();
        let place = (1..=count)
            .map(|step| (port.sends + step) % count)
            .find(|place| neglected(place) || crowded(place));
        let waits = place.as_ref().is_some_and(neglected);
        drop(queue);
        let Some((place, group)) = place.and_then(|at| Some((at, self.groups.get(at)?.id))) else {
            return;
        };
        // The next look begins behind this group.
        port.sends = place;
        let others = self.cpus.as_slice().iter().filter(|cpu| {
            // An idle CPU takes work itself, and no thread goes to one that is off.
            let runs = 1..=u64::from(level) + 1;
            cpu.topology.cpu != port.cpu
                && cpu.topology.admits(group)
                && runs.contains(&cpu.runs.load(Ordering::Relaxed))
        });
        let to = if waits {
            best_for(place, me, others)
        } else {
            let free = others.filter(|cpu| {
                let part = cpu.parts.get(place);
                part.is_some_and(|part| part.all() == 0)
            });
            free.min_by_key(|cpu| distance(&me.topology, &cpu.topology))
        };
        let Some(to) = to.map(|cpu| cpu.topology.cpu) else {
            return;
        };

        let loaded = me.loaded.load(Ordering::Relaxed);
        let mut queue = locked(&me.queue, at);
        let ready = queue.ready.as_slice().iter().filter(|t| {
            t.group == group
                && t.effective_priority() == level
                && t.is_stealable()
                && t.id + 1 != loaded
                && (!waits || too_long(place, t.ready_since_ns))
        });
        let longest = ready.map(|t| (t.ready_since_ns, t.id)).min();
        let taken = longest.and_then(|(_, tid)| queue.take(tid, &me.count));
        drop(queue);
        let Some(mut t) = taken else {
            return;
        };
        at.hook.yield_at("sched_sends");
        let Ok(mut cell) = self.cell(t.id, at) else {
            unreachable!("a thread in a queue keeps its cell until someone reaps it");
        };
        let requests = cell.moves_to(None);
        requests.apply(&mut t, &mut port.next_seq);
        let (tid, priority) = (t.id, t.effective_priority());
        t.on_queue_cpu = None;
        cell.record = Some(t);
        if self.announce_to(to, tid, &mut cell, at).is_err() {
            // That inbox is full. The thread keeps its place in this queue.
            cell.on = Some(port.cpu);
            let back = cell.record.take();
            drop(cell);
            if let Some(mut t) = back {
                t.on_queue_cpu = Some(port.cpu);
                locked(&me.queue, at).put(t, &me.count);
            }
            return;
        }
        self.leaves_group(me, group);
        drop(cell);
        port.kicks |= self.kick_for(to, priority, at).map_or(0, |cpu| 1 << cpu);
        port.sent = Some((tid, to));
    }

    /// A ready thread may wait in the queue of `owner`. Call an idle CPU for it. The answer is
    /// who comes. Nobody takes a thread from a leased CPU (§8.9).
    fn offer<M: IrqMask>(&self, port: &mut CpuPort, owner: &CpuShared, at: At<'_, M>) -> CpuSet {
        if owner.topology.leased_to.is_some() || !owner.count.has_some_for(0) {
            return 0;
        }
        self.call_idle(port, at, owner, |far| owner.count.has_some_for(far))
    }

    /// This CPU has what it does now. Others may have the rest, and if it has a thread, somebody
    /// else has to see to what it was called for.
    fn leave_rest<M: IrqMask>(&self, port: &mut CpuPort, me: &CpuShared, at: At<'_, M>) {
        // What this CPU leaves although it is idle has no slot. Then nobody else has one for it.
        if port.current.is_some() {
            self.offer(port, me, at);
        }
        if port.current.is_some() && mem::take(&mut port.called) {
            self.call_another(port, at);
        }
    }

    /// Call the CPU without a thread that is nearest to `owner` and may help at that distance.
    /// One that has found something else to do since it was read is passed over. The answer is
    /// who comes.
    fn call_idle<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        at: At<'_, M>,
        owner: &CpuShared,
        helps: impl Fn(u8) -> bool,
    ) -> CpuSet {
        // A CPU that becomes idle says so and then looks for work.
        fence(Ordering::SeqCst);
        let mut idle = self.idle.read() & !(1 << port.cpu | 1 << owner.topology.cpu);
        loop {
            let cpus = self.cpus.as_slice().iter();
            let free = cpus.filter(|cpu| idle >> cpu.topology.cpu & 1 != 0);
            let near = free.map(|cpu| (distance(&owner.topology, &cpu.topology), cpu.topology.cpu));
            let Some((_, cpu)) = near.filter(|(far, _)| helps(*far)).min() else {
                return 0;
            };
            at.hook.yield_at("sched_call");
            let called = self.idle.take(1 << cpu);
            if called != 0 {
                port.kicks |= called;
                return called;
            }
            idle &= !(1 << cpu);
        }
    }

    /// This CPU does not see to what it was called for. If something waits anywhere, a CPU
    /// without a thread looks instead. It looks everywhere, so nobody else has to come for what
    /// it may take. The only thread that waits on a CPU of another node is not among that (§8.5).
    fn call_another<M: IrqMask>(&self, port: &mut CpuPort, at: At<'_, M>) {
        // Whoever called this CPU had written down before that what waits.
        fence(Ordering::SeqCst);
        if self.idle.read() & !(1 << port.cpu) == 0 {
            return;
        }
        let mut come: CpuSet = 0;
        for owner in self.cpus.as_slice() {
            let takes = |cpu: &CpuShared| {
                let far = distance(&owner.topology, &cpu.topology);
                come >> cpu.topology.cpu & 1 != 0 && owner.count.has_some_for(far)
            };
            if come == 0 || !self.cpus.as_slice().iter().any(takes) {
                come |= self.offer(port, owner, at);
            }
            if come == 0 && owner.unclean.load(Ordering::Relaxed) != 0 {
                let lane = locked(&owner.finalizers, at);
                come = self.leave_cleanup(port, owner, lane, at);
            }
        }
    }

    /// This CPU is in the middle of a slice and has been called. It takes in the threads that
    /// were woken for it, so that others can have them, and calls a CPU without a thread if
    /// something waits anywhere. A dispatch has to follow the slice.
    pub fn pass_call_on<M: IrqMask>(
        &self,
        port: &mut CpuPort,
        budget: &mut AllocBudget,
        at: At<'_, M>,
    ) -> Result<(), SchedError> {
        let me = self.cpu(port.cpu)?;
        match self.drain(port, me, budget, at) {
            // What there is no memory for waits for that dispatch.
            Ok(()) | Err(SchedError::OutOfMemory) => {}
            Err(err) => return Err(err),
        }
        self.call_another(port, at);
        Ok(())
    }

    // Clocks (§8.3).

    /// The clock that a dispatch on this CPU compares: the machine clock of the
    /// last pass, and this CPU's own service since then over its part of the
    /// weight. It comes from the whole sum, so no sample is rounded alone.
    fn clock(&self, port: &CpuPort, me: &CpuShared, place: usize) -> Option<u128> {
        let (part, view) = (me.parts.get(place)?, port.views.get(place)?);
        let since = |now: &AtomicU64, then: u64| now.load(Ordering::Relaxed).saturating_sub(then);
        let share = match view.share {
            0 => even_share(self.groups.get(place)?.weight, self.cpus.len()),
            share => share,
        };
        let units = u128::from(since(&part.service_ns, view.service_ns))
            * u128::from(NOMINAL_CAPACITY)
            * VRUNTIME_SCALE;
        let raised = u128::from(since(&part.raised_ns, view.raised_ns));
        Some(
            view.clock_ns
                .saturating_add(raised)
                .saturating_add(units / u128::from(share)),
        )
    }

    /// Take over what the last balancing pass has published, all or nothing.
    fn take_over_clocks(&self, port: &mut CpuPort, me: &CpuShared) {
        let version = self.version.load(Ordering::Acquire);
        if version == port.version || !version.is_multiple_of(2) {
            return;
        }
        let read = |word: &AtomicU64| word.load(Ordering::Relaxed);
        for (place, group) in self.groups.as_slice().iter().enumerate() {
            if let (Some(view), Some(part)) = (port.fresh.get_mut(place), me.parts.get(place)) {
                let [low, high] = group.clock_ns.each_ref().map(read);
                *view = GroupView {
                    clock_ns: u128::from(low) | u128::from(high) << 64,
                    share: read(&part.share),
                    service_ns: read(&part.noted_service_ns),
                    raised_ns: read(&part.noted_raised_ns),
                };
            }
        }
        fence(Ordering::Acquire);
        if self.version.load(Ordering::Relaxed) == version {
            mem::swap(&mut port.views, &mut port.fresh);
            port.version = version;
        }
    }

    /// The balancing pass (§8.3), by one CPU at a time and never waited for. It
    /// adds the service since the last pass to the machine clocks, limits the
    /// credit of a group that could not use its share, and divides each weight
    /// among the CPUs where the group has something to run.
    fn balance<M: IrqMask>(&self, now_ns: u64, at: At<'_, M>) {
        let due = || {
            let last = self.last_pass_ns.load(Ordering::Relaxed);
            now_ns.saturating_sub(last) >= BALANCE_INTERVAL_NS
        };
        if !due() {
            return;
        }
        let taken = self
            .balance
            .try_lock(at.cpu, at.mask)
            .and_then(|mut balance| if due() { balance.take() } else { None });
        let Some(mut balance) = taken else {
            return;
        };
        self.last_pass_ns.store(now_ns, Ordering::Relaxed);
        let version = self.version.load(Ordering::Relaxed);
        self.version.store(version + 1, Ordering::Relaxed);
        fence(Ordering::Release);
        self.pass(&mut balance, at);
        self.version.store(version + 2, Ordering::Release);
        *locked(&self.balance, at) = Some(balance);
    }

    fn pass<M: IrqMask>(&self, balance: &mut Balance, at: At<'_, M>) {
        let (cpus, groups) = (self.cpus.as_slice(), self.groups.as_slice());
        let parts = |place: usize| cpus.iter().map(move |cpu| &cpu.parts.as_slice()[place]);
        // The storage was made for all groups and CPUs.
        let mut funded = AllocBudget::unlimited();
        balance.order.clear();
        for (place, group) in groups.iter().enumerate() {
            let Some(account) = balance.accounts.get_mut(place) else {
                return;
            };
            let (mut service, mut raised) = (0u128, 0);
            for part in parts(place) {
                let served = part.service_ns.load(Ordering::Relaxed);
                let before = part.noted_service_ns.swap(served, Ordering::Relaxed);
                let recent = part.recent_ns.load(Ordering::Relaxed) / 2 + (served - before);
                part.recent_ns.store(recent, Ordering::Relaxed);
                service += u128::from(served - before);
                let moved = part.raised_ns.load(Ordering::Relaxed);
                let before = part.noted_raised_ns.swap(moved, Ordering::Relaxed);
                raised = (moved - before).max(raised);
                at.hook.yield_at("sched_pass");
            }
            let weight = u128::from(group.weight);
            let units = service * VRUNTIME_SCALE + u128::from(account.remainder);
            account.remainder = (units % weight) as u64;
            account.clock_ns += units / weight + u128::from(raised);
            let clock = account.clock_ns;
            // From the clock furthest ahead to the one furthest back.
            let order = balance.order.as_slice();
            let to = order.partition_point(|(other, _)| *other >= clock);
            let entry = (clock, place);
            if balance.order.try_insert(to, entry, &mut funded).is_err() {
                return;
            }
        }
        let room = balance_room(cpus.iter().map(|cpu| &cpu.topology));
        let mut ahead = None;
        for &(clock, place) in balance.order.as_slice() {
            let (group, Some(account)) = (&groups[place], balance.accounts.get_mut(place)) else {
                return;
            };
            // A thread can come or go while this looks, so look once.
            balance.demand.clear();
            let mut total = 0;
            for (cpu, part) in cpus.iter().zip(parts(place)) {
                let wants =
                    cpu.topology.admits(group.id) && part.members.load(Ordering::Relaxed) != 0;
                let demand = u64::from(wants) * u64::from(cpu.topology.capacity);
                total += demand;
                if balance.demand.try_push(demand, &mut funded).is_err() {
                    return;
                }
            }
            group.short.store(false, Ordering::Relaxed);
            if total != 0 {
                account.clock_ns = limit_credit(clock, group.weight, ahead, room);
                group
                    .short
                    .store(account.clock_ns != clock, Ordering::Relaxed);
                ahead = Some(Ahead {
                    was: clock,
                    now: account.clock_ns,
                    weight: group.weight,
                });
            }
            let weight = group
                .weight
                .saturating_mul(u64::from(NOMINAL_CAPACITY))
                .saturating_add(account.credit);
            let mut assigned = 0;
            for (part, &demand) in parts(place).zip(balance.demand.as_slice()) {
                let share = match total {
                    0 => weight / cpus.len() as u64,
                    _ => share_of(weight, demand, total),
                };
                assigned += share;
                part.share.store(share, Ordering::Relaxed);
            }
            account.credit = weight - assigned;
            let halves = [account.clock_ns as u64, (account.clock_ns >> 64) as u64];
            for (word, half) in group.clock_ns.iter().zip(halves) {
                word.store(half, Ordering::Relaxed);
            }
        }
    }

    // For whoever has all of it, as a check has at the end of a run.

    /// The threads in the queue of a CPU.
    pub fn ready_on(&mut self, cpu: CpuId) -> &[ThreadRecord] {
        self.cpus
            .get_mut(cpu)
            .map_or(&[], |cpu| cpu.queue.get_mut().ready.as_slice())
    }

    /// The cell of a thread.
    pub fn cell_of(&mut self, tid: ThreadId) -> Option<CellView<'_>> {
        let cells = 0..self.cells.len();
        let place = cells.into_iter().find(|&place| {
            let cell = self.cells.get(place);
            cell.is_some_and(|cell| cell.id.load(Ordering::Relaxed) == tid + 1)
        })?;
        let waits = |ticket: Option<(CpuId, usize)>| {
            let (cpu, at) = ticket?;
            let named = self.cpus.get(cpu)?.inbox.published_at(at)?;
            (unpack_wake_ticket(named).0 == tid).then_some(cpu)
        };
        let ticket = waits(self.cells.get_mut(place)?.state.get_mut().ticket);
        let state = self.cells.get_mut(place)?.state.get_mut();
        Some(CellView {
            record: state.record.as_ref(),
            on: state.on,
            announced_to: ticket,
        })
    }

    /// The CPUs that say that they have no thread and may be called.
    pub fn idle_cpus(&self) -> CpuSet {
        self.idle.read()
    }

    /// The thread and the generation of each slot of a group.
    pub fn slots_of(&self, group: GroupId) -> impl Iterator<Item = (Option<ThreadId>, u64)> {
        let slots = self
            .group(group)
            .map_or(&[][..], |(_, g)| g.slots.as_slice());
        slots.iter().map(|slot| {
            let occupant = slot.occupant.load(Ordering::Relaxed);
            let tid = (occupant < RESERVED).then(|| occupant.checked_sub(1));
            (tid.flatten(), slot.generation.load(Ordering::Relaxed))
        })
    }

    /// The part of a group's weight that each CPU has since the last balancing pass.
    pub fn shares_of(&self, group: GroupId) -> impl Iterator<Item = u64> {
        let place = self.group(group).map(|(place, _)| place);
        self.cpus.as_slice().iter().map(move |cpu| {
            place.map_or(0, |place| {
                cpu.parts.as_slice()[place].share.load(Ordering::Relaxed)
            })
        })
    }

    /// How many threads of a group each CPU has ready or running or is about to get, by the
    /// counts that divide the group's weight and move its threads.
    pub fn members_of(&self, group: GroupId) -> impl Iterator<Item = usize> {
        let place = self.group(group).map(|(place, _)| place);
        self.cpus
            .as_slice()
            .iter()
            .map(move |cpu| place.map_or(0, |place| cpu.parts.as_slice()[place].all()))
    }
}

impl CpuPort {
    /// This thread runs on this CPU now, with this slot of its group.
    fn runs(&mut self, mut t: ThreadRecord, slot: Option<(SlotId, u64)>) {
        t.state = ThreadState::Running {
            cpu: self.cpu,
            slot,
        };
        t.last_cpu = self.cpu;
        t.on_queue_cpu = None;
        self.current = Some(t);
    }
}

/// Where a thread is, for a check of the whole.
pub struct CellView<'a> {
    /// The record, if no CPU has it.
    pub record: Option<&'a ThreadRecord>,
    /// The CPU that has it in its queue or runs it.
    pub on: Option<CpuId>,
    /// The CPU with a ticket for it in its inbox.
    pub announced_to: Option<CpuId>,
}

/// Take a lock, with a place for the lab to let other CPUs run before and after.
/// The CPU among `others` where a group gets most for each of its threads, with one
/// more there, if that is more than it gets on `me`.
fn best_for<'a>(
    place: usize,
    me: &CpuShared,
    others: impl Iterator<Item = &'a CpuShared>,
) -> Option<&'a CpuShared> {
    let each = |cpu: &CpuShared, more: usize| {
        let part = cpu.parts.get(place)?;
        let threads = part.all() + more;
        let recent = part.recent_ns.load(Ordering::Relaxed);
        recent.checked_div(threads as u64)
    };
    let here = each(me, 0)?;
    others
        .filter_map(|cpu| Some((each(cpu, 1)?, cpu)))
        .filter(|(there, _)| *there > here)
        .max_by_key(|(there, cpu)| (*there, Reverse(cpu.topology.cpu)))
        .map(|(_, cpu)| cpu)
}

fn locked<'a, T, M: IrqMask>(
    lock: &'a IrqSpinMutex<T>,
    at: At<'a, M>,
) -> IrqSpinMutexGuard<'a, T, M> {
    at.hook.yield_at("sched_lock");
    let guard = lock.lock(at.cpu, at.mask, at.hook);
    at.hook.yield_at("sched_held");
    guard
}
