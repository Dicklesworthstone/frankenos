//! `NUC.03` G1 (`fos-8jmrg`): judge the whole per-CPU `Scheduler` over a history (§8.13).
//!
//! `SchedulerOracle::verify` looks at one state. Lane order, the starvation bound, the group
//! share and the conservation of CPU time are properties of a history. [`Judge`] checks them
//! from its own account of the inputs and of the returned actions. It reads no clock, streak,
//! sweep or queue position of the scheduler, so a wrong value there cannot excuse itself.
//!
//! Four seeded campaigns drive the same scheduler on `fos-lab` CPUs: [`churn`] mixes every
//! operation, [`hold`] keeps threads busy on chosen CPUs in long phases, [`flood`] sends
//! cancellations against one ordinary thread, and in [`nap`] whoever goes first sleeps after a
//! moment and comes back soon. Each drives [`Scheduler`] or, one call after the
//! other, [`SchedCore`]: both have to follow the same rules. Only [`SchedCore`] sends threads
//! from one busy CPU to another, and [`roam`] checks that. A [`Plant`] gives the scheduler
//! something else than the judge was told.
//!
//! [`race`] lets several virtual CPUs into one [`SchedCore`] at the same time. An observer checks
//! that no thread, wake, register, slot, ns or cleanup of a region gets lost. At the end it takes
//! the calls about each thread and looks for an order, one after the other, in which each takes
//! effect between its begin and its end and every answer is the right one. With a [`Slip`]
//! the caller of the scheduler makes a mistake, or the observer reads a wrong value, and the
//! observer has to find it.
//!
//! The rules of one finalizer lane have their own tests in `fos-nucleus-sched`. All evidence from
//! here is Simulated.
#![forbid(unsafe_code)]

use std::cell::Cell;
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard};

use fos_frame_sync::{AllocBudget, AtomicIrqMask, IrqMask, NoopYield};
use fos_lab::cpu::{self, ScheduleMode};
use fos_nucleus_sched::finalizers::{FinalizerTicket, FinalizerWork};
use fos_nucleus_sched::shared::{At, CpuPort, CpuSet, SchedCore};
use fos_nucleus_sched::{
    BALANCE_INTERVAL_NS, BudgetEvent, BudgetMode, CANCEL_STREAK_LIMIT, CLOCK_TURN_LIMIT, CpuId,
    CpuTopology, DEFAULT_TIMESLICE_NS, DispatchAction, ExhaustionPolicy, GROUP_WAIT_NS, LaneKind,
    NOMINAL_CAPACITY, SEND_AFTER_NS, SchedError, Scheduler, SchedulerOracle, SlotRelinquishToken,
    ThreadRecord, ThreadSpec, ThreadState, TickOutcome,
};

use crate::frm04::LabYield;
use crate::minimize::DetRng;

const MS: u64 = 1_000_000;

/// The rule that a history broke.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Oracle {
    /// Priority, lanes, streak, sweep, arrival, stealing (DEC-55).
    Order,
    /// Earliest deadline first within a group's timed lane.
    Deadline,
    /// `FOS-INV-25`: a cancel-lane thread waits a bounded number of group turns. And every thread
    /// has a whole turn after a bounded number of them.
    Starvation,
    /// DEC-33: a group's service stays near its weighted max-min share.
    Share,
    /// §8.3: where all groups have work on the same CPUs, each of these divides its time by their
    /// weights, whatever the numbers of their threads.
    Split,
    /// `FOS-INV-07`: every ns is charged once.
    Conservation,
    /// `FOS-INV-34`: a thread that serves a call on the caller's budget is never throttled on it.
    /// The call is over, and the caller owes what the server spends after that.
    Donation,
    /// Wake placement (§8.5), and threads that go where their group runs (§8.3).
    Placement,
    /// One runnable instance, and the state that the history implies.
    State,
}

/// The first broken rule, with what was expected and what was seen.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Divergence {
    pub oracle: Oracle,
    pub step: u64,
    pub cpu: usize,
    pub detail: String,
}

/// What a campaign reached. A class that stays at zero was not tested.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Tally {
    pub counts: BTreeMap<&'static str, u64>,
    /// The longest time with unchanged demand over which the share was judged.
    pub longest_window_ns: u64,
    /// The longest of these in which all groups had work on the same CPUs.
    pub longest_split_ns: u64,
    /// The longest time that a thread which may move was ready while its group had no turn there.
    pub longest_neglect_ns: u64,
    /// The most dispatches of all CPUs that a ready thread waited in a race.
    pub longest_wait: u64,
    /// Folds every dispatch, so that a replay can be compared.
    pub trace: u64,
}

impl Tally {
    fn hit(&mut self, class: &'static str) {
        *self.counts.entry(class).or_insert(0) += 1;
    }

    pub fn add(&mut self, other: &Self) {
        for (class, n) in &other.counts {
            *self.counts.entry(class).or_insert(0) += n;
        }
        self.longest_window_ns = self.longest_window_ns.max(other.longest_window_ns);
        self.longest_split_ns = self.longest_split_ns.max(other.longest_split_ns);
        self.longest_neglect_ns = self.longest_neglect_ns.max(other.longest_neglect_ns);
        self.longest_wait = self.longest_wait.max(other.longest_wait);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Place {
    /// A wake was posted to this CPU and not drained yet.
    Posted(usize),
    Queued(usize),
    Running(usize),
    Parked,
    Throttled,
    Gone,
}

impl Place {
    /// The CPU whose queue or port has the thread.
    fn on(self) -> Option<usize> {
        match self {
            Self::Queued(cpu) | Self::Running(cpu) => Some(cpu),
            _ => None,
        }
    }
}

/// What someone else asks of a thread.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Change {
    Cancel(u8),
    Boost(Option<u8>),
    Grant(u64),
}

/// The scheduler that a campaign drives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// [`Scheduler`], which has one owner for all CPUs.
    Whole,
    /// [`SchedCore`], which has a port for each CPU. A new thread comes through the inbox. What
    /// others ask of a thread that a CPU has waits for the next dispatch there.
    Shared,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Want {
    Cancel(u8),
    Timed(u64),
    Ready,
}

/// What a thread that serves a call has besides the time of the caller (§8.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Lent {
    /// The region of the caller.
    region: usize,
    /// What is left of the time that the server keeps back for the end of a call.
    reserve: u64,
    /// What the caller owes for that.
    debt: u64,
    /// The caller has run out of time, so the call is cancelled.
    over: bool,
}

/// The judge's account of one thread.
#[derive(Clone, Debug)]
struct Seen {
    group: u64,
    region: usize,
    own_level: u8,
    boost: Option<u8>,
    pinned: bool,
    node: usize,
    last: usize,
    want: Want,
    arrival: u64,
    /// When it entered the queue that it waits in.
    ready_ns: u64,
    place: Place,
    policy: ExhaustionPolicy,
    /// Its own time, or that of the caller whom it serves.
    granted: u64,
    charged: u64,
    lent: Option<Lent>,
    /// Wall time times core capacity, never rounded.
    work: u128,
    slice_left: u64,
    /// The level of the sweep that it still has a turn in.
    sweep: Option<u8>,
    /// The turn that it has begun and that is not over.
    turn: Option<Open>,
    /// Turns of its group and level that others began while it waited to cancel.
    waited: u32,
    /// The most cancel-lane threads of its group and level in its queue meanwhile.
    crowd: u32,
    patience: Patience,
    /// How often it was sent to another CPU since it ran.
    moves: usize,
    /// Requests that the CPU which has the thread does not know yet, and since when.
    asked: Vec<Change>,
    asked_at: u64,
}

impl Seen {
    fn level(&self) -> u8 {
        self.boost.map_or(self.own_level, |b| b.max(self.own_level))
    }

    fn boosted(&self) -> bool {
        self.level() > self.own_level
    }

    fn cancels(&self) -> bool {
        matches!(self.want, Want::Cancel(_))
    }

    fn in_sweep(&self) -> bool {
        self.sweep == Some(self.level())
    }

    /// The turn that it goes on with when its level is served.
    fn open(&self) -> Option<&Open> {
        self.turn.as_ref().filter(|turn| turn.level <= self.level())
    }

    /// Nobody has chosen it at the level that it has now.
    fn fell(&self) -> bool {
        self.turn.is_some() && self.open().is_none()
    }

    /// How strong it is, while it waits, against a thread of its group and level that runs.
    fn claim(&self) -> u8 {
        2 * u8::from(self.boosted()) + u8::from(self.cancels())
    }

    /// The strongest claim that does not cut its turn short.
    fn hold(&self) -> u8 {
        let turn = self.open();
        let here = turn.filter(|turn| turn.level == self.level());
        if turn.is_some_and(|turn| turn.passed >= CANCEL_STREAK_LIMIT)
            || here.is_some_and(|turn| turn.whole)
        {
            return 3;
        }
        let broke = here.is_some_and(|turn| turn.broke);
        2 * u8::from(self.boosted()) + u8::from(self.want != Want::Ready || broke)
    }

    fn left(&self) -> u64 {
        match self.lent {
            Some(lent) if lent.over => lent.reserve,
            _ => self.granted.saturating_sub(self.charged),
        }
    }

    /// `id` worked for a caller. First the caller pays, then the server from what it keeps back,
    /// and that much the caller owes.
    fn serve(&mut self, id: u64, units: u64) -> (u64, BudgetEvent) {
        let had = self.granted - self.charged;
        let paid = units.min(had);
        self.charged += paid;
        let Some(lent) = &mut self.lent else {
            return (paid, BudgetEvent::None);
        };
        let late = (units - paid).min(lent.reserve);
        lent.reserve -= late;
        lent.debt += late;
        let event = if !lent.over && paid == had {
            lent.over = true;
            BudgetEvent::DonatedCallCancelledCostBudget {
                server_thread: id,
                caller_region: lent.region,
                grace_charged_ns: late,
                debt_recorded_ns: late,
            }
        } else if lent.reserve == 0 {
            BudgetEvent::ThreadBudgetExhausted { thread: id }
        } else {
            BudgetEvent::None
        };
        (paid + late, event)
    }

    fn units(&self) -> u64 {
        (self.work / u128::from(NOMINAL_CAPACITY)) as u64
    }

    fn forget_wait(&mut self) {
        self.waited = 0;
        self.crowd = 0;
        self.patience = Patience::default();
    }
}

/// A turn from its beginning until the slice is used up or the thread stops. If somebody cuts it
/// short, it stays the thread's.
#[derive(Clone, Debug)]
struct Open {
    level: u8,
    /// Its group had to leave the cancel lane for it.
    broke: bool,
    /// The holders of locks had to let others go first.
    whole: bool,
    /// The cancellations in a row that it has ended.
    cancels: u32,
    /// Equals that went first since it began.
    passed: u32,
    /// Its group had waited for too long.
    overdue: bool,
}

/// How long a thread that is ready waits for the end of a turn of its own, in one part or in
/// several. This knows no lane, place, sweep or count of the scheduler, only what the others were.
/// It goes on when another CPU takes the thread away. One that is sent away with no turn begun
/// waits anew, and `sent` counts how often that happens.
#[derive(Clone, Copy, Debug, Default)]
struct Patience {
    /// Turns that others of its group and level ended where it waited.
    turns: u32,
    /// The most others that were there.
    crowd: u32,
    cancels: bool,
    holders: bool,
    /// How often it was sent away within its turn. Each time somebody may just run there.
    sent: u32,
}

#[derive(Clone, Debug)]
struct GroupSeen {
    weight: u64,
    cap: Option<usize>,
    service: u64,
}

/// One group's service in a window, against `gain / per` nominal ns for each ns.
#[derive(Clone, Debug)]
struct Track {
    base: u64,
    gain: u128,
    per: u128,
    low: i128,
    high: i128,
}

impl Track {
    /// What it got and what was due, if these have moved apart by more than `limit`.
    fn follow(&mut self, service: u64, elapsed: u64, limit: i128) -> Option<(u128, u128)> {
        let served = u128::from(service - self.base) * self.per;
        let due = u128::from(elapsed) * self.gain;
        let off = served as i128 - due as i128;
        self.low = self.low.min(off);
        self.high = self.high.max(off);
        let wide = self.high - self.low > limit * self.per as i128;
        wide.then(|| (served / self.per, due / self.per))
    }
}

/// A time in which every group has work on the same CPUs, at one level.
#[derive(Clone, Debug)]
struct Window {
    sets: BTreeMap<u64, BTreeSet<usize>>,
    start: u64,
    tracks: BTreeMap<u64, Track>,
    /// The part of each group on each CPU, if all groups have work on the same CPUs.
    parts: BTreeMap<(u64, usize), Track>,
}

/// How long a group waits for a turn of a CPU.
#[derive(Clone, Copy, Debug, Default)]
struct Wait {
    last_turn_ns: u64,
    /// Turns that went to others since the group is overdue.
    passed: u32,
    /// The most groups that waited there meanwhile.
    crowd: u32,
}

/// The CPU that a thread was sent to, if it was, and whether that CPU is interrupted.
type Wake = Result<Option<(usize, bool)>, SchedError>;

pub struct Judge {
    kind: Kind,
    inbox: usize,
    /// Report only this rule. A control then shows that one oracle alone finds its defect.
    only: Option<Oracle>,
    cpus: Vec<CpuTopology>,
    clock: Vec<u64>,
    busy: Vec<u64>,
    posts: Vec<usize>,
    groups: BTreeMap<u64, GroupSeen>,
    threads: BTreeMap<u64, Seen>,
    /// Cancellations in a row for each group, level and queue: the turns of its CPU, and thefts.
    /// If a group has a single slot, a theft counts as a turn. Threads with a lock that others
    /// wait for have a count of their own, told by the last part of the key.
    streak: BTreeMap<(u64, u8, usize, bool, bool), u32>,
    /// In the same way, the turns of those with a lock since the others had one because of them.
    holders: BTreeMap<(u64, u8, usize, bool), u32>,
    /// For each group, level and CPU, how long the group waits for a turn.
    waits: BTreeMap<(u64, u8, usize), Wait>,
    /// For each level and CPU, the turns since the last one of an overdue group.
    clocked: BTreeMap<(u8, usize), u32>,
    /// When each CPU last worked for each group.
    served: BTreeMap<(u64, usize), u64>,
    /// How much each CPU has worked for each group.
    parts: BTreeMap<(u64, usize), u64>,
    /// Since when a group that can spread out is compared with its share, and that share.
    reach: Option<(u64, Track)>,
    arrivals: u64,
    step: u64,
    window: Option<Window>,
    pub tally: Tally,
    pub first: Option<Divergence>,
}

impl Judge {
    pub fn new(kind: Kind, cpus: &[CpuTopology], inbox: usize, only: Option<Oracle>) -> Self {
        Self {
            kind,
            inbox,
            only,
            cpus: cpus.to_vec(),
            clock: vec![0; cpus.len()],
            busy: vec![0; cpus.len()],
            posts: vec![0; cpus.len()],
            groups: BTreeMap::new(),
            threads: BTreeMap::new(),
            streak: BTreeMap::new(),
            holders: BTreeMap::new(),
            waits: BTreeMap::new(),
            clocked: BTreeMap::new(),
            served: BTreeMap::new(),
            parts: BTreeMap::new(),
            reach: None,
            arrivals: 0,
            step: 0,
            window: None,
            tally: Tally::default(),
            first: None,
        }
    }

    fn fault(&mut self, oracle: Oracle, cpu: usize, detail: String) {
        if self.first.is_none() && self.only.is_none_or(|o| o == oracle) {
            self.first = Some(Divergence {
                oracle,
                step: self.step,
                cpu,
                detail,
            });
        }
    }

    fn arrive(&mut self) -> u64 {
        self.arrivals += 1;
        self.arrivals
    }

    fn seen(&mut self, id: u64) -> &mut Seen {
        self.threads
            .get_mut(&id)
            .expect("the campaign names only threads it spawned")
    }

    fn level(&self, id: u64) -> u8 {
        self.threads[&id].level()
    }

    fn running(&self, cpu: usize) -> Option<u64> {
        self.threads
            .iter()
            .find(|(_, t)| t.place == Place::Running(cpu))
            .map(|(&id, _)| id)
    }

    fn ids(&self, wanted: impl Fn(&Seen) -> bool) -> Vec<u64> {
        self.threads
            .iter()
            .filter(|(_, t)| wanted(t))
            .map(|(&id, _)| id)
            .collect()
    }

    /// A capped group may run one more thread here, or pass on the slot that `cur` holds.
    fn has_slot(&self, group: u64, cur: Option<u64>) -> bool {
        self.groups[&group].cap.is_none_or(|cap| {
            let held = |t: &Seen| t.group == group && matches!(t.place, Place::Running(_));
            self.threads.values().filter(|t| held(t)).count() < cap
                || cur.is_some_and(|id| self.threads[&id].group == group)
        })
    }

    fn queued(&self, queue: usize, cur: Option<u64>) -> Vec<u64> {
        self.ids(|t| {
            t.place == Place::Queued(queue) && t.left() != 0 && self.has_slot(t.group, cur)
        })
    }

    /// Whether a thief competes with the owner of a queue for the only slot of `group`.
    fn single(&self, group: u64) -> bool {
        self.groups[&group].cap == Some(1)
    }

    /// Who may be stolen from `queue`. Of a group with a single slot that is the thread whose turn
    /// it is there, and nobody if that one has to stay.
    fn prey(&self, queue: usize, cur: Option<u64>) -> Vec<u64> {
        let here = self.queued(queue, cur);
        let next = |group: u64| {
            let mates = here.iter().filter(|id| self.threads[id].group == group);
            let level = mates.map(|&id| self.level(id)).max()?;
            self.due(queue, (group, level), false, &here, None).0
        };
        let singles: BTreeMap<u64, Option<u64>> = here
            .iter()
            .map(|id| self.threads[id].group)
            .filter(|&group| self.single(group))
            .map(|group| (group, next(group)))
            .collect();
        let fits = |id: &u64| {
            let t = &self.threads[id];
            !t.pinned && singles.get(&t.group).is_none_or(|next| *next == Some(*id))
        };
        here.iter().copied().filter(fits).collect()
    }

    /// The queues that an idle `cpu` must steal from, nearest first (§8.5).
    fn loot(&self, cpu: usize, cur: Option<u64>) -> Vec<usize> {
        let me = &self.cpus[cpu];
        for distance in 0..3 {
            let queues: Vec<usize> = (0..self.cpus.len())
                .filter(|&q| {
                    let other = &self.cpus[q];
                    let away = if other.numa_node != me.numa_node {
                        2
                    } else {
                        usize::from(other.cache_domain != me.cache_domain)
                    };
                    let length = self.ids(|t| t.place == Place::Queued(q)).len();
                    q != cpu
                        && away == distance
                        && (distance < 2 || length >= 2)
                        && !self.prey(q, cur).is_empty()
                })
                .collect();
            if !queues.is_empty() {
                return queues;
            }
        }
        Vec::new()
    }

    pub fn group(&mut self, id: u64, weight: u64, cap: Option<usize>) {
        self.groups.insert(
            id,
            GroupSeen {
                weight,
                cap,
                service: 0,
            },
        );
    }

    pub fn spawned(&mut self, spec: &ThreadSpec) {
        let (remaining_ns, exhaustion, lent) = match spec.budget {
            BudgetMode::Own {
                remaining_ns,
                exhaustion,
            } => (remaining_ns, exhaustion, None),
            BudgetMode::Donated {
                caller_region: region,
                caller_remaining_ns,
                server_grace_ns: reserve,
                caller_debt_ns: debt,
                call_cancelled: over,
            } => {
                let lent = Lent {
                    region,
                    reserve,
                    debt,
                    over,
                };
                // Without a reserve it stops. It is not throttled.
                (caller_remaining_ns, ExhaustionPolicy::Fail, Some(lent))
            }
        };
        let arrival = self.arrive();
        let place = match self.kind {
            Kind::Whole => Place::Queued(spec.initial_cpu),
            Kind::Shared => {
                self.posts[spec.initial_cpu] += 1;
                Place::Posted(spec.initial_cpu)
            }
        };
        self.threads.insert(
            spec.id,
            Seen {
                group: spec.group,
                region: spec.home_region,
                own_level: spec.base_priority.min(spec.budget_ceiling),
                boost: None,
                pinned: spec.pinned,
                node: spec.home_node,
                last: spec.initial_cpu,
                want: match spec.lane {
                    LaneKind::Cancel => Want::Cancel(spec.cancel_severity),
                    LaneKind::Timed => Want::Timed(spec.deadline_ns.unwrap_or(u64::MAX)),
                    LaneKind::Ready => Want::Ready,
                },
                arrival,
                ready_ns: self.clock[spec.initial_cpu],
                place,
                policy: exhaustion,
                granted: remaining_ns,
                charged: 0,
                lent,
                work: 0,
                slice_left: DEFAULT_TIMESLICE_NS,
                sweep: None,
                turn: None,
                waited: 0,
                crowd: 0,
                patience: Patience::default(),
                moves: 0,
                asked: Vec::new(),
                asked_at: 0,
            },
        );
    }

    /// Someone asked for a change of a thread.
    fn asked(&mut self, id: u64, change: Change, got: Result<(), SchedError>) {
        let on = self.threads[&id].place.on();
        let Some(on) = on.filter(|_| self.kind == Kind::Shared) else {
            if got != Ok(()) {
                self.fault(Oracle::State, 0, format!("{change:?} for {id}: {got:?}"));
            }
            let arrival = match self.threads[&id].place {
                // Its place in the inbox stays the same.
                Place::Posted(_) if self.kind == Kind::Shared => self.threads[&id].arrival,
                _ => self.arrive(),
            };
            return self.apply(id, change, arrival);
        };
        // One ticket announces all that is asked of this thread.
        let first = self.threads[&id].asked.is_empty();
        let expected = if first && self.posts[on] == self.inbox {
            Err(SchedError::InboxFull)
        } else {
            Ok(())
        };
        if got != expected {
            let detail = format!("{change:?} for {id}: {got:?}, expected {expected:?}");
            self.fault(Oracle::State, on, detail);
        }
        if got.is_err() {
            return self.tally.hit("request refused by a full inbox");
        }
        self.tally.hit("request for a thread that a CPU has");
        if first {
            self.posts[on] += 1;
            self.seen(id).asked_at = self.arrivals + 1;
            self.arrive();
        }
        self.seen(id).asked.push(change);
    }

    /// The CPU that has the thread learns what was asked of it.
    fn told(&mut self, id: u64) {
        let t = self.seen(id);
        let (asked, arrival) = (std::mem::take(&mut t.asked), t.asked_at);
        for change in asked {
            self.apply(id, change, arrival);
        }
    }

    /// A first cancellation moves the thread to the cancel lane. A repeat only raises the
    /// severity.
    fn apply(&mut self, id: u64, change: Change, arrival: u64) {
        let t = self.seen(id);
        match (change, &mut t.want) {
            (Change::Cancel(severity), Want::Cancel(current)) => {
                *current = (*current).max(severity);
            }
            (Change::Cancel(severity), _) => {
                t.want = Want::Cancel(severity);
                t.arrival = arrival;
                t.sweep = None;
                t.forget_wait();
            }
            (Change::Boost(boost), _) => {
                t.boost = boost;
                t.forget_wait();
            }
            (Change::Grant(grant), _) => t.granted += grant,
        }
    }

    /// The running thread blocked or exited.
    pub fn stopped(&mut self, cpu: usize, id: u64, gone: bool) {
        if self.running(cpu) != Some(id) {
            self.fault(Oracle::State, cpu, format!("thread {id} stopped elsewhere"));
            return;
        }
        self.turn_over(cpu, id);
        let t = self.seen(id);
        t.place = if gone { Place::Gone } else { Place::Parked };
        (t.turn, t.sweep) = (None, None);
        if t.slice_left == 0 {
            t.slice_left = DEFAULT_TIMESLICE_NS;
        }
    }

    /// Where a wake must go, and which case of §8.5 that is.
    fn placement(&self, id: u64) -> (usize, &'static str) {
        let t = &self.threads[&id];
        let idle = |c: usize| self.running(c).is_none();
        if t.pinned {
            return (t.last, "wake to the pinned CPU");
        }
        match self.running(t.last) {
            None => return (t.last, "wake to an idle last CPU"),
            Some(id) if self.level(id) < t.level() => {
                return (t.last, "wake over lower work on the last CPU");
            }
            Some(_) => {}
        }
        let find = |fits: &dyn Fn(&CpuTopology) -> bool| {
            (0..self.cpus.len()).find(|&c| idle(c) && fits(&self.cpus[c]))
        };
        let domain = self.cpus[t.last].cache_domain;
        if let Some(c) = find(&|c| c.cache_domain == domain) {
            (c, "wake to an idle cache sibling")
        } else if let Some(c) = find(&|c| c.numa_node == t.node) {
            (c, "wake to an idle CPU of the home node")
        } else {
            (t.last, "wake to a busy last CPU")
        }
    }

    pub fn woken(&mut self, id: u64, got: Wake) {
        let (target, case) = self.placement(id);
        let t = &self.threads[&id];
        let signal = self
            .running(target)
            .is_none_or(|r| self.level(r) < t.level());
        let shared = self.kind == Kind::Shared;
        let expected = if t.place == Place::Gone {
            Err(if shared {
                SchedError::InvalidThread
            } else {
                SchedError::WrongState
            })
        } else if shared && t.place != Place::Parked {
            // It only counts, and the thread does not sleep the next time.
            Ok(None)
        } else if t.place == Place::Throttled {
            Err(SchedError::WrongState)
        } else if t.left() == 0 {
            Err(SchedError::BudgetExhausted)
        } else if self.posts[target] == self.inbox {
            Err(SchedError::InboxFull)
        } else {
            Ok(Some((target, signal)))
        };
        let place = t.place;
        if got != expected {
            let detail = format!("wake of {id}: {got:?}, expected {expected:?} ({case})");
            self.fault(Oracle::Placement, target, detail);
        }
        let (cpu, _) = match got {
            Ok(Some(to)) => to,
            Ok(None) => return self.tally.hit("wake of a thread that is not asleep"),
            Err(SchedError::InboxFull) => return self.tally.hit("wake refused by a full inbox"),
            Err(SchedError::BudgetExhausted) => return self.tally.hit("wake without a budget"),
            Err(_) => return,
        };
        self.posts[cpu] += 1;
        let arrival = self.arrive();
        match place {
            Place::Parked => {
                self.tally.hit(case);
                let t = self.seen(id);
                t.arrival = arrival;
                t.place = Place::Posted(cpu);
            }
            Place::Posted(_) => {
                self.tally.hit("repeated wake before the first arrived");
                self.seen(id).place = Place::Posted(cpu);
            }
            _ => self.tally.hit("wake of a thread that is not asleep"),
        }
    }

    pub fn refilled(&mut self, id: u64, grant: u64, got: Wake) {
        if self.threads[&id].place != Place::Throttled {
            if matches!(got, Ok(Some(_))) {
                self.fault(Oracle::State, 0, format!("refill of {id}: {got:?}"));
            }
            return self.asked(id, Change::Grant(grant), got.map(|_| ()));
        }
        let t = self.seen(id);
        t.granted += grant;
        t.place = Place::Parked;
        self.woken(id, got);
        let t = self.seen(id);
        if t.place == Place::Parked {
            t.granted -= grant;
            t.place = Place::Throttled;
        } else {
            self.tally.hit("refill of a throttled thread");
        }
    }

    /// Time passed on `cpu`: charge it here, then compare the bill and judge the dispatch.
    pub fn ticked(&mut self, cpu: usize, now: u64, outcome: &TickOutcome) {
        let elapsed = now - self.clock[cpu];
        self.clock[cpu] = now;
        let mut bill = (0, BudgetEvent::None);
        let mut oracle = Oracle::Conservation;
        if let Some(id) = self.running(cpu) {
            self.busy[cpu] += elapsed;
            let capacity = self.cpus[cpu].capacity;
            let t = self.seen(id);
            let before = t.units();
            t.work += u128::from(elapsed) * u128::from(capacity);
            let units = t.units() - before;
            t.slice_left = t.slice_left.saturating_sub(units);
            let (group, region, policy) = (t.group, t.region, t.policy);
            let left = t.left();
            if t.lent.is_some() {
                oracle = Oracle::Donation;
                bill = t.serve(id, units);
                match bill.1 {
                    BudgetEvent::DonatedCallCancelledCostBudget { .. } => {
                        self.tally.hit("caller without time");
                    }
                    BudgetEvent::ThreadBudgetExhausted { .. } => {
                        self.tally.hit("server without a reserve");
                    }
                    _ => {}
                }
            } else {
                t.charged += units.min(left);
                bill.0 = units.min(left);
            }
            if oracle == Oracle::Conservation && left != 0 && units >= left {
                bill.1 = match policy {
                    ExhaustionPolicy::Throttle => {
                        BudgetEvent::ThreadThrottled { thread: id, group }
                    }
                    ExhaustionPolicy::Cancel => {
                        BudgetEvent::RegionCancelledCostBudget { thread: id, region }
                    }
                    ExhaustionPolicy::Fail => BudgetEvent::ThreadBudgetExhausted { thread: id },
                };
                self.tally.hit(match policy {
                    ExhaustionPolicy::Throttle => "budget spent: throttle",
                    ExhaustionPolicy::Cancel => "budget spent: cancel",
                    ExhaustionPolicy::Fail => "budget spent: fail",
                });
                if policy == ExhaustionPolicy::Cancel {
                    let arrival = self.arrive();
                    self.apply(id, Change::Cancel(1), arrival);
                }
            }
            if let Some(g) = self.groups.get_mut(&group) {
                g.service += units;
            }
            *self.parts.entry((group, cpu)).or_insert(0) += units;
            if units != 0 {
                self.served.insert((group, cpu), now);
            }
        }
        let got = (outcome.charged_ns, outcome.budget_event);
        if got != bill {
            self.fault(oracle, cpu, format!("billed {got:?}, due {bill:?}"));
        }
        self.turned(cpu, false, &outcome.action);
        self.weigh(cpu, now);
    }

    /// After its last dispatch `cpu` sent a thread that waited there to the CPU `to` (§8.3).
    pub fn sent(&mut self, cpu: usize, id: u64, to: usize) {
        let (t, now) = (&self.threads[&id], self.clock[cpu]);
        let runs = |cpu| self.running(cpu).map(|id| self.level(id));
        let turn = self.waits.get(&(t.group, t.level(), cpu));
        let since = turn.map_or(0, |wait| wait.last_turn_ns).max(t.ready_ns);
        let served = self.served.get(&(t.group, to));
        let mates = |cpu| {
            let here = [Place::Posted(cpu), Place::Queued(cpu), Place::Running(cpu)];
            let mates = self.threads.values().filter(|m| m.group == t.group);
            mates.filter(|m| here.contains(&m.place)).count()
        };
        let spreads = mates(cpu) > 1 && mates(to) == 0;
        let neglected = now.saturating_sub(since) >= SEND_AFTER_NS
            && served.is_some_and(|&at| now.saturating_sub(at) <= 32 * BALANCE_INTERVAL_NS);
        let wrong = if t.place != Place::Queued(cpu) || t.pinned || t.left() == 0 {
            Some("has to stay")
        } else if to == cpu || runs(to).is_none_or(|level| level > t.level()) {
            Some("gets no turn there")
        } else if runs(cpu) != Some(t.level()) || !(spreads || neglected) {
            Some("gains nothing there")
        } else if self.posts[to] == self.inbox {
            Some("has no room in that inbox")
        } else if t.moves == self.cpus.len() {
            Some("goes round and never runs")
        } else {
            None
        };
        if let Some(wrong) = wrong {
            let detail = format!(
                "sent {id} to CPU {to} at {now}, but it {wrong}: last turn {since}, there {served:?}, \
                 mates {} and {}, levels {:?} and {:?}: {t:?}",
                mates(cpu),
                mates(to),
                runs(cpu),
                runs(to)
            );
            return self.fault(Oracle::Placement, cpu, detail);
        }
        self.tally.hit(if spreads {
            "thread sent where its group has none"
        } else {
            "thread sent where its group runs"
        });
        self.posts[to] += 1;
        let arrival = self.arrive();
        let t = self.seen(id);
        t.arrival = arrival;
        t.place = Place::Posted(to);
        if t.turn.is_some() {
            t.patience.sent += 1;
        } else {
            t.patience = Patience::default();
        }
        t.moves += 1;
    }

    /// Judge one dispatch decision on `cpu`, then follow it.
    pub fn turned(&mut self, cpu: usize, yielded: bool, action: &DispatchAction) {
        self.step += 1;
        self.posts[cpu] = 0;
        for t in self.threads.values_mut() {
            if t.place == Place::Posted(cpu) {
                t.place = Place::Queued(cpu);
                t.ready_ns = self.clock[cpu];
                t.last = cpu;
            }
        }
        for id in self.ids(|t| t.place.on() == Some(cpu) && !t.asked.is_empty()) {
            self.told(id);
        }
        let cur = self.running(cpu);
        let fit = cur.filter(|id| self.threads[id].left() != 0);
        let spent = cur.is_some_and(|id| {
            let t = &self.threads[&id];
            yielded || t.left() == 0 || t.slice_left == 0
        });
        let fell = !spent && fit.is_some_and(|id| self.threads[&id].fell());
        // A caller that gives up its slice competes again, behind its equals. One that has lost a
        // donated priority competes in its old place.
        let returning = fit.filter(|_| spent || fell);
        let mut here = self.queued(cpu, cur);
        here.extend(returning);
        let top = here.iter().chain(&fit).map(|&id| self.level(id)).max();
        let action = match *action {
            // The winner of a new turn has its registers on the CPU already. `SchedCore` then moves
            // nothing and says so. The choice has to stand up like any other.
            DispatchAction::Continue {
                thread,
                lane,
                next_deadline_ns,
            } if self.kind == Kind::Shared && returning == Some(thread) => {
                self.tally.hit("new turn for the same thread");
                DispatchAction::Switch {
                    from: cur,
                    to: thread,
                    lane,
                    next_deadline_ns,
                }
            }
            DispatchAction::Switch { from, to, .. }
                if self.kind == Kind::Shared && from == Some(to) =>
            {
                let detail = format!("saves and loads {to}, whose registers can stay");
                return self.fault(Oracle::State, cpu, detail);
            }
            other => other,
        };
        let folded = match action {
            DispatchAction::Switch { to, .. } => to,
            DispatchAction::Continue { .. } => u64::MAX,
            _ => 0,
        };
        self.tally.trace =
            (self.tally.trace ^ folded ^ ((cpu as u64) << 40)).wrapping_mul(0x0100_0000_01b3);
        match action {
            DispatchAction::Idle { from, .. } => {
                self.tally.hit("idle");
                let loot = self.loot(cpu, cur);
                let stays = |t: &Seen| {
                    let elsewhere = matches!(t.place, Place::Queued(queue) if queue != cpu);
                    let ready = elsewhere && t.left() != 0 && !t.pinned;
                    ready && self.single(t.group) && self.has_slot(t.group, cur)
                };
                if loot.is_empty() && !self.ids(stays).is_empty() {
                    self.tally.hit("slot left to a thread that has to stay");
                }
                if from != cur || !here.is_empty() || fit.is_some() || !loot.is_empty() {
                    let detail = format!(
                        "idle from {from:?} with {cur:?} current, {here:?} here and work on {loot:?}"
                    );
                    self.fault(Oracle::Order, cpu, detail);
                }
                self.leave(cpu, cur, spent, fell);
            }
            DispatchAction::Continue { thread, .. } => {
                self.tally.hit("continue");
                if cur != Some(thread) || spent || fell || top != cur.map(|id| self.level(id)) {
                    let detail = format!(
                        "continues {thread} with {cur:?} current, spent={spent}, level {top:?} waits"
                    );
                    self.fault(Oracle::Order, cpu, detail);
                }
            }
            DispatchAction::Switch { from, to, .. } => {
                if from != cur || !self.threads.contains_key(&to) {
                    let detail = format!("switch from {from:?} to {to}, {cur:?} was current");
                    return self.fault(Oracle::State, cpu, detail);
                }
                self.tally.hit("switch");
                let mut queue = cpu;
                if here.contains(&to) {
                    if Some(self.level(to)) != top {
                        let detail = format!("runs {to} while level {top:?} waits");
                        self.fault(Oracle::Order, cpu, detail);
                    }
                    if let Some(id) = fit
                        && returning.is_none()
                        && !self.displaces(to, id)
                    {
                        let detail = format!("{to} displaced {id} within its slice");
                        self.fault(Oracle::Order, cpu, detail);
                    }
                } else {
                    let loot = self.loot(cpu, cur);
                    let source = match self.threads[&to].place {
                        Place::Queued(q) => q,
                        _ => cpu,
                    };
                    let prey = self.prey(source, cur);
                    let best = prey.iter().map(|&id| self.level(id)).max();
                    if !here.is_empty()
                        || fit.is_some()
                        || !loot.contains(&source)
                        || !prey.contains(&to)
                        || best != Some(self.level(to))
                    {
                        let detail = format!(
                            "took {to} from CPU {source} with {here:?} here, work on {loot:?} and level {best:?} there"
                        );
                        self.fault(Oracle::Order, cpu, detail);
                    }
                    self.tally.hit("steal");
                    if self.single(self.threads[&to].group) {
                        self.tally.hit("theft of the only slot");
                    }
                    queue = source;
                    here = prey;
                }
                self.judge_lanes(cpu, queue, to, &here, returning.filter(|_| spent));
                let chooses = returning.is_some() || fit.is_none();
                self.leave(cpu, cur, spent, fell);
                let mut overdue = false;
                if queue == cpu {
                    here.retain(|&id| Some(id) != returning);
                    overdue = self.judge_wait(cpu, to, &here, chooses);
                }
                self.take(cpu, queue, to, overdue);
            }
        }
    }

    /// A slice may be cut short by a higher level, a boosted lock holder, or a cancellation
    /// that finds an ordinary thread which did not just break a streak (§8.3). Whoever runs
    /// because the lock holders had their share, or because enough others went first, gives way
    /// to a higher level only.
    fn displaces(&self, to: u64, cur: u64) -> bool {
        let (new, old) = (&self.threads[&to], &self.threads[&cur]);
        match new.level().cmp(&old.level()) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => new.group == old.group && new.claim() > old.hold(),
        }
    }

    /// Within one group and level: the sweep by severity, then deadlines, then arrival. But a turn
    /// that was cut short goes on before one begins that could not have cut it.
    fn judge_lanes(
        &mut self,
        cpu: usize,
        queue: usize,
        to: u64,
        here: &[u64],
        returning: Option<u64>,
    ) {
        let (group, level) = (self.threads[&to].group, self.level(to));
        let theft = queue != cpu && !self.single(group);
        let (due, [streak, run]) = self.due(queue, (group, level), theft, here, returning);
        if due == Some(to) {
            return;
        }
        let want = |id: u64| self.threads[&id].want;
        let oracle = match (due.map(want), want(to)) {
            (Some(Want::Timed(a)), Want::Timed(b)) if a != b => Oracle::Deadline,
            _ => Oracle::Order,
        };
        let detail = format!(
            "runs {to} ({:?}) before {due:?} ({:?}) after {streak} cancellations, {run} holders",
            want(to),
            due.map(want)
        );
        self.fault(oracle, cpu, detail);
    }

    /// Whose turn it is among the threads `here` of one group and level, after how many
    /// cancellations and how many holders of locks in a row.
    fn due(
        &self,
        queue: usize,
        (group, level): (u64, u8),
        theft: bool,
        here: &[u64],
        returning: Option<u64>,
    ) -> (Option<u64>, [u32; 2]) {
        let sweeping = self.sweeping(queue, group, level);
        let count = (group, level, queue, theft);
        // The holders of locks go first, and after a long run of theirs the others.
        let peers = |id: &u64| {
            let t = &self.threads[id];
            t.group == group && t.level() == level
        };
        let run = self.holders.get(&count).copied().unwrap_or(0);
        let first_ones = run < CANCEL_STREAK_LIMIT;
        let turn_of = |id: &u64| self.threads[id].boosted() == first_ones;
        let split = here.iter().filter(|id| peers(id)).any(turn_of);
        // Who is left if none of those is there are the other ones, all of them.
        let holds = if split { first_ones } else { !first_ones };
        let first = |cancel: bool| {
            here.iter()
                .copied()
                .filter(|id| {
                    peers(id) && (!split || turn_of(id)) && self.threads[id].cancels() == cancel
                })
                .min_by_key(|&id| {
                    let t = &self.threads[&id];
                    let arrival = if Some(id) == returning {
                        u64::MAX
                    } else {
                        t.arrival
                    };
                    match t.want {
                        // A thief that may take no member of a sweep takes who came first.
                        Want::Cancel(_) if sweeping && !t.in_sweep() => (1, 0, arrival),
                        Want::Cancel(severity) => (
                            u64::from(!t.in_sweep()),
                            u64::from(u8::MAX - severity),
                            arrival,
                        ),
                        Want::Timed(deadline) => (0, deadline, arrival),
                        Want::Ready => (1, 0, arrival),
                    }
                })
        };
        let streak = (group, level, queue, theft, holds);
        let streak = self.streak.get(&streak).copied().unwrap_or(0);
        let (cancel, ordinary) = (first(true), first(false));
        let mut due = if streak >= CANCEL_STREAK_LIMIT {
            ordinary.or(cancel)
        } else {
            cancel.or(ordinary)
        };
        let begun = |id: &&u64| peers(id) && Some(**id) != returning;
        let open = here.iter().filter(begun).map(|id| (id, &self.threads[id]));
        let open = open.filter(|(_, t)| t.open().is_some());
        if let Some((&id, t)) = open.min_by_key(|(_, t)| (Reverse(t.hold()), t.arrival))
            && due.is_some_and(|due| self.threads[&due].claim() <= t.hold())
        {
            due = Some(id);
        }
        (due, [streak, run])
    }

    /// No group waits for ever (§8.3): `to` has a turn while the threads `here` are ready. A
    /// group that is overdue gets the next turn but 17 for each group that waits. A turn counts
    /// once, however many parts it has. The answer is whether this is one of an overdue group.
    fn judge_wait(&mut self, cpu: usize, to: u64, here: &[u64], chooses: bool) -> bool {
        let (group, level, now) = (self.threads[&to].group, self.level(to), self.clock[cpu]);
        let clocked = self.clocked.get(&(level, cpu)).copied().unwrap_or(0);
        let mut ready: BTreeMap<u64, u64> = BTreeMap::new();
        // A group keeps the turn that it had for this reason until that is over.
        let mut overdue = false;
        for t in here.iter().map(|id| &self.threads[id]) {
            if t.level() == level {
                overdue |= t.group == group && t.open().is_some_and(|turn| turn.overdue);
                let since = ready.entry(t.group).or_insert(t.ready_ns);
                *since = t.ready_ns.min(*since);
                let turn = self.waits.get(&(t.group, level, cpu));
                let since = turn.map_or(0, |wait| wait.last_turn_ns).max(t.ready_ns);
                if !t.pinned {
                    let longest = &mut self.tally.longest_neglect_ns;
                    *longest = now.saturating_sub(since).max(*longest);
                }
            }
        }
        let last = self.waits.get(&(group, level, cpu)).copied();
        let since = ready.get(&group).copied().unwrap_or(now);
        let since = since.max(last.unwrap_or_default().last_turn_ns);
        overdue |= clocked >= CLOCK_TURN_LIMIT && now.saturating_sub(since) >= GROUP_WAIT_NS;
        overdue &= chooses;
        let turn = self.threads[&to].open();
        let counts = turn.is_none_or(|turn| overdue && !turn.overdue);
        if counts {
            let clocked = if overdue { 0 } else { clocked + 1 };
            self.clocked.insert((level, cpu), clocked);
        }
        let crowd = ready.len() as u32;
        let mut late = None;
        for (id, since) in ready {
            let wait = self.waits.entry((id, level, cpu)).or_default();
            let waited = now.saturating_sub(since.max(wait.last_turn_ns));
            if waited < GROUP_WAIT_NS {
                (wait.passed, wait.crowd) = (0, 0);
            } else if id == group {
                self.tally.hit("turn of an overdue group");
            } else {
                wait.passed += u32::from(chooses && counts);
                wait.crowd = wait.crowd.max(crowd);
                if wait.passed > (CLOCK_TURN_LIMIT + 1) * wait.crowd {
                    late = Some(format!(
                        "group {id} waited {waited} ns and {} turns",
                        wait.passed
                    ));
                }
            }
        }
        if counts {
            let turn = Wait {
                last_turn_ns: now,
                ..Wait::default()
            };
            self.waits.insert((group, level, cpu), turn);
        }
        if let Some(detail) = late {
            self.fault(Oracle::Starvation, cpu, detail);
        }
        overdue
    }

    /// Thread `id` ends its turn. Whoever is ready beside it has waited one turn longer for the
    /// end of its own. Each of the others goes first once, and again only in a run: sixteen
    /// cancellations before an ordinary thread, and sixteen holders of locks before one that has
    /// none. Deadlines may go first for ever. Nobody is sent away more often than once for each
    /// CPU between two parts of a turn, and equals leave it no more than seventeen parts.
    fn turn_over(&mut self, cpu: usize, id: u64) {
        let (group, level) = (self.threads[&id].group, self.level(id));
        let mates = self.ids(|t| {
            let here = [Place::Queued(cpu), Place::Running(cpu)].contains(&t.place);
            here && t.group == group && t.level() == level
        });
        let any = |wanted: fn(&Seen) -> bool| mates.iter().any(|id| wanted(&self.threads[id]));
        let (cancels, holders) = (any(Seen::cancels), any(Seen::boosted));
        let timed = any(|t| matches!(t.want, Want::Timed(_)));
        let run = CANCEL_STREAK_LIMIT + 1;
        let moves = run * self.cpus.len() as u32;
        let mut late = None;
        for &mate in &mates {
            let patience = &mut self.seen(mate).patience;
            if mate == id || timed {
                *patience = Patience::default();
                continue;
            }
            patience.turns += 1;
            patience.crowd = patience.crowd.max(mates.len() as u32 - 1);
            patience.cancels |= cancels;
            patience.holders |= holders;
            let runs = [patience.cancels, patience.holders].map(|seen| if seen { run } else { 1 });
            let bound = (patience.crowd + 1) * runs[0] * runs[1] + patience.sent.min(moves);
            if patience.turns > bound {
                late = Some(format!("{mate} never ends a turn: {patience:?}"));
            }
        }
        if let Some(detail) = late {
            self.fault(Oracle::Starvation, cpu, detail);
        }
    }

    /// The current thread goes back to the queue, or stops when its budget is spent. If its turn
    /// is not over, it keeps its place and the rest of its slice. The turn stays its own then,
    /// unless it fell below the level at which it was chosen.
    fn leave(&mut self, cpu: usize, cur: Option<u64>, spent: bool, fell: bool) {
        let Some(id) = cur else { return };
        if !spent {
            self.tally.hit(if fell {
                "turn that ends below its level"
            } else {
                "turn cut short"
            });
            let t = self.seen(id);
            t.place = Place::Queued(cpu);
            t.turn = t.turn.take_if(|_| !fell);
            return;
        }
        self.turn_over(cpu, id);
        let (arrival, now) = (self.arrive(), self.clock[cpu]);
        let t = self.seen(id);
        t.slice_left = DEFAULT_TIMESLICE_NS;
        (t.turn, t.sweep) = (None, None);
        t.forget_wait();
        if t.left() != 0 {
            t.arrival = arrival;
            t.ready_ns = now;
            t.place = Place::Queued(cpu);
        } else if t.policy == ExhaustionPolicy::Throttle {
            t.place = Place::Throttled;
        } else {
            t.place = Place::Parked;
        }
    }

    /// Whether members of the last sweep of this group and level wait in `queue`.
    fn sweeping(&self, queue: usize, group: u64, level: u8) -> bool {
        self.threads.values().any(|t| {
            let waits = t.in_sweep() && t.place == Place::Queued(queue);
            waits && t.group == group && t.level() == level
        })
    }

    /// `to` leaves `queue` and runs on `cpu`. It begins a turn, or goes on with the one that is
    /// open. Everyone who waits there to cancel, and whom `cpu` could have taken, counts a turn
    /// that begins. Everyone there who has an open turn counts that somebody goes first.
    fn take(&mut self, cpu: usize, queue: usize, to: u64, overdue: bool) {
        let moves = queue != cpu;
        let theft = moves && !self.single(self.threads[&to].group);
        let t = &self.threads[&to];
        let (group, level, cancels) = (t.group, t.level(), t.cancels());
        // The holders of locks and the others take turns, by a rule of their own.
        let holds = t.boosted();
        let begins = t.open().is_none();
        let beside = begins && cancels && !t.in_sweep() && self.sweeping(queue, group, level);
        let new_sweep = begins && cancels && !t.in_sweep() && !beside;
        let peers =
            self.ids(|t| t.place == Place::Queued(queue) && t.group == group && t.level() == level);
        let crowd = peers.iter().filter(|id| self.threads[id].cancels());
        let crowd = crowd.count() as u32;
        let mut late = None;
        for id in peers.into_iter().filter(|&id| id != to) {
            let t = self.seen(id);
            if let Some(turn) = t.turn.as_mut().filter(|_| !theft) {
                turn.passed += 1;
            }
            if !t.cancels() {
                continue;
            }
            if new_sweep {
                t.sweep = Some(level);
            }
            let apart = holds != t.boosted();
            if begins && !(theft && t.pinned || apart) {
                t.waited += 1;
            }
            t.crowd = t.crowd.max(crowd);
            let bound = 2 * t.crowd + (2 * t.crowd).div_ceil(CANCEL_STREAK_LIMIT);
            if t.waited >= bound {
                late = Some(format!("{id} waited {} turns, bound {bound}", t.waited));
            }
        }
        if let Some(detail) = late {
            self.fault(Oracle::Starvation, cpu, detail);
        }
        let mut turn = self
            .seen(to)
            .turn
            .take()
            .filter(|_| !begins)
            .unwrap_or(Open {
                level,
                broke: false,
                whole: false,
                cancels: 0,
                passed: 0,
                overdue: false,
            });
        turn.overdue |= overdue;
        // It pays what is owed at the level at which it began.
        let pays = turn.level == level;
        let streak = (group, level, queue, theft, holds);
        let streak = self.streak.entry(streak).or_insert(0);
        if cancels {
            *streak += u32::from(begins);
        } else if pays {
            turn.cancels += std::mem::take(streak);
        }
        let broke = !cancels && pays && !turn.broke && turn.cancels >= CANCEL_STREAK_LIMIT;
        turn.broke |= broke;
        let count = (group, level, queue, theft);
        let run = self.holders.entry(count).or_insert(0);
        let long = *run >= CANCEL_STREAK_LIMIT;
        let whole = !holds && long && pays;
        turn.whole |= whole;
        if whole {
            *run = 0;
        } else if holds && begins {
            // After a long run nobody else was there.
            *run = if long { 1 } else { *run + 1 };
        }
        if !begins {
            self.tally.hit(if moves {
                "turn that goes on on another CPU"
            } else {
                "turn that goes on"
            });
        }
        if turn.passed >= CANCEL_STREAK_LIMIT {
            self.tally.hit("turn after sixteen others");
        }
        if holds {
            self.tally.hit("turn of a lock holder");
        }
        if new_sweep {
            self.tally.hit("sweep");
        }
        if beside {
            self.tally.hit("theft beside a sweep");
        }
        if broke {
            self.tally.hit("streak break");
        }
        if whole {
            self.tally.hit("turn after a run of lock holders");
        }
        let (arrival, now) = (self.arrive(), self.clock[cpu]);
        if moves && !theft && begins {
            // The group had this turn in the queue that it came from.
            let turn = Wait {
                last_turn_ns: now,
                ..Wait::default()
            };
            self.waits.insert((group, level, queue), turn);
        }
        let t = self.seen(to);
        t.place = Place::Running(cpu);
        t.last = cpu;
        t.sweep = t.sweep.filter(|&sweep| sweep != level);
        t.turn = Some(turn);
        t.moves = 0;
        (t.waited, t.crowd) = (0, 0);
        if moves {
            // It has a new place among those of this CPU.
            (t.arrival, t.ready_ns) = (arrival, now);
        }
        if queue != cpu && !self.threads[&to].asked.is_empty() {
            self.tally.hit("request that a thief takes along");
            self.told(to);
        }
    }

    /// Compare each group's service with its reference while the demand stays the same.
    fn weigh(&mut self, cpu: usize, now: u64) {
        let mut sets: BTreeMap<u64, BTreeSet<usize>> = BTreeMap::new();
        let mut levels = BTreeSet::new();
        for t in self.threads.values().filter(|t| t.left() != 0) {
            if let Place::Posted(c) | Place::Queued(c) | Place::Running(c) = t.place {
                sets.entry(t.group).or_default().insert(c);
                levels.insert(t.level());
            }
        }
        if levels.len() != 1 || sets.keys().any(|g| self.groups[g].cap.is_some()) {
            self.window = None;
            return;
        }
        let limit = i128::from(4 * (BALANCE_INTERVAL_NS + 2 * DEFAULT_TIMESLICE_NS))
            * self.cpus.len() as i128;
        let mut wide = Vec::new();
        match &mut self.window {
            Some(w) if w.sets == sets => {
                let elapsed = now - w.start;
                for (group, track) in &mut w.tracks {
                    let service = self.groups[group].service;
                    if let Some((got, due)) = track.follow(service, elapsed, limit) {
                        let detail = format!(
                            "group {group} got {got} ns in {elapsed} ns, due {due} ns, work on {sets:?}"
                        );
                        wide.push((Oracle::Share, cpu, detail));
                    }
                }
                for (part, track) in &mut w.parts {
                    let service = self.parts.get(part).copied().unwrap_or(0);
                    let (group, on) = *part;
                    if let Some((got, due)) = track.follow(service, elapsed, limit) {
                        let detail = format!(
                            "group {group} got {got} ns of CPU {on} in {elapsed} ns, due {due} ns"
                        );
                        wide.push((Oracle::Split, on, detail));
                    }
                }
                self.tally.longest_window_ns = self.tally.longest_window_ns.max(elapsed);
                if !w.parts.is_empty() {
                    self.tally.longest_split_ns = self.tally.longest_split_ns.max(elapsed);
                }
            }
            window => {
                let tracks = max_min(&sets, &self.groups, &self.cpus);
                let all: u128 = sets.keys().map(|g| u128::from(self.groups[g].weight)).sum();
                let mut parts = BTreeMap::new();
                let first = sets.values().next().cloned().unwrap_or_default();
                if sets.values().all(|set| *set == first) {
                    for part in sets
                        .keys()
                        .flat_map(|&g| first.iter().map(move |&c| (g, c)))
                    {
                        let (group, on) = part;
                        let capacity = u128::from(self.cpus[on].capacity);
                        let track = Track {
                            base: self.parts.get(&part).copied().unwrap_or(0),
                            gain: capacity * u128::from(self.groups[&group].weight),
                            per: all * u128::from(NOMINAL_CAPACITY),
                            low: 0,
                            high: 0,
                        };
                        parts.insert(part, track);
                    }
                }
                *window = Some(Window {
                    sets,
                    start: now,
                    tracks,
                    parts,
                });
            }
        }
        for (oracle, cpu, detail) in wide {
            self.fault(oracle, cpu, detail);
        }
    }

    /// The threads of `wide` may go to any CPU. From now on the group gets what it would have
    /// with work on all of them, whatever CPUs they came from.
    fn weigh_reach(&mut self, cpu: usize, now: u64, wide: u64) {
        let Some((start, track)) = &self.reach else {
            let mut sets: BTreeMap<u64, BTreeSet<usize>> = BTreeMap::new();
            for t in self.threads.values() {
                let own = sets.entry(t.group).or_default();
                own.extend(if t.group == wide {
                    0..self.cpus.len()
                } else {
                    t.last..t.last + 1
                });
            }
            let track = max_min(&sets, &self.groups, &self.cpus).remove(&wide);
            self.reach = track.map(|track| (now, track));
            return;
        };
        let (elapsed, group) = (now - start, &self.groups[&wide]);
        let served = u128::from(group.service - track.base);
        let due = u128::from(elapsed) * track.gain / track.per;
        if elapsed > 1_000 * MS && served.abs_diff(due) > due / 10 {
            let detail = format!("group {wide} got {served} ns in {elapsed} ns, due {due} ns");
            self.fault(Oracle::Share, cpu, detail);
        }
    }

    /// Compare what the scheduler records with what the history implies.
    fn audit(&mut self, cpu: usize, engine: &mut Engine) {
        let mut faults = Vec::new();
        for (&id, t) in &self.threads {
            let records = match engine {
                Engine::Whole(sched) => whole_records(sched, id),
                Engine::Shared(ports) => ports.records(id),
            };
            let places: Vec<_> = records.iter().map(|(place, _)| *place).collect();
            // Nothing is left of a thread that ended, once its stack is free.
            if places != [t.place] && !(t.place == Place::Gone && places.is_empty()) {
                let detail = format!("{id} is {places:?}, history says {:?}", t.place);
                faults.push((Oracle::State, detail));
            }
            for (_, rec) in records {
                let (left, lent) = match rec.budget {
                    // If the caller has lied about whose time that is, the bill will show it.
                    BudgetMode::Own { remaining_ns, .. } => (remaining_ns, t.lent),
                    BudgetMode::Donated {
                        caller_region: region,
                        caller_remaining_ns,
                        server_grace_ns: reserve,
                        caller_debt_ns: debt,
                        call_cancelled: over,
                    } => {
                        let lent = Lent {
                            region,
                            reserve,
                            debt,
                            over,
                        };
                        (caller_remaining_ns, Some(lent))
                    }
                };
                let due = t.granted - t.charged;
                if (left, rec.total_runtime_ns) != (due, t.units()) {
                    let detail = format!(
                        "{id} has {left} ns left after {} ns, history says {due} after {}",
                        rec.total_runtime_ns,
                        t.units()
                    );
                    faults.push((Oracle::Conservation, detail));
                }
                if lent != t.lent {
                    let detail = format!("{id} serves with {lent:?}, history says {:?}", t.lent);
                    faults.push((Oracle::Donation, detail));
                }
            }
        }
        for (&id, g) in &self.groups {
            let got = match engine {
                Engine::Whole(sched) => sched.group(id).map(|g| g.total_service_ns),
                Engine::Shared(ports) => ports.core.total_service_ns(id),
            };
            if got != Ok(g.service) {
                let detail = format!("group {id} was served {got:?}, history says {}", g.service);
                faults.push((Oracle::Conservation, detail));
            }
        }
        if let Engine::Whole(sched) = engine {
            if let Err(fault) = SchedulerOracle::verify(sched) {
                faults.push((Oracle::State, format!("{fault:?}")));
            }
            for (rq, &busy) in sched.cpus_slice().iter().zip(&self.busy) {
                if rq.total_dispatched_ns != busy {
                    let detail = format!(
                        "CPU busy {} ns, history says {busy}",
                        rq.total_dispatched_ns
                    );
                    faults.push((Oracle::Conservation, detail));
                }
            }
        }
        for (oracle, detail) in faults {
            self.fault(oracle, cpu, detail);
        }
    }
}

/// The weighted max-min share of the CPUs that each group can use. Repeatedly settle the
/// set of groups that has the least capacity for its weight beside those already settled.
fn max_min(
    sets: &BTreeMap<u64, BTreeSet<usize>>,
    groups: &BTreeMap<u64, GroupSeen>,
    cpus: &[CpuTopology],
) -> BTreeMap<u64, Track> {
    let reach = |chosen: &[u64]| -> u128 {
        let used: BTreeSet<usize> = chosen.iter().flat_map(|g| sets[g].clone()).collect();
        used.iter().map(|&c| u128::from(cpus[c].capacity)).sum()
    };
    let mut tracks = BTreeMap::new();
    let mut settled: Vec<u64> = Vec::new();
    loop {
        let rest: Vec<u64> = sets
            .keys()
            .copied()
            .filter(|g| !settled.contains(g))
            .collect();
        let mut tight: Option<(u128, u128, Vec<u64>)> = None;
        for mask in 1u32..1 << rest.len() {
            let chosen: Vec<u64> = (0..rest.len())
                .filter(|&i| mask & (1 << i) != 0)
                .map(|i| rest[i])
                .collect();
            let gain = reach(&[settled.clone(), chosen.clone()].concat()) - reach(&settled);
            let weight: u128 = chosen.iter().map(|g| u128::from(groups[g].weight)).sum();
            let better = tight.as_ref().is_none_or(|(g, w, set)| {
                (gain * w)
                    .cmp(&(g * weight))
                    .then(set.len().cmp(&chosen.len()))
                    == Ordering::Less
            });
            if better {
                tight = Some((gain, weight, chosen));
            }
        }
        let Some((gain, weight, chosen)) = tight else {
            return tracks;
        };
        for &g in &chosen {
            let track = Track {
                base: groups[&g].service,
                gain: gain * u128::from(groups[&g].weight),
                per: weight * u128::from(NOMINAL_CAPACITY),
                low: 0,
                high: 0,
            };
            tracks.insert(g, track);
        }
        settled.extend(chosen);
    }
}

/// What the scheduler is given in place of what the judge is told.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plant {
    None,
    /// Deadlines in the opposite order.
    Deadline,
    /// Ordinary threads where cancellations were asked for.
    Lane,
    /// Equal weights.
    Weight,
    /// A group counts once for each of its threads.
    Crowd,
    /// Each group has its whole share, but too much of some CPUs and too little of others.
    Split,
    /// A thread that serves a call on the budget of the caller has it as its own.
    Gift,
    /// One ns of budget too much.
    Grant,
    /// One interval of a running thread is charged twice.
    Charge,
    /// The wrong home node.
    Node,
    /// An exit where a thread only blocks.
    Stop,
    /// The threads of group 1 one level lower.
    Level,
    /// Threads that have to stay as threads that may move.
    Pin,
    /// Deadlines where cancellations were asked for.
    Urgent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Outcome {
    pub tally: Tally,
    pub first: Option<Divergence>,
}

/// The one record that `Scheduler` has of a thread, with the place that it names.
fn whole_records(sched: &Scheduler, id: u64) -> Vec<(Place, ThreadRecord)> {
    let place = |rec: &ThreadRecord| match (rec.state, rec.on_queue_cpu) {
        (ThreadState::Ready, Some(cpu)) => Place::Queued(cpu),
        (ThreadState::Ready, None) => rec.posted_to().map_or(Place::Gone, Place::Posted),
        (ThreadState::Running { cpu, .. }, _) => Place::Running(cpu),
        (ThreadState::Blocked, _) => Place::Parked,
        (ThreadState::Throttled, _) => Place::Throttled,
        (ThreadState::Exited, _) => Place::Gone,
    };
    let record = sched.thread(id).ok();
    record
        .map(|rec| (place(rec), rec.clone()))
        .into_iter()
        .collect()
}

/// A [`SchedCore`] with all its ports in one hand.
struct Ports {
    core: SchedCore,
    ports: Vec<CpuPort>,
    mask: AtomicIrqMask,
    /// When the last dispatch of each CPU wants the next one.
    due: Vec<Option<u64>>,
    /// The thread that blocked or ended on each CPU, until its registers are gone from there.
    stopped: Vec<Option<(u64, bool)>>,
}

impl Ports {
    fn at(mask: &AtomicIrqMask, cpu: usize) -> At<'_, AtomicIrqMask> {
        let hook = &NoopYield;
        At { cpu, mask, hook }
    }

    /// One dispatch, at the time `now` or without any time gone.
    fn turn(
        &mut self,
        cpu: usize,
        now: Option<u64>,
        gives_up: bool,
    ) -> Result<TickOutcome, SchedError> {
        let (at, port) = (Self::at(&self.mask, cpu), &mut self.ports[cpu]);
        let now = now.unwrap_or(port.now_ns());
        let mut budget = AllocBudget::unlimited();
        let mut outcome = if gives_up {
            self.core.yield_current(port, now, &mut budget, at)?
        } else {
            self.core.tick(port, now, &mut budget, at)?
        };
        let stopped = self.stopped[cpu].take();
        let (switches, due) = match &mut outcome.action {
            DispatchAction::Switch {
                from,
                next_deadline_ns,
                ..
            }
            | DispatchAction::Idle {
                from,
                next_deadline_ns,
            } => {
                let loaded = *from;
                // The registers of a thread that stopped before are still to be saved. For the
                // judge nothing ran. Whoever names another thread, or none, is wrong.
                if let Some((id, _)) = stopped {
                    *from = if loaded == Some(id) {
                        None
                    } else {
                        loaded.or(Some(id))
                    };
                }
                (
                    loaded.is_some() || port.current().is_some(),
                    *next_deadline_ns,
                )
            }
            DispatchAction::Continue {
                thread,
                lane,
                next_deadline_ns,
            } => {
                let (to, lane, due) = (*thread, *lane, *next_deadline_ns);
                // It stopped, and something let it go on before its registers were saved.
                if stopped == Some((to, false)) {
                    outcome.action = DispatchAction::Switch {
                        from: None,
                        to,
                        lane,
                        next_deadline_ns: due,
                    };
                }
                (false, due)
            }
        };
        if switches {
            self.core.switched(port, at)?;
        }
        self.due[cpu] = due;
        if let Some((id, true)) = stopped {
            self.core.reap(id, at)?;
        }
        Ok(outcome)
    }

    fn stop(&mut self, cpu: usize, gone: bool) -> Result<u64, SchedError> {
        let (at, port) = (Self::at(&self.mask, cpu), &mut self.ports[cpu]);
        let (now, id) = (port.now_ns(), port.current().map(|t| t.id));
        let id = id.ok_or(SchedError::WrongState)?;
        if gone {
            self.core.exit(port, now, at)?;
        } else {
            let seen = self.core.wakes_of(id, at)?;
            self.core.block(port, now, seen, false, at)?;
        }
        self.stopped[cpu] = Some((id, gone));
        Ok(id)
    }

    /// Wake a thread, or give it CPU time.
    fn wake(&mut self, id: u64, grant: Option<u64>) -> Wake {
        let mut state = || self.core.cell_of(id)?.record.map(|t| t.state);
        let stands = matches!(state(), Some(ThreadState::Blocked | ThreadState::Throttled));
        let at = Self::at(&self.mask, 0);
        let kick = match grant {
            Some(grant) => self.core.refill(id, grant, at)?,
            None => self.core.wake(id, at)?,
        };
        let sent = self.core.cell_of(id).and_then(|cell| cell.announced_to);
        Ok(sent.filter(|_| stands).map(|cpu| (cpu, kick.is_some())))
    }

    /// Every record of a thread, with its place. A cell that names another CPU than the one
    /// that has the record counts as a second record.
    fn records(&mut self, id: u64) -> Vec<(Place, ThreadRecord)> {
        let (mut all, mut on) = (Vec::new(), None);
        if let Some(cell) = self.core.cell_of(id) {
            on = cell.on;
            all.extend(cell.record.map(|t| {
                let place = match (t.state, cell.announced_to) {
                    (ThreadState::Ready, Some(cpu)) => Place::Posted(cpu),
                    (ThreadState::Blocked, _) => Place::Parked,
                    (ThreadState::Throttled, _) => Place::Throttled,
                    _ => Place::Gone,
                };
                (place, t.clone())
            }));
        }
        for (cpu, port) in self.ports.iter().enumerate() {
            let running = port.current().map(|t| (Place::Running(cpu), t));
            let ready = self
                .core
                .ready_on(cpu)
                .iter()
                .map(|t| (Place::Queued(cpu), t));
            let here = ready.chain(running).filter(|(_, t)| t.id == id);
            all.extend(here.map(|(place, t)| (place, t.clone())));
        }
        let astray = matches!(&all[..], [(place, _)] if place.on() != on);
        if astray {
            all.push((Place::Gone, all[0].1.clone()));
        }
        all
    }
}

enum Engine {
    Whole(Box<Scheduler<'static>>),
    Shared(Box<Ports>),
}

impl Engine {
    fn new(kind: Kind, cpus: &[CpuTopology], inbox: usize, groups: &[Group]) -> Self {
        let mut budget = AllocBudget::unlimited();
        match kind {
            Kind::Whole => {
                let mut sched =
                    Scheduler::try_new(cpus, inbox, &mut budget).expect("valid topology");
                for &(id, weight, cap) in groups {
                    let added = sched.add_group(id, weight, cap, &mut budget);
                    added.expect("a new group");
                }
                Self::Whole(Box::new(sched))
            }
            Kind::Shared => {
                let mut core =
                    SchedCore::try_new(cpus, inbox, 128, &mut budget).expect("valid topology");
                for &(id, weight, cap) in groups {
                    let added = core.add_group(id, weight, cap, &mut budget);
                    added.expect("a new group");
                }
                let ports = (0..cpus.len())
                    .map(|cpu| core.open_port(cpu, 0, &mut budget).expect("one port each"))
                    .collect();
                Self::Shared(Box::new(Ports {
                    core,
                    ports,
                    mask: AtomicIrqMask::new(false),
                    due: vec![None; cpus.len()],
                    stopped: vec![None; cpus.len()],
                }))
            }
        }
    }

    fn spawn(&mut self, spec: ThreadSpec) -> Result<(), SchedError> {
        match self {
            Self::Whole(sched) => {
                sched.spawn_thread(spec, &mut AllocBudget::unlimited(), &NoopYield)
            }
            Self::Shared(p) => p.core.spawn(&spec, Ports::at(&p.mask, 0)).map(|_| ()),
        }
    }

    fn tick(&mut self, cpu: usize, now: u64) -> Result<TickOutcome, SchedError> {
        match self {
            Self::Whole(sched) => {
                sched.on_timer_tick(cpu, now, &mut AllocBudget::unlimited(), &NoopYield)
            }
            Self::Shared(ports) => ports.turn(cpu, Some(now), false),
        }
    }

    fn dispatch(&mut self, cpu: usize) -> Result<DispatchAction, SchedError> {
        match self {
            Self::Whole(sched) => {
                sched.dispatch_cpu(cpu, &mut AllocBudget::unlimited(), &NoopYield)
            }
            Self::Shared(ports) => ports.turn(cpu, None, false).map(|outcome| outcome.action),
        }
    }

    fn yield_current(&mut self, cpu: usize, id: u64) -> Result<DispatchAction, SchedError> {
        match self {
            Self::Whole(sched) => {
                sched.yield_current(cpu, id, &mut AllocBudget::unlimited(), &NoopYield)
            }
            Self::Shared(ports) => ports.turn(cpu, None, true).map(|outcome| outcome.action),
        }
    }

    fn stop(&mut self, cpu: usize, gone: bool) -> Result<u64, SchedError> {
        let budget = &mut AllocBudget::unlimited();
        match self {
            Self::Whole(sched) if gone => sched.exit_current(cpu, budget, &NoopYield),
            Self::Whole(sched) => sched
                .block_current(cpu, false, budget, &NoopYield)
                .map(|(id, _)| id),
            Self::Shared(ports) => ports.stop(cpu, gone),
        }
    }

    fn wake(&mut self, id: u64) -> Wake {
        match self {
            Self::Whole(sched) => sched
                .wake_remote(id, &NoopYield)
                .map(|(cpu, ipi, _)| Some((cpu, ipi))),
            Self::Shared(ports) => ports.wake(id, None),
        }
    }

    fn refill(&mut self, id: u64, grant: u64) -> Wake {
        match self {
            Self::Whole(sched) => sched
                .refill_thread(id, grant, &NoopYield)
                .map(|wake| wake.map(|(cpu, ipi, _)| (cpu, ipi))),
            Self::Shared(ports) => ports.wake(id, Some(grant)),
        }
    }

    fn change(&mut self, id: u64, change: Change) -> Result<(), SchedError> {
        match (self, change) {
            (Self::Whole(sched), Change::Cancel(severity)) => sched.mark_cancel(id, severity),
            (Self::Whole(sched), Change::Boost(boost)) => sched.set_pi_boost(id, boost),
            (Self::Shared(p), Change::Cancel(severity)) => {
                let at = Ports::at(&p.mask, 0);
                p.core.mark_cancel(id, severity, at).map(|_| ())
            }
            (Self::Shared(p), Change::Boost(boost)) => {
                let at = Ports::at(&p.mask, 0);
                p.core.set_pi_boost(id, boost, at).map(|_| ())
            }
            (engine, Change::Grant(grant)) => engine.refill(id, grant).map(|_| ()),
        }
    }

    /// The thread that the last dispatch of a CPU sent to another one.
    fn sent(&mut self, cpu: usize) -> Option<(u64, usize)> {
        match self {
            Self::Whole(_) => None,
            Self::Shared(ports) => ports.ports[cpu].take_sent(),
        }
    }

    fn due(&self, cpu: usize) -> Option<u64> {
        match self {
            Self::Whole(sched) => sched.compute_next_deadline(cpu).ok().flatten(),
            Self::Shared(ports) => ports.due[cpu],
        }
    }
}

/// Id, weight and number of virtual CPUs.
type Group = (u64, u64, Option<usize>);

/// Added to the group of a thread on a CPU with an odd number, for [`Plant::Split`].
const ODD_CPUS: u64 = 100;

struct Bench {
    engine: Engine,
    judge: Judge,
    rng: DetRng,
    plant: Plant,
    next_id: u64,
    /// The longest time until a CPU looks again.
    longest_ns: u64,
}

impl Bench {
    fn new(
        kind: Kind,
        cpus: &[CpuTopology],
        inbox: usize,
        groups: &[Group],
        (seed, plant): (u64, Plant),
        only: Option<Oracle>,
    ) -> Self {
        let mut judge = Judge::new(kind, cpus, inbox, only);
        let mut given = groups.to_vec();
        for (id, weight, cap) in &mut given {
            judge.group(*id, *weight, *cap);
            if plant == Plant::Weight {
                *weight = 100;
            }
        }
        Self {
            engine: Engine::new(kind, cpus, inbox, &given),
            judge,
            rng: DetRng::new(seed.wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15)),
            plant,
            next_id: 1,
            longest_ns: 10 * MS,
        }
    }

    fn below(&mut self, limit: u64) -> u64 {
        // The low bits of this generator are its weakest.
        (self.rng.next_u64() >> 16) % limit
    }

    fn refused(&mut self, cpu: usize, what: &str, error: SchedError) {
        let detail = format!("{what} refused: {error:?}");
        self.judge.fault(Oracle::State, cpu, detail);
    }

    fn spawn(&mut self, told: ThreadSpec) {
        let mut given = told;
        match self.plant {
            Plant::Deadline => given.deadline_ns = told.deadline_ns.map(|d| (1 << 62) - d),
            Plant::Lane if told.lane == LaneKind::Cancel => given.lane = LaneKind::Ready,
            Plant::Urgent if told.lane == LaneKind::Cancel => {
                (given.lane, given.deadline_ns) = (LaneKind::Timed, Some(0));
            }
            Plant::Node => given.home_node ^= 1,
            Plant::Level if told.group == 1 => given.base_priority -= 1,
            Plant::Pin => given.pinned = false,
            Plant::Split if told.initial_cpu % 2 == 1 => given.group += ODD_CPUS,
            Plant::Gift => {
                if let BudgetMode::Donated {
                    caller_remaining_ns,
                    ..
                } = told.budget
                {
                    given.budget = BudgetMode::Own {
                        remaining_ns: caller_remaining_ns,
                        exhaustion: ExhaustionPolicy::Throttle,
                    };
                }
            }
            Plant::Grant => {
                if let BudgetMode::Own { remaining_ns, .. } = &mut given.budget {
                    *remaining_ns += 1;
                }
            }
            _ => {}
        }
        self.spawn_as(told, given);
    }

    fn spawn_as(&mut self, told: ThreadSpec, given: ThreadSpec) {
        let cpu = told.initial_cpu;
        let shared = self.judge.kind == Kind::Shared;
        let full = shared && self.judge.posts[cpu] == self.judge.inbox;
        match self.engine.spawn(given) {
            Ok(()) if !full => self.judge.spawned(&told),
            Err(SchedError::InboxFull) if full => {
                self.judge.tally.hit("spawn refused by a full inbox");
            }
            got => {
                let detail = format!("spawn: {got:?}, full inbox: {full}");
                self.judge.fault(Oracle::State, cpu, detail);
            }
        }
    }

    fn tick(&mut self, cpu: usize, now: u64) {
        match self.engine.tick(cpu, now) {
            Ok(outcome) => self.judge.ticked(cpu, now, &outcome),
            Err(error) => self.refused(cpu, "tick", error),
        }
        self.follow(cpu);
        if self.plant == Plant::Charge && now > 20 * MS && self.judge.running(cpu).is_some() {
            self.plant = Plant::None;
            if let Engine::Whole(sched) = &mut self.engine
                && let Err(error) = sched.charge_running(cpu, 1_000)
            {
                self.refused(cpu, "charge", error);
            }
        }
    }

    fn dispatch(&mut self, cpu: usize) {
        match self.engine.dispatch(cpu) {
            Ok(action) => self.judge.turned(cpu, false, &action),
            Err(error) => self.refused(cpu, "dispatch", error),
        }
        self.follow(cpu);
    }

    fn follow(&mut self, cpu: usize) {
        if let Some((id, to)) = self.engine.sent(cpu) {
            self.judge.sent(cpu, id, to);
        }
    }

    fn yield_now(&mut self, cpu: usize) {
        let Some(id) = self.judge.running(cpu) else {
            return;
        };
        match self.engine.yield_current(cpu, id) {
            Ok(action) => {
                self.judge.tally.hit("yield");
                self.judge.turned(cpu, true, &action);
            }
            Err(error) => self.refused(cpu, "yield", error),
        }
        self.follow(cpu);
    }

    fn stop(&mut self, cpu: usize, gone: bool) {
        if self.judge.running(cpu).is_none() {
            return;
        }
        match self.engine.stop(cpu, gone || self.plant == Plant::Stop) {
            Ok(id) => self.judge.stopped(cpu, id, gone),
            Err(error) => self.refused(cpu, "stop", error),
        }
    }

    fn wake(&mut self, id: u64) {
        let got = self.engine.wake(id);
        self.judge.woken(id, got);
    }

    fn pick(&mut self, wanted: impl Fn(&Seen) -> bool) -> Option<u64> {
        let ids = self.judge.ids(wanted);
        let n = self.below(ids.len().max(1) as u64) as usize;
        ids.get(n).copied()
    }

    /// The next timer: on time, late, or early for no reason.
    fn next_tick(&mut self, cpu: usize, now: u64) -> u64 {
        let due = self.engine.due(cpu);
        let next = match (due, self.below(8)) {
            (Some(at), 0..=4) => at,
            (Some(at), 5 | 6) => at.saturating_add(self.below(MS)),
            _ => now + self.below(2 * MS),
        };
        next.clamp(now + 1, now + self.longest_ns)
    }

    /// One seeded operation of the mixed campaign, then a dispatch that must notice it.
    fn mix(&mut self, cpu: usize, now: u64) {
        self.tick(cpu, now);
        let live = |t: &Seen| t.place != Place::Gone;
        // Nobody can add to the time of a caller.
        let own = |t: &Seen| live(t) && t.lent.is_none();
        match self.below(16) {
            0 | 1 => self.stop(cpu, false),
            2 => self.yield_now(cpu),
            3 => self.stop(cpu, true),
            4..=6 => {
                if let Some(id) = self.pick(|t| t.place == Place::Parked) {
                    self.wake(id);
                }
            }
            7 => {
                // Whoever insists fills an inbox. `SchedCore` posts once for each thread.
                let insists = self.below(4) == 0;
                let shared = self.judge.kind == Kind::Shared;
                if insists && shared {
                    for id in self.judge.ids(live) {
                        self.wake(id);
                        if own(&self.judge.threads[&id]) {
                            self.grant(id, 1);
                        }
                    }
                } else if let Some(id) = self.pick(live) {
                    let times = if insists { self.judge.inbox + 1 } else { 1 };
                    for _ in 0..times {
                        self.wake(id);
                    }
                }
            }
            8..=10 => self.spawn_any(now),
            11 => {
                if let Some(id) = self.pick(live) {
                    let severity = self.below(4) as u8;
                    self.change(id, Change::Cancel(severity));
                }
            }
            12 => {
                if let Some(id) = self.pick(live) {
                    let boost = Some(self.below(7) as u8).filter(|b| *b > 3);
                    self.change(id, Change::Boost(boost));
                }
            }
            _ => {
                let poor = self.pick(|t| own(t) && t.left() == 0);
                if let Some(id) = poor.or_else(|| self.pick(own)) {
                    let grant = 1 + self.below(8 * MS);
                    self.grant(id, grant);
                }
            }
        }
        self.dispatch(cpu);
    }

    fn grant(&mut self, id: u64, grant: u64) {
        let got = self.engine.refill(id, grant);
        self.judge.refilled(id, grant, got);
    }

    fn change(&mut self, id: u64, change: Change) {
        let got = self.engine.change(id, change);
        self.judge.asked(id, change, got);
    }

    fn spawn_any(&mut self, now: u64) {
        let cpus = self.judge.cpus.len() as u64;
        // A server without a reserve is finished, and nothing wakes it again.
        let live = |t: &Seen| t.place != Place::Gone && (t.lent.is_none() || t.left() != 0);
        if self.judge.ids(live).len() as u64 >= 6 * cpus {
            return;
        }
        let lane = [LaneKind::Cancel, LaneKind::Timed, LaneKind::Ready][self.below(3) as usize];
        let exhaustion = [
            ExhaustionPolicy::Throttle,
            ExhaustionPolicy::Cancel,
            ExhaustionPolicy::Fail,
        ][self.below(3) as usize];
        let remaining_ns = if self.below(2) == 0 {
            1 << 40
        } else {
            MS + self.below(12 * MS)
        };
        let budget = if self.below(6) == 0 {
            BudgetMode::Donated {
                caller_region: 2,
                caller_remaining_ns: 1 + self.below(8 * MS),
                server_grace_ns: 1 + self.below(6 * MS),
                caller_debt_ns: 0,
                call_cancelled: false,
            }
        } else {
            BudgetMode::Own {
                remaining_ns,
                exhaustion,
            }
        };
        let told = ThreadSpec {
            id: self.next_id,
            home_region: 1,
            group: 1 + self.below(3),
            base_priority: if self.below(4) == 0 { 5 } else { 4 },
            budget_ceiling: 7,
            lane,
            deadline_ns: (lane == LaneKind::Timed).then_some(now + self.below(20 * MS)),
            cancel_severity: self.below(4) as u8,
            initial_cpu: self.below(cpus) as usize,
            home_node: self.below(2) as usize,
            pinned: self.below(3) == 0,
            budget,
        };
        self.next_id += 1;
        self.spawn(told);
    }
}

/// Run `step` for every timer of every virtual CPU until `end`, or until a rule is broken.
fn drive(
    bench: Bench,
    seed: u64,
    end: u64,
    step: impl Fn(&mut Bench, usize, u64) + Sync,
) -> Result<Outcome, String> {
    let cpus = bench.judge.cpus.len();
    let mode = if seed.is_multiple_of(2) {
        ScheduleMode::Uniform
    } else {
        ScheduleMode::pct(2, 1024).map_err(|e| format!("PCT mode: {e:?}"))?
    };
    let state = Mutex::new(bench);
    let lock = || state.lock().expect("a campaign step panicked");
    cpu::explore_with_mode(cpus, mode, seed, 1 << 20, |vcpu| {
        while vcpu.tick() < end {
            let (id, now) = (vcpu.id(), vcpu.tick());
            let next = {
                let mut bench = lock();
                if bench.judge.first.is_some() {
                    return Ok(());
                }
                step(&mut bench, id, now);
                let Bench { judge, engine, .. } = &mut *bench;
                judge.audit(id, engine);
                bench.next_tick(id, now)
            };
            vcpu.sleep_until(next)?;
        }
        Ok(())
    })
    .map_err(|stop| format!("fos-lab stopped: {stop:?}"))?;
    let judge = state.into_inner().map_err(|e| e.to_string())?.judge;
    Ok(Outcome {
        tally: judge.tally,
        first: judge.first,
    })
}

/// Pairs of cache siblings, one pair per node, with unequal cores.
fn machine(cpus: usize) -> Vec<CpuTopology> {
    (0..cpus)
        .map(|c| CpuTopology {
            capacity: [1024, 512, 1536, 1024][c % 4],
            ..CpuTopology::uniform(c, c / 2, c / 2)
        })
        .collect()
}

fn busy_thread(id: u64, group: u64, lane: LaneKind, cpu: usize) -> ThreadSpec {
    ThreadSpec {
        id,
        home_region: 1,
        group,
        base_priority: 4,
        budget_ceiling: 7,
        lane,
        deadline_ns: None,
        cancel_severity: 0,
        initial_cpu: cpu,
        home_node: 0,
        pinned: true,
        budget: BudgetMode::Own {
            remaining_ns: 1 << 50,
            exhaustion: ExhaustionPolicy::Throttle,
        },
    }
}

/// Every operation in seeded order on two to four CPUs. Group 3 may use one or two slots of
/// [`Scheduler`]. [`SchedCore`] hands the slots round among the CPUs, which this judge does not
/// know. [`race`] checks that.
pub fn churn(kind: Kind, seed: u64, plant: Plant, only: Option<Oracle>) -> Result<Outcome, String> {
    let cpus = 2 + (seed % 3) as usize;
    let cap = (kind == Kind::Whole).then_some(1 + (seed / 3 % 2) as usize);
    let groups = [(1, 100, None), (2, 300, None), (3, 200, cap)];
    let bench = Bench::new(kind, &machine(cpus), 4, &groups, (seed, plant), only);
    drive(bench, seed, 400 * MS, |bench, cpu, now| {
        bench.mix(cpu, now);
    })
}

/// Pinned threads that never block, in phases of two seconds. Seed 0 confines the lighter
/// group to one of two CPUs. Seed 1 confines it to one of four, then lets it spread out. In seed 2
/// one group has 97 threads on one of four CPUs and one on each other CPU, beside four threads of an
/// equal group (§8.3). Other seeds draw weights, CPUs and phases, and a CPU with up to 24 threads
/// for each group. In their last phase all groups are busy everywhere.
pub fn hold(kind: Kind, seed: u64, plant: Plant, only: Option<Oracle>) -> Result<Outcome, String> {
    const PHASE: u64 = 2_000 * MS;
    /// All threads arrive on their CPUs before the first turn.
    const INBOX: usize = 128;
    /// For each group a CPU, and how many threads it has there. On any other CPU it has one.
    type Crowds = Vec<(usize, u64)>;
    /// The groups that are busy, each with a CPU where it is.
    type Busy = BTreeSet<(u64, usize)>;
    let everywhere = |g: u64, n: usize| (0..n).map(move |c| (g, c));
    let mut rng = DetRng::new(seed.wrapping_mul(0x2545_f491_4f6c_dd1d));
    let mut draw = |limit: u64| (rng.next_u64() >> 16) % limit;
    let (topology, weights, phases, crowds): (Vec<_>, Vec<u64>, Vec<Busy>, Crowds) = match seed {
        0 => (
            vec![CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)],
            vec![100, 300],
            vec![BTreeSet::from([(1, 0), (2, 0), (2, 1)])],
            vec![(0, 1); 2],
        ),
        1 | 2 => {
            let wide: BTreeSet<_> = everywhere(1, 4).chain(everywhere(2, 4)).collect();
            let narrow = everywhere(2, 4).chain([(1, 0)]).collect();
            let (phases, crowd) = if seed == 1 {
                (vec![narrow, wide], 1)
            } else {
                (vec![wide], 97)
            };
            (
                (0..4).map(|c| CpuTopology::uniform(c, 0, 0)).collect(),
                vec![100, 100],
                phases,
                vec![(0, crowd), (0, 1)],
            )
        }
        _ => {
            let cpus = 2 + draw(3) as usize;
            let groups = 2 + draw(3);
            let weights = (0..groups)
                .map(|_| [50, 100, 200, 300, 700][draw(5) as usize])
                .collect();
            let phases = (0..3)
                .map(|phase| {
                    (1..=groups)
                        .flat_map(|g| everywhere(g, cpus))
                        .filter(|_| draw(2) == 0 || phase == 2)
                        .collect()
                })
                .collect();
            let crowds = (0..groups)
                .map(|_| (draw(cpus as u64) as usize, [1, 2, 8, 24][draw(4) as usize]))
                .collect();
            (machine(cpus), weights, phases, crowds)
        }
    };
    let groups: Vec<Group> = (1..).zip(weights).map(|(g, w)| (g, w, None)).collect();
    let mut bench = Bench::new(kind, &topology, INBOX, &groups, (seed, plant), only);
    let other: Vec<Group> = match plant {
        Plant::Crowd => {
            let threads = crowds.iter().map(|(_, n)| n + topology.len() as u64 - 1);
            let counted = groups.iter().zip(threads);
            counted.map(|(&(g, w, cap), n)| (g, w * n, cap)).collect()
        }
        Plant::Split => {
            let halves = groups.iter().flat_map(|&(g, w, cap)| {
                let (even, odd) = if g % 2 == 1 { (3 * w, w) } else { (w, 3 * w) };
                [(g, even, cap), (g + ODD_CPUS, odd, cap)]
            });
            halves.collect()
        }
        _ => Vec::new(),
    };
    if !other.is_empty() {
        bench.engine = Engine::new(kind, &topology, INBOX, &other);
    }
    for (&(g, ..), &(home, crowd)) in groups.iter().zip(&crowds) {
        for cpu in 0..topology.len() {
            let first = g * 1_000 + cpu as u64 * 100;
            for id in first..first + if cpu == home { crowd } else { 1 } {
                bench.spawn(busy_thread(id, g, LaneKind::Ready, cpu));
            }
        }
    }
    let end = PHASE * phases.len() as u64;
    drive(bench, seed, end, |bench, cpu, now| {
        let phase = &phases[((now / PHASE) as usize).min(phases.len() - 1)];
        let back =
            |t: &Seen| t.place == Place::Parked && t.last == cpu && phase.contains(&(t.group, cpu));
        for id in bench.judge.ids(back) {
            bench.wake(id);
        }
        bench.tick(cpu, now);
        while let Some(id) = bench.judge.running(cpu)
            && !phase.contains(&(id / 1_000, cpu))
        {
            bench.stop(cpu, false);
            bench.dispatch(cpu);
        }
    })
}

/// No CPU is ever idle, so no thread is stolen. Each CPU has a group of its own that stays there.
/// The threads of one more group are spread out by the seed. One of them has to stay, and the
/// others may move. Where a heavy group stays, the clocks give the spread one no turn, because it
/// gets its share elsewhere. After one second it has to have the share that it can reach.
pub fn roam(kind: Kind, seed: u64, plant: Plant, only: Option<Oracle>) -> Result<Outcome, String> {
    let mut rng = DetRng::new(seed.wrapping_add(1).wrapping_mul(0x2545_f491_4f6c_dd1d));
    let mut draw = |limit: u64| (rng.next_u64() >> 16) % limit;
    let cpus = 2 + draw(3) as usize;
    let topology: Vec<_> = (0..cpus)
        .map(|c| CpuTopology::uniform(c, c / 2, c / 2))
        .collect();
    let wide = cpus as u64 + 1;
    let groups: Vec<Group> = (1..=wide)
        .map(|g| (g, [100, 300, 700][draw(3) as usize], None))
        .collect();
    let mut bench = Bench::new(kind, &topology, 8, &groups, (seed, plant), only);
    for (cpu, group) in (0..cpus).zip(1..) {
        bench.spawn(busy_thread(group, group, LaneKind::Ready, cpu));
    }
    // In every other seed all of them begin on one CPU.
    let (first, spread) = (draw(cpus as u64), seed % 2 * cpus as u64);
    for id in 0..wide + 1 {
        let cpu = (first + draw(spread.max(1))) % cpus as u64;
        let mut told = busy_thread(100 + id, wide, LaneKind::Ready, cpu as usize);
        told.pinned = id == 0;
        bench.spawn(told);
    }
    drive(bench, seed, 3_000 * MS, |bench, cpu, now| {
        bench.tick(cpu, now);
        if now >= 1_000 * MS {
            bench.judge.weigh_reach(cpu, now, wide);
        }
    })
}

/// Five cancellations that never finish beside one ordinary thread on CPU 0, while CPU 1 runs
/// another ordinary thread of the same group. `demoted` gives the scheduler one of the five
/// as an ordinary thread.
pub fn flood(
    kind: Kind,
    seed: u64,
    demoted: bool,
    only: Option<Oracle>,
) -> Result<Outcome, String> {
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let groups = [(1, 100, None)];
    let mut bench = Bench::new(kind, &cpus, 8, &groups, (seed, Plant::None), only);
    for id in 1..=5 {
        let told = busy_thread(id, 1, LaneKind::Cancel, 0);
        let mut given = told;
        if demoted && id == 1 {
            given.lane = LaneKind::Ready;
        }
        bench.spawn_as(told, given);
    }
    bench.spawn(busy_thread(6, 1, LaneKind::Ready, 0));
    bench.spawn(busy_thread(7, 1, LaneKind::Ready, 1));
    drive(bench, seed, 1_000 * MS, |bench, cpu, now| {
        bench.tick(cpu, now);
    })
}

/// A group whose threads always have work, cancelled ones and ordinary ones. Beside them is one
/// that goes first, the holder of a lock or a cancelled one. It sleeps after a moment and comes
/// back soon, so it cuts the turns of the others short. In every other seed a thread of a higher
/// level does so too, and in some there is a second group. In half of the seeds the others often
/// give up their turns, so that even a long run of them ends in time. In every third seed there
/// is one more CPU with such a thread, and the others may move: whoever is cut short here is
/// taken there, and back. Some holders give their lock back while they run and soon have another.
pub fn nap(kind: Kind, seed: u64, plant: Plant, only: Option<Oracle>) -> Result<Outcome, String> {
    /// It goes first at its level on the first CPU.
    const FIRST: u64 = 1;
    /// So does this one on the other CPU.
    const SECOND: u64 = 2;
    /// It is of a higher level.
    const ABOVE: u64 = 3;
    let mut rng = DetRng::new(seed.wrapping_add(1).wrapping_mul(0x2545_f491_4f6c_dd1d));
    let mut draw = |limit: u64| (rng.next_u64() >> 16) % limit;
    let groups = [(1, 100, None), (2, [50, 100, 300][draw(3) as usize], None)];
    let cpus = [0, 1].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
    let two = seed % 3 == 2;
    let cpus = &cpus[..1 + usize::from(two)];
    let mut bench = Bench::new(kind, cpus, 8, &groups, (seed, plant), only);
    // Between two CPUs a turn can have more than sixteen parts.
    bench.longest_ns = if two { MS / 8 } else { MS / 2 };
    let holds = draw(2) == 0;
    let napping = [FIRST, SECOND];
    let napping = &napping[..cpus.len()];
    for (cpu, &id) in napping.iter().enumerate() {
        let mut first = busy_thread(id, 1, LaneKind::Cancel, cpu);
        if holds {
            (first.lane, first.base_priority) = (LaneKind::Ready, 3);
        }
        bench.spawn(first);
        if holds {
            bench.tick(cpu, 0);
            bench.change(id, Change::Boost(Some(4)));
        }
    }
    // Three of one kind, or a cancelled one and two others. A cancelled one that goes first needs
    // ordinary threads beside it.
    let both = draw(2) == 0;
    let one = [LaneKind::Ready, LaneKind::Cancel][usize::from(holds) * draw(2) as usize];
    let other = if both { LaneKind::Cancel } else { one };
    let hurry = draw(2) == 0;
    // Alone between two CPUs, a thread is taken to and fro.
    let count = if two { 1 + draw(3) as usize } else { 3 };
    for (id, lane) in [(10, one), (11, one), (12, other)].into_iter().take(count) {
        let mut thread = busy_thread(id, 1, lane, 0);
        thread.pinned = !two;
        bench.spawn(thread);
    }
    let returns = holds && draw(2) == 0;
    if seed % 2 == 1 {
        let mut above = busy_thread(ABOVE, 1 + draw(2), LaneKind::Ready, 0);
        above.base_priority = 5;
        bench.spawn(above);
    }
    if draw(3) == 0 {
        bench.spawn(busy_thread(20, 2, LaneKind::Ready, 0));
    }
    drive(bench, seed, 400 * MS, |bench, cpu, now| {
        bench.tick(cpu, now);
        let first = napping[cpu];
        if returns && bench.below(8) == 0 {
            let has = bench.judge.threads[&first].boosted();
            if !has || bench.judge.running(cpu) == Some(first) {
                bench.change(first, Change::Boost((!has).then_some(4)));
            }
        }
        if bench.judge.running(cpu).is_some_and(|id| id <= ABOVE) && bench.below(4) != 0 {
            bench.stop(cpu, false);
        } else {
            for id in bench.judge.ids(|t| t.place == Place::Parked) {
                // The higher level comes less often, or nobody else would run.
                if bench.below(if id == ABOVE { 16 } else { 2 }) == 0 {
                    bench.wake(id);
                }
            }
            let runs = bench.judge.running(cpu).is_some();
            if hurry && runs && bench.below(2) == 0 {
                return bench.yield_now(cpu);
            }
        }
        bench.dispatch(cpu);
    })
}

// Several virtual CPUs inside one `SchedCore` at the same time.

/// What the caller of the scheduler, or the observer, does wrong on purpose in a race.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Slip {
    None,
    /// Some interrupts between CPUs do not arrive.
    Kick,
    /// No interrupt arrives while a thread runs.
    Busy,
    /// A CPU reports the switch before it has saved the registers.
    Switched,
    /// A thread looks for letters first and reads its wake count after that.
    Seen,
    /// A slot counts as left while its thread still runs.
    Slot,
    /// Some CPU time that was promised never comes.
    Grant,
    /// Interrupts are masked before the call, as under another lock.
    Mask,
    /// The clock stands still, so no slice ends.
    Clock,
    /// A CPU that leaves the region of another one half clean does not tell that one.
    Rest,
    /// Nobody hears that a CPU wants help with cleanup.
    Help,
    /// A CPU leaves a slot and does not say so, though it believes that it did.
    Unsaid,
    /// The observer reads a generation that is one too low for a new thread in a slot.
    Kept,
    /// Some wakes of a thread that does not sleep yet count as sent, and the scheduler never hears of them.
    Unheard,
    /// The scheduler hears of some wakes twice, and the observer writes down one.
    Twice,
}

/// What the threads of a race do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scene {
    /// They come, block and end, and anything can change from outside.
    Mixed,
    /// None sleeps before the end, and nothing changes from outside. Then every thread has to get
    /// its turns.
    Crowd,
    /// None sleeps before the end or leaves its CPU, and there are fewer slots than CPUs. Only
    /// the locks change that a thread holds and somebody waits for.
    Holders,
}

/// How fast a race goes on.
struct Pace {
    /// A thread runs for fewer steps than this before its CPU dispatches again.
    burst: u64,
    /// One of so many dispatches begins with a change from outside.
    dispatches: u64,
    /// One of so many looks of an idle CPU makes one.
    looks: u64,
}

impl Scene {
    /// Holders run long and their locks change seldom. A CPU that misses the call for its slot
    /// would else look by itself before the others can see it.
    const fn pace(self) -> Pace {
        let (burst, dispatches, looks) = match self {
            Self::Holders => (24, 12, 64),
            Self::Mixed | Self::Crowd => (6, 3, 4),
        };
        Pace {
            burst,
            dispatches,
            looks,
        }
    }
}

/// The interrupt mask of a virtual CPU. Every lock of the scheduler masks once, so the depth is
/// the number of locks that the CPU holds or asks for.
#[derive(Default)]
struct Nest {
    depth: Cell<u32>,
    worst: Cell<u32>,
}

impl IrqMask for Nest {
    fn save_and_mask(&self) -> bool {
        let depth = self.depth.get();
        self.depth.set(depth + 1);
        self.worst.set(self.worst.get().max(depth + 1));
        depth != 0
    }

    fn restore(&self, _prev_masked: bool) {
        self.depth.set(self.depth.get() - 1);
    }

    fn is_masked(&self) -> bool {
        self.depth.get() != 0
    }
}

/// A thread as the observer of a race knows it.
#[derive(Clone, Debug, Default)]
struct Runner {
    group: u64,
    pinned: bool,
    /// The CPU that it was spawned on, and its own level.
    cpu: usize,
    level: u8,
    /// The level of whoever waits for a lock of it, how many ask for a change of that just now,
    /// and whether two did so at once. Then only the scheduler knows who was last.
    boost: Option<u8>,
    asks: u32,
    crossed: bool,
    unsure: bool,
    /// It had a boost at some time.
    lent: bool,
    /// Its spawn has returned, so others may name it.
    known: bool,
    ended: bool,
    /// Letters sent to it, and those that it has read.
    mail: u64,
    read: u64,
    /// It went to sleep, and nobody has woken it since.
    sleeps: bool,
    /// The CPU that has its registers.
    on: Option<usize>,
    last: Option<usize>,
    registers: u64,
    /// How many dispatches each CPU had done when the thread last became ready.
    ready: Option<Vec<u64>>,
    /// Dispatches of all CPUs since then.
    waited: u64,
}

impl Runner {
    /// Its level, and whether that is one that somebody has lent to it.
    fn strength(&self) -> (u8, bool) {
        let lent = self.boost.filter(|level| *level > self.level);
        (lent.unwrap_or(self.level), lent.is_some())
    }
}

/// What a thread does, as far as its callers can tell.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Life {
    Unborn,
    /// Ready, in an inbox or in a queue.
    Awake,
    Runs(CpuId),
    Asleep,
    /// Without CPU time until the next grant.
    Short,
    Ended,
    Gone,
}

/// One call about a thread, with its answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Call {
    Spawn,
    Wake(Result<(), SchedError>),
    Refill(Result<(), SchedError>),
    /// The thread asks how often it was woken.
    Reads(u64),
    /// It wants to sleep, with that count. The answer `false` says that a wake has come since.
    Blocks(u64, bool),
    /// A dispatch gives it the CPU, leaves it there, or takes it away.
    Given,
    Kept,
    Taken,
    /// A dispatch finds that its CPU time is spent.
    Spent,
    Exits,
    Reaped,
}

/// A call of this CPU, and between which two moments of the race it took effect.
#[derive(Clone, Copy, Debug)]
struct Said {
    began: u64,
    ended: u64,
    cpu: CpuId,
    call: Call,
}

/// What is known of a thread's own CPU time. Nobody counts it here.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Time {
    /// It may have some.
    Unknown,
    /// A grant has come since it last blocked or had none, so it may go on.
    Granted,
    /// It has none until the next grant.
    Nothing,
}

/// What a thread has to be now, and how often it was woken. The spawn is the first time.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Expected {
    life: Life,
    wakes: u64,
    time: Time,
}

impl Expected {
    /// What the call may leave behind, or nothing if its answer is wrong here. `policy` says what
    /// happens to a thread whose CPU time is spent. A thread without one never gets there.
    fn after(self, said: &Said, policy: Option<ExhaustionPolicy>) -> Vec<Self> {
        use Life::{Asleep, Awake, Ended, Gone, Runs, Short, Unborn};
        let here = self.life == Runs(said.cpu);
        let becomes = |life| vec![Self { life, ..self }];
        let has = |life, time| Self { life, time, ..self };
        let woken = |life| Self {
            life,
            wakes: self.wakes + 1,
            ..self
        };
        let dry = policy.map(|policy| match policy {
            ExhaustionPolicy::Throttle => Short,
            _ => Asleep,
        });
        match (said.call, self.life) {
            (Call::Spawn, Unborn) => vec![woken(Awake)],
            // Only the scheduler knows whether it has time left just now.
            (Call::Wake(Ok(())), Asleep) if dry == Some(Short) => {
                vec![woken(Awake), woken(Short)]
            }
            (Call::Wake(Ok(())), Asleep) if self.time != Time::Nothing => vec![woken(Awake)],
            (Call::Wake(Ok(())), Awake | Runs(_) | Short) => vec![woken(self.life)],
            (Call::Wake(Err(SchedError::InboxFull)), Asleep) => vec![self],
            (Call::Wake(Err(SchedError::BudgetExhausted)), Asleep)
                if dry == Some(Asleep) && self.time != Time::Granted =>
            {
                vec![has(Asleep, Time::Nothing)]
            }
            (Call::Refill(Ok(())), Short) => vec![has(Awake, Time::Granted)],
            (Call::Refill(Ok(())), Awake | Runs(_) | Asleep) => {
                vec![has(self.life, Time::Granted)]
            }
            (Call::Refill(Err(SchedError::InboxFull)), Awake | Runs(_) | Short)
            | (Call::Wake(Err(SchedError::WrongState)), Ended)
            | (Call::Refill(Err(SchedError::WrongState)), Ended)
            | (Call::Wake(Err(SchedError::InvalidThread)), Gone)
            | (Call::Refill(Err(SchedError::InvalidThread)), Gone) => vec![self],
            (Call::Reads(count), _) if here && count == self.wakes => vec![self],
            // It may have used up what it was granted before.
            (Call::Blocks(count, true), _) if here && count == self.wakes => {
                vec![has(Asleep, Time::Unknown)]
            }
            (Call::Blocks(count, false), _) if here && count != self.wakes => vec![self],
            (Call::Given, Awake) => becomes(Runs(said.cpu)),
            (Call::Kept, _) if here => vec![self],
            (Call::Taken, _) if here => becomes(Awake),
            // Only a grant that has come since the last time keeps it awake.
            (Call::Spent, _) if here => {
                let stops = dry.map(|dry| has(dry, Time::Nothing));
                let goes_on = has(Awake, Time::Unknown);
                let goes_on = stops
                    .filter(|_| self.time == Time::Granted)
                    .map(|_| goes_on);
                stops.into_iter().chain(goes_on).collect()
            }
            (Call::Exits, _) if here => becomes(Ended),
            (Call::Reaped, Ended) => becomes(Gone),
            _ => Vec::new(),
        }
    }
}

/// All calls about one thread, whichever CPU they came from.
#[derive(Default)]
struct History {
    policy: Option<ExhaustionPolicy>,
    calls: Vec<Said>,
}

impl History {
    /// Look for an order in which each call takes effect at one moment between its begin and its
    /// end, and in which every answer is right. The result is how many calls had one of another
    /// CPU beside them, or the first call that fits into no order, and when it ended.
    fn judge(&self) -> Result<u64, (u64, String)> {
        let mut moments: Vec<_> = (self.calls.iter().enumerate())
            .flat_map(|(i, said)| [(said.began, i, false), (said.ended, i, true)])
            .collect();
        moments.sort_unstable();
        let mut contested = 0;
        // The calls that are under way. For each state that the thread can be in, those of them
        // that have taken effect already.
        let mut open: Vec<usize> = Vec::new();
        let born = Expected {
            life: Life::Unborn,
            wakes: 0,
            time: Time::Unknown,
        };
        let mut can_be = BTreeSet::from([(Vec::<usize>::new(), born)]);
        for (moment, i, ends) in moments {
            if !ends {
                open.push(i);
                continue;
            }
            let cpu = self.calls[i].cpu;
            contested += u64::from(open.iter().any(|&j| self.calls[j].cpu != cpu));
            let mut tried = can_be.clone();
            let mut next: Vec<_> = can_be.iter().cloned().collect();
            let mut fits = BTreeSet::new();
            while let Some((mut done, state)) = next.pop() {
                if let Some(at) = done.iter().position(|&j| j == i) {
                    done.remove(at);
                    fits.insert((done, state));
                    continue;
                }
                for &j in open.iter().filter(|j| !done.contains(j)) {
                    for state in state.after(&self.calls[j], self.policy) {
                        let mut done = done.clone();
                        done.push(j);
                        done.sort_unstable();
                        if tried.insert((done.clone(), state)) {
                            next.push((done, state));
                        }
                    }
                }
            }
            if fits.is_empty() {
                let Said { cpu, call, .. } = &self.calls[i];
                let expected: BTreeSet<_> = can_be.iter().map(|(_, state)| state).collect();
                let detail = format!("at {moment}: CPU {cpu} says {call:?}, expected {expected:?}");
                return Err((moment, detail));
            }
            open.retain(|&j| j != i);
            can_be = fits;
        }
        Ok(contested)
    }
}

/// Short histories of one thread, written by hand. Two of each name begin with the same calls, and then
/// the last one is right once and wrong once. The result says whether the right one fits, and whether
/// exactly the wrong one is refused.
pub fn judge_answers() -> Vec<(&'static str, bool, bool)> {
    use Call::{Blocks, Exits, Given, Kept, Reads, Reaped, Refill, Spawn, Spent, Taken, Wake};
    use SchedError::{BudgetExhausted, InboxFull, InvalidThread, WrongState};
    const WOKEN: Call = Wake(Ok(()));
    const GRANTED: Call = Refill(Ok(()));
    let cancel = Some(ExhaustionPolicy::Cancel);
    let throttle = Some(ExhaustionPolicy::Throttle);
    let runs = [(0, Spawn), (0, Given)];
    let after = |more: &[(CpuId, Call)]| [&runs[..], more].concat();
    let sleeps = after(&[(0, Blocks(1, true))]);
    let ended = after(&[(0, Exits)]);
    let spent = after(&[(0, Spent)]);
    let rows = [
        ("unborn", None, vec![], (0, Spawn), (0, Given)),
        ("spawn-twice", None, after(&[]), (0, Kept), (1, Spawn)),
        ("given", None, vec![(0, Spawn)], (1, Given), (1, Kept)),
        ("one-cpu", None, after(&[]), (0, Kept), (1, Given)),
        ("kept", None, after(&[]), (0, Kept), (1, Kept)),
        ("taken", None, after(&[]), (0, Taken), (1, Taken)),
        (
            "count",
            None,
            after(&[(1, WOKEN)]),
            (0, Reads(2)),
            (0, Reads(1)),
        ),
        (
            "count-elsewhere",
            None,
            after(&[]),
            (0, Reads(1)),
            (1, Reads(1)),
        ),
        (
            "blocks-elsewhere",
            None,
            after(&[]),
            (0, Blocks(1, true)),
            (1, Blocks(1, true)),
        ),
        (
            "blocks",
            None,
            after(&[]),
            (0, Blocks(1, true)),
            (0, Blocks(1, false)),
        ),
        (
            "wake-seen",
            None,
            after(&[(1, WOKEN)]),
            (0, Blocks(1, false)),
            (0, Blocks(1, true)),
        ),
        ("asleep", None, sleeps.clone(), (1, WOKEN), (1, Given)),
        (
            "no-limit-asleep",
            None,
            sleeps.clone(),
            (1, WOKEN),
            (1, Wake(Err(BudgetExhausted))),
        ),
        (
            "needs-no-inbox",
            None,
            after(&[]),
            (1, WOKEN),
            (1, Wake(Err(InboxFull))),
        ),
        (
            "lives",
            None,
            after(&[]),
            (1, WOKEN),
            (1, Wake(Err(InvalidThread))),
        ),
        (
            "grant-in-time",
            cancel,
            after(&[]),
            (1, GRANTED),
            (1, Refill(Err(WrongState))),
        ),
        (
            "full-inbox",
            None,
            sleeps,
            (1, Wake(Err(InboxFull))),
            (1, Refill(Err(InboxFull))),
        ),
        ("exits", None, after(&[]), (0, Exits), (1, Exits)),
        (
            "ended",
            None,
            ended.clone(),
            (1, Wake(Err(WrongState))),
            (1, WOKEN),
        ),
        (
            "grant-too-late",
            None,
            ended.clone(),
            (1, Refill(Err(WrongState))),
            (1, GRANTED),
        ),
        ("ends-twice", None, ended.clone(), (0, Reaped), (0, Exits)),
        ("reaped-early", None, after(&[]), (0, Taken), (0, Reaped)),
        (
            "gone",
            None,
            [ended, vec![(0, Reaped)]].concat(),
            (1, Wake(Err(InvalidThread))),
            (1, Wake(Err(WrongState))),
        ),
        ("no-limit", None, after(&[]), (0, Kept), (0, Spent)),
        (
            "spent-elsewhere",
            cancel,
            after(&[]),
            (0, Spent),
            (1, Spent),
        ),
        (
            "throttled",
            throttle,
            spent.clone(),
            (1, GRANTED),
            (1, Given),
        ),
        (
            "throttled-wake",
            throttle,
            spent.clone(),
            (1, WOKEN),
            (1, Wake(Err(BudgetExhausted))),
        ),
        (
            "spent",
            cancel,
            spent.clone(),
            (1, Wake(Err(BudgetExhausted))),
            (1, WOKEN),
        ),
        (
            "granted",
            cancel,
            [spent, vec![(1, GRANTED)]].concat(),
            (1, WOKEN),
            (1, Wake(Err(BudgetExhausted))),
        ),
        (
            "spent-twice",
            cancel,
            after(&[(1, GRANTED), (0, Spent), (0, Given), (0, Spent)]),
            (1, Wake(Err(BudgetExhausted))),
            (0, Given),
        ),
    ];
    let judge = |policy, calls: Vec<(u64, u64, CpuId, Call)>| {
        let calls = calls.into_iter().map(|(began, ended, cpu, call)| Said {
            began,
            ended,
            cpu,
            call,
        });
        let calls = calls.collect();
        History { policy, calls }
            .judge()
            .map_err(|(moment, _)| moment)
    };
    let one_by_one = |mut calls: Vec<(CpuId, Call)>, last| {
        calls.push(last);
        let timed = (1..).zip(calls);
        let timed = timed.map(|(n, (cpu, call))| (2 * n - 1, 2 * n, cpu, call));
        timed.collect::<Vec<_>>()
    };
    let mut results = Vec::new();
    for (name, policy, before, right, wrong) in rows {
        let end = 2 * (before.len() as u64 + 1);
        let fits = judge(policy, one_by_one(before.clone(), right)).is_ok();
        let refused = judge(policy, one_by_one(before, wrong)) == Err(end);
        results.push((name, fits, refused));
    }
    // CPU 0 wants to sleep and is told that a wake has come. That is right as long as the call that
    // sends the wake may have begun before, and wrong if it began when CPU 0 had its answer.
    let beside = |began, ended| {
        let mut calls = one_by_one(vec![(0, Spawn)], (0, Given));
        calls.extend([(6, 7, 0, Blocks(1, false)), (began, ended, 1, WOKEN)]);
        judge(None, calls)
    };
    results.push(("beside", beside(5, 8) == Ok(1), beside(8, 9) == Err(7)));
    results
}

/// A region whose cleanup has a place on a CPU, as the observer knows it.
#[derive(Clone, Debug)]
struct Dirt {
    work: FinalizerWork,
    /// The CPU that has the place.
    home: usize,
    /// Nobody has it while someone asks for a change.
    ticket: Option<FinalizerTicket>,
    closed: bool,
    /// The CPU that cleans it now.
    cleans: Option<usize>,
    /// The CPU that closed it, or helped and left it, and has not told the others yet.
    leaves: Option<usize>,
    /// How many dispatches each CPU had done when it was closed or a helper last left it.
    since: Vec<u64>,
    /// What the cleanup still takes.
    needs_ns: u64,
}

impl Dirt {
    /// Nobody cleans it, and whoever should know of it has been told.
    fn waits(&self) -> bool {
        self.closed && self.cleans.is_none() && self.leaves.is_none()
    }
}

#[derive(Clone, Debug, Default)]
struct RacingCpu {
    /// In a call of the scheduler, or between two calls that belong together.
    inside: bool,
    kicked: bool,
    /// The thread whose code runs here.
    executes: Option<u64>,
    /// The scheduler wants this CPU to look again at once.
    again: bool,
    /// It asks for a region to clean, and the answer is not written down yet.
    asks: bool,
    /// It cleans a region.
    cleans: bool,
    dispatches: u64,
    /// Those after which a thread that ever had a boost runs here, in a group with a cap.
    lent_turns: u32,
    /// The numbers of its last two dispatches after which it cleaned nothing. After each of
    /// them it calls for help with what waits.
    asked: [u64; 2],
    /// While it sleeps: how many dispatches each CPU had done when it began.
    asleep: Option<Vec<u64>>,
}

/// What the observer writes down, between two steps of a virtual CPU and never during one.
#[derive(Default)]
struct Account {
    runners: BTreeMap<u64, Runner>,
    cpus: Vec<RacingCpu>,
    regions: BTreeMap<usize, Dirt>,
    /// For each slot of a group, the last thread that ran in it and the generation that it had.
    tenures: BTreeMap<(u64, usize), (u64, u64)>,
    /// What was asked about each thread, also about those that are gone.
    histories: BTreeMap<u64, History>,
    /// Begins and ends of calls so far.
    moments: u64,
    next_region: usize,
    next_id: u64,
    /// Changes from outside that are still to come.
    changes_left: u64,
    /// Wakes and refills that a full inbox has refused. Someone tries them again.
    owed: usize,
    granted: u64,
    remaining: u64,
    charged: u64,
    runtime: u64,
    tally: Tally,
    fault: Option<String>,
}

struct Race {
    core: SchedCore,
    account: Mutex<Account>,
    clock: AtomicU64,
    /// For each group, how many of its threads may run at once.
    caps: Vec<(u64, Option<usize>)>,
    scene: Scene,
    /// Many threads begin on one CPU, whose queue has to grow. Memory is often short.
    many: bool,
    /// All CPUs are on one node, so each may take what waits anywhere.
    one_node: bool,
    patience: u64,
    slip: Slip,
}

/// How many dispatches of all CPUs a thread in a crowd may wait. All others of its group can be
/// before it. For each of them the group may first have to be overdue and then let both groups
/// have the turns that the clocks give. In a crowd a slice is two dispatches long.
fn patience(cpus: usize, threads: usize) -> u64 {
    let overdue = 2 * GROUP_WAIT_NS / DEFAULT_TIMESLICE_NS;
    let turns = 2 * u64::from(CLOCK_TURN_LIMIT + 1);
    (threads / 2) as u64 * (overdue + 2 * turns * cpus as u64)
}

fn crowd_size(cpus: usize) -> usize {
    2 * cpus + 2
}

impl Account {
    fn blame(&mut self, detail: impl FnOnce() -> String) {
        if self.fault.is_none() {
            self.fault = Some(detail());
        }
    }

    fn dispatches(&self) -> Vec<u64> {
        self.cpus.iter().map(|cpu| cpu.dispatches).collect()
    }

    fn moment(&mut self) -> u64 {
        self.moments += 1;
        self.moments
    }

    /// Every call about a thread has to fit into one order of its calls. This looks at whole
    /// histories, so it comes last, and only if nothing else is wrong.
    fn judge_histories(&mut self) {
        if self.fault.is_some() {
            return;
        }
        let mut first: Option<(u64, String)> = None;
        for (id, history) in &self.histories {
            match history.judge() {
                Ok(contested) => {
                    let counts = &mut self.tally.counts;
                    let calls = history.calls.len() as u64;
                    *counts.entry("call that fits its thread").or_insert(0) += calls;
                    let beside = "call beside another one for its thread";
                    *counts.entry(beside).or_insert(0) += contested;
                }
                Err((moment, detail)) if first.as_ref().is_none_or(|(at, _)| moment < *at) => {
                    first = Some((moment, format!("{id} does not fit {detail}")));
                }
                Err(_) => {}
            }
        }
        self.fault = first.map(|(_, detail)| detail);
    }

    /// Whoever sent something to the thread has come back from the scheduler.
    fn became_ready(&mut self, id: u64) {
        let now = self.dispatches();
        if let Some(t) = self.runners.get_mut(&id)
            && ((t.sleeps && t.mail > t.read) || t.ready.is_some())
        {
            t.sleeps = false;
            t.waited = 0;
            t.ready = Some(now);
        }
    }

    fn executing(&self, group: u64) -> usize {
        let ids = self.cpus.iter().filter_map(|cpu| cpu.executes);
        ids.filter(|id| self.runners[id].group == group).count()
    }

    /// The regions of CPU `me` that another one could clean, and for each CPU that sleeps and
    /// has no interrupt on its way, since when.
    fn could_help(&self, me: usize) -> (Vec<usize>, Vec<Option<Vec<u64>>>) {
        let mine = self.regions.iter();
        let mine = mine.filter(|(_, r)| r.home == me && r.waits() && !r.work.pinned);
        let sleeps = |cpu: &RacingCpu| {
            let free = !cpu.kicked && !cpu.inside;
            cpu.asleep.clone().filter(|_| free)
        };
        (
            mine.map(|(&id, _)| id).collect(),
            self.cpus.iter().map(sleeps).collect(),
        )
    }

    /// CPU `me` has asked for a region to clean and has sent its interrupts. What it leaves and
    /// others could do needs one of those that slept all the time.
    fn judge_call(&mut self, me: usize, (regions, slept): (Vec<usize>, Vec<Option<Vec<u64>>>)) {
        let (left, sleep) = self.could_help(me);
        let mut others = self.cpus.iter().enumerate().filter(|(cpu, _)| *cpu != me);
        let quiet = others.all(|(_, cpu)| !cpu.inside && !cpu.kicked);
        let nobody = quiet && slept == sleep && sleep.iter().any(Option::is_some);
        if let Some(id) = regions.iter().find(|id| nobody && left.contains(id)) {
            let state = format!(
                "region {id} of CPU {me} is not clean, and no CPU that sleeps is called. {:?} {:?}",
                self.regions, self.cpus
            );
            self.blame(|| state);
        }
    }

    /// Whoever leaves a region to a CPU that sleeps wakes it. That holds whatever the others do,
    /// unless one of them asks for a region just now. The answer is whether it is so.
    fn judge_left(&mut self) -> bool {
        let asks = self.cpus.iter().any(|cpu| cpu.asks);
        let forgotten = self.regions.iter().find(|(_, region)| {
            let owner = &self.cpus[region.home];
            !asks && region.waits() && owner.asleep.is_some() && !owner.kicked
        });
        let Some((id, region)) = forgotten else {
            return true;
        };
        let state = format!(
            "region {id} of CPU {0} is not clean while CPU {0} sleeps. {1:?} {2:?}",
            region.home, self.regions, self.cpus
        );
        self.blame(|| state);
        false
    }
}

impl Race {
    fn account(&self) -> MutexGuard<'_, Account> {
        self.account
            .lock()
            .expect("a virtual CPU of this race panicked")
    }

    /// Nothing new comes, and threads end when they run.
    fn closing(&self, seen: &Account) -> bool {
        if self.scene == Scene::Crowd {
            seen.dispatches().iter().sum::<u64>() > 2 * self.patience
        } else {
            seen.changes_left == 0
        }
    }

    fn over(&self) -> bool {
        let seen = self.account();
        let empty = seen.runners.is_empty() && seen.regions.is_empty();
        seen.fault.is_some() || (empty && self.closing(&seen))
    }

    /// Whether a CPU without a thread may take a ready one of this group now. In a group with
    /// one slot the turn can belong to a thread that has to stay where it is. Then the slot
    /// waits for the CPU of that thread.
    fn may_move(&self, seen: &Account, group: u64) -> bool {
        let cap = self.caps.iter().find(|(id, _)| *id == group);
        let cap = cap.and_then(|(_, cap)| *cap);
        let stays = |t: &Runner| t.group == group && t.pinned && t.ready.is_some();
        cap.is_none_or(|cap| seen.executing(group) < cap)
            && !(cap == Some(1) && seen.runners.values().any(stays))
    }

    /// The holder of a lock does not wait for a slot beside a weaker thread that has one, once
    /// every CPU has looked. Whether a run of holders has used up its debt only the scheduler
    /// knows, so this judges each CPU as long as it cannot have had such a run. A thread that may
    /// move can wait on any CPU and bring the run of another one along, so this judges only the
    /// scene in which all of them stay.
    fn judge_holders(&self, seen: &mut Account) {
        let moves = |cpu: &RacingCpu| cpu.inside || cpu.kicked || cpu.again;
        if self.scene != Scene::Holders || seen.cpus.iter().any(moves) {
            return;
        }
        let fresh = |t: &Runner| seen.cpus[t.cpu].lent_turns < CANCEL_STREAK_LIMIT;
        let mut waits = 0;
        let mut fault = None;
        for (id, t) in &seen.runners {
            let cap = self.caps.iter().find(|(group, _)| *group == t.group);
            let (level, lent) = t.strength();
            let holds = lent && !t.unsure && t.ready.is_some() && fresh(t);
            let Some(cap) = cap.and_then(|(_, cap)| *cap).filter(|_| holds) else {
                continue;
            };
            let own = &seen.cpus[t.cpu];
            // It would run at once if it had a slot.
            let next = match own.executes.map(|id| &seen.runners[&id]) {
                Some(cur) => cur.group != t.group && !cur.unsure && cur.strength().0 < level,
                None => own.asleep.is_some(),
            };
            let running = seen.cpus.iter().filter_map(|cpu| cpu.executes);
            let taken: Vec<_> = running
                .filter(|id| seen.runners[id].group == t.group)
                .collect();
            if !next || taken.len() < cap {
                continue;
            }
            waits += 1;
            let weaker = taken.iter().find(|id| {
                let other = &seen.runners[id];
                !other.unsure && fresh(other) && other.strength() < (level, true)
            });
            if let Some(other) = weaker {
                fault = Some(format!(
                    "{id} holds a lock and waits for the slot of {other}. {:?} {:?}",
                    seen.runners, seen.cpus
                ));
            }
        }
        if waits != 0 {
            seen.tally.hit("lock holder waits for a slot");
        }
        if let Some(fault) = fault {
            seen.blame(|| fault);
        }
    }

    /// `me` sleeps. When no CPU is inside the scheduler and no interrupt is on its way, nothing
    /// may wait that could go on.
    fn rest(&self, seen: &mut Account, me: usize) {
        if !seen.judge_left() {
            return;
        }
        let busy = seen.owed != 0 || seen.cpus.iter().any(|cpu| cpu.inside || cpu.kicked);
        let Some(began) = seen.cpus[me].asleep.clone().filter(|_| !busy) else {
            return;
        };
        let all = seen.cpus.iter().all(|cpu| cpu.asleep.is_some());
        let mut fault = None;
        for (id, t) in &seen.runners {
            if t.sleeps && t.mail > t.read {
                fault = Some(format!("{id} sleeps and has {} letters", t.mail - t.read));
            }
            let Some(ready) = &t.ready else { continue };
            // A CPU that is busy may first have to come round to the thread.
            let came_round = seen.cpus.iter().enumerate().all(|(cpu, other)| {
                (other.executes.is_none() && !other.cleans)
                    || other.dispatches >= ready[cpu].max(began[cpu]) + 2
            });
            let can_run = self.one_node && !t.pinned && self.may_move(seen, t.group);
            if all || (can_run && came_round) {
                fault = Some(format!(
                    "{id} is ready while CPU {me} sleeps, all asleep: {all}"
                ));
            }
        }
        // Its own CPU may be busy. Then one that sleeps has to help, if it may.
        for (id, region) in &seen.regions {
            let home = region.home;
            let owner = &seen.cpus[home];
            let sleeps = owner.asleep.is_some();
            let called = owner.asked[0] > region.since[home].max(began[home]);
            let waits = region.closed && region.cleans.is_none();
            if waits && (sleeps || (called && !region.work.pinned)) {
                fault = Some(format!(
                    "region {id} of CPU {home} is not clean while CPU {me} sleeps, all: {all}"
                ));
            }
        }
        if let Some(fault) = fault {
            let state = format!(
                "{fault}. {:?} {:?} {:?}",
                seen.runners, seen.regions, seen.cpus
            );
            seen.blame(|| state);
        }
    }
}

/// One virtual CPU of a race.
struct Racer<'a> {
    race: &'a Race,
    at: At<'a, Nest>,
    rng: DetRng,
    /// Threads that still need a wake, and a refill before it if there is a grant.
    owed: Vec<(u64, u64)>,
    /// The slot of a thread that has blocked, until its CPU says that it has left it, and the thread.
    leaves: Option<(SlotRelinquishToken, u64)>,
    /// The last slot of which this CPU has said so.
    left: Option<(SlotRelinquishToken, u64)>,
    /// A call has gone straight to the other thread, and this CPU has not loaded that yet. With
    /// the moment at which it began.
    goes_on: Option<(u64, TickOutcome)>,
}

impl Racer<'_> {
    fn below(&mut self, limit: u64) -> u64 {
        (self.rng.next_u64() >> 16) % limit
    }

    fn pause(&self, point: &'static str) {
        self.at.hook.yield_at(point);
    }

    /// Something holds this CPU up for as long as the others need for a dispatch or two, as
    /// an NMI could. Between two steps in the wrong order that is when the mistake shows.
    fn linger(&self, point: &'static str, pauses: usize) {
        for _ in 0..pauses {
            self.pause(point);
        }
    }

    fn cpu<R>(&self, change: impl FnOnce(&mut RacingCpu) -> R) -> R {
        change(&mut self.race.account().cpus[self.at.cpu])
    }

    fn kick(&mut self, cpus: CpuSet) {
        let count = self.race.account().cpus.len();
        for cpu in (0..count).filter(|cpu| cpus >> cpu & 1 != 0) {
            let lost = match self.race.slip {
                Slip::Kick => self.below(4) == 0,
                Slip::Busy => self.race.account().cpus[cpu].executes.is_some(),
                _ => false,
            };
            if !lost {
                self.race.account().cpus[cpu].kicked = true;
            }
        }
    }

    /// A call begins now.
    fn begins(&self) -> u64 {
        self.race.account().moment()
    }

    /// The call about this thread that began then has come back with an answer.
    fn said(&self, id: u64, began: u64, call: Call) {
        let mut seen = self.race.account();
        let said = Said {
            began,
            ended: seen.moment(),
            cpu: self.at.cpu,
            call,
        };
        seen.histories.entry(id).or_default().calls.push(said);
    }

    fn owe(&mut self, id: u64, grant: u64) {
        self.owed.push((id, grant));
        self.race.account().owed += 1;
    }

    /// Judge the answer to something that was asked for thread `id`.
    fn answered(&mut self, id: u64, what: &str, got: Result<Option<CpuId>, SchedError>) -> bool {
        match got {
            Ok(cpu) => {
                self.race.account().became_ready(id);
                self.kick(cpu.map_or(0, |cpu| 1 << cpu));
            }
            Err(SchedError::InboxFull) => self.race.account().tally.hit("refused by a full inbox"),
            Err(error) => {
                let mut seen = self.race.account();
                if seen.runners.get(&id).is_some_and(|t| !t.ended) {
                    seen.blame(|| format!("{what} of {id}: {error:?}"));
                }
            }
        }
        got.is_ok()
    }

    fn wake(&mut self, id: u64) {
        let awake = |t: &Runner| !t.sleeps;
        let unheard = self.race.slip == Slip::Unheard
            && self.race.account().runners.get(&id).is_some_and(awake)
            && self.below(4) == 0;
        let began = self.begins();
        let got = if unheard {
            Ok(None)
        } else {
            self.race.core.wake(id, self.at)
        };
        self.said(id, began, Call::Wake(got.map(|_| ())));
        if self.race.slip == Slip::Twice && got.is_ok() && self.below(4) == 0 {
            let again = self.race.core.wake(id, self.at);
            self.kick(again.ok().flatten().map_or(0, |cpu| 1 << cpu));
        }
        if got == Err(SchedError::BudgetExhausted) {
            return self.owe(id, 1 + MS);
        }
        self.answered(id, "wake", got);
        if got == Err(SchedError::InboxFull) {
            self.owe(id, 0);
        }
    }

    /// Another thread waits for a lock of this one, or no longer does.
    fn lend(&mut self, id: u64, boost: Option<u8>) {
        if let Some(t) = self.race.account().runners.get_mut(&id) {
            t.asks += 1;
            t.crossed |= t.asks > 1;
            t.lent = true;
        }
        let got = self.race.core.set_pi_boost(id, boost, self.at);
        let took = self.answered(id, "boost", got);
        if let Some(t) = self.race.account().runners.get_mut(&id) {
            t.asks -= 1;
            if t.crossed {
                t.unsure = true;
            } else if took {
                (t.boost, t.unsure) = (boost, false);
            }
            t.crossed &= t.asks != 0;
        }
    }

    fn write_to(&mut self, id: u64) {
        if let Some(t) = self.race.account().runners.get_mut(&id) {
            t.mail += 1;
        }
        self.wake(id);
    }

    fn grant(&mut self, id: u64, grant: u64) -> bool {
        let lost = self.race.slip == Slip::Grant && self.below(4) == 0;
        let began = self.begins();
        let got = if lost {
            Ok(None)
        } else {
            self.race.core.refill(id, grant, self.at)
        };
        self.said(id, began, Call::Refill(got.map(|_| ())));
        if got.is_ok() {
            self.race.account().granted += grant;
        }
        self.answered(id, "refill", got)
    }

    fn pay_debts(&mut self) {
        for (id, grant) in std::mem::take(&mut self.owed) {
            self.race.account().owed -= 1;
            if grant == 0 || self.grant(id, grant) {
                self.wake(id);
            } else if self.race.account().runners.contains_key(&id) {
                self.owe(id, grant);
            }
        }
    }

    /// Spawn a thread, `here` if it has to stay on this CPU.
    fn spawn(&mut self, group: u64, budget: u64, here: bool) {
        let cpus = self.race.account().cpus.len() as u64;
        let id = {
            let mut seen = self.race.account();
            seen.next_id += 1;
            seen.next_id
        };
        let any = self.below(cpus) as usize;
        let cpu = if here { self.at.cpu } else { any };
        let pinned = self.below(4) == 0 || here;
        let spec = ThreadSpec {
            base_priority: match self.race.scene {
                Scene::Mixed => 4 + u8::from(self.below(4) == 0),
                Scene::Crowd => 4,
                Scene::Holders => 3 + self.below(3) as u8,
            },
            pinned,
            budget: BudgetMode::Own {
                remaining_ns: budget,
                exhaustion: match self.below(3) {
                    0 => ExhaustionPolicy::Cancel,
                    1 => ExhaustionPolicy::Fail,
                    _ => ExhaustionPolicy::Throttle,
                },
            },
            ..busy_thread(id, group, LaneKind::Ready, cpu)
        };
        // The spawn counts as a first letter that wakes it.
        let runner = Runner {
            group,
            pinned,
            cpu,
            level: spec.base_priority,
            mail: 1,
            sleeps: true,
            ..Runner::default()
        };
        // Nobody runs for 2^40 ns in a race, so only a small budget can be spent.
        let policy = match spec.budget {
            BudgetMode::Own { exhaustion, .. } if budget < 1 << 40 => Some(exhaustion),
            _ => None,
        };
        let history = History {
            policy,
            calls: Vec::new(),
        };
        self.race.account().runners.insert(id, runner);
        self.race.account().histories.insert(id, history);
        let began = self.begins();
        let got = self.race.core.spawn(&spec, self.at);
        if got.is_ok() {
            self.said(id, began, Call::Spawn);
        }
        if self.answered(id, "spawn", got) {
            let mut seen = self.race.account();
            seen.granted += budget;
            if let Some(t) = seen.runners.get_mut(&id) {
                t.known = true;
            }
        } else {
            self.race.account().runners.remove(&id);
        }
    }

    /// Another thread or a device asks for something.
    fn meddle(&mut self) {
        {
            let mut seen = self.race.account();
            if seen.changes_left == 0 {
                drop(seen);
                return self.close_region();
            }
            seen.changes_left -= 1;
        }
        let mixed = self.race.scene == Scene::Mixed;
        if mixed && self.below(3) == 0 {
            return self.change_region();
        }
        let ids: Vec<u64> = {
            let seen = self.race.account();
            let known = seen.runners.iter().filter(|(_, t)| t.known && !t.ended);
            known.map(|(&id, _)| id).collect()
        };
        let kind = if mixed { self.below(8) } else { 6 };
        if ids.is_empty() || (kind == 0 && ids.len() < 8) {
            let group = 1 + self.below(self.race.caps.len() as u64);
            let budget = [1 << 40, 3 * MS][self.below(2) as usize];
            return self.spawn(group, budget, false);
        }
        let id = ids[self.below(ids.len() as u64) as usize];
        match kind {
            1..=4 => self.write_to(id),
            5 => {
                let grant = 1 + self.below(MS);
                self.grant(id, grant);
            }
            6 => {
                let boost = Some(self.below(7) as u8).filter(|b| *b > 3);
                self.lend(id, boost);
            }
            _ => {
                let severity = self.below(4) as u8;
                let got = self.race.core.mark_cancel(id, severity, self.at);
                self.answered(id, "cancel", got);
            }
        }
    }

    /// A region opens, takes its place along to another CPU, closes, or someone waits for it.
    fn change_region(&mut self) {
        let cpus = self.race.account().cpus.len() as u64;
        let any = self.below(cpus) as usize;
        match self.below(6) {
            0..=2 => self.open_region(any),
            3 => self.move_region(any),
            4 => self.close_region(),
            _ => self.wait_for_region(),
        }
    }

    fn open_region(&mut self, home: usize) {
        let id = {
            let mut seen = self.race.account();
            seen.next_region += 1;
            seen.next_region
        };
        let work = FinalizerWork {
            region: id,
            group: Some(self.below(3)).filter(|group| *group != 0),
            work_ns: 1 + self.below(300_000),
            window: self.below(3) as usize,
            pinned: self.below(4) == 0,
        };
        let now = self.now();
        let got = self.race.core.reserve_finalizer(work, home, now, self.at);
        // Now and then it takes longer than what it asked for.
        let most = if self.below(4) == 0 { 3 } else { 1 };
        let needs_ns = 1 + self.below(most * work.work_ns);
        let mut seen = self.race.account();
        match got {
            Ok(ticket) => {
                if work.pinned && ticket.cpu != home {
                    seen.blame(|| format!("region {id} of CPU {home} went to {ticket:?}"));
                }
                let region = Dirt {
                    work,
                    home: ticket.cpu,
                    ticket: Some(ticket),
                    closed: false,
                    cleans: None,
                    leaves: None,
                    since: seen.dispatches(),
                    needs_ns,
                };
                seen.regions.insert(id, region);
            }
            Err(SchedError::FinalizerOvercommitted) => seen.tally.hit("region refused"),
            Err(SchedError::OutOfMemory) => seen.tally.hit("region without a place"),
            Err(error) => seen.blame(|| format!("region {id}: {error:?}")),
        }
    }

    /// An open region. Until its ticket is back nobody else asks for something.
    fn take_region(&mut self) -> Option<(usize, FinalizerTicket)> {
        let any = self.below(64) as usize;
        let mut seen = self.race.account();
        let open = seen.regions.iter().filter(|(_, region)| !region.closed);
        let open: Vec<_> = open
            .filter_map(|(&id, region)| Some((id, region.ticket?)))
            .collect();
        let found = *open.get(any % open.len().max(1))?;
        seen.regions.get_mut(&found.0)?.ticket = None;
        Some(found)
    }

    fn move_region(&mut self, to: usize) {
        let Some((id, ticket)) = self.take_region() else {
            return;
        };
        let now = self.now();
        let got = self.race.core.move_finalizer(ticket, to, now, self.at);
        if got.is_ok() {
            let again = self.race.core.release_finalizer(ticket, self.at);
            self.spent(id, "release", again);
        }
        let mut seen = self.race.account();
        match got {
            Ok(_) => seen.tally.hit("region that takes its place along"),
            Err(
                SchedError::WrongState
                | SchedError::OutOfMemory
                | SchedError::FinalizerOvercommitted,
            ) => {}
            Err(error) => seen.blame(|| format!("move of region {id}: {error:?}")),
        }
        let ticket = got.unwrap_or(ticket);
        if let Some(region) = seen.regions.get_mut(&id) {
            (region.home, region.ticket) = (ticket.cpu, Some(ticket));
        }
    }

    fn close_region(&mut self) {
        let Some((id, ticket)) = self.take_region() else {
            return;
        };
        // From the close on every CPU can have it.
        if let Some(region) = self.race.account().regions.get_mut(&id) {
            region.closed = true;
            region.leaves = Some(self.at.cpu);
        }
        let (priority, now) = (self.below(8) as u8, self.now());
        let (core, at) = (&self.race.core, self.at);
        match core.close_finalizer(ticket, priority, now, at) {
            Ok(kicks) => self.kick(kicks),
            Err(error) => self.blame(|| format!("close of region {id}: {error:?}")),
        }
        let again = core.close_finalizer(ticket, priority, now, at);
        self.spent(id, "close", again.map(|_| ()));
        self.waits(id);
        if let Some(region) = self.race.account().regions.get_mut(&id) {
            region.ticket = Some(ticket);
        }
    }

    /// This CPU left the region and has come back from the scheduler, so every CPU can know of
    /// it. Another one may have had it since then.
    fn waits(&self, id: usize) {
        let mut seen = self.race.account();
        let now = seen.dispatches();
        if let Some(region) = seen.regions.get_mut(&id)
            && region.leaves == Some(self.at.cpu)
        {
            region.leaves = None;
            region.since = now;
        }
        // Not only when a CPU that sleeps looks: mostly this one soon takes the region again.
        seen.judge_left();
    }

    fn wait_for_region(&mut self) {
        let closed = {
            let seen = self.race.account();
            let mut closed = seen.regions.iter().filter(|(_, region)| region.closed);
            closed.find_map(|(&id, region)| Some((id, region.ticket?)))
        };
        let Some((id, ticket)) = closed else { return };
        let priority = self.below(8) as u8;
        match self.race.core.raise_finalizer(ticket, priority, self.at) {
            Ok(kicks) => self.kick(kicks),
            Err(error) => {
                let mut seen = self.race.account();
                if seen.regions.contains_key(&id) {
                    seen.blame(|| format!("wait for region {id}: {error:?}"));
                }
            }
        }
    }

    /// Whatever a ticket is for happens once.
    fn spent(&self, id: usize, what: &str, again: Result<(), SchedError>) {
        if again != Err(SchedError::DuplicateTicketDebit) {
            self.blame(|| format!("second {what} of region {id}: {again:?}"));
        }
    }

    /// Clean a region if the scheduler wants that now. The answer is whether it did.
    fn clean(&mut self, port: &mut CpuPort) -> bool {
        let me = self.at.cpu;
        let before = {
            let mut seen = self.race.account();
            seen.cpus[me].asks = true;
            seen.could_help(me)
        };
        let next = self.race.core.next_finalizer(port, self.at);
        let helpers = port.take_kicks();
        if self.race.slip != Slip::Help {
            self.kick(helpers);
        }
        let run = match next {
            Ok(Some(run)) => run,
            Ok(None) => {
                let mut seen = self.race.account();
                let cpu = &mut seen.cpus[me];
                cpu.asked = [cpu.asked[1], cpu.dispatches];
                cpu.asks = false;
                seen.judge_call(me, before);
                return false;
            }
            Err(error) => {
                self.blame(|| format!("next cleanup: {error:?}"));
                return false;
            }
        };
        let id = run.region;
        let (needs_ns, home) = {
            let mut seen = self.race.account();
            seen.cpus[me].asks = false;
            seen.cpus[me].cleans = true;
            seen.cpus[me].inside = false;
            let Some(region) = seen.regions.get_mut(&id).filter(|r| r.closed) else {
                seen.blame(|| format!("CPU {me} cleans region {id}, which is clean or open"));
                return false;
            };
            let (other, home) = (region.cleans.replace(me), region.home);
            region.leaves = None;
            let (needs_ns, pinned) = (region.needs_ns, region.work.pinned);
            if let Some(other) = other {
                seen.blame(|| format!("CPU {me} cleans region {id} while CPU {other} does"));
            }
            if run.ticket.cpu != home || (pinned && me != home) {
                seen.blame(|| format!("CPU {me} cleans region {id} of CPU {home}: {run:?}"));
            }
            seen.tally.hit(if me == home {
                "region cleaned by its own CPU"
            } else {
                "region cleaned by another CPU"
            });
            seen.judge_call(me, before);
            (needs_ns, home)
        };
        let mut most_ns = run.run_ns;
        if self.below(3) == 0 {
            self.device_here();
        }
        // The region's own CPU can fall asleep while this one helps. Often enough it gets the
        // time for that, and the slice ends right then. So this one has to wake it.
        let long = me != home && self.below(2) == 0;
        let pauses = if long { 64 } else { self.below(6) };
        for _ in 0..pauses {
            if self.cpu(|cpu| cpu.kicked) {
                most_ns = most_ns.div_ceil(2);
                break;
            }
            if long && self.race.account().cpus[home].asleep.is_some() {
                most_ns = most_ns.min(needs_ns.div_ceil(2));
                break;
            }
            self.pause("race_clean");
        }
        let (ran_ns, done) = (most_ns.min(needs_ns), needs_ns <= most_ns);
        self.race.clock.fetch_add(ran_ns, Relaxed);
        {
            // As soon as the scheduler knows, another CPU can go on with it.
            let mut seen = self.race.account();
            seen.cpus[me].cleans = false;
            seen.cpus[me].inside = true;
            if done {
                seen.regions.remove(&id);
            } else if let Some(region) = seen.regions.get_mut(&id) {
                let home = region.home;
                region.cleans = None;
                region.leaves = (me != home).then_some(me);
                region.needs_ns -= ran_ns;
                seen.tally.hit("region left half clean");
                // One that has been called before looks at the region anyway.
                if seen.cpus[home].asleep.is_some() && !seen.cpus[home].kicked {
                    seen.tally
                        .hit("region left half clean while its CPU sleeps");
                }
            }
        }
        let (core, at) = (&self.race.core, self.at);
        match core.finalizer_ran(port, run, ran_ns, done, at) {
            Ok(_) if self.race.slip == Slip::Rest => {}
            Ok(kicks) => self.kick(kicks),
            Err(error) => self.blame(|| format!("cleanup of region {id}: {error:?}")),
        }
        if done {
            let again = core.finalizer_ran(port, run, ran_ns, done, at);
            self.spent(id, "report", again.map(|_| ()));
        }
        self.waits(id);
        true
    }

    /// A device raises an interrupt here, for a thread that last ran on this CPU.
    fn device_here(&mut self) {
        let me = self.at.cpu;
        let sleeper = {
            let seen = self.race.account();
            let mut here = seen.runners.iter().filter(|(_, t)| t.last == Some(me));
            here.find_map(|(&id, t)| (t.known && t.sleeps).then_some(id))
        };
        if let Some(id) = sleeper {
            self.cpu(|cpu| cpu.inside = true);
            self.write_to(id);
            self.cpu(|cpu| cpu.inside = false);
        }
    }

    fn now(&mut self) -> u64 {
        let step = match (self.race.slip, self.race.scene) {
            (Slip::Clock, _) => 0,
            (_, Scene::Crowd) => DEFAULT_TIMESLICE_NS / 2,
            _ => 1 + self.below(DEFAULT_TIMESLICE_NS / 2),
        };
        self.race.clock.fetch_add(step, Relaxed) + step
    }

    fn blame(&self, detail: impl FnOnce() -> String) {
        self.race.account().blame(detail);
    }

    /// From the first dispatch until the race is over.
    fn run(&mut self, port: &mut CpuPort, stopped: &dyn Fn() -> bool) {
        let me = self.at.cpu;
        // The thread whose registers are on this CPU, and what they hold.
        let (mut loaded, mut registers) = (None, 0);
        // The thread that has blocked or ended since the last dispatch.
        let mut left: Option<(u64, bool)> = None;
        let mut gives_up = false;
        while !self.race.over() && !stopped() {
            // An interrupt that has come during a call waits for the dispatch after it.
            let calls = self.goes_on.is_some();
            self.cpu(|cpu| {
                cpu.executes = None;
                cpu.inside = true;
                cpu.kicked &= calls;
                cpu.again = false;
            });
            self.pay_debts();
            self.leave_slot_again();
            if self.below(self.race.scene.pace().dispatches) == 0 {
                self.meddle();
            }

            let now = self.now();
            let short = if self.race.many { 2 } else { 8 };
            // Memory that is short stays short for the whole dispatch, however often it tries.
            let mut budget = if self.race.scene != Scene::Crowd && self.below(short) == 0 {
                AllocBudget::fail_from(1)
            } else {
                AllocBudget::unlimited()
            };
            let (core, at) = (&self.race.core, self.at);
            let mut began = self.begins();
            let got = match self.goes_on.take() {
                Some((then, outcome)) => {
                    began = then;
                    Ok(outcome)
                }
                None if gives_up && port.current().is_some() => {
                    core.yield_current(port, now, &mut budget, at)
                }
                None => core.tick(port, now, &mut budget, at),
            };
            let outcome = match got {
                Ok(outcome) => outcome,
                Err(SchedError::OutOfMemory) => {
                    self.race.account().tally.hit("no memory");
                    // The boot's loop sends these calls too.
                    let kicks = port.take_kicks();
                    self.kick(kicks);
                    continue;
                }
                Err(error) => return self.blame(|| format!("dispatch: {error:?}")),
            };
            if budget.lasting && budget.allocations != 0 {
                self.race.account().tally.hit("goes on without memory");
            }
            if let Some((id, _)) = port.take_sent() {
                let mut seen = self.race.account();
                seen.tally.hit("thread sent where its group runs");
                let now = seen.dispatches();
                // The other CPU has to come round to it from now on.
                if let Some(t) = seen.runners.get_mut(&id)
                    && t.ready.is_some()
                {
                    t.ready = Some(now);
                }
            }
            let spent = match outcome.budget_event {
                BudgetEvent::ThreadBudgetExhausted { thread }
                | BudgetEvent::ThreadThrottled { thread, .. }
                | BudgetEvent::RegionCancelledCostBudget { thread, .. } => Some(thread),
                BudgetEvent::None | BudgetEvent::DonatedCallCancelledCostBudget { .. } => None,
            };
            {
                let mut seen = self.race.account();
                seen.charged += outcome.charged_ns;
                if let Some(id) = spent {
                    seen.tally.hit("budget spent");
                    if let Some(t) = seen.runners.get_mut(&id) {
                        // The refill that follows is a letter too.
                        t.sleeps = true;
                        t.mail += 1;
                    }
                }
            }
            if let Some(id) = spent {
                let grant = MS + self.below(1 << 30);
                self.owe(id, grant);
            }

            let (from, to, deadline) = match outcome.action {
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
                DispatchAction::Continue {
                    thread,
                    next_deadline_ns,
                    ..
                } => (Some(thread), Some(thread), next_deadline_ns),
            };
            if from != loaded {
                return self.blame(|| {
                    format!("CPU {me} has the registers of {loaded:?} and is told to save {from:?}")
                });
            }
            // It went to sleep or ended before this dispatch, and that was its last call here.
            let went = |id| left.is_some_and(|(gone, _)| gone == id);
            if let Some(id) = spent.filter(|&id| !went(id)) {
                self.said(id, began, Call::Spent);
            }
            if let Some(id) = to {
                let stays = from == to && spent != to && !went(id);
                self.said(id, began, if stays { Call::Kept } else { Call::Given });
            }
            if from != to {
                if self.race.slip == Slip::Switched {
                    self.switched(port);
                    // Those whom this report calls come at once, and another CPU needs a
                    // whole dispatch to take the thread.
                    let kicks = port.take_kicks();
                    self.kick(kicks);
                    self.linger("race_save", 512);
                }
                self.pause("race_save");
                if let Some(id) = from {
                    let mut seen = self.race.account();
                    let now = seen.dispatches();
                    let stopped = spent == Some(id) || went(id);
                    if let Some(t) = seen.runners.get_mut(&id) {
                        t.on = None;
                        t.last = Some(me);
                        t.registers = registers;
                        if !stopped {
                            t.waited = 0;
                            t.ready = Some(now);
                        }
                    }
                }
                if self.race.slip != Slip::Switched {
                    self.switched(port);
                }
                if let Some(id) = from.filter(|&id| spent != from && !went(id)) {
                    self.said(id, began, Call::Taken);
                }
                self.pause("race_load");
                if let Some(id) = to {
                    let mut seen = self.race.account();
                    let Some(t) = seen.runners.get_mut(&id) else {
                        return seen.blame(|| format!("CPU {me} runs {id}, which is gone"));
                    };
                    if let Some(other) = t.on.replace(me) {
                        return seen.blame(|| {
                            format!("CPU {me} loads {id} while CPU {other} has its registers")
                        });
                    }
                    registers = t.registers;
                    let moved = t.last.is_some_and(|last| last != me);
                    seen.tally.hit("switch");
                    if moved {
                        seen.tally.hit("thread that changes its CPU");
                    }
                }
                loaded = to;
            }
            let kicks = port.take_kicks();
            self.kick(kicks);
            self.leave_slot("slot left after the next dispatch");
            if let Some((id, true)) = left.take() {
                self.reap(id);
            }

            let running = port.current().map(|t| t.id);
            if running != to {
                return self.blame(|| format!("CPU {me} was given {to:?} and has {running:?}"));
            }
            self.judge_tenure(port);
            {
                let mut seen = self.race.account();
                seen.cpus[me].dispatches += 1;
                seen.cpus[me].again = deadline.is_some_and(|deadline| deadline <= now);
                let lent = running.is_some_and(|id| {
                    let t = &seen.runners[&id];
                    let caps = &self.race.caps;
                    t.lent && caps.iter().any(|&(id, cap)| id == t.group && cap.is_some())
                });
                seen.cpus[me].lent_turns += u32::from(lent);
                let limit = self.race.patience;
                let (mut late, mut refused) = (None, false);
                let taken = |group| {
                    let mut slots = self.race.core.slots_of(group).peekable();
                    slots.peek().is_some() && slots.all(|(thread, _)| thread.is_some())
                };
                for (id, t) in &mut seen.runners {
                    if Some(*id) != running && t.ready.is_some() {
                        t.waited += 1;
                        refused |= !refused && taken(t.group);
                        if self.race.scene == Scene::Crowd && t.waited > limit {
                            late = Some(*id);
                        }
                    }
                }
                if refused {
                    seen.tally.hit("no free slot");
                }
                let waits = seen.runners.values().map(|t| t.waited).max().unwrap_or(0);
                seen.tally.longest_wait = seen.tally.longest_wait.max(waits);
                seen.tally.trace = (seen.tally.trace ^ running.unwrap_or(0) ^ ((me as u64) << 40))
                    .wrapping_mul(0x0100_0000_01b3);
                if let Some(id) = late {
                    seen.blame(|| format!("{id} waited {limit} dispatches"));
                }
            }
            // The thread that has the CPU waits for nothing, even if a region is cleaned first.
            if let Some(id) = running
                && let Some(t) = self.race.account().runners.get_mut(&id)
            {
                t.sleeps = false;
                t.ready = None;
                t.waited = 0;
            }
            if self.clean(port) {
                gives_up = false;
                continue;
            }
            let Some(id) = running else {
                if deadline.is_none() && self.owed.is_empty() {
                    self.sleep(stopped);
                }
                self.pause("irq_spin_wait");
                continue;
            };
            let seat = port.current().and_then(|t| match t.state {
                ThreadState::Running { slot, .. } => slot,
                _ => None,
            });
            {
                let mut seen = self.race.account();
                seen.cpus[me].inside = false;
                seen.cpus[me].executes = Some(id);
                let group = seen.runners[&id].group;
                let cap = self.race.caps.iter().find(|(id, _)| *id == group);
                let (cap, count) = (cap.and_then(|(_, cap)| *cap), seen.executing(group));
                if cap.is_some_and(|cap| count > cap) {
                    seen.blame(|| {
                        format!(
                            "with {id} in slot {seat:?}, {count} threads of group {group} run, cap {cap:?}"
                        )
                    });
                }
                self.race.judge_holders(&mut seen);
            }
            for _ in 0..self.below(self.race.scene.pace().burst) {
                if self.cpu(|cpu| cpu.kicked) {
                    break;
                }
                self.pause("race_user");
            }
            gives_up = self.below(4) == 0;
            left = self.end_of_burst(port, id, &mut registers);
        }
    }

    fn switched(&self, port: &mut CpuPort) {
        if let Err(error) = self.race.core.switched(port, self.at) {
            self.blame(|| format!("switched: {error:?}"));
        }
        self.pause("race_switched");
    }

    /// The thread reads its letters, goes on, blocks or ends. The answer names it if it stopped.
    fn end_of_burst(
        &mut self,
        port: &mut CpuPort,
        id: u64,
        registers: &mut u64,
    ) -> Option<(u64, bool)> {
        let me = self.at.cpu;
        let mixed = self.race.scene == Scene::Mixed;
        let ends = self.below(6) == 0;
        let keeps_slot = self.below(2) == 0;
        let (unread, closing) = {
            let mut seen = self.race.account();
            seen.cpus[me].inside = true;
            let closing = self.race.closing(&seen);
            let t = seen.runners.get_mut(&id)?;
            let unread = t.mail > t.read;
            t.read = t.mail;
            *registers += 1;
            t.ended = !unread && (closing || (ends && mixed));
            (unread, closing)
        };
        if unread || !(mixed || closing) {
            return None;
        }
        let ended = self.race.account().runners[&id].ended;
        if ended {
            self.cpu(|cpu| cpu.executes = None);
            let now = self.now();
            let began = self.begins();
            match self.race.core.exit(port, now, self.at) {
                Ok(gone) if gone == id => {
                    self.said(id, began, Call::Exits);
                    return Some((id, true));
                }
                got => self.blame(|| format!("exit of {id}: {got:?}")),
            }
            return None;
        }

        let has_letters = || {
            let seen = self.race.account();
            seen.runners[&id].mail > seen.runners[&id].read
        };
        let early = self.race.slip == Slip::Seen;
        if early && has_letters() {
            return None;
        }
        if early {
            self.linger("race_seen", 64);
        }
        let began = self.begins();
        let wakes = match self.race.core.wakes_of(id, self.at) {
            Ok(wakes) => {
                self.said(id, began, Call::Reads(wakes));
                wakes
            }
            Err(error) => {
                self.blame(|| format!("wakes of {id}: {error:?}"));
                return None;
            }
        };
        self.pause("race_seen");
        if !early && has_letters() {
            return None;
        }
        let calls = self.below(2) == 0;
        let callee = {
            let mut seen = self.race.account();
            // Most often one that slept here, because only that one can go on at once.
            let sleepers = seen.runners.iter().filter(|(_, t)| t.known && t.sleeps);
            let callee = sleepers.max_by_key(|(_, t)| t.last == Some(me));
            let callee = callee.map(|(&id, _)| id).filter(|_| calls);
            if !keeps_slot || callee.is_some() {
                seen.cpus[me].executes = None;
            }
            if let Some(t) = seen.runners.get_mut(&id) {
                t.sleeps = true;
            }
            callee
        };
        let now = self.now();
        let began = self.begins();
        let got = match callee {
            Some(to) => self.call(port, now, to, wakes).map(|()| (id, None)),
            None => self.race.core.block(port, now, wakes, keeps_slot, self.at),
        };
        // `call` has another reason to go on when the wake of the other thread is refused, and
        // says so itself.
        if callee.is_none() && matches!(got, Ok(_) | Err(SchedError::WakePending)) {
            self.said(id, began, Call::Blocks(wakes, got.is_ok()));
        }
        match got {
            Ok((_, token)) => {
                if self.race.slip != Slip::Slot {
                    self.pause("race_slot");
                    self.cpu(|cpu| cpu.executes = None);
                }
                self.leaves = token.map(|token| (token, id));
                // Otherwise the next dispatch comes first.
                if self.race.slip == Slip::Slot || self.below(2) == 0 {
                    self.leave_slot("slot left in two steps");
                }
                if self.race.slip == Slip::Slot {
                    self.linger("race_slot", 64);
                }
                for _ in 0..4 {
                    self.pause("race_slot");
                }
                Some((id, false))
            }
            Err(SchedError::WakePending) => {
                let mut seen = self.race.account();
                seen.tally.hit("wake before the block");
                if let Some(t) = seen.runners.get_mut(&id) {
                    t.sleeps = false;
                    t.ready = None;
                }
                None
            }
            Err(error) => {
                self.blame(|| format!("block of {id}: {error:?}"));
                None
            }
        }
    }

    /// The running thread writes to another one and waits for the answer. If the scheduler
    /// refuses that, it goes on as after a wake, and the letter is there all the same.
    fn call(
        &mut self,
        port: &mut CpuPort,
        now: u64,
        to: u64,
        wakes: u64,
    ) -> Result<(), SchedError> {
        if let Some(t) = self.race.account().runners.get_mut(&to) {
            t.mail += 1;
        }
        let mut budget = if self.below(8) == 0 {
            AllocBudget::fail_from(1)
        } else {
            AllocBudget::unlimited()
        };
        let core = &self.race.core;
        let caller = port.current().map(|t| t.id);
        let began = self.begins();
        let got = core.switch_to(port, now, to, wakes, &mut budget, self.at);
        // What became of the other thread, and whether the caller sleeps now or has seen a wake.
        // Without memory nothing has happened, and after any other refusal the caller goes on.
        let (woken, sleeps) = match &got {
            Ok(_) => (Some(Ok(())), Some(true)),
            Err(SchedError::WakePending) => (Some(Ok(())), Some(false)),
            Err(SchedError::OutOfMemory) => (None, None),
            Err(error) => (Some(Err(*error)), None),
        };
        if let Some(woken) = woken {
            self.said(to, began, Call::Wake(woken));
        }
        if let Some(id) = caller {
            let sleeps = sleeps.map(|sleeps| Call::Blocks(wakes, sleeps));
            self.said(id, began, sleeps.unwrap_or(Call::Kept));
        }
        match got {
            Ok(next) => {
                let mut seen = self.race.account();
                seen.became_ready(to);
                seen.tally.hit(if next.is_some() {
                    "call that goes straight on"
                } else {
                    "call that waits for a dispatch"
                });
                drop(seen);
                self.goes_on = next.map(|next| (began, next));
                return Ok(());
            }
            Err(SchedError::WakePending) => self.race.account().became_ready(to),
            Err(SchedError::OutOfMemory | SchedError::InboxFull) => self.owe(to, 0),
            Err(SchedError::BudgetExhausted) => self.owe(to, 1 + MS),
            Err(error) => {
                let mut seen = self.race.account();
                if seen.runners.get(&to).is_some_and(|t| !t.ended) {
                    seen.blame(|| format!("call of {to}: {error:?}"));
                }
            }
        }
        Err(SchedError::WakePending)
    }

    fn leave_slot(&mut self, how: &'static str) {
        let Some((token, id)) = self.leaves.take() else {
            return;
        };
        if self.race.slip != Slip::Unsaid {
            match self.race.core.ack_slot_relinquish(token, self.at.cpu) {
                Ok(cpus) => self.kick(cpus),
                Err(error) => self.blame(|| format!("{how}: {error:?}")),
            }
        }
        self.left = Some((token, id));
        self.race.account().tally.hit(how);
    }

    /// The same is said once more, much later. Whoever has the slot by now, or is about to leave
    /// it, does not lose it because of that.
    fn leave_slot_again(&mut self) {
        let Some((token, id)) = self.left else {
            return;
        };
        let got = self.race.core.ack_slot_relinquish(token, self.at.cpu);
        if got != Err(SchedError::StaleSlotHandoff) {
            self.blame(|| format!("slot {token:?} of {id} is left a second time: {got:?}"));
        }
        self.race.account().tally.hit("slot left a second time");
    }

    /// Whoever comes after another thread in a slot has a later generation of it than the one with
    /// which that thread left. That one is later than its own.
    fn judge_tenure(&self, port: &CpuPort) {
        let Some(t) = port.current() else {
            return;
        };
        let ThreadState::Running {
            slot: Some((slot, mut generation)),
            ..
        } = t.state
        else {
            return;
        };
        let mut seen = self.race.account();
        if self.race.slip == Slip::Kept
            && let Some(&(last, thread)) = seen.tenures.get(&(t.group, slot))
            && thread != t.id
        {
            // One less than the rule wants. A direct switch that keeps the generation gives this.
            generation = last + 1;
        }
        let before = seen.tenures.insert((t.group, slot), (generation, t.id));
        let Some((last, thread)) = before.filter(|before| *before != (generation, t.id)) else {
            return;
        };
        seen.tally.hit("slot with a new thread");
        if generation < last + 2 {
            seen.blame(|| {
                let id = t.id;
                format!("{id} has generation {generation} of slot {slot}, after {last} of {thread}")
            });
        }
    }

    fn reap(&mut self, id: u64) {
        let began = self.begins();
        let got = self.race.core.reap(id, self.at);
        if got.is_ok() {
            self.said(id, began, Call::Reaped);
        }
        let mut seen = self.race.account();
        match got {
            Ok(record) => {
                if let BudgetMode::Own { remaining_ns, .. } = record.budget {
                    seen.remaining += remaining_ns;
                }
                seen.runtime += record.total_runtime_ns;
                seen.runners.remove(&id);
            }
            Err(error) => seen.blame(|| format!("reap of {id}: {error:?}")),
        }
    }

    /// Only an interrupt from another CPU ends this. A device can still raise one here, and
    /// what it does may be for any thread.
    fn sleep(&mut self, stopped: &dyn Fn() -> bool) {
        let me = self.at.cpu;
        {
            let mut seen = self.race.account();
            let now = seen.dispatches();
            seen.cpus[me].asleep = Some(now);
            seen.cpus[me].inside = false;
        }
        while self.owed.is_empty() && !self.race.over() && !stopped() {
            let sleeper = {
                let mut seen = self.race.account();
                if seen.cpus[me].kicked {
                    break;
                }
                self.race.rest(&mut seen, me);
                self.race.judge_holders(&mut seen);
                let all = seen.cpus.iter().all(|cpu| cpu.asleep.is_some());
                let sleepers = seen.runners.iter().find(|(_, t)| t.known && t.sleeps);
                let id = sleepers.map(|(&id, _)| id);
                if !self.race.closing(&seen) {
                    None
                } else if id.is_none() && all && !seen.runners.is_empty() && seen.owed == 0 {
                    // Every CPU is asleep, and nobody is left to write to.
                    let stuck = !seen.cpus.iter().any(|cpu| cpu.inside || cpu.kicked);
                    let state = format!("nothing goes on: {:?}", seen.runners);
                    if stuck {
                        seen.blame(|| state);
                    }
                    None
                } else {
                    id
                }
            };
            if self.below(self.race.scene.pace().looks) == 0 {
                self.cpu(|cpu| cpu.inside = true);
                match sleeper {
                    Some(id) => self.write_to(id),
                    None => self.meddle(),
                }
                self.cpu(|cpu| cpu.inside = false);
            }
            self.pause("irq_spin_wait");
        }
        self.cpu(|cpu| {
            cpu.asleep = None;
            cpu.inside = true;
        });
    }
}

/// What a race reached, and the first rule that it broke.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RaceOutcome {
    pub tally: Tally,
    pub fault: Option<String>,
}

/// Two to four virtual CPUs dispatch, steal, wake, ask, block, spawn and end threads on one
/// [`SchedCore`]. They change over inside its calls, at each point that it names.
pub fn race(seed: u64, scene: Scene, slip: Slip) -> Result<RaceOutcome, String> {
    let cpus = 2 + (seed % 3) as usize;
    let one_node = seed & 8 == 0;
    let topology: Vec<_> = (0..cpus)
        .map(|c| CpuTopology::uniform(c, c / 2, if one_node { 0 } else { c / 2 }))
        .collect();
    let mut cap = 1 + (seed / 3 % 2) as usize;
    if scene == Scene::Holders {
        cap = cap.min(cpus - 1);
    }
    let many = scene == Scene::Mixed && seed % 5 == 4;
    let caps = vec![(1, None), (2, Some(cap))];
    let mut budget = AllocBudget::unlimited();
    // Small, so that an inbox is full now and then.
    let inbox = match seed & 4 {
        _ if scene != Scene::Mixed || many => 16,
        0 => 4,
        _ => 2,
    };
    let mut core = SchedCore::try_new(&topology, inbox, 64, &mut budget)
        .map_err(|error| format!("{error:?}"))?;
    for &(id, cap) in &caps {
        core.add_group(id, 100, cap, &mut budget)
            .map_err(|error| format!("{error:?}"))?;
    }
    core.add_finalizer_places(3, &mut budget)
        .map_err(|error| format!("{error:?}"))?;
    let ports: Vec<_> = (0..cpus)
        .map(|cpu| {
            core.open_port(cpu, 0, &mut budget)
                .map(Some)
                .map(Mutex::new)
        })
        .collect::<Result<_, _>>()
        .map_err(|error| format!("{error:?}"))?;
    let race = Race {
        core,
        account: Mutex::new(Account {
            cpus: vec![RacingCpu::default(); cpus],
            changes_left: match scene {
                Scene::Mixed => 90 * cpus as u64,
                Scene::Crowd => 0,
                Scene::Holders => 16 * cpus as u64,
            },
            ..Account::default()
        }),
        clock: AtomicU64::new(0),
        caps,
        scene,
        many,
        one_node,
        patience: patience(cpus, crowd_size(cpus)),
        slip,
    };
    // A CPU that waits for its turn makes no progress under PCT, so it proves nothing there
    // about how long a thread waits.
    let mode = if scene == Scene::Crowd || seed.is_multiple_of(2) {
        ScheduleMode::Uniform
    } else {
        ScheduleMode::pct(2, 1 << 13).map_err(|e| format!("PCT mode: {e:?}"))?
    };
    cpu::explore_with_mode(cpus, mode, seed, 1 << 20, |vcpu| {
        let id = vcpu.id();
        let mut port = ports[id].lock().expect("each port once").take();
        let hook = LabYield::new(vcpu);
        let nest = Nest::default();
        if slip == Slip::Mask {
            nest.depth.set(1);
        }
        let mut racer = Racer {
            race: &race,
            at: At {
                cpu: id,
                mask: &nest,
                hook: &hook,
            },
            rng: DetRng::new(
                (seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ ((id as u64 + 1) << 32),
            ),
            owed: Vec::new(),
            leaves: None,
            left: None,
            goes_on: None,
        };
        if scene == Scene::Holders {
            racer.cpu(|cpu| cpu.inside = true);
            racer.spawn(2, 1 << 50, true);
            // Beside a thread of the other group the CPU does not sleep while the first one waits.
            if racer.below(2) == 0 {
                racer.spawn(1, 1 << 50, true);
            }
        }
        if (scene == Scene::Crowd || many) && id == 0 {
            racer.cpu(|cpu| cpu.inside = true);
            // A queue has room for eight at first.
            let threads = if many { 12 } else { crowd_size(cpus) };
            for thread in 0..threads as u64 {
                racer.spawn(1 + thread % 2, 1 << 50, many);
            }
        }
        if let Some(port) = &mut port {
            racer.run(port, &|| hook.finish().is_err());
        }
        if nest.worst.get() > 1 {
            let worst = nest.worst.get();
            racer.blame(|| format!("CPU {id} went for {worst} locks at once"));
        }
        hook.finish()
    })
    .map_err(|stop| format!("fos-lab stopped: {stop:?}"))?;

    let Race {
        mut core,
        account,
        clock,
        ..
    } = race;
    let mut seen = account.into_inner().map_err(|error| error.to_string())?;
    // Every region is clean, so each group has its whole part of each CPU again: half of three
    // quarters of a tenth of 4.95 ms. The system has a quarter.
    let mask = AtomicIrqMask::new(false);
    let later = clock.into_inner() + 1_000 * MS;
    let parts = [(None, 123_750), (Some(1), 185_625), (Some(2), 185_625)];
    for (cpu, (group, work_ns)) in (0..cpus).flat_map(|cpu| parts.map(|part| (cpu, part))) {
        let work = FinalizerWork {
            region: 0,
            group,
            work_ns,
            window: 0,
            pinned: true,
        };
        if let Err(error) = core.reserve_finalizer(work, cpu, later, Ports::at(&mask, cpu)) {
            seen.blame(|| format!("CPU {cpu} has no part left for {group:?}: {error:?}"));
        }
    }
    let sums = (seen.granted, seen.runtime);
    let served: u64 = [1, 2]
        .iter()
        .filter_map(|&g| core.total_service_ns(g).ok())
        .sum();
    let billed = (seen.remaining + seen.charged, served);
    if sums != billed {
        seen.blame(|| format!("granted and run {sums:?}, left or billed {billed:?}"));
    }
    let queued = (0..cpus).any(|cpu| !core.ready_on(cpu).is_empty());
    let known = (1..=seen.next_id).any(|id| core.cell_of(id).is_some());
    let taken = core.slots_of(2).any(|(occupant, _)| occupant.is_some());
    let counted = [1, 2]
        .iter()
        .any(|&g| core.members_of(g).any(|threads| threads != 0));
    if queued || known || taken || counted {
        seen.blame(|| {
            format!("left behind: queue {queued}, cell {known}, slot {taken}, count {counted}")
        });
    }
    seen.judge_histories();
    Ok(RaceOutcome {
        tally: seen.tally,
        fault: seen.fault,
    })
}
