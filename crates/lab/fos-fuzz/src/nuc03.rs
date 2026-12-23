//! `NUC.03` G1 (`fos-8jmrg`): judge the whole per-CPU `Scheduler` over a history (§8.13).
//!
//! `SchedulerOracle::verify` looks at one state. Lane order, the starvation bound, the group
//! share and the conservation of CPU time are properties of a history. [`Judge`] checks them
//! from its own account of the inputs and of the returned actions. It reads no clock, streak,
//! sweep or queue position of the scheduler, so a wrong value there cannot excuse itself.
//!
//! Three seeded campaigns drive the same scheduler on `fos-lab` CPUs: [`churn`] mixes every
//! operation, [`hold`] keeps threads busy on chosen CPUs in long phases, and [`flood`] sends
//! cancellations against one ordinary thread. A [`Plant`] gives the scheduler something else
//! than the judge was told. Finalizers, donated budgets and stale slot handoffs have their own
//! tests in `fos-nucleus-sched`. All evidence from here is Simulated.
#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use fos_frame_sync::{AllocBudget, NoopYield};
use fos_lab::cpu::{self, ScheduleMode};
use fos_nucleus_sched::{
    BALANCE_INTERVAL_NS, BudgetEvent, BudgetMode, CANCEL_STREAK_LIMIT, CpuTopology,
    DEFAULT_TIMESLICE_NS, DispatchAction, ExhaustionPolicy, LaneKind, NOMINAL_CAPACITY, SchedError,
    Scheduler, SchedulerOracle, ThreadSpec, ThreadState, TickOutcome,
};

use crate::minimize::DetRng;

const INBOX: usize = 4;
const MS: u64 = 1_000_000;

/// The rule that a history broke.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Oracle {
    /// Priority, lanes, streak, sweep, arrival, stealing (DEC-55).
    Order,
    /// Earliest deadline first within a group's timed lane.
    Deadline,
    /// `FOS-INV-25`: a cancel-lane thread waits a bounded number of group turns.
    Starvation,
    /// DEC-33: a group's service stays near its weighted max-min share.
    Share,
    /// `FOS-INV-07`: every ns is charged once.
    Conservation,
    /// Wake placement (§8.5).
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Want {
    Cancel(u8),
    Timed(u64),
    Ready,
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
    place: Place,
    policy: ExhaustionPolicy,
    granted: u64,
    charged: u64,
    /// Wall time times core capacity, never rounded.
    work: u128,
    slice_left: u64,
    in_sweep: bool,
    /// Runs because its group had to leave the cancel lane.
    broke: bool,
    /// Turns of its group and level that went to others while it waited to cancel.
    waited: u32,
    /// The most cancel-lane threads of its group and level in its queue meanwhile.
    crowd: u32,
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

    fn left(&self) -> u64 {
        self.granted.saturating_sub(self.charged)
    }

    fn units(&self) -> u64 {
        (self.work / u128::from(NOMINAL_CAPACITY)) as u64
    }

    fn forget_wait(&mut self) {
        self.waited = 0;
        self.crowd = 0;
    }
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

/// A time in which every group has work on the same CPUs, at one level.
#[derive(Clone, Debug)]
struct Window {
    sets: BTreeMap<u64, BTreeSet<usize>>,
    start: u64,
    tracks: BTreeMap<u64, Track>,
}

type Wake = Result<(usize, bool, u64), SchedError>;

pub struct Judge {
    /// Report only this rule. A control then shows that one oracle alone finds its defect.
    only: Option<Oracle>,
    cpus: Vec<CpuTopology>,
    clock: Vec<u64>,
    busy: Vec<u64>,
    posts: Vec<usize>,
    groups: BTreeMap<u64, GroupSeen>,
    threads: BTreeMap<u64, Seen>,
    streak: BTreeMap<(u64, usize), u32>,
    arrivals: u64,
    step: u64,
    window: Option<Window>,
    pub tally: Tally,
    pub first: Option<Divergence>,
}

impl Judge {
    pub fn new(cpus: &[CpuTopology], only: Option<Oracle>) -> Self {
        Self {
            only,
            cpus: cpus.to_vec(),
            clock: vec![0; cpus.len()],
            busy: vec![0; cpus.len()],
            posts: vec![0; cpus.len()],
            groups: BTreeMap::new(),
            threads: BTreeMap::new(),
            streak: BTreeMap::new(),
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

    fn queued(&self, queue: usize, cur: Option<u64>, steal: bool) -> Vec<u64> {
        self.ids(|t| {
            t.place == Place::Queued(queue)
                && t.left() != 0
                && !(steal && t.pinned)
                && self.has_slot(t.group, cur)
        })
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
                        && !self.queued(q, cur, true).is_empty()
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
        // The campaign gives every thread its own budget. The judge expects no other.
        let (remaining_ns, exhaustion) = match spec.budget {
            BudgetMode::Own {
                remaining_ns,
                exhaustion,
            } => (remaining_ns, exhaustion),
            BudgetMode::Donated { .. } => (0, ExhaustionPolicy::Fail),
        };
        let arrival = self.arrive();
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
                place: Place::Queued(spec.initial_cpu),
                policy: exhaustion,
                granted: remaining_ns,
                charged: 0,
                work: 0,
                slice_left: DEFAULT_TIMESLICE_NS,
                in_sweep: false,
                broke: false,
                waited: 0,
                crowd: 0,
            },
        );
    }

    /// A first request moves the thread to the cancel lane. A repeat only raises the severity.
    pub fn cancelled(&mut self, id: u64, severity: u8) {
        let arrival = self.arrive();
        let t = self.seen(id);
        if let Want::Cancel(current) = &mut t.want {
            *current = (*current).max(severity);
            return;
        }
        t.want = Want::Cancel(severity);
        t.arrival = arrival;
        t.in_sweep = false;
        t.forget_wait();
    }

    pub fn boosted(&mut self, id: u64, boost: Option<u8>) {
        let t = self.seen(id);
        t.boost = boost;
        t.forget_wait();
    }

    /// The running thread blocked or exited.
    pub fn stopped(&mut self, cpu: usize, id: u64, gone: bool) {
        if self.running(cpu) != Some(id) {
            self.fault(Oracle::State, cpu, format!("thread {id} stopped elsewhere"));
            return;
        }
        let t = self.seen(id);
        t.place = if gone { Place::Gone } else { Place::Parked };
        t.broke = false;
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
        let expected = if matches!(t.place, Place::Gone | Place::Throttled) {
            Err(SchedError::WrongState)
        } else if t.left() == 0 {
            Err(SchedError::BudgetExhausted)
        } else if self.posts[target] == INBOX {
            Err(SchedError::InboxFull)
        } else {
            Ok((target, signal))
        };
        let place = t.place;
        let got = got.map(|(cpu, ipi, _)| (cpu, ipi));
        if got != expected {
            let detail = format!("wake of {id}: {got:?}, expected {expected:?} ({case})");
            self.fault(Oracle::Placement, target, detail);
        }
        let (cpu, _) = match got {
            Ok(to) => to,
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

    pub fn refilled(
        &mut self,
        id: u64,
        grant: u64,
        got: Result<Option<(usize, bool, u64)>, SchedError>,
    ) {
        let t = self.seen(id);
        if t.place != Place::Throttled {
            t.granted += grant;
            if got != Ok(None) {
                self.fault(Oracle::State, 0, format!("refill of {id}: {got:?}"));
            }
            return;
        }
        t.granted += grant;
        t.place = Place::Parked;
        self.woken(id, got.and_then(|w| w.ok_or(SchedError::WrongState)));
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
        if let Some(id) = self.running(cpu) {
            self.busy[cpu] += elapsed;
            let capacity = self.cpus[cpu].capacity;
            let t = self.seen(id);
            let before = t.units();
            t.work += u128::from(elapsed) * u128::from(capacity);
            let units = t.units() - before;
            let left = t.left();
            t.charged += units.min(left);
            t.slice_left = t.slice_left.saturating_sub(units);
            bill.0 = units.min(left);
            let (group, region, policy) = (t.group, t.region, t.policy);
            if left != 0 && units >= left {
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
                    self.cancelled(id, 1);
                }
            }
            if let Some(g) = self.groups.get_mut(&group) {
                g.service += units;
            }
        }
        let got = (outcome.charged_ns, outcome.budget_event);
        if got != bill {
            self.fault(
                Oracle::Conservation,
                cpu,
                format!("billed {got:?}, due {bill:?}"),
            );
        }
        self.turned(cpu, false, &outcome.action);
        self.weigh(cpu, now);
    }

    /// Judge one dispatch decision on `cpu`, then follow it.
    pub fn turned(&mut self, cpu: usize, yielded: bool, action: &DispatchAction) {
        self.step += 1;
        self.posts[cpu] = 0;
        for t in self.threads.values_mut() {
            if t.place == Place::Posted(cpu) {
                t.place = Place::Queued(cpu);
                t.last = cpu;
            }
        }
        let cur = self.running(cpu);
        let fit = cur.filter(|id| self.threads[id].left() != 0);
        let spent = cur.is_some_and(|id| {
            let t = &self.threads[&id];
            yielded || t.left() == 0 || t.slice_left == 0
        });
        // A caller that gives up its slice competes again, behind its equals.
        let returning = fit.filter(|_| spent);
        let mut here = self.queued(cpu, cur, false);
        here.extend(returning);
        let top = here.iter().chain(&fit).map(|&id| self.level(id)).max();
        let folded = match *action {
            DispatchAction::Switch { to, .. } => to,
            DispatchAction::Continue { .. } => u64::MAX,
            _ => 0,
        };
        self.tally.trace =
            (self.tally.trace ^ folded ^ ((cpu as u64) << 40)).wrapping_mul(0x0100_0000_01b3);
        match *action {
            DispatchAction::Idle { from, .. } => {
                self.tally.hit("idle");
                let loot = self.loot(cpu, cur);
                if from != cur || !here.is_empty() || fit.is_some() || !loot.is_empty() {
                    let detail = format!(
                        "idle from {from:?} with {cur:?} current, {here:?} here and work on {loot:?}"
                    );
                    self.fault(Oracle::Order, cpu, detail);
                }
                self.leave(cpu, cur);
            }
            DispatchAction::Continue { thread, .. } => {
                self.tally.hit("continue");
                if cur != Some(thread) || spent || top != cur.map(|id| self.level(id)) {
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
                        && !spent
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
                    let prey = self.queued(source, cur, true);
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
                    queue = source;
                    here = prey;
                }
                self.judge_lanes(cpu, queue, to, &here, returning);
                self.leave(cpu, cur);
                self.take(cpu, queue, to);
            }
            DispatchAction::RunFinalizer { ticket_id, .. } => {
                let detail = format!("ran finalizer {ticket_id}, none was admitted");
                self.fault(Oracle::Order, cpu, detail);
            }
        }
    }

    /// A slice may be cut short by a higher level, a boosted lock holder, or a cancellation
    /// that finds an ordinary thread which did not just break a streak (§8.3).
    fn displaces(&self, to: u64, cur: u64) -> bool {
        let (new, old) = (&self.threads[&to], &self.threads[&cur]);
        match new.level().cmp(&old.level()) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal if new.group != old.group => false,
            Ordering::Equal if new.boosted() != old.boosted() => new.boosted(),
            Ordering::Equal => new.cancels() && old.want == Want::Ready && !old.broke,
        }
    }

    /// Within one group and level: the sweep by severity, then deadlines, then arrival.
    fn judge_lanes(
        &mut self,
        cpu: usize,
        queue: usize,
        to: u64,
        here: &[u64],
        returning: Option<u64>,
    ) {
        let (group, level) = (self.threads[&to].group, self.level(to));
        let first = |cancel: bool| {
            here.iter()
                .copied()
                .filter(|id| {
                    let t = &self.threads[id];
                    t.group == group && t.level() == level && t.cancels() == cancel
                })
                .min_by_key(|&id| {
                    let t = &self.threads[&id];
                    let arrival = if Some(id) == returning {
                        u64::MAX
                    } else {
                        t.arrival
                    };
                    match t.want {
                        Want::Cancel(severity) => (
                            u64::from(!t.in_sweep),
                            u64::from(u8::MAX - severity),
                            arrival,
                        ),
                        Want::Timed(deadline) => (0, deadline, arrival),
                        Want::Ready => (1, 0, arrival),
                    }
                })
        };
        let streak = self.streak.get(&(group, queue)).copied().unwrap_or(0);
        let (cancel, ordinary) = (first(true), first(false));
        let due = if streak >= CANCEL_STREAK_LIMIT {
            ordinary.or(cancel)
        } else {
            cancel.or(ordinary)
        };
        if due == Some(to) {
            return;
        }
        let want = |id: u64| self.threads[&id].want;
        let oracle = match (due.map(want), want(to)) {
            (Some(Want::Timed(a)), Want::Timed(b)) if a != b => Oracle::Deadline,
            _ => Oracle::Order,
        };
        let detail = format!(
            "runs {to} ({:?}) before {due:?} ({:?}) after {streak} cancellations",
            want(to),
            due.map(want)
        );
        self.fault(oracle, cpu, detail);
    }

    /// The current thread goes back to the queue, or stops when its budget is spent.
    fn leave(&mut self, cpu: usize, cur: Option<u64>) {
        let Some(id) = cur else { return };
        let arrival = self.arrive();
        let t = self.seen(id);
        t.slice_left = DEFAULT_TIMESLICE_NS;
        t.broke = false;
        t.forget_wait();
        if t.left() != 0 {
            t.arrival = arrival;
            t.place = Place::Queued(cpu);
        } else if t.policy == ExhaustionPolicy::Throttle {
            t.place = Place::Throttled;
        } else {
            t.place = Place::Parked;
        }
    }

    /// `to` leaves `queue` and runs on `cpu`. Everyone who waits there to cancel counts a turn.
    fn take(&mut self, cpu: usize, queue: usize, to: u64) {
        let t = &self.threads[&to];
        let (group, level, cancels) = (t.group, t.level(), t.cancels());
        let new_sweep = cancels && !t.in_sweep;
        let peers = self.ids(|t| {
            t.place == Place::Queued(queue) && t.group == group && t.level() == level && t.cancels()
        });
        let crowd = peers.len() as u32;
        let mut late = None;
        for id in peers.into_iter().filter(|&id| id != to) {
            let t = self.seen(id);
            t.in_sweep |= new_sweep;
            t.waited += 1;
            t.crowd = t.crowd.max(crowd);
            let bound = 2 * t.crowd + (2 * t.crowd).div_ceil(CANCEL_STREAK_LIMIT);
            if t.waited >= bound {
                late = Some(format!("{id} waited {} turns, bound {bound}", t.waited));
            }
        }
        if let Some(detail) = late {
            self.fault(Oracle::Starvation, cpu, detail);
        }
        let streak = self.streak.entry((group, queue)).or_insert(0);
        let broke = !cancels && *streak >= CANCEL_STREAK_LIMIT;
        *streak = if cancels { *streak + 1 } else { 0 };
        if new_sweep {
            self.tally.hit("sweep");
        }
        if broke {
            self.tally.hit("streak break");
        }
        let t = self.seen(to);
        t.place = Place::Running(cpu);
        t.last = cpu;
        t.in_sweep = false;
        t.broke = broke;
        t.forget_wait();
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
        let mut wide = None;
        match &mut self.window {
            Some(w) if w.sets == sets => {
                let elapsed = now - w.start;
                for (group, track) in &mut w.tracks {
                    let served = u128::from(self.groups[group].service - track.base) * track.per;
                    let due = u128::from(elapsed) * track.gain;
                    let off = served as i128 - due as i128;
                    track.low = track.low.min(off);
                    track.high = track.high.max(off);
                    if track.high - track.low > limit * track.per as i128 {
                        wide = Some(format!(
                            "group {group} got {} ns in {elapsed} ns, due {} ns, work on {sets:?}",
                            served / track.per,
                            due / track.per
                        ));
                    }
                }
                self.tally.longest_window_ns = self.tally.longest_window_ns.max(elapsed);
            }
            window => {
                let tracks = max_min(&sets, &self.groups, &self.cpus);
                *window = Some(Window {
                    sets,
                    start: now,
                    tracks,
                });
            }
        }
        if let Some(detail) = wide {
            self.fault(Oracle::Share, cpu, detail);
        }
    }

    /// Compare what the scheduler records with what the history implies.
    pub fn audit(&mut self, cpu: usize, sched: &Scheduler) {
        if let Err(fault) = SchedulerOracle::verify(sched) {
            self.fault(Oracle::State, cpu, format!("{fault:?}"));
        }
        let mut faults = Vec::new();
        for (&id, t) in &self.threads {
            let Ok(rec) = sched.thread(id) else {
                faults.push((Oracle::State, format!("thread {id} is unknown")));
                continue;
            };
            let same = match (t.place, rec.state) {
                (Place::Posted(_), ThreadState::Ready) => rec.on_queue_cpu.is_none(),
                (Place::Queued(q), ThreadState::Ready) => rec.on_queue_cpu == Some(q),
                (Place::Running(c), ThreadState::Running { cpu, .. }) => c == cpu,
                (Place::Parked, ThreadState::Blocked)
                | (Place::Throttled, ThreadState::Throttled)
                | (Place::Gone, ThreadState::Exited) => true,
                _ => false,
            };
            if !same {
                let detail = format!("{id} is {:?}, history says {:?}", rec.state, t.place);
                faults.push((Oracle::State, detail));
            }
            let left = match rec.budget {
                BudgetMode::Own { remaining_ns, .. } => remaining_ns,
                BudgetMode::Donated { .. } => u64::MAX,
            };
            if (left, rec.total_runtime_ns) != (t.left(), t.units()) {
                let detail = format!(
                    "{id} has {left} ns left after {} ns, history says {} after {}",
                    rec.total_runtime_ns,
                    t.left(),
                    t.units()
                );
                faults.push((Oracle::Conservation, detail));
            }
        }
        for (&id, g) in &self.groups {
            let got = sched.group(id).map(|g| g.total_service_ns);
            if got != Ok(g.service) {
                let detail = format!("group {id} was served {got:?}, history says {}", g.service);
                faults.push((Oracle::Conservation, detail));
            }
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
    /// One ns of budget too much.
    Grant,
    /// One interval of a running thread is charged twice.
    Charge,
    /// The wrong home node.
    Node,
    /// An exit where a thread only blocks.
    Stop,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Outcome {
    pub tally: Tally,
    pub first: Option<Divergence>,
}

struct Bench {
    sched: Scheduler<'static>,
    judge: Judge,
    rng: DetRng,
    budget: AllocBudget,
    plant: Plant,
    next_id: u64,
}

impl Bench {
    fn new(cpus: &[CpuTopology], seed: u64, plant: Plant, only: Option<Oracle>) -> Self {
        let mut budget = AllocBudget::unlimited();
        Self {
            sched: Scheduler::try_new(cpus, INBOX, &mut budget).expect("valid topology"),
            judge: Judge::new(cpus, only),
            rng: DetRng::new(seed.wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15)),
            budget,
            plant,
            next_id: 1,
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

    fn add_group(&mut self, id: u64, weight: u64, cap: Option<usize>) {
        let given = if self.plant == Plant::Weight {
            100
        } else {
            weight
        };
        self.sched
            .add_group(id, given, cap, &mut self.budget)
            .expect("a new group");
        self.judge.group(id, weight, cap);
    }

    fn spawn(&mut self, told: ThreadSpec) {
        let mut given = told;
        match self.plant {
            Plant::Deadline => given.deadline_ns = told.deadline_ns.map(|d| (1 << 62) - d),
            Plant::Lane if told.lane == LaneKind::Cancel => given.lane = LaneKind::Ready,
            Plant::Node => given.home_node ^= 1,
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
        match self.sched.spawn_thread(given, &mut self.budget, &NoopYield) {
            Ok(()) => self.judge.spawned(&told),
            Err(error) => self.refused(told.initial_cpu, "spawn", error),
        }
    }

    fn tick(&mut self, cpu: usize, now: u64) {
        match self
            .sched
            .on_timer_tick(cpu, now, &mut self.budget, &NoopYield)
        {
            Ok(outcome) => self.judge.ticked(cpu, now, &outcome),
            Err(error) => self.refused(cpu, "tick", error),
        }
        if self.plant == Plant::Charge && now > 20 * MS && self.judge.running(cpu).is_some() {
            self.plant = Plant::None;
            if let Err(error) = self.sched.charge_running(cpu, 1_000) {
                self.refused(cpu, "charge", error);
            }
        }
    }

    fn dispatch(&mut self, cpu: usize) {
        match self.sched.dispatch_cpu(cpu, &mut self.budget, &NoopYield) {
            Ok(action) => self.judge.turned(cpu, false, &action),
            Err(error) => self.refused(cpu, "dispatch", error),
        }
    }

    fn yield_now(&mut self, cpu: usize) {
        let Some(id) = self.judge.running(cpu) else {
            return;
        };
        match self
            .sched
            .yield_current(cpu, id, &mut self.budget, &NoopYield)
        {
            Ok(action) => {
                self.judge.tally.hit("yield");
                self.judge.turned(cpu, true, &action);
            }
            Err(error) => self.refused(cpu, "yield", error),
        }
    }

    fn stop(&mut self, cpu: usize, gone: bool) {
        if self.judge.running(cpu).is_none() {
            return;
        }
        let stopped = if gone || self.plant == Plant::Stop {
            self.sched.exit_current(cpu, &mut self.budget, &NoopYield)
        } else {
            self.sched
                .block_current(cpu, false, &mut self.budget, &NoopYield)
                .map(|(id, _)| id)
        };
        match stopped {
            Ok(id) => self.judge.stopped(cpu, id, gone),
            Err(error) => self.refused(cpu, "stop", error),
        }
    }

    fn wake(&mut self, id: u64) {
        let got = self.sched.wake_remote(id, &NoopYield);
        self.judge.woken(id, got);
    }

    fn pick(&mut self, wanted: impl Fn(&Seen) -> bool) -> Option<u64> {
        let ids = self.judge.ids(wanted);
        let n = self.below(ids.len().max(1) as u64) as usize;
        ids.get(n).copied()
    }

    /// The next timer: on time, late, or early for no reason.
    fn next_tick(&mut self, cpu: usize, now: u64) -> u64 {
        let due = self.sched.compute_next_deadline(cpu).ok().flatten();
        let next = match (due, self.below(8)) {
            (Some(at), 0..=4) => at,
            (Some(at), 5 | 6) => at.saturating_add(self.below(MS)),
            _ => now + self.below(2 * MS),
        };
        next.clamp(now + 1, now + 10 * MS)
    }

    /// One seeded operation of the mixed campaign, then a dispatch that must notice it.
    fn mix(&mut self, cpu: usize, now: u64) {
        self.tick(cpu, now);
        let live = |t: &Seen| t.place != Place::Gone;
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
                if let Some(id) = self.pick(live) {
                    // A caller that insists fills the inbox of that CPU.
                    let times = if self.below(4) == 0 { INBOX + 1 } else { 1 };
                    for _ in 0..times {
                        self.wake(id);
                    }
                }
            }
            8..=10 => self.spawn_any(now),
            11 => {
                if let Some(id) = self.pick(live) {
                    let severity = self.below(4) as u8;
                    match self.sched.mark_cancel(id, severity) {
                        Ok(()) => self.judge.cancelled(id, severity),
                        Err(error) => self.refused(cpu, "cancel", error),
                    }
                }
            }
            12 => {
                if let Some(id) = self.pick(live) {
                    let boost = Some(self.below(7) as u8).filter(|b| *b > 3);
                    match self.sched.set_pi_boost(id, boost) {
                        Ok(()) => self.judge.boosted(id, boost),
                        Err(error) => self.refused(cpu, "boost", error),
                    }
                }
            }
            _ => {
                let poor = self.pick(|t| live(t) && t.left() == 0);
                if let Some(id) = poor.or_else(|| self.pick(live)) {
                    let grant = 1 + self.below(8 * MS);
                    let got = self.sched.refill_thread(id, grant, &NoopYield);
                    self.judge.refilled(id, grant, got);
                }
            }
        }
        self.dispatch(cpu);
    }

    fn spawn_any(&mut self, now: u64) {
        let cpus = self.judge.cpus.len() as u64;
        if self.judge.ids(|t| t.place != Place::Gone).len() as u64 >= 6 * cpus {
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
            budget: BudgetMode::Own {
                remaining_ns,
                exhaustion,
            },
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
                let Bench { judge, sched, .. } = &mut *bench;
                judge.audit(id, sched);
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

/// Every operation in seeded order on two to four CPUs. Group 3 may use two slots.
pub fn churn(seed: u64, plant: Plant, only: Option<Oracle>) -> Result<Outcome, String> {
    let cpus = 2 + (seed % 3) as usize;
    let mut bench = Bench::new(&machine(cpus), seed, plant, only);
    for (id, weight, cap) in [(1, 100, None), (2, 300, None), (3, 200, Some(2))] {
        bench.add_group(id, weight, cap);
    }
    drive(bench, seed, 400 * MS, |bench, cpu, now| {
        bench.mix(cpu, now);
    })
}

/// Pinned threads that never block, in phases of two seconds. Seed 0 confines the lighter
/// group to one of two CPUs. Seed 1 confines it to one of four, then lets it spread out.
/// Other seeds draw weights, CPUs and phases.
pub fn hold(seed: u64, plant: Plant, only: Option<Oracle>) -> Result<Outcome, String> {
    const PHASE: u64 = 2_000 * MS;
    /// The groups that are busy, each with a CPU where it is.
    type Busy = BTreeSet<(u64, usize)>;
    let everywhere = |g: u64, n: usize| (0..n).map(move |c| (g, c));
    let mut rng = DetRng::new(seed.wrapping_mul(0x2545_f491_4f6c_dd1d));
    let mut draw = |limit: u64| (rng.next_u64() >> 16) % limit;
    let (topology, weights, phases): (Vec<_>, Vec<u64>, Vec<Busy>) = match seed {
        0 => (
            vec![CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)],
            vec![100, 300],
            vec![BTreeSet::from([(1, 0), (2, 0), (2, 1)])],
        ),
        1 => {
            let wide: BTreeSet<_> = everywhere(1, 4).chain(everywhere(2, 4)).collect();
            let narrow = everywhere(2, 4).chain([(1, 0)]).collect();
            (
                (0..4).map(|c| CpuTopology::uniform(c, 0, 0)).collect(),
                vec![100, 100],
                vec![narrow, wide],
            )
        }
        _ => {
            let cpus = 2 + draw(3) as usize;
            let groups = 2 + draw(3);
            let weights = (0..groups)
                .map(|_| [50, 100, 200, 300, 700][draw(5) as usize])
                .collect();
            let phases = (0..3)
                .map(|_| {
                    (1..=groups)
                        .flat_map(|g| everywhere(g, cpus))
                        .filter(|_| draw(2) == 0)
                        .collect()
                })
                .collect();
            (machine(cpus), weights, phases)
        }
    };
    let mut bench = Bench::new(&topology, seed, plant, only);
    for (g, &weight) in (1u64..).zip(&weights) {
        bench.add_group(g, weight, None);
        for cpu in 0..topology.len() {
            bench.spawn(busy_thread(g * 100 + cpu as u64, g, LaneKind::Ready, cpu));
        }
    }
    let end = PHASE * phases.len() as u64;
    drive(bench, seed, end, |bench, cpu, now| {
        let phase = &phases[((now / PHASE) as usize).min(phases.len() - 1)];
        for &(g, _) in phase.iter().filter(|&&(_, c)| c == cpu) {
            let id = g * 100 + cpu as u64;
            if bench.judge.threads[&id].place == Place::Parked {
                bench.wake(id);
            }
        }
        bench.tick(cpu, now);
        while let Some(id) = bench.judge.running(cpu)
            && !phase.contains(&(id / 100, cpu))
        {
            bench.stop(cpu, false);
            bench.dispatch(cpu);
        }
    })
}

/// Five cancellations that never finish beside one ordinary thread on CPU 0, while CPU 1 runs
/// another ordinary thread of the same group. `demoted` gives the scheduler one of the five
/// as an ordinary thread.
pub fn flood(seed: u64, demoted: bool, only: Option<Oracle>) -> Result<Outcome, String> {
    let cpus = [CpuTopology::uniform(0, 0, 0), CpuTopology::uniform(1, 0, 0)];
    let mut bench = Bench::new(&cpus, seed, Plant::None, only);
    bench.add_group(1, 100, None);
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
