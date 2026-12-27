//! `fos-lwt2`, `fos-gmu0o.3.11` (NUC.03 G1, §8.2): the finalizer lane.
//!
//! [`storm`] has the lane of one CPU, alone. It simulates the CPU, one that helps when it is
//! idle, and whoever opens and closes regions elsewhere. [`Judge`] keeps its own books. It
//! reads nothing from the lane. [`closes`] has the whole scheduler and real regions. [`Board`]
//! has the loop of the kernel's threads.
//! Evidence class: Simulated.
#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::mem;

use fos_frame_sync::{AllocBudget, AtomicIrqMask, IrqMask, NoopYield};
use fos_nucleus_region::{
    Budget, RegionAccount, RegionCensus, RegionError, RegionOp, RegionReply, RegionRuntime,
};
use fos_nucleus_sched::finalizers::{
    FINALIZER_DELAY_NS, FINALIZER_SLICE_NS, FINALIZER_WINDOWS_NS, FinalizerLane, FinalizerRun,
    FinalizerTicket, FinalizerWork, MASKED_NS,
};
use fos_nucleus_sched::shared::{At, SchedCore};
use fos_nucleus_sched::threads::{self, KernelThreads, Turn};
use fos_nucleus_sched::{
    BudgetMode, CpuTopology, DEFAULT_TIMESLICE_NS, DispatchAction, ExhaustionPolicy, GroupId,
    LaneKind, SchedError, Scheduler, SchedulerOracle, ThreadId, ThreadRecord, ThreadSpec,
    TickOutcome,
};

struct Rng(u64);

impl Rng {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut word = self.0;
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (word ^ (word >> 31)) % limit
    }

    fn one_in(&mut self, many: u64) -> bool {
        self.below(many) == 0
    }
}

/// A mistake of the kernel around the lane. The judge has to see each one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plant {
    None,
    /// The CPU looks only once in 20 ms.
    Sleepy,
    /// A slice goes on for four times as long and says nothing about it.
    Long,
    /// A CPU without a thread does not look for cleanup.
    Lazy,
    /// A region counts as clean before it is.
    Early,
}

#[derive(Clone, Debug)]
struct Region {
    ticket: FinalizerTicket,
    work: FinalizerWork,
    /// What its cleanup really takes. More than was reserved is without a promise.
    needs_ns: u64,
    had_ns: u64,
    closed_ns: Option<u64>,
    runs: bool,
}

/// What must hold, by its own books.
#[derive(Default)]
struct Judge {
    closed: Vec<Region>,
    /// By how much cleanup beside a thread is ahead of 6/10 of the time, in tenths of a ns.
    ahead: u64,
    last_ns: u64,
    in_time: u64,
    refused: u64,
    /// The most of a window that a cleanup needed, in thousandths.
    tightest: u64,
}

impl Judge {
    /// Until now the CPU had this thread, or none, and `cleans` says whether a slice ran.
    fn time(&mut self, now_ns: u64, thread: Option<u8>, cleans: bool) -> Result<(), String> {
        let passed = now_ns - self.last_ns;
        self.last_ns = now_ns;
        self.ahead = match thread {
            Some(_) if cleans => self.ahead + 4 * passed,
            Some(_) => self.ahead.saturating_sub(6 * passed),
            None => 0,
        };
        if self.ahead > 10 * FINALIZER_SLICE_NS {
            return Err(format!(
                "above the ceiling by {} tenths of a ns",
                self.ahead
            ));
        }
        for region in &self.closed {
            let end = region.closed_ns.unwrap_or(0) + FINALIZER_WINDOWS_NS[region.work.window];
            if region.needs_ns <= region.work.work_ns && now_ns > end {
                return Err(format!("late: {now_ns} is after {end}, {region:?}"));
            }
        }
        Ok(())
    }
}

struct Busy {
    run: FinalizerRun,
    ran_ns: u64,
    end_ns: u64,
}

struct World {
    lane: FinalizerLane,
    judge: Judge,
    rng: Rng,
    plant: Plant,
    now_ns: u64,
    thread: Option<u8>,
    /// The thread that is there from the end of the slice on.
    comes: Option<u8>,
    open: Vec<Region>,
    groups: Vec<GroupId>,
    here: Option<Busy>,
    /// Slices on other CPUs.
    helpers: Vec<Busy>,
    /// So many other CPUs have nothing to do and take one slice after the other.
    helps: usize,
    /// The next interrupt of this CPU.
    look_ns: Option<u64>,
}

impl World {
    fn new(seed: u64, plant: Plant) -> Self {
        let mut b = AllocBudget::unlimited();
        let mut lane = FinalizerLane::new(0);
        lane.add_places(40, &mut b).unwrap();
        Self {
            lane,
            judge: Judge::default(),
            rng: Rng(seed),
            plant,
            now_ns: 0,
            thread: Some(7),
            comes: Some(7),
            open: Vec::new(),
            groups: Vec::new(),
            here: None,
            helpers: Vec::new(),
            helps: 0,
            look_ns: None,
        }
    }

    fn add_group(&mut self) {
        let (id, weight) = (1 + self.groups.len() as u64, 1 + self.rng.below(300));
        let mut b = AllocBudget::unlimited();
        match self.lane.admits_group(weight, self.now_ns, &mut b) {
            Ok(()) => {
                self.lane.add_group(id, weight, self.now_ns);
                self.groups.push(id);
            }
            Err(error) => assert_eq!(error, SchedError::FinalizerOvercommitted),
        }
    }

    fn open_one(&mut self) {
        let window = self.rng.below(4) as usize;
        let whom = self.rng.below(1 + self.groups.len() as u64) as usize;
        // Often more than there can be, so many are refused and the accounts are full.
        let most = (FINALIZER_WINDOWS_NS[window] - FINALIZER_DELAY_NS) / 60;
        let work_ns = 1 + self.rng.below(most);
        let work = FinalizerWork {
            region: self.rng.below(1000) as usize,
            group: whom.checked_sub(1).map(|at| self.groups[at]),
            work_ns,
            window,
            pinned: self.rng.one_in(3),
        };
        match self.lane.reserve(work, self.now_ns) {
            Ok(ticket) => {
                let needs_ns = match self.rng.below(8) {
                    0 => 1 + self.rng.below(work_ns),
                    1 => work_ns + 1 + self.rng.below(work_ns),
                    _ => work_ns,
                };
                self.open.push(Region {
                    ticket,
                    work,
                    needs_ns,
                    had_ns: 0,
                    closed_ns: None,
                    runs: false,
                });
            }
            Err(SchedError::FinalizerOvercommitted) => self.judge.refused += 1,
            Err(error) => assert_eq!(error, SchedError::OutOfMemory),
        }
    }

    /// Every account takes all that it gets for one window, mostly for this one, and closes it.
    fn fill(&mut self, window: usize) {
        let groups: Vec<_> = self.groups.iter().copied().map(Some).collect();
        for group in groups.into_iter().chain([None]) {
            let window = if self.rng.one_in(4) {
                self.rng.below(9) as usize
            } else {
                window
            };
            let asks = |work_ns| FinalizerWork {
                pinned: false,
                ..work(group, window, work_ns)
            };
            let (mut least, mut most) = (0, FINALIZER_WINDOWS_NS[window]);
            while least < most {
                let half = (least + most).div_ceil(2);
                match self.lane.reserve(asks(half), self.now_ns) {
                    Ok(ticket) => {
                        self.lane.release(ticket).unwrap();
                        least = half;
                    }
                    Err(error) => {
                        assert_eq!(error, SchedError::FinalizerOvercommitted);
                        most = half - 1;
                    }
                }
            }
            if least == 0 {
                self.judge.refused += 1;
                continue;
            }
            let ticket = self.lane.reserve(asks(least), self.now_ns).unwrap();
            let region = Region {
                ticket,
                work: asks(least),
                needs_ns: least,
                had_ns: 0,
                closed_ns: None,
                runs: false,
            };
            self.closes(region, 0);
        }
    }

    /// From the end of the slice on that is under way, if any.
    fn changes_to(&mut self, thread: Option<u8>) {
        self.comes = thread;
        if self.here.is_none() {
            self.thread = thread;
            self.look_ns = Some(self.now_ns);
        }
    }

    fn close_one(&mut self) {
        let at = self.rng.below(self.open.len() as u64) as usize;
        let region = self.open.swap_remove(at);
        if self.rng.one_in(10) {
            assert_eq!(self.lane.release(region.ticket), Ok(region.work));
            let again = self.lane.close(region.ticket, 1, self.now_ns);
            assert_eq!(again, Err(SchedError::DuplicateTicketDebit));
            return;
        }
        let priority = self.rng.below(8) as u8;
        self.closes(region, priority);
    }

    fn closes(&mut self, mut region: Region, priority: u8) {
        self.lane
            .close(region.ticket, priority, self.now_ns)
            .unwrap();
        let again = self.lane.close(region.ticket, priority, self.now_ns);
        assert_eq!(again, Err(SchedError::DuplicateTicketDebit));
        region.closed_ns = Some(self.now_ns);
        self.judge.closed.push(region);
        self.interrupt(self.now_ns);
    }

    /// Something elsewhere happens now.
    fn act(&mut self, siege: bool) {
        match self.rng.below(12) {
            0..=5 => {
                for _ in 0..1 + self.rng.below(12) {
                    self.open_one();
                }
            }
            6 => {
                while !self.open.is_empty() {
                    self.close_one();
                }
            }
            7 | 8 if !self.open.is_empty() => self.close_one(),
            9 if self.groups.len() < 4 => self.add_group(),
            10 if !self.judge.closed.is_empty() => {
                let at = self.rng.below(self.judge.closed.len() as u64) as usize;
                let priority = self.rng.below(8) as u8;
                let ticket = self.judge.closed[at].ticket;
                let raised = self.lane.raise(ticket, priority);
                assert!(raised.is_ok() || self.plant == Plant::Early);
                self.interrupt(self.now_ns);
            }
            _ if !siege && self.here.is_none() => {
                let thread = [None, Some(7), Some(3), Some(0)][self.rng.below(4) as usize];
                self.changes_to(thread);
            }
            _ => {}
        }
    }

    /// The CPU takes an interrupt soon after `at_ns`, or an earlier one that is under way.
    fn interrupt(&mut self, at_ns: u64) {
        let at_ns = at_ns.max(self.now_ns) + self.rng.below(MASKED_NS + 1);
        self.look_ns = Some(self.look_ns.map_or(at_ns, |earlier| earlier.min(at_ns)));
    }

    fn begins(&mut self, run: FinalizerRun) -> Busy {
        assert_eq!(run.began_ns, self.now_ns);
        assert!((1..=FINALIZER_SLICE_NS).contains(&run.run_ns), "{run:?}");
        let mut closed = self.judge.closed.iter_mut();
        let region = closed
            .find(|region| region.ticket == run.ticket)
            .expect("only a region that has closed and is not clean gets a slice");
        assert!(!region.runs, "on two CPUs: {region:?}");
        assert_eq!(region.work.region, run.region);
        region.runs = true;
        let left_ns = region.needs_ns - region.had_ns;
        let ran_ns = run.run_ns.min(left_ns);
        let longer = if self.plant == Plant::Long { 4 } else { 1 };
        Busy {
            run,
            ran_ns,
            end_ns: self.now_ns + longer * ran_ns,
        }
    }

    fn ends(&mut self, busy: Busy) -> Result<(), String> {
        let ticket = busy.run.ticket;
        let mut closed = self.judge.closed.iter();
        let at = closed
            .position(|region| region.ticket == ticket)
            .ok_or("the slice of nobody")?;
        let region = &mut self.judge.closed[at];
        region.had_ns += busy.ran_ns;
        region.runs = false;
        let clean = region.had_ns == region.needs_ns;
        let done = clean || self.plant == Plant::Early;
        self.lane.ran(busy.run, busy.ran_ns, done).unwrap();
        assert!(self.lane.ran(busy.run, busy.ran_ns, done).is_err());
        assert_eq!(self.lane.raise(ticket, 1).is_err(), done);
        if clean {
            let region = self.judge.closed.swap_remove(at);
            if region.needs_ns <= region.work.work_ns {
                let took = self.now_ns - region.closed_ns.unwrap_or(0);
                let share = 1000 * took / FINALIZER_WINDOWS_NS[region.work.window];
                self.judge.tightest = self.judge.tightest.max(share);
                self.judge.in_time += 1;
            }
        }
        Ok(())
    }

    fn look(&mut self) -> Result<(), String> {
        self.look_ns = None;
        if self.plant == Plant::Lazy && self.thread.is_none() {
            return Ok(());
        }
        if let Some(run) = self.lane.next(self.now_ns, self.thread) {
            self.here = Some(self.begins(run));
        } else if let Some(at_ns) = self.lane.next_look_ns(self.now_ns, self.thread) {
            if at_ns <= self.now_ns {
                return Err(format!("nothing to run now, and look again at {at_ns}"));
            }
            let sleeps = if self.plant == Plant::Sleepy {
                20_000_000
            } else {
                0
            };
            self.interrupt(at_ns + sleeps);
        }
        Ok(())
    }

    /// Let everything happen that comes up to this time.
    fn run_until(&mut self, end_ns: u64) -> Result<(), String> {
        loop {
            while self.helpers.len() < self.helps
                && let Some(run) = self.lane.next_for_idle(self.now_ns)
            {
                let busy = self.begins(run);
                self.helpers.push(busy);
            }
            let here = self.here.as_ref().map(|busy| busy.end_ns);
            let helped = self.helpers.iter().map(|busy| busy.end_ns).min();
            let look = self.look_ns.filter(|_| self.here.is_none());
            let next = [here, helped, look];
            let next_ns = next.into_iter().flatten().min().unwrap_or(end_ns);
            let at_ns = next_ns.min(end_ns).max(self.now_ns);
            self.judge.time(at_ns, self.thread, self.here.is_some())?;
            self.now_ns = at_ns;
            if next_ns > end_ns {
                return Ok(());
            }
            if let Some(busy) = self.here.take_if(|busy| busy.end_ns <= at_ns) {
                self.ends(busy)?;
                self.thread = self.comes;
                self.look()?;
            } else if let Some(at) = self.helpers.iter().position(|busy| busy.end_ns <= at_ns) {
                let busy = self.helpers.swap_remove(at);
                self.ends(busy)?;
                self.interrupt(at_ns);
            } else if self.here.is_none() && self.look_ns.is_some_and(|look| look <= at_ns) {
                self.look()?;
            } else {
                return Ok(());
            }
            let waits = |region: &Region| !region.runs;
            let idle = self.thread.is_none() && self.here.is_none() && self.look_ns.is_none();
            if idle && self.judge.closed.iter().any(waits) {
                return Err("an idle CPU leaves cleanup waiting".into());
            }
            if !self.lane.adds_up() {
                return Err("the books of the lane do not add up".into());
            }
        }
    }
}

/// Regions open and close at random for a while, then all of them close at once.
/// In a siege a thread of the highest level never stops, so there is only the floor.
fn storm(seed: u64, plant: Plant) -> Result<Judge, String> {
    let mut world = World::new(seed, plant);
    let siege = seed.is_multiple_of(2);
    for _ in 0..world.rng.below(4) {
        world.add_group();
    }
    for _ in 0..200 {
        let pause = match world.rng.below(4) {
            0 => 0,
            1 => world.rng.below(100_000),
            2 => world.rng.below(3_000_000),
            _ => world.rng.below(20_000_000),
        };
        world.run_until(world.now_ns + pause)?;
        world.act(siege);
        if !siege
            && world.helpers.is_empty()
            && world.rng.one_in(3)
            && let Some(run) = world.lane.next_for_idle(world.now_ns)
        {
            let mut closed = world.judge.closed.iter();
            assert!(closed.any(|r| r.ticket == run.ticket && !r.work.pinned));
            let busy = world.begins(run);
            world.helpers.push(busy);
        }
    }
    while !world.open.is_empty() {
        world.close_one();
    }
    drained(world)
}

/// Every account is full, again and again, for windows of any length. In between the CPU has no
/// thread for a while, or others have nothing to do and help. Then a thread of the highest level
/// leaves only the floor, and that has to be enough: whatever was cleaned meanwhile, and by whom,
/// must not have let anybody promise more than the floor can do. That is tightest if some of the
/// first work is done and the accounts are filled up for a window that ends a little sooner.
fn squeeze(seed: u64) -> Result<Judge, String> {
    let mut world = World::new(seed, Plant::None);
    for _ in 0..world.rng.below(3) {
        world.add_group();
    }
    for _ in 0..1 + world.rng.below(4) {
        let window = 1 + world.rng.below(8) as usize;
        world.fill(window);
        let idle = world.rng.one_in(2);
        world.changes_to((!idle).then_some(7));
        world.helps = world.rng.below(3) as usize;
        let pause = 1 + world.rng.below(FINALIZER_WINDOWS_NS[window] / 16);
        world.run_until(world.now_ns + pause)?;
        world.changes_to(Some(7));
        world.helps = 0;
        world.fill(window - 1);
    }
    drained(world)
}

/// Everything that has closed gets clean.
fn drained(mut world: World) -> Result<Judge, String> {
    // Longer than all accepted windows, and enough for the work that was not reserved.
    for _ in 0..2_000 {
        if world.judge.closed.is_empty() {
            return Ok(world.judge);
        }
        world.run_until(world.now_ns + 5_000_000)?;
    }
    Err(format!("never clean: {:?}", world.judge.closed))
}

#[test]
fn fos_lwt2_storms_end_in_time_below_the_ceiling() {
    let (mut in_time, mut refused, mut tightest) = (0, 0, 0);
    for seed in 0..400 {
        let judge = storm(seed, Plant::None).unwrap_or_else(|wrong| panic!("seed {seed}: {wrong}"));
        in_time += judge.in_time;
        refused += judge.refused;
        tightest = tightest.max(judge.tightest);
    }
    println!(
        "Simulated: {in_time} cleanups in time, {refused} refused, the tightest took {tightest} \
         thousandths of its window"
    );
    // A campaign that never comes near the limits shows nothing about them.
    assert!(in_time > 10_000 && refused > 10_000 && tightest > 900);

    let (mut in_time, mut tightest) = (0, 0);
    for seed in 0..400 {
        let judge = squeeze(seed).unwrap_or_else(|wrong| panic!("full, seed {seed}: {wrong}"));
        in_time += judge.in_time;
        tightest = tightest.max(judge.tightest);
    }
    println!(
        "Simulated: with full accounts {in_time} cleanups in time, the tightest took {tightest} \
         thousandths of its window"
    );
    assert!(in_time > 2_000 && tightest > 900);
}

#[test]
fn fos_lwt2_storms_catch_each_planted_mistake() {
    for (plant, words) in [
        (Plant::Sleepy, "late"),
        (Plant::Long, "above the ceiling"),
        (Plant::Lazy, "an idle CPU"),
        (Plant::Early, "late"),
    ] {
        let found = (0..100).find_map(|seed| Some((seed, storm(seed, plant).err()?)));
        let (seed, said) = found.unwrap_or_else(|| panic!("nobody found {plant:?}"));
        assert!(said.contains(words), "{plant:?}, seed {seed}: {said}");
        if let Ok(run) = std::env::var("FOS_G1_RUN") {
            let rule = if said.starts_with("late: ") {
                "late"
            } else if said.starts_with("above the ceiling by ") {
                "ceiling"
            } else if said == "an idle CPU leaves cleanup waiting" {
                "idle"
            } else {
                "unknown"
            };
            // Each seed starts a fresh world. The first failure is one-based.
            let step = seed + 1;
            println!("row=g1-observation {run} storm-{plant:?} {step} {step} {rule}");
        }
        println!("Simulated control {plant:?}: seed {seed}, {said}");
    }
}

fn work(group: Option<GroupId>, window: usize, work_ns: u64) -> FinalizerWork {
    FinalizerWork {
        region: 1,
        group,
        work_ns,
        window,
        pinned: false,
    }
}

fn lane(weights: &[u64]) -> FinalizerLane {
    let mut b = AllocBudget::unlimited();
    let mut lane = FinalizerLane::new(0);
    lane.add_places(64, &mut b).unwrap();
    for (id, &weight) in (1..).zip(weights) {
        lane.admits_group(weight, 0, &mut b).unwrap();
        lane.add_group(id, weight, 0);
    }
    lane
}

/// Run what the floor gives beside a thread of the highest level, until `end_ns`.
fn under_siege(lane: &mut FinalizerLane, mut now_ns: u64, end_ns: u64) -> u64 {
    while now_ns < end_ns {
        if let Some(run) = lane.next(now_ns, Some(7)) {
            now_ns += run.run_ns;
            lane.ran(run, run.run_ns, run.run_ns < FINALIZER_SLICE_NS)
                .unwrap();
        } else {
            now_ns = lane.next_look_ns(now_ns, Some(7)).unwrap_or(end_ns);
        }
    }
    now_ns
}

/// The numbers are worked out by hand. A window of 10 ms leaves 4.95 ms after the delay. A tenth
/// of it is 495 us. A group that is alone has three quarters of that, and the system the rest.
#[test]
fn fos_lwt2_only_the_group_that_asks_for_too_much_is_refused() {
    let over = Err(SchedError::FinalizerOvercommitted);
    assert_eq!(FINALIZER_DELAY_NS, 5_050_000);
    assert_eq!(
        lane(&[]).admits_group(0, 0, &mut AllocBudget::unlimited()),
        Err(SchedError::InvalidCapacity)
    );
    // A single group gets 3/40 of the window after the initial delay,
    // regardless of its weight. The first rejected product is 5 * 2^128.
    let (mut refusals, mut saturated) = (0, 0);
    for weight in [1 << 63, u64::MAX, 1] {
        let mut wide = lane(&[weight]);
        for amount in [1 << 62, u64::MAX, 371_251] {
            let oversized = wide.reserve(work(Some(1), 0, amount), 0);
            assert_eq!(oversized, over);
            refusals += usize::from(oversized == over);
        }
        wide.reserve(work(Some(1), 0, 371_250), 0).unwrap();
        let extra = wide.reserve(work(Some(1), 0, 1), 0);
        assert_eq!(extra, over);
        saturated += usize::from(extra == over);
    }
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!("row=g1-observation {run} cleanup-wide {refusals} 0 {saturated}");
    }

    let mut one = lane(&[100]);
    let all = one.reserve(work(Some(1), 0, 371_250), 0).unwrap();
    let short = one.reserve(work(Some(1), 0, 1), 0);
    assert_eq!(short, over);
    // Longer windows have more room. The work of the short one counts there too.
    let long = one.reserve(work(Some(1), 1, 750_001), 0);
    assert_eq!(long, over);
    one.reserve(work(Some(1), 1, 750_000), 0).unwrap();
    assert_eq!(one.reserve(work(Some(1), 1, 1), 0), over);
    // The system does not notice, and has its own limit.
    let system = one.reserve(work(None, 0, 123_750), 0);
    system.unwrap();
    let extra = one.reserve(work(None, 0, 1), 0);
    assert_eq!(extra, over);
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} cleanup-admission 4 0 {:?},{:?},{},{:?}",
            short.unwrap_err(),
            long.unwrap_err(),
            system.is_ok(),
            extra.unwrap_err()
        );
    }
    // Each of the nine windows has 3/40 of what the delay leaves of it, for itself and together
    // with those before it.
    let most = [
        371_250,
        1_121_250,
        2_621_250,
        5_621_250,
        11_621_250,
        23_621_250,
        47_621_250,
        95_621_250,
        191_621_250,
    ];
    let (mut every, mut before) = (lane(&[100]), 0);
    for (window, most) in most.into_iter().enumerate() {
        let mut only = lane(&[100]);
        let asks = |ns| work(Some(1), window, ns);
        assert_eq!(only.reserve(asks(most + 1), 0), over, "window {window}");
        only.reserve(asks(most), 0).unwrap();
        assert_eq!(only.reserve(asks(1), 0), over, "window {window}");
        every.reserve(asks(most - before), 0).unwrap();
        assert_eq!(every.reserve(asks(1), 0), over, "window {window}");
        before = most;
    }
    // What is given back is free again.
    one.release(all).unwrap();
    one.reserve(work(Some(1), 0, 371_250), 0).unwrap();
    // A second group would halve the part of the first one, which has promised all of it.
    let mut b = AllocBudget::unlimited();
    assert_eq!(
        one.admits_group(100, 0, &mut b),
        Err(SchedError::FinalizerOvercommitted)
    );
    assert_eq!(
        one.reserve(work(Some(2), 0, 1), 0),
        Err(SchedError::InvalidGroup)
    );

    // Whatever group 1 does, group 2 gets the same answers, as long as there is only the floor.
    let answers = |greedy: bool| {
        let (mut two, mut rng, mut now_ns) = (lane(&[100, 50]), Rng(7), 0);
        let mut said = Vec::new();
        for _ in 0..300 {
            for _ in 0..8 {
                if greedy && let Ok(ticket) = two.reserve(work(Some(1), 0, 40_000), now_ns) {
                    two.close(ticket, 7, now_ns).unwrap();
                }
            }
            let window = rng.below(3) as usize;
            let asked = work(Some(2), window, 1 + rng.below(100_000));
            let got = two.reserve(asked, now_ns);
            if let Ok(ticket) = got {
                two.close(ticket, 0, now_ns).unwrap();
            }
            said.push(got.is_ok());
            let end_ns = now_ns + 1 + rng.below(4_000_000);
            under_siege(&mut two, now_ns, end_ns);
            now_ns = end_ns + FINALIZER_SLICE_NS;
        }
        said
    };
    let (alone, beside) = (answers(false), answers(true));
    assert_eq!(alone, beside);
    assert!(alone.contains(&true) && alone.contains(&false));
}

/// The floor can finish the work of a group before its part has paid for it, because it serves
/// the earliest deadline of all. That is no gift: another group waited meanwhile.
#[test]
fn fos_lwt2_work_done_early_still_costs_the_part_of_its_group() {
    let over = Err(SchedError::FinalizerOvercommitted);
    // The same promise must become available after the same elapsed time
    // at every weight. The long interval crosses the u128 product limit.
    let duration = 371_250;
    let long = (u64::MAX / 3) * 2 + 1;
    let mut repaid = 0;
    for weight in [1 << 63, u64::MAX, 1] {
        let mut wide = lane(&[weight]);
        let request = work(Some(1), 0, duration);
        let ticket = wide.reserve(request, 0).unwrap();
        wide.close(ticket, 0, 0).unwrap();
        let run = wide.next(0, Some(7)).unwrap();
        assert_eq!(run.run_ns, duration);
        wide.ran(run, duration, true).unwrap();
        assert_eq!(wide.reserve(request, duration), over);
        let later = wide.reserve(request, duration + long);
        later.unwrap();
        repaid += usize::from(later.is_ok());
    }

    // At 371_250 ns the group has paid 27_843 and 3/4 ns. A refused
    // weight change must leave it the fraction. Exactly 343_406 and
    // 1/4 more ns of service are available by 4_950_000 ns.
    let mut one = lane(&[100]);
    let request = work(Some(1), 0, duration);
    let ticket = one.reserve(request, 0).unwrap();
    one.close(ticket, 0, 0).unwrap();
    let run = one.next(0, Some(7)).unwrap();
    one.ran(run, duration, true).unwrap();
    let mut budget = AllocBudget::unlimited();
    let refused = one.admits_group(100, duration, &mut budget);
    assert_eq!(refused, Err(SchedError::FinalizerOvercommitted));
    let early = one.reserve(request, 4_949_999);
    assert_eq!(early, over);
    let exact = one.reserve(request, 4_950_000);
    exact.unwrap();

    // The old remainder of 30/40 cannot be spent as 30/80. At 10 ns
    // the proposed half share could pay only 185_624 and 5/8 ns.
    let mut full = lane(&[1]);
    let half = work(Some(1), 0, 185_625);
    let ticket = full.reserve(half, 0).unwrap();
    full.close(ticket, 0, 0).unwrap();
    let split = full.admits_group(1, 10, &mut budget);
    assert_eq!(split, Err(SchedError::FinalizerOvercommitted));

    // A smaller debt lets the change go through. Ten ns of debt
    // at 3/80 take 267 ns to pay under the new weights.
    let mut light = lane(&[1]);
    let ticket = light.reserve(work(Some(1), 0, 10), 0).unwrap();
    light.close(ticket, 0, 0).unwrap();
    let run = light.next(0, Some(7)).unwrap();
    light.ran(run, 10, true).unwrap();
    light.admits_group(1, 10, &mut budget).unwrap();
    light.add_group(2, 1, 10);
    let before = light.reserve(half, 276);
    assert_eq!(before, over);
    let after = light.reserve(half, 277);
    after.unwrap();
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} cleanup-credit {repaid} 0 {:?},{:?},{},{:?},{:?},{}",
            refused.unwrap_err(),
            early.unwrap_err(),
            exact.is_ok(),
            split.unwrap_err(),
            before.unwrap_err(),
            after.is_ok()
        );
    }

    let mut two = lane(&[100, 100]);
    // Half of three quarters of a tenth of 4.95 ms.
    let full = 185_625;
    let first = two.reserve(work(Some(1), 0, full), 0).unwrap();
    let second = two.reserve(work(Some(2), 0, full), 0).unwrap();
    two.close(first, 0, 0).unwrap();
    two.close(second, 0, 0).unwrap();
    let run = two.next(0, Some(7)).unwrap();
    assert_eq!((run.ticket, run.run_ns), (first, full));
    two.ran(run, full, true).unwrap();
    // It is clean after 0.19 ms, and paid for after 4.95 ms.
    for now_ns in [full, 2_000_000, 4_949_973] {
        assert_eq!(two.reserve(work(Some(1), 0, full), now_ns), over);
    }
    // An idle CPU serves the other one while the floor rests. That costs nobody anything.
    let run = two.next(1_000_000, None).unwrap();
    assert_eq!((run.ticket, run.run_ns), (second, full));
    two.ran(run, full, true).unwrap();
    two.reserve(work(Some(2), 0, full), 1_000_000 + full)
        .unwrap();
    two.reserve(work(Some(1), 0, full), 4_950_000).unwrap();

    // When the floor is due, the slice is the floor's, with a thread or without one: time pays
    // for it as well. So the part has paid after 4.95 ms, as above.
    let mut idle = lane(&[100]);
    let ticket = idle.reserve(request, 0).unwrap();
    idle.close(ticket, 0, 0).unwrap();
    let run = idle.next(0, None).unwrap();
    idle.ran(run, duration, true).unwrap();
    assert_eq!(idle.reserve(request, 4_949_999), over);
    idle.reserve(request, 4_950_000).unwrap();

    // Another CPU does the work, and the floor here has nothing to do for 371_250 ns. It would
    // have done a tenth of that, 37_125. Of this the part has paid 27_843 and 3/4 already. The
    // other 9_281 and 1/4 take it 123_750 ns.
    let mut helped = lane(&[100]);
    let ticket = helped.reserve(request, 0).unwrap();
    helped.close(ticket, 0, 0).unwrap();
    let run = helped.next_for_idle(0).unwrap();
    helped.ran(run, duration, true).unwrap();
    assert_eq!(helped.reserve(request, duration + 123_749), over);
    helped.reserve(request, duration + 123_750).unwrap();
}

/// Above the floor the priority decides, on the floor the deadline, and an overrun comes last.
#[test]
fn fos_lwt2_the_order_and_the_rests_of_one_lane() {
    let mut one = lane(&[100]);
    let mut ticket = |window, priority| {
        let ticket = one.reserve(work(Some(1), window, 90_000), 0).unwrap();
        one.close(ticket, priority, 0).unwrap();
        ticket
    };
    let (late, low, high) = (ticket(1, 2), ticket(0, 2), ticket(1, 5));
    let mut serve = |now_ns, thread, done| {
        let run: Option<FinalizerRun> = one.next(now_ns, thread);
        let run = run?;
        one.ran(run, run.run_ns, done).unwrap();
        Some((run.ticket, run.run_ns))
    };
    // The floor is due: the earliest deadline, although a higher priority waits. Its work is
    // used up then, and it is not clean.
    assert_eq!(serve(0, Some(7), false), Some((low, 90_000)));
    // It rests for ten times 90 us. A thread of a higher level goes first until then.
    assert_eq!(serve(90_000, Some(7), true), None);
    // The ceiling has a rest of two thirds of 90 us. Then an equal level is enough.
    assert_eq!(serve(149_999, Some(5), true), None);
    assert_eq!(serve(150_000, Some(6), true), None);
    assert_eq!(serve(150_000, Some(5), true), Some((high, 90_000)));
    // The floor is due again. The one with a claim comes first, then the overrun.
    assert_eq!(serve(899_999, Some(7), true), None);
    assert_eq!(serve(900_000, Some(7), true), Some((late, 90_000)));
    // Nothing else waits, and a CPU without a thread takes no rest. The slice ends when the
    // floor would be due for others.
    assert_eq!(serve(1_400_000, None, true), Some((low, 400_000)));
    assert_eq!(serve(1_800_000, None, true), None);
    assert_eq!(one.next_look_ns(1_800_000, None), None);
    assert!(one.adds_up());

    // A CPU was away for 100 ms while cleanup waited. It has one slice, and then the rest.
    let mut one = lane(&[]);
    for _ in 0..3 {
        let ticket = one.reserve(work(None, 8, FINALIZER_SLICE_NS), 0).unwrap();
        one.close(ticket, 0, 0).unwrap();
    }
    let back = 100_000_000;
    let run = one.next(back, Some(7)).unwrap();
    one.ran(run, FINALIZER_SLICE_NS, true).unwrap();
    let rested = back - MASKED_NS + 10 * FINALIZER_SLICE_NS;
    assert_eq!(one.next(rested - 1, Some(7)), None);
    assert!(one.next(rested, Some(7)).is_some());

    // A more urgent thread waits for the last of three regions. That one goes next, above
    // the floor. A less urgent one that waits as well changes nothing.
    let mut one = lane(&[100]);
    let [first, _, last] = [0, 1, 1].map(|window| {
        let ticket = one.reserve(work(Some(1), window, 90_000), 0).unwrap();
        one.close(ticket, 2, 0).unwrap();
        ticket
    });
    let run = one.next(0, Some(7)).unwrap();
    assert_eq!(run.ticket, first);
    one.ran(run, 90_000, true).unwrap();
    let before = one.next(150_000, Some(5));
    assert_eq!(before, None);
    let invalid = one.raise(last, 8);
    assert_eq!(invalid, Err(SchedError::InvalidPriority));
    one.raise(last, 5).unwrap();
    one.raise(last, 3).unwrap();
    let higher = one.next(150_000, Some(6));
    assert_eq!(higher, None);
    let chosen = one.next(150_000, Some(5)).unwrap();
    assert_eq!(chosen.ticket, last);
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} cleanup-priority 4 0 {},{:?},{},{},{}",
            before.is_some(),
            invalid.unwrap_err(),
            higher.is_some(),
            chosen.ticket == last,
            chosen.run_ns
        );
    }

    // An idle CPU helps while this one rests. That makes the rest here no longer.
    let mut one = lane(&[100]);
    for _ in 0..3 {
        let ticket = one.reserve(work(Some(1), 0, 90_000), 0).unwrap();
        one.close(ticket, 5, 0).unwrap();
    }
    let run = one.next(0, Some(7)).unwrap();
    one.ran(run, 90_000, true).unwrap();
    let help = one.next_for_idle(100_000).unwrap();
    assert_eq!(one.next(149_999, Some(5)), None);
    one.ran(help, 90_000, true).unwrap();
    assert_eq!(one.next(190_000, Some(6)), None);
    assert!(one.next(190_000, Some(5)).is_some());
}

/// Looking at one place of a region's cleanup takes this long in [`Machine`].
const STEP_NS: u64 = 3_000;
/// No more objects than this, so each cleanup looks at no more than [`PLACES`]: the slots, the
/// objects, and where each list begins and ends.
const OBJECTS: usize = 300;
const PLACES: u64 = 2 * OBJECTS as u64 + 10;
/// A slice above the floor and then one of the floor, each longer by one look.
const LONGEST_WAIT_NS: u64 = 2 * (FINALIZER_SLICE_NS + STEP_NS);

/// A mistake of the kernel in how it ends a region. The judge has to see each one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slip {
    None,
    /// The whole cleanup in one slice.
    AtOnce,
    /// The lane does not learn how long a slice took.
    Unpaid,
    /// The region ends, and the lane does not learn of it.
    Unhanded,
    /// The region closes after its first slice.
    TooEarly,
}

struct Home {
    id: usize,
    ticket: FinalizerTicket,
    work: FinalizerWork,
    has_moved: bool,
    made: u64,
    slices: u64,
    ended_ns: u64,
}

struct Cpu {
    thread: Option<u8>,
    busy: Option<(Busy, bool)>,
    look_ns: Option<u64>,
    judge: Judge,
    waits_ns: u64,
    slices: u64,
}

#[derive(Debug, Default)]
struct Tally {
    closed: u64,
    in_slices: u64,
    no_time: u64,
    no_money: u64,
    /// Of `closed`, those that another CPU than the first one had to clean in time.
    moved: u64,
    slices: [u64; 4],
    longest_wait_ns: u64,
    /// The most of a window that a region needed, in thousandths.
    tightest: u64,
}

/// `fos-gmu0o.3.11`: regions with real objects that open, close and are cleaned under the real
/// scheduler. Each takes its place in a lane before it opens.
struct Machine<'r> {
    s: Scheduler<'r>,
    rng: Rng,
    slip: Slip,
    now_ns: u64,
    cpus: Vec<Cpu>,
    open: Vec<Home>,
    ending: Vec<Home>,
    /// The reply that brought the handle, its owner, and the home of its object.
    handles: Vec<(RegionReply, usize, usize)>,
    /// Handles that a region which ended had to another's object, or another to one of its own: who
    /// has it, and whose object it names.
    foreign: Vec<(usize, usize)>,
    tally: Tally,
}

impl<'r> Machine<'r> {
    fn new(seed: u64, cpus: usize, slip: Slip, regions: &'r mut RegionRuntime) -> Self {
        let b = &mut AllocBudget::unlimited();
        let mut rng = Rng(seed);
        let topology: Vec<_> = (0..cpus)
            .map(|cpu| CpuTopology::uniform(cpu, 0, 0))
            .collect();
        let mut s = Scheduler::try_new(&topology, 8, b).unwrap();
        s.add_group(1, 100, None, b).unwrap();
        s.bind_regions(regions).unwrap();
        let cpus = (0..cpus).map(|cpu| {
            let thread = [None, Some(7), Some(7), Some(0)][rng.below(4) as usize];
            if let Some(priority) = thread {
                let spec = ThreadSpec {
                    id: 1 + cpu as u64,
                    home_region: 0,
                    group: 1,
                    base_priority: priority,
                    budget_ceiling: 7,
                    lane: LaneKind::Ready,
                    deadline_ns: None,
                    cancel_severity: 1,
                    initial_cpu: cpu,
                    home_node: 0,
                    pinned: true,
                    budget: BudgetMode::Own {
                        remaining_ns: u64::MAX / 4,
                        exhaustion: ExhaustionPolicy::Throttle,
                    },
                };
                s.spawn_thread(spec, b, &NoopYield).unwrap();
            }
            Cpu {
                thread,
                busy: None,
                look_ns: Some(0),
                judge: Judge::default(),
                waits_ns: 0,
                slices: 0,
            }
        });
        let cpus = cpus.collect();
        Self {
            s,
            rng,
            slip,
            now_ns: 0,
            cpus,
            open: Vec::new(),
            ending: Vec::new(),
            handles: Vec::new(),
            foreign: Vec::new(),
            tally: Tally::default(),
        }
    }

    fn step(&mut self, op: RegionOp) -> Result<RegionReply, SchedError> {
        self.s.region_step(op, &mut AllocBudget::unlimited())
    }

    fn books(&self) -> (Vec<RegionAccount>, RegionCensus) {
        let regions = self.s.regions().unwrap();
        (regions.accounts().to_vec(), regions.census())
    }

    /// The region opens only with a place in a lane, and the place is kept only for a region.
    fn open_one(&mut self) {
        let before = self.books();
        let id = before.0.len();
        let cpu = self.rng.below(self.cpus.len() as u64) as usize;
        let window = 3 + self.rng.below(4) as usize;
        let work = FinalizerWork {
            region: id,
            group: (!self.rng.one_in(4)).then_some(1),
            work_ns: PLACES * STEP_NS,
            window,
            pinned: self.rng.one_in(4),
        };
        let b = &mut AllocBudget::unlimited();
        let ticket = match self.s.reserve_finalizer(cpu, work, b) {
            Ok(ticket) => ticket,
            Err(error) => {
                assert_eq!(error, SchedError::FinalizerOvercommitted);
                assert_eq!(self.books(), before);
                self.tally.no_time += 1;
                return;
            }
        };
        let grant = Budget {
            cpu: 100,
            memory_guarantee: 60,
            memory_limit: 60,
            ..Budget::cost(1)
        };
        match self.step(RegionOp::CarveBudget(0, grant)) {
            Ok(reply) => {
                assert_eq!(reply, RegionReply::Child(id));
                self.open.push(Home {
                    id,
                    ticket,
                    work,
                    has_moved: false,
                    made: 0,
                    slices: 0,
                    ended_ns: 0,
                });
            }
            Err(error) => {
                assert_eq!(error, SchedError::Region(RegionError::Exhausted));
                self.s.release_finalizer(ticket).unwrap();
                assert_eq!(self.books(), before);
                self.tally.no_money += 1;
            }
        }
    }

    /// Another CPU takes the cleanup of an open region, or it stays where it is.
    fn move_one(&mut self) {
        let at = self.rng.below(self.open.len() as u64) as usize;
        let to = self.rng.below(self.cpus.len() as u64) as usize;
        let Home { ticket, work, .. } = self.open[at];
        let b = &mut AllocBudget::unlimited();
        match self.s.move_finalizer(ticket, to, b) {
            Ok(there) => {
                assert!(there.cpu == to && to != ticket.cpu && !work.pinned);
                let again = self.s.release_finalizer(ticket);
                assert_eq!(again, Err(SchedError::DuplicateTicketDebit));
                self.open[at].ticket = there;
                self.open[at].has_moved = true;
            }
            Err(SchedError::WrongState) => assert!(work.pinned || to == ticket.cpu),
            Err(error) => assert_eq!(error, SchedError::FinalizerOvercommitted),
        }
        SchedulerOracle::verify(&self.s).unwrap();
    }

    /// Open regions make objects, and their handles go to others or are given back.
    fn use_one(&mut self) {
        let full = Err(SchedError::Region(RegionError::Exhausted));
        let at = self.rng.below(self.open.len() as u64) as usize;
        let id = self.open[at].id;
        let objects = self.s.regions().unwrap().objects.objects().len();
        if self.rng.one_in(3) && !self.handles.is_empty() {
            let at = self.rng.below(self.handles.len() as u64) as usize;
            let (reply, _, home) = self.handles[at];
            let RegionReply::Handle(handle) = reply else {
                unreachable!("only these replies are kept");
            };
            if self.rng.one_in(3) {
                self.step(RegionOp::Release(handle)).unwrap();
                self.handles.swap_remove(at);
            } else {
                match self.step(RegionOp::Transfer(handle, id)) {
                    Ok(moved) => self.handles[at] = (moved, id, home),
                    refused => assert_eq!(refused, full),
                }
            }
        } else if objects < OBJECTS {
            match self.step(RegionOp::Create(id, objects as u64)) {
                Ok(reply) => {
                    self.open[at].made += 1;
                    self.handles.push((reply, id, id));
                }
                refused => assert_eq!(refused, full),
            }
        }
    }

    fn close_one(&mut self) {
        let at = self.rng.below(self.open.len() as u64) as usize;
        let mut home = self.open.swap_remove(at);
        let id = home.id;
        // The lane has to see it first, whatever the phase.
        let busy = Err(SchedError::Region(RegionError::Busy));
        assert_eq!(self.step(RegionOp::Close(id)), busy);
        for op in [
            RegionOp::Cancel(id),
            RegionOp::Drain(id),
            RegionOp::Finalize(id),
        ] {
            assert_eq!(self.step(op), Ok(RegionReply::Done));
        }
        let foreign = self.handles.iter();
        let foreign = foreign.filter(|&&(_, owner, from)| (from == id) != (owner == id));
        self.foreign
            .extend(foreign.map(|&(_, owner, from)| (owner, from)));
        self.handles
            .retain(|&(_, owner, from)| owner != id && from != id);
        home.ended_ns = self.now_ns;
        let priority = self.rng.below(8) as u8;
        if self.slip != Slip::Unhanded {
            self.s.close_finalizer(home.ticket, priority).unwrap();
        }
        assert_eq!(self.step(RegionOp::Close(id)), busy);
        self.wake(home.ticket.cpu);
        self.ending.push(home);
    }

    /// Nobody gets anything more to or from a region that ends.
    fn bother_one(&mut self) {
        let at = self.rng.below(self.ending.len() as u64) as usize;
        let id = self.ending[at].id;
        let before = self.books();
        assert!(self.step(RegionOp::Create(id, 1)).is_err());
        if let Some(&(RegionReply::Handle(handle), ..)) = self.handles.first() {
            assert!(self.step(RegionOp::Transfer(handle, id)).is_err());
        }
        assert_eq!(self.books(), before);
    }

    fn act(&mut self) {
        match self.rng.below(11) {
            0..=2 => {
                for _ in 0..=self.rng.below(6) {
                    self.open_one();
                }
            }
            3..=6 => {
                for _ in 0..=self.rng.below(16) {
                    if !self.open.is_empty() {
                        self.use_one();
                    }
                }
            }
            7 if !self.ending.is_empty() => self.bother_one(),
            8 if !self.open.is_empty() => self.close_one(),
            9 => {
                while !self.open.is_empty() {
                    self.close_one();
                }
            }
            10 if !self.open.is_empty() => {
                for _ in 0..=self.rng.below(12) {
                    self.move_one();
                }
            }
            _ => {}
        }
    }

    /// This CPU takes an interrupt soon after `at_ns`, or an earlier one that is under way.
    fn interrupt(&mut self, cpu: usize, at_ns: u64) {
        let at_ns = at_ns.max(self.now_ns) + self.rng.below(MASKED_NS + 1);
        let look = &mut self.cpus[cpu].look_ns;
        *look = Some(look.map_or(at_ns, |earlier| earlier.min(at_ns)));
    }

    /// Cleanup waits at `owner`. Whoever has nothing to do can help.
    fn wake(&mut self, owner: usize) {
        for cpu in 0..self.cpus.len() {
            if cpu == owner || self.cpus[cpu].thread.is_none() {
                self.interrupt(cpu, self.now_ns);
            }
        }
    }

    fn look(&mut self, cpu: usize) -> Result<(), String> {
        let b = &mut AllocBudget::unlimited();
        self.cpus[cpu].look_ns = None;
        self.s
            .on_timer_tick(cpu, self.now_ns, b, &NoopYield)
            .unwrap();
        let Some(run) = self.s.next_finalizer(cpu).unwrap() else {
            let Some(at_ns) = self.s.compute_next_deadline(cpu).unwrap() else {
                return Ok(());
            };
            if at_ns <= self.now_ns {
                return Err(format!("nothing to run now, and look again at {at_ns}"));
            }
            self.interrupt(cpu, at_ns);
            return Ok(());
        };
        let steps = match self.slip {
            Slip::AtOnce => PLACES,
            _ => (run.run_ns / STEP_NS).max(1),
        };
        let done = self.s.clean_region(run, steps as usize, b).unwrap();
        let ran_ns = steps * STEP_NS;
        let busy = Busy {
            run,
            ran_ns,
            end_ns: self.now_ns + ran_ns,
        };
        self.cpus[cpu].busy = Some((busy, done));
        self.cpus[cpu].slices += 1;
        Ok(())
    }

    fn slice_ends(&mut self, cpu: usize, busy: &Busy, done: bool) -> Result<(), String> {
        let b = &mut AllocBudget::unlimited();
        let run = busy.run;
        let ran_ns = if self.slip == Slip::Unpaid {
            1
        } else {
            busy.ran_ns
        };
        let done = done || self.slip == Slip::TooEarly;
        self.s.finalizer_ran(cpu, run, ran_ns, done, b).unwrap();
        assert!(self.s.clean_region(run, 1, b).is_err(), "it is over");
        SchedulerOracle::verify(&self.s).unwrap();
        let mut ending = self.ending.iter();
        let at = ending
            .position(|home| home.id == run.region)
            .ok_or("a slice for nobody")?;
        self.ending[at].slices += 1;
        if done {
            let home = self.ending.swap_remove(at);
            self.closes(&home)?;
        } else {
            self.wake(run.ticket.cpu);
        }
        self.look(cpu)
    }

    /// Nothing may be left to do for the close itself.
    fn closes(&mut self, home: &Home) -> Result<(), String> {
        let regions = self.s.regions().unwrap();
        let objects = regions.objects.objects().iter();
        let mut own = objects.filter(|object| object.home == home.id);
        // A region that ends has no handles left. An object without a page costs it one unit, and
        // only as long as another region has the handle. One that ends too may have lost it.
        let charged = regions.accounts()[home.id].memory_local;
        let held_by = |some: &[Home]| {
            let held = self.foreign.iter().filter(|&&(owner, from)| {
                from == home.id && some.iter().any(|region| region.id == owner)
            });
            held.count() as u64
        };
        let least = held_by(&self.open);
        let most = least + held_by(&self.ending);
        if own.any(|object| !object.revoked) || !(least..=most).contains(&charged) {
            let made = home.made;
            return Err(format!(
                "region {} closes before it is clean: {made} objects, {charged} charged, \
                 {least} to {most} still held",
                home.id
            ));
        }
        assert_eq!(self.step(RegionOp::Close(home.id)), Ok(RegionReply::Done));
        self.s.regions().unwrap().verify_invariants().unwrap();
        let took = self.now_ns - home.ended_ns;
        let share = 1000 * took / FINALIZER_WINDOWS_NS[home.work.window];
        self.tally.tightest = self.tally.tightest.max(share);
        self.tally.closed += 1;
        self.tally.moved += u64::from(home.has_moved);
        self.tally.in_slices += u64::from(home.slices > 1);
        Ok(())
    }

    fn pass(&mut self, at_ns: u64) -> Result<(), String> {
        for cpu in &mut self.cpus {
            let cleans = cpu.busy.is_some();
            if at_ns != self.now_ns {
                let waits = cleans && cpu.thread.is_some();
                cpu.waits_ns = if waits { cpu.waits_ns } else { 0 };
                cpu.waits_ns += u64::from(waits) * (at_ns - self.now_ns);
            }
            if cpu.waits_ns > LONGEST_WAIT_NS {
                return Err(format!("a thread waits for {} ns", cpu.waits_ns));
            }
            cpu.judge.time(at_ns, cpu.thread, cleans)?;
            self.tally.longest_wait_ns = self.tally.longest_wait_ns.max(cpu.waits_ns);
        }
        self.now_ns = at_ns;
        for home in &self.ending {
            let end_ns = home.ended_ns + FINALIZER_WINDOWS_NS[home.work.window];
            if at_ns > end_ns {
                return Err(format!("late: region {}, {at_ns} after {end_ns}", home.id));
            }
        }
        Ok(())
    }

    fn run_until(&mut self, end_ns: u64) -> Result<(), String> {
        loop {
            let next = self.cpus.iter().enumerate().filter_map(|(at, cpu)| {
                let ends = cpu.busy.as_ref().map(|(busy, _)| busy.end_ns);
                Some((ends.or(cpu.look_ns)?, at))
            });
            let Some((at_ns, cpu)) = next.min().filter(|(at_ns, _)| *at_ns <= end_ns) else {
                return self.pass(end_ns);
            };
            self.pass(at_ns.max(self.now_ns))?;
            match self.cpus[cpu].busy.take() {
                Some((busy, done)) => self.slice_ends(cpu, &busy, done)?,
                None => self.look(cpu)?,
            }
        }
    }
}

/// Regions open, are used and close at random for a while, then all of them close at once.
fn closes(seed: u64, cpus: usize, slip: Slip) -> Result<Tally, String> {
    let grant = Budget {
        cpu: 1_000_000,
        memory_guarantee: 1_000_000,
        memory_limit: 1_000_000,
        ..Budget::cost(12)
    };
    let b = &mut AllocBudget::unlimited();
    let mut regions = RegionRuntime::with_budget(grant, true, 4096, b).unwrap();
    let mut machine = Machine::new(seed, cpus, slip, &mut regions);
    for _ in 0..150 {
        let most = [1, 100_000, 3_000_000, 20_000_000][machine.rng.below(4) as usize];
        let pause = machine.rng.below(most);
        machine.run_until(machine.now_ns + pause)?;
        machine.act();
    }
    while !machine.open.is_empty() {
        machine.close_one();
    }
    while !machine.ending.is_empty() {
        machine.run_until(machine.now_ns + 5_000_000)?;
    }
    let Machine {
        cpus, mut tally, ..
    } = machine;
    for (sum, cpu) in tally.slices.iter_mut().zip(cpus) {
        *sum = cpu.slices;
    }
    // Whatever the regions had is back, except for the time that their cleanup took. The root
    // keeps one unit for its own end.
    let (root, census) = (&regions.accounts()[0], regions.census());
    assert_eq!((root.free, root.memory_unassigned), (12, 1_000_000));
    assert_eq!(root.cpu_protected, Some(1));
    assert_eq!(root.cpu_free + root.cpu_spent, 999_999);
    assert_eq!((census.live_regions, census.live_handles), (1, 0));
    assert_eq!(census.closed_tombstones as u64, tally.closed);
    Ok(tally)
}

#[test]
fn fos_gmu0o_3_11_closed_regions_are_cleaned_in_the_lane() {
    for cpus in [1, 4] {
        let mut all = Tally::default();
        for seed in 0..60 {
            let tally = closes(seed, cpus, Slip::None)
                .unwrap_or_else(|wrong| panic!("{cpus} CPUs, seed {seed}: {wrong}"));
            all.closed += tally.closed;
            all.in_slices += tally.in_slices;
            all.no_time += tally.no_time;
            all.no_money += tally.no_money;
            all.moved += tally.moved;
            for (sum, slices) in all.slices.iter_mut().zip(tally.slices) {
                *sum += slices;
            }
            all.longest_wait_ns = all.longest_wait_ns.max(tally.longest_wait_ns);
            all.tightest = all.tightest.max(tally.tightest);
        }
        println!("Simulated: {cpus} CPUs, seeds 0 to 59, no wait above {LONGEST_WAIT_NS}: {all:?}");
        assert!(all.closed > 1_000 && all.in_slices > 500, "{all:?}");
        assert!(all.no_time > 100 && all.no_money > 100, "{all:?}");
        assert!((all.moved > 100) == (cpus > 1), "{all:?}");
        assert!(
            all.slices[..cpus].iter().all(|&slices| slices > 100),
            "{all:?}"
        );
    }
}

#[test]
fn fos_gmu0o_3_11_each_planted_mistake_is_found() {
    for (slip, words) in [
        (Slip::AtOnce, "a thread waits"),
        (Slip::Unpaid, "a thread waits"),
        (Slip::Unhanded, "late"),
        (Slip::TooEarly, "before it is clean"),
    ] {
        for cpus in [1, 4] {
            let found = (0..20).find_map(|seed| Some((seed, closes(seed, cpus, slip).err()?)));
            let (seed, said) = found.unwrap_or_else(|| panic!("nobody found {slip:?}"));
            assert!(
                said.contains(words),
                "{slip:?}, {cpus} CPUs, seed {seed}: {said}"
            );
            println!("Simulated control {slip:?}: {cpus} CPUs, seed {seed}, {said}");
        }
    }
}

/// A stack of [`Board`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Stack {
    Boot(usize),
    Idle(usize),
    Thread(ThreadId),
}

/// A CPU of [`Board`].
struct Station {
    /// It is on this one.
    stack: Stack,
    raised: bool,
    timer_ns: Option<u64>,
    /// The slice that its idle thread runs, and when that is over.
    slice: Option<(FinalizerRun, u64)>,
    /// The scheduler has a thread on it.
    has_thread: bool,
    judge: Judge,
    /// So long it has had nothing to do although there was cleanup for it.
    idle_ns: u64,
    /// So long nobody has cleaned any of the closed regions in its lane.
    waits_ns: u64,
}

/// A CPU without a thread hears of cleanup at once.
const IDLE_NS: u64 = 0;
/// The floor of a lane.
const FLOOR_NS: u64 = FINALIZER_DELAY_NS + STEP_NS;

struct Job {
    acts: u64,
    /// So long it computes before it does something.
    left_ns: u64,
    ran_ns: u64,
    wake_ns: Option<u64>,
    open: Vec<Region>,
}

/// What came up in the runs of [`Board`].
#[derive(Debug, Default)]
struct Seen {
    cleaned: u64,
    refused: u64,
    /// Slices for which a thread had to wait, on a CPU without one, and for another CPU.
    beside: u64,
    idle: u64,
    helped: u64,
    /// Open regions that another CPU has taken over.
    moved: u64,
    /// Interrupts in the middle of a slice.
    looks: u64,
    no_memory: u64,
    /// The longest [`Station::idle_ns`] and [`Station::waits_ns`].
    longest_idle_ns: u64,
    longest_wait_ns: u64,
}

struct Desk {
    rng: Rng,
    runs_dry: bool,
    /// Interrupts come only if somebody sends them. Others would hide a lost one.
    is_quiet: bool,
    now_ns: u64,
    stations: Vec<Station>,
    /// No CPU is on these, and registers lie there.
    left: BTreeSet<Stack>,
    jobs: BTreeMap<ThreadId, Job>,
    regions: usize,
    seen: Seen,
    wrong: Option<String>,
}

/// `fos-gmu0o.3.11`: the loop of the kernel's threads, on CPUs with stacks, timers and
/// interrupts. Each call is whole, so this says nothing about races inside the scheduler. The
/// campaign of `fos-fuzz` has those.
struct Board {
    threads: KernelThreads,
    masks: Vec<AtomicIrqMask>,
    desk: RefCell<Desk>,
}

/// A CPU as the loop sees it.
struct Here<'b> {
    board: &'b Board,
    cpu: usize,
}

impl threads::Machine for Here<'_> {
    type Mask = AtomicIrqMask;

    fn at(&self) -> At<'_, AtomicIrqMask> {
        At {
            cpu: self.cpu,
            mask: &self.board.masks[self.cpu],
            hook: &NoopYield,
        }
    }

    fn now_ns(&self) -> u64 {
        self.board.desk.borrow().now_ns
    }

    fn budget(&self) -> AllocBudget {
        let desk = &mut *self.board.desk.borrow_mut();
        if desk.runs_dry && (desk.now_ns / 30_000_000).is_multiple_of(2) {
            // For 30 ms there is no memory at all, also at the start, when the queues have to grow.
            AllocBudget::fail_from(1)
        } else if desk.rng.one_in(3) {
            AllocBudget::fail_on(1)
        } else {
            AllocBudget::unlimited()
        }
    }

    fn interrupt(&self, cpu: usize) {
        self.board.desk.borrow_mut().stations[cpu].raised = true;
    }

    fn look_at(&self, deadline_ns: Option<u64>) {
        let desk = &mut *self.board.desk.borrow_mut();
        desk.stations[self.cpu].timer_ns = deadline_ns;
        // `told` takes it back, unless there was no memory.
        desk.seen.no_memory += 1;
    }

    fn told(&self, outcome: &TickOutcome) {
        let desk = &mut *self.board.desk.borrow_mut();
        let idle = matches!(outcome.action, DispatchAction::Idle { .. });
        desk.stations[self.cpu].has_thread = !idle;
        desk.seen.no_memory -= 1;
    }

    fn gone(&self, thread: ThreadRecord) {
        let desk = &mut *self.board.desk.borrow_mut();
        let left = desk.left.remove(&Stack::Thread(thread.id));
        let job = desk.jobs.remove(&thread.id).unwrap();
        // It paid for its own time and for no slice.
        if !left || job.ran_ns != thread.total_runtime_ns {
            let paid = thread.total_runtime_ns;
            let wrong = format!("thread {} ran {} and paid {paid}", thread.id, job.ran_ns);
            desk.wrong.get_or_insert(wrong);
        }
    }
}

impl Board {
    fn new(seed: u64, cpus: usize) -> Self {
        let b = &mut AllocBudget::unlimited();
        let topology: Vec<_> = (0..cpus)
            .map(|cpu| CpuTopology::uniform(cpu, 0, 0))
            .collect();
        let mut core = SchedCore::try_new(&topology, 64, 64, b).unwrap();
        core.add_group(1, 100, None, b).unwrap();
        core.add_group(2, 300, None, b).unwrap();
        core.add_finalizer_places(60, b).unwrap();
        let stations = (0..cpus).map(|cpu| Station {
            stack: Stack::Boot(cpu),
            raised: false,
            timer_ns: None,
            slice: None,
            has_thread: false,
            judge: Judge::default(),
            idle_ns: 0,
            waits_ns: 0,
        });
        Self {
            threads: KernelThreads::try_new(core, cpus, (1 << cpus) - 1, 0, b).unwrap(),
            masks: (0..cpus).map(|_| AtomicIrqMask::new(true)).collect(),
            desk: RefCell::new(Desk {
                rng: Rng(seed),
                runs_dry: seed % 2 == 1,
                is_quiet: (seed / 2).is_multiple_of(2),
                now_ns: 0,
                stations: stations.collect(),
                left: (0..cpus).map(Stack::Idle).collect(),
                jobs: BTreeMap::new(),
                regions: 0,
                seen: Seen::default(),
                wrong: None,
            }),
        }
    }

    fn here(&self, cpu: usize) -> Here<'_> {
        Here { board: self, cpu }
    }

    /// Ask the loop on this CPU, without a change of the stack.
    fn ask<T>(&self, cpu: usize, what: impl FnOnce(&KernelThreads, &Here<'_>) -> T) -> T {
        let was = self.masks[cpu].save_and_mask();
        let got = what(&self.threads, &self.here(cpu));
        self.masks[cpu].restore(was);
        got
    }

    /// Ask it, and go where it says. In its idle thread the CPU begins the slice that it has.
    fn call(
        &self,
        cpu: usize,
        what: impl FnOnce(&KernelThreads, &Here<'_>) -> Result<Turn, SchedError>,
    ) -> Result<(), String> {
        self.ask(cpu, |threads, here| {
            let next = match what(threads, here).map_err(|error| format!("{error:?}"))? {
                Turn::Stay => return self.begin(cpu),
                Turn::Thread(thread) => Stack::Thread(thread),
                Turn::Idle => Stack::Idle(cpu),
            };
            self.go(cpu, next)?;
            let there = threads.arrived(here);
            there.map_err(|error| format!("{error:?} at {next:?}"))?;
            self.begin(cpu)
        })
    }

    fn go(&self, cpu: usize, next: Stack) -> Result<(), String> {
        let desk = &mut *self.desk.borrow_mut();
        let station = &mut desk.stations[cpu];
        if station.slice.is_some() {
            return Err(format!("CPU {cpu} leaves a slice for {next:?}"));
        }
        if !desk.left.remove(&next) {
            return Err(format!("{next:?} is in use, and CPU {cpu} goes there"));
        }
        desk.left.insert(mem::replace(&mut station.stack, next));
        Ok(())
    }

    fn begin(&self, cpu: usize) -> Result<(), String> {
        let is_there = self.desk.borrow().stations[cpu].stack == Stack::Idle(cpu);
        let is_busy = self.desk.borrow().stations[cpu].slice.is_some();
        if !is_there || is_busy {
            return Ok(());
        }
        let Some(run) = self.threads.slice(&self.here(cpu)).unwrap() else {
            return Ok(());
        };
        let desk = &mut *self.desk.borrow_mut();
        let closed = &mut desk.stations[run.ticket.cpu].judge.closed;
        let region = closed.iter_mut().find(|region| region.ticket == run.ticket);
        let region = region.ok_or_else(|| format!("{run:?} is for no closed region"))?;
        if mem::replace(&mut region.runs, true) || run.began_ns != desk.now_ns {
            return Err(format!("{run:?} at {} of {region:?}", desk.now_ns));
        }
        // The CPU looks at the time after each step.
        let slice_ns = run.run_ns.next_multiple_of(STEP_NS);
        let end_ns = desk.now_ns + slice_ns.min(region.needs_ns - region.had_ns);
        let station = &mut desk.stations[cpu];
        station.slice = Some((run, end_ns));
        *match (station.has_thread, run.ticket.cpu == cpu) {
            (true, _) => &mut desk.seen.beside,
            (false, true) => &mut desk.seen.idle,
            (false, false) => &mut desk.seen.helped,
        } += 1;
        Ok(())
    }

    /// The slice of this CPU is over.
    fn clean(&self, cpu: usize) -> Result<(), String> {
        let done = {
            let desk = &mut *self.desk.borrow_mut();
            let (run, end_ns) = desk.stations[cpu].slice.take().unwrap();
            let closed = &mut desk.stations[run.ticket.cpu].judge.closed;
            let is_it = |region: &Region| region.ticket == run.ticket;
            let place = closed.iter().position(is_it).unwrap();
            closed[place].runs = false;
            closed[place].had_ns += end_ns - run.began_ns;
            let done = closed[place].had_ns == closed[place].needs_ns;
            if done {
                closed.swap_remove(place);
                desk.seen.cleaned += 1;
            }
            done
        };
        self.call(cpu, |threads, here| threads.cleaned(here, done))
    }

    /// An interrupt or the timer.
    fn look(&self, cpu: usize) -> Result<(), String> {
        let cleans = {
            let desk = &mut *self.desk.borrow_mut();
            let station = &mut desk.stations[cpu];
            station.raised = false;
            station.timer_ns = station.timer_ns.filter(|&at_ns| at_ns > desk.now_ns);
            desk.seen.looks += u64::from(station.slice.is_some());
            station.slice.is_some()
        };
        if cleans {
            // Nobody speaks for the thread that waits, and the CPU does not leave.
            self.ask(cpu, |threads, here| {
                let wrong = SchedError::WrongState;
                assert_eq!(threads.give_way(here).unwrap_err(), wrong);
                assert_eq!(threads.sleep(here, 0).unwrap_err(), wrong);
                assert_eq!(threads.end(here).unwrap_err(), wrong);
                assert_eq!(threads.come_in(here).unwrap_err(), wrong);
                assert_eq!(threads.go_out(here).unwrap_err(), wrong);
                assert_eq!(threads.arrived(here).unwrap_err(), wrong);
            });
        }
        // With interrupts on a caller could be moved to another CPU in the middle.
        let here = self.here(cpu);
        let looked = self.threads.look(&here);
        assert_eq!(looked.unwrap_err(), SchedError::WrongState);
        let woken = self.threads.wake(&here, 0);
        assert_eq!(woken.unwrap_err(), SchedError::WrongState);
        self.call(cpu, |threads, here| threads.look(here))
    }

    /// Someone on this CPU wakes the thread.
    fn wake(&self, cpu: usize, thread: ThreadId) {
        let woken = self.ask(cpu, |threads, here| threads.wake(here, thread));
        let desk = &mut *self.desk.borrow_mut();
        let again_ns = desk.now_ns + 10_000;
        desk.jobs.get_mut(&thread).unwrap().wake_ns = match woken {
            Ok(()) => None,
            Err(error) => {
                assert_eq!(error, SchedError::InboxFull);
                Some(again_ns)
            }
        };
    }

    /// The thread on this CPU has computed and does something.
    fn act(&self, cpu: usize, thread: ThreadId) -> Result<(), String> {
        let (what, region) = {
            let desk = &mut *self.desk.borrow_mut();
            let job = desk.jobs.get_mut(&thread).unwrap();
            job.left_ns = 1 + desk.rng.below(400_000);
            let is_last = job.acts == 0;
            job.acts = job.acts.saturating_sub(1);
            let what = desk.rng.below(8);
            let region = if (is_last || what < 3) && !job.open.is_empty() {
                let place = desk.rng.below(job.open.len() as u64) as usize;
                Some(job.open.swap_remove(place))
            } else {
                None
            };
            (if is_last { 9 } else { what }, region)
        };
        if let Some(region) = region {
            self.close(cpu, region);
            return Ok(());
        }
        match what {
            0..5 => {
                self.open(cpu, thread);
                self.move_one(cpu, thread);
                Ok(())
            }
            5 => self.call(cpu, |threads, here| threads.give_way(here)),
            9 => self.call(cpu, |threads, here| threads.end(here)),
            _ => {
                let seen = self.ask(cpu, |threads, here| threads.wakes_of(here, thread));
                let seen = seen.unwrap();
                if self.desk.borrow_mut().rng.one_in(4) {
                    self.wake(cpu, thread);
                } else {
                    let desk = &mut *self.desk.borrow_mut();
                    let pause_ns = desk.rng.below(300_000);
                    let job = desk.jobs.get_mut(&thread).unwrap();
                    job.wake_ns = Some(desk.now_ns + pause_ns);
                }
                self.call(cpu, |threads, here| threads.sleep(here, seen))
            }
        }
    }

    fn open(&self, cpu: usize, thread: ThreadId) {
        let (work, home, needs_ns, stays) = {
            let desk = &mut *self.desk.borrow_mut();
            let rng = &mut desk.rng;
            let work_ns = STEP_NS * (1 + rng.below(600));
            let work = FinalizerWork {
                region: desk.regions,
                group: [None, Some(1), Some(2)][rng.below(3) as usize],
                work_ns,
                window: 1 + rng.below(6) as usize,
                pinned: rng.one_in(4),
            };
            desk.regions += 1;
            let home = rng.below(self.masks.len() as u64) as usize;
            let needs_ns = STEP_NS * (1 + rng.below(work_ns / STEP_NS));
            (work, home, needs_ns, !rng.one_in(8))
        };
        let ticket = self.ask(cpu, |threads, here| {
            let ticket = threads.reserve_cleanup(here, work, home);
            match ticket {
                Ok(ticket) if !stays => {
                    threads.release_cleanup(here, ticket).unwrap();
                    let again = threads.release_cleanup(here, ticket);
                    assert_eq!(again, Err(SchedError::DuplicateTicketDebit));
                    None
                }
                Ok(ticket) => Some(ticket),
                Err(error) => {
                    assert_eq!(error, SchedError::FinalizerOvercommitted);
                    None
                }
            }
        });
        let desk = &mut *self.desk.borrow_mut();
        let Some(ticket) = ticket else {
            desk.seen.refused += u64::from(stays);
            return;
        };
        desk.jobs.get_mut(&thread).unwrap().open.push(Region {
            ticket,
            work,
            needs_ns,
            had_ns: 0,
            closed_ns: None,
            runs: false,
        });
    }

    /// Another CPU takes the cleanup of an open region, or it stays where it is.
    fn move_one(&self, cpu: usize, thread: ThreadId) {
        let desk = &mut *self.desk.borrow_mut();
        let Some(open) = desk.jobs[&thread].open.len().checked_sub(1) else {
            return;
        };
        let at = desk.rng.below(open as u64 + 1) as usize;
        let to = desk.rng.below(self.masks.len() as u64) as usize;
        let region = &mut desk.jobs.get_mut(&thread).unwrap().open[at];
        let (ticket, now_ns) = (region.ticket, desk.now_ns);
        let stays = region.work.pinned || to == ticket.cpu;
        let was = self.masks[cpu].save_and_mask();
        let there = At {
            cpu,
            mask: &self.masks[cpu],
            hook: &NoopYield,
        };
        let core = self.threads.core();
        match core.move_finalizer(ticket, to, now_ns, there) {
            Ok(moved) => {
                assert!(moved.cpu == to && !stays);
                let again = core.release_finalizer(ticket, there);
                assert_eq!(again, Err(SchedError::DuplicateTicketDebit));
                region.ticket = moved;
                desk.seen.moved += 1;
            }
            Err(SchedError::WrongState) => assert!(stays),
            Err(error) => assert_eq!(error, SchedError::FinalizerOvercommitted),
        }
        self.masks[cpu].restore(was);
    }

    fn close(&self, cpu: usize, mut region: Region) {
        let ticket = region.ticket;
        let priority = {
            let desk = &mut *self.desk.borrow_mut();
            region.closed_ns = Some(desk.now_ns);
            desk.stations[ticket.cpu].judge.closed.push(region);
            desk.rng.below(8) as u8
        };
        let closed = self.ask(cpu, |threads, here| {
            threads.start_cleanup(here, ticket, priority)
        });
        closed.unwrap();
    }

    /// What comes next, and when.
    fn next(&self) -> Option<(u64, Event)> {
        let desk = &mut *self.desk.borrow_mut();
        let mut all = Vec::new();
        for (cpu, station) in desk.stations.iter().enumerate() {
            if station.raised {
                all.push((desk.now_ns, Event::Looks(cpu)));
            } else if let Some(at_ns) = station.timer_ns {
                all.push((at_ns.max(desk.now_ns), Event::Looks(cpu)));
            }
            match (station.stack, station.slice) {
                (Stack::Thread(thread), _) => {
                    let end_ns = desk.now_ns + desk.jobs[&thread].left_ns;
                    all.push((end_ns, Event::Acts(cpu, thread)));
                }
                (_, Some((_, end_ns))) => all.push((end_ns, Event::Cleans(cpu))),
                _ => {}
            }
        }
        for (&thread, job) in &desk.jobs {
            if let Some(at_ns) = job.wake_ns {
                all.push((at_ns.max(desk.now_ns), Event::Wakes(thread)));
            }
        }
        // An interrupt from outside, without a reason.
        if !desk.is_quiet && desk.rng.one_in(10) {
            let cpu = desk.rng.below(desk.stations.len() as u64) as usize;
            all.push((desk.now_ns, Event::Looks(cpu)));
        }
        let first_ns = all.iter().map(|&(at_ns, _)| at_ns).min()?;
        all.retain(|&(at_ns, _)| at_ns == first_ns);
        Some(all[desk.rng.below(all.len() as u64) as usize])
    }

    fn pass(&self, now_ns: u64) -> Result<(), String> {
        let desk = &mut *self.desk.borrow_mut();
        let passed = now_ns - mem::replace(&mut desk.now_ns, now_ns);
        let waits = |region: &&Region| !region.runs;
        let for_all = desk.stations.iter().any(|station| {
            let mut left = station.judge.closed.iter().filter(waits);
            left.any(|region| !region.work.pinned)
        });
        for (cpu, station) in desk.stations.iter_mut().enumerate() {
            let closed = &station.judge.closed;
            let is_idle = !station.has_thread && station.slice.is_none();
            let has_work = for_all || closed.iter().any(|region| !region.runs);
            let is_left = !closed.is_empty() && !closed.iter().any(|region| region.runs);
            let more = |sum_ns: u64, goes_on| if goes_on { sum_ns + passed } else { 0 };
            station.idle_ns = more(station.idle_ns, is_idle && has_work);
            station.waits_ns = more(station.waits_ns, is_left && station.slice.is_none());
            let seen = &mut desk.seen;
            seen.longest_idle_ns = seen.longest_idle_ns.max(station.idle_ns);
            seen.longest_wait_ns = seen.longest_wait_ns.max(station.waits_ns);
            if station.idle_ns > IDLE_NS {
                let idle_ns = station.idle_ns;
                return Err(format!("CPU {cpu} idles for {idle_ns} beside cleanup"));
            }
            if station.waits_ns > FLOOR_NS {
                let waits_ns = station.waits_ns;
                return Err(format!("the lane of CPU {cpu} waits for {waits_ns}"));
            }
            if let Stack::Thread(thread) = station.stack {
                let job = desk.jobs.get_mut(&thread).unwrap();
                job.ran_ns += passed;
                job.left_ns -= passed;
            }
            let thread = station.has_thread.then_some(0);
            station
                .judge
                .time(now_ns, thread, station.slice.is_some())?;
        }
        desk.wrong.take().map_or(Ok(()), Err)
    }

    fn is_over(&self) -> bool {
        let desk = self.desk.borrow();
        let mut stations = desk.stations.iter();
        desk.jobs.is_empty() && stations.all(|station| station.judge.closed.is_empty())
    }

    fn run(&self) -> Result<(), String> {
        let cpus = self.masks.len();
        let threads = 1 + self.desk.borrow_mut().rng.below(24);
        for thread in 0..threads {
            let desk = &mut *self.desk.borrow_mut();
            let job = Job {
                acts: 30,
                left_ns: 1 + desk.rng.below(100_000),
                ran_ns: 0,
                wake_ns: None,
                open: Vec::new(),
            };
            desk.jobs.insert(thread, job);
            desk.left.insert(Stack::Thread(thread));
        }
        let all: Vec<_> = self.desk.borrow().jobs.keys().copied().collect();
        for thread in all {
            let spec = ThreadSpec {
                id: thread,
                home_region: 0,
                group: 1 + thread % 2,
                base_priority: [0, 4, 7][self.desk.borrow_mut().rng.below(3) as usize],
                budget_ceiling: 7,
                lane: LaneKind::Ready,
                deadline_ns: None,
                cancel_severity: 1,
                initial_cpu: 0,
                home_node: 0,
                pinned: false,
                budget: BudgetMode::Own {
                    remaining_ns: u64::MAX / 4,
                    exhaustion: ExhaustionPolicy::Throttle,
                },
            };
            let spawned = self.ask(0, |threads, here| threads.spawn(here, &spec));
            spawned.unwrap();
        }
        for cpu in 0..cpus {
            self.call(cpu, |threads, here| threads.come_in(here))?;
            self.call(cpu, |threads, here| threads.look(here))?;
            self.masks[cpu].set_masked(false);
        }
        let mut events = 0;
        while !self.is_over() {
            let desk = || {
                let desk = self.desk.borrow();
                let jobs: Vec<_> = desk.jobs.keys().copied().collect();
                let closed = desk.stations.iter().map(|cpu| cpu.judge.closed.len());
                format!("threads {jobs:?}, regions {:?}", closed.collect::<Vec<_>>())
            };
            let (at_ns, event) = self
                .next()
                .ok_or_else(|| format!("no end for {}", desk()))?;
            self.pass(at_ns)?;
            match event {
                Event::Looks(cpu) => self.look(cpu)?,
                Event::Acts(cpu, thread) => self.act(cpu, thread)?,
                Event::Cleans(cpu) => self.clean(cpu)?,
                Event::Wakes(thread) => {
                    let cpu = self.desk.borrow_mut().rng.below(cpus as u64) as usize;
                    self.wake(cpu, thread);
                }
            }
            events += 1;
            if events > 200_000 {
                return Err(format!("no end in sight for {}", desk()));
            }
        }
        for cpu in 0..cpus {
            self.ask(cpu, |threads, here| {
                assert_eq!(threads.look(here).unwrap(), Turn::Stay);
                threads.go_out(here).map_err(|error| format!("{error:?}"))?;
                self.go(cpu, Stack::Boot(cpu))?;
                threads.arrived(here).map_err(|error| format!("{error:?}"))
            })?;
        }
        let now_ns = self.desk.borrow().now_ns;
        self.pass(now_ns)
    }
}

#[derive(Clone, Copy, Debug)]
enum Event {
    Looks(usize),
    Acts(usize, ThreadId),
    Cleans(usize),
    Wakes(ThreadId),
}

/// A CPU that notes whom it calls and when it looks again.
struct Caller<'m> {
    mask: &'m AtomicIrqMask,
    cpu: usize,
    now_ns: u64,
    /// Its dispatches get no memory.
    short: bool,
    called: RefCell<Vec<usize>>,
    looks_ns: Cell<Option<u64>>,
    /// A dispatch had an outcome.
    told: Cell<bool>,
}

impl threads::Machine for Caller<'_> {
    type Mask = AtomicIrqMask;

    fn at(&self) -> At<'_, AtomicIrqMask> {
        At {
            cpu: self.cpu,
            mask: self.mask,
            hook: &NoopYield,
        }
    }

    fn now_ns(&self) -> u64 {
        self.now_ns
    }

    fn budget(&self) -> AllocBudget {
        if self.short {
            AllocBudget::fail_from(1)
        } else {
            AllocBudget::unlimited()
        }
    }

    fn interrupt(&self, cpu: usize) {
        self.called.borrow_mut().push(cpu);
    }

    fn look_at(&self, deadline_ns: Option<u64>) {
        self.looks_ns.set(deadline_ns);
    }

    fn told(&self, _outcome: &TickOutcome) {
        self.told.set(true);
    }

    fn gone(&self, _thread: ThreadRecord) {}
}

/// CPU 0 gets a thread of a higher priority and in the same moment a cleanup that it may not do
/// yet. It goes to the thread and calls CPU 1, which has none, for the cleanup. Without memory for
/// the threads that come next, it looks for the cleanup as early as with memory.
fn check_steps_beside_a_cleanup() {
    let b = &mut AllocBudget::unlimited();
    let topology = [0, 1].map(|cpu| CpuTopology::uniform(cpu, 0, 0));
    let mut core = SchedCore::try_new(&topology, 8, 8, b).unwrap();
    core.add_group(1, 100, None, b).unwrap();
    core.add_finalizer_places(4, b).unwrap();
    let threads = KernelThreads::try_new(core, 2, 3, 0, b).unwrap();
    let mask = AtomicIrqMask::new(true);
    let caller = |cpu, now_ns| Caller {
        mask: &mask,
        cpu,
        now_ns,
        short: false,
        called: RefCell::default(),
        looks_ns: Cell::default(),
        told: Cell::default(),
    };
    let spawn = |here: &Caller<'_>, id, base_priority| {
        let spec = ThreadSpec {
            id,
            home_region: 0,
            group: 1,
            base_priority,
            budget_ceiling: 7,
            lane: LaneKind::Ready,
            deadline_ns: None,
            cancel_severity: 1,
            initial_cpu: 0,
            home_node: 0,
            pinned: true,
            budget: BudgetMode::Own {
                remaining_ns: u64::MAX / 4,
                exhaustion: ExhaustionPolicy::Throttle,
            },
        };
        threads.spawn(here, &spec).unwrap();
    };
    let close = |here: &Caller<'_>, region| {
        let work = FinalizerWork {
            region,
            group: None,
            work_ns: 100_000,
            window: 1,
            pinned: false,
        };
        let ticket = threads.reserve_cleanup(here, work, 0).unwrap();
        threads.start_cleanup(here, ticket, 0).unwrap();
    };
    let goes = |here: &Caller<'_>, turn: Result<Turn, SchedError>, to| {
        assert_eq!(turn, Ok(to));
        threads.arrived(here).unwrap();
    };

    let (first, other) = (caller(0, 0), caller(1, 0));
    spawn(&first, 1, 4);
    goes(&other, threads.come_in(&other), Turn::Idle);
    assert_eq!(threads.look(&other), Ok(Turn::Stay));
    goes(&first, threads.come_in(&first), Turn::Idle);
    goes(&first, threads.look(&first), Turn::Thread(1));
    // The first cleanup uses up the floor for a while.
    close(&first, 1);
    goes(&first, threads.look(&first), Turn::Idle);
    assert!(threads.slice(&first).unwrap().is_some());
    let then = caller(0, 100_000);
    goes(&then, threads.cleaned(&then, true), Turn::Thread(1));

    let now = caller(0, 100_001);
    close(&now, 2);
    spawn(&now, 2, 7);
    now.called.borrow_mut().clear();
    goes(&now, threads.look(&now), Turn::Thread(2));
    assert_eq!(*now.called.borrow(), [1], "CPU 1 could do the cleanup");

    // With these there are seven in the queue, and one more needs a larger one.
    (3..=8).for_each(|id| spawn(&now, id, 1));
    assert_eq!(threads.look(&now), Ok(Turn::Stay));
    let cleans_ns = now.looks_ns.get();
    assert!(cleans_ns.is_some_and(|ns| ns < now.now_ns + DEFAULT_TIMESLICE_NS));
    let short = Caller {
        short: true,
        ..caller(0, 100_002)
    };
    assert_eq!(threads.look(&short), Ok(Turn::Stay));
    assert!(!short.told.get(), "the dispatch got memory");
    assert_eq!(
        short.looks_ns.get(),
        cleans_ns,
        "a cleanup waits for a whole slice"
    );
}

#[test]
fn fos_gmu0o_3_11_the_loop_cleans_in_the_idle_threads() {
    check_steps_beside_a_cleanup();
    for cpus in [1, 4] {
        let mut all = Seen::default();
        for seed in 0..80 {
            let board = Board::new(seed, cpus);
            board
                .run()
                .unwrap_or_else(|wrong| panic!("{cpus} CPUs, seed {seed}: {wrong}"));
            let seen = board.desk.into_inner().seen;
            all.cleaned += seen.cleaned;
            all.refused += seen.refused;
            all.beside += seen.beside;
            all.idle += seen.idle;
            all.helped += seen.helped;
            all.moved += seen.moved;
            all.looks += seen.looks;
            all.no_memory += seen.no_memory;
            all.longest_idle_ns = all.longest_idle_ns.max(seen.longest_idle_ns);
            all.longest_wait_ns = all.longest_wait_ns.max(seen.longest_wait_ns);
        }
        println!("Simulated: {cpus} CPUs, seeds 0 to 79: {all:?}");
        assert!(all.cleaned > 1_000 && all.refused > 20, "{all:?}");
        assert!(all.beside > 500 && all.idle > 100, "{all:?}");
        // Each CPU sets its timer once more when it goes out.
        assert!(all.no_memory > 80 * cpus as u64 + 20, "{all:?}");
        assert!(
            all.looks > 100 && (all.helped > 100) == (cpus > 1),
            "{all:?}"
        );
        assert!((all.moved > 100) == (cpus > 1), "{all:?}");
    }
}
