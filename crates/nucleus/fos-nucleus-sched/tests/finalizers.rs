//! `fos-lwt2`, `fos-gmu0o.3.11` (NUC.03 G1, §8.2): the finalizer lane.
//!
//! [`storm`] has the lane of one CPU, alone. It simulates the CPU, one that helps when it is
//! idle, and whoever opens and closes regions elsewhere. [`Judge`] keeps its own books. It
//! reads nothing from the lane. [`closes`] has the whole scheduler and real regions.
//! Evidence class: Simulated.
#![forbid(unsafe_code)]

use fos_frame_sync::{AllocBudget, NoopYield};
use fos_nucleus_region::{
    Budget, RegionAccount, RegionCensus, RegionError, RegionOp, RegionReply, RegionRuntime,
};
use fos_nucleus_sched::finalizers::{
    FINALIZER_DELAY_NS, FINALIZER_SLICE_NS, FINALIZER_WINDOWS_NS, FinalizerLane, FinalizerRun,
    FinalizerTicket, FinalizerWork, MASKED_NS,
};
use fos_nucleus_sched::{
    BudgetMode, CpuTopology, ExhaustionPolicy, GroupId, LaneKind, SchedError, Scheduler,
    SchedulerOracle, ThreadSpec,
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
    open: Vec<Region>,
    groups: Vec<GroupId>,
    here: Option<Busy>,
    helper: Option<Busy>,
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
            open: Vec::new(),
            groups: Vec::new(),
            here: None,
            helper: None,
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

    fn close_one(&mut self) {
        let at = self.rng.below(self.open.len() as u64) as usize;
        let mut region = self.open.swap_remove(at);
        if self.rng.one_in(10) {
            assert_eq!(self.lane.release(region.ticket), Ok(region.work));
            let again = self.lane.close(region.ticket, 1, self.now_ns);
            assert_eq!(again, Err(SchedError::DuplicateTicketDebit));
            return;
        }
        let priority = self.rng.below(8) as u8;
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
                self.thread = [None, Some(7), Some(3), Some(0)][self.rng.below(4) as usize];
                self.look_ns = Some(self.now_ns);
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
            let ends = |busy: &Option<Busy>| busy.as_ref().map(|busy| busy.end_ns);
            let look = self.look_ns.filter(|_| self.here.is_none());
            let next = [ends(&self.here), ends(&self.helper), look];
            let next_ns = next.into_iter().flatten().min().unwrap_or(end_ns);
            let at_ns = next_ns.min(end_ns).max(self.now_ns);
            self.judge.time(at_ns, self.thread, self.here.is_some())?;
            self.now_ns = at_ns;
            if next_ns > end_ns {
                return Ok(());
            }
            if let Some(busy) = self.here.take_if(|busy| busy.end_ns <= at_ns) {
                self.ends(busy)?;
                self.look()?;
            } else if let Some(busy) = self.helper.take_if(|busy| busy.end_ns <= at_ns) {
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
            && world.helper.is_none()
            && world.rng.one_in(3)
            && let Some(run) = world.lane.next_for_idle(world.now_ns)
        {
            let mut closed = world.judge.closed.iter();
            assert!(closed.any(|r| r.ticket == run.ticket && !r.work.pinned));
            world.helper = Some(world.begins(run));
        }
    }
    while !world.open.is_empty() {
        world.close_one();
    }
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
    let mut one = lane(&[100]);
    let all = one.reserve(work(Some(1), 0, 371_250), 0).unwrap();
    assert_eq!(one.reserve(work(Some(1), 0, 1), 0), over);
    // Longer windows have more room. The work of the short one counts there too.
    assert_eq!(one.reserve(work(Some(1), 1, 750_001), 0), over);
    one.reserve(work(Some(1), 1, 750_000), 0).unwrap();
    assert_eq!(one.reserve(work(Some(1), 1, 1), 0), over);
    // The system does not notice, and has its own limit.
    one.reserve(work(None, 0, 123_750), 0).unwrap();
    assert_eq!(one.reserve(work(None, 0, 1), 0), over);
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
    // An idle CPU serves the other one. That costs nobody anything.
    let run = two.next(1_000_000, None).unwrap();
    assert_eq!((run.ticket, run.run_ns), (second, full));
    two.ran(run, full, true).unwrap();
    two.reserve(work(Some(2), 0, full), 1_000_000 + full)
        .unwrap();
    two.reserve(work(Some(1), 0, full), 4_950_000).unwrap();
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
    assert_eq!(one.next(150_000, Some(5)), None);
    assert_eq!(one.raise(last, 8), Err(SchedError::InvalidPriority));
    one.raise(last, 5).unwrap();
    one.raise(last, 3).unwrap();
    assert_eq!(one.next(150_000, Some(6)), None);
    assert_eq!(one.next(150_000, Some(5)).unwrap().ticket, last);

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
    window: usize,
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
                    window,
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
        match self.rng.below(10) {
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
        // An object without a page costs its home one unit until that has closed. Its handles
        // cost their owners one each, and a region that ends has none left.
        let charged = regions.accounts()[home.id].memory_local;
        if own.any(|object| !object.revoked) || charged != home.made {
            let made = home.made;
            return Err(format!(
                "region {} closes before it is clean: {made} objects, {charged} charged",
                home.id
            ));
        }
        assert_eq!(self.step(RegionOp::Close(home.id)), Ok(RegionReply::Done));
        self.s.regions().unwrap().verify_invariants().unwrap();
        let took = self.now_ns - home.ended_ns;
        let share = 1000 * took / FINALIZER_WINDOWS_NS[home.window];
        self.tally.tightest = self.tally.tightest.max(share);
        self.tally.closed += 1;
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
            let end_ns = home.ended_ns + FINALIZER_WINDOWS_NS[home.window];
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
            for (sum, slices) in all.slices.iter_mut().zip(tally.slices) {
                *sum += slices;
            }
            all.longest_wait_ns = all.longest_wait_ns.max(tally.longest_wait_ns);
            all.tightest = all.tightest.max(tally.tightest);
        }
        println!("Simulated: {cpus} CPUs, seeds 0 to 59, no wait above {LONGEST_WAIT_NS}: {all:?}");
        assert!(all.closed > 1_000 && all.in_slices > 500, "{all:?}");
        assert!(all.no_time > 100 && all.no_money > 100, "{all:?}");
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
