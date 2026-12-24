//! `fos-lwt2` (NUC.03 G1, §8.2): the finalizer lane of one CPU, alone.
//!
//! [`storm`] simulates the CPU, one that helps when it is idle, and whoever opens and closes
//! regions elsewhere. [`Judge`] keeps its own books. It reads nothing from the lane.
//! Evidence class: Simulated.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_sched::finalizers::{
    FINALIZER_DELAY_NS, FINALIZER_SLICE_NS, FINALIZER_WINDOWS_NS, FinalizerLane, FinalizerRun,
    FinalizerTicket, FinalizerWork, MASKED_NS,
};
use fos_nucleus_sched::{GroupId, SchedError};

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
