//! Programs in address spaces of their own on every CPU (`fos-gmu0o.3.3`,
//! `docs/spec/smp.md`, "The boot's programs"): threads of the kernel run them and
//! change the spaces meanwhile.
//!
//! The guest and the lab run this same code. Only the [`Runner`] differs.

use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use fos_frame_api::space::{self, COUNT, LOAD, STORE, SpaceCensus};
use fos_frame_sync::{AllocBudget, IrqMask, IrqSpinMutex};
use fos_nucleus_vm::shared::{
    Above, At, Hardware, ObjectKey, Places, RegionKey, Request, Resolved, Slice, SpaceKey, Span,
    Step, VmCore,
};
use fos_nucleus_vm::{
    AREA_BYTES, Access, FaultEvent, MAPPING_BYTES, PAGE, Perm, Rights, VmError, slot_span,
};

use crate::threads::{Kernel, Platform, Stop};

/// What runs programs: Frame's address spaces, or a model of the machine in the lab.
pub trait Runner: Sync {
    type Hardware: Hardware;
    type Program;
    /// So long a thread waits for another one.
    const PATIENCE_NS: u64 = 30_000_000_000;

    fn hardware(&self) -> &Self::Hardware;
    /// A program that begins at `pc` with these arguments.
    fn program(&self, pc: u64, args: [u64; 3]) -> Self::Program;
    /// Run it until it stops ([`VmCore::enter`]).
    fn enter(
        &self,
        place: usize,
        program: &mut Self::Program,
        is_open: &dyn Fn() -> bool,
    ) -> Option<space::Stop>;
    /// What it had for the kernel when it called.
    fn result(&self, program: &Self::Program) -> u64;
    fn census(&self) -> SpaceCensus;
}

/// A mistake on purpose, for a run that has to notice it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slip {
    None,
    /// No shootdown.
    Flush,
    /// A page that another space has, too, can be written.
    Write,
    /// Entries that should go stay.
    Clear,
    /// The new page of a write is empty.
    Copy,
    /// Partners run in the space of another family.
    Root,
}

/// The work of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub rounds: u64,
    pub seed: u64,
    pub slip: Slip,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            rounds: 2,
            seed: 1,
            slip: Slip::None,
        }
    }
}

impl Plan {
    /// `SEED:ROUNDS`, perhaps with `:MISTAKE`, as BOOT.CFG has it.
    pub fn parse(text: &str) -> Option<Self> {
        let mut words = text.split(':');
        let mut number = |most: u64| {
            let word = words.next()?.parse::<u64>().ok();
            word.filter(|word| (1..=most).contains(word))
        };
        let (seed, rounds) = (number((1 << 24) - 1)?, number(16)?);
        let slip = match words.next() {
            None => Slip::None,
            Some("flush") => Slip::Flush,
            Some("write") => Slip::Write,
            Some("clear") => Slip::Clear,
            Some("copy") => Slip::Copy,
            Some("root") => Slip::Root,
            Some(_) => return None,
        };
        let plan = Self { rounds, seed, slip };
        words.next().is_none().then_some(plan)
    }
}

/// The hardware with a mistake.
struct Faulty<R> {
    runner: R,
    slip: Slip,
}

type Table<R> = <<R as Runner>::Hardware as Hardware>::Table;
type Frame<R> = <<R as Runner>::Hardware as Hardware>::Frame;

impl<R: Runner> Hardware for Faulty<R> {
    type Table = Table<R>;
    type Frame = Frame<R>;

    fn open(&self, space: usize) -> bool {
        self.runner.hardware().open(space)
    }

    fn close<M: IrqMask>(&self, at: At<'_, M>, space: usize) {
        self.runner.hardware().close(at, space);
    }

    fn is_visited<M: IrqMask>(&self, at: At<'_, M>, space: usize) -> bool {
        self.runner.hardware().is_visited(at, space)
    }

    fn take_table(&self) -> Option<Table<R>> {
        self.runner.hardware().take_table()
    }

    fn give_table(&self, table: Table<R>) {
        self.runner.hardware().give_table(table);
    }

    fn take_frame(&self) -> Option<Frame<R>> {
        self.runner.hardware().take_frame()
    }

    fn code(&self, which: u64) -> Option<Frame<R>> {
        self.runner.hardware().code(which)
    }

    fn give_frame(&self, frame: Frame<R>) -> bool {
        self.runner.hardware().give_frame(frame)
    }

    fn share(&self, frame: &Frame<R>) -> Frame<R> {
        self.runner.hardware().share(frame)
    }

    fn is_shared(&self, frame: &Frame<R>) -> bool {
        self.runner.hardware().is_shared(frame)
    }

    fn is_named(&self, frame: &Frame<R>) -> bool {
        self.runner.hardware().is_named(frame)
    }

    fn read(&self, frame: &Frame<R>, at: usize, into: &mut [u8]) {
        self.runner.hardware().read(frame, at, into);
    }

    fn write(&self, frame: &Frame<R>, at: usize, from: &[u8]) {
        self.runner.hardware().write(frame, at, from);
    }

    fn seal(&self, frame: &mut Frame<R>) {
        self.runner.hardware().seal(frame);
    }

    fn flush_sealed<M: IrqMask>(&self, at: At<'_, M>) {
        self.runner.hardware().flush_sealed(at);
    }

    fn is_code(&self, frame: &Frame<R>) -> bool {
        self.runner.hardware().is_code(frame)
    }

    fn reclaim<M: IrqMask>(&self, at: At<'_, M>) {
        self.runner.hardware().reclaim(at);
    }

    fn copy(&self, from: &Frame<R>, to: &mut Frame<R>) {
        if self.slip != Slip::Copy {
            self.runner.hardware().copy(from, to);
        }
    }

    fn link(&self, above: Above<'_, Table<R>>, index: usize, below: &mut Table<R>) {
        self.runner.hardware().link(above, index, below);
    }

    fn unlink(&self, above: Above<'_, Table<R>>, index: usize, below: &mut Table<R>) {
        self.runner.hardware().unlink(above, index, below);
    }

    fn install(&self, leaf: &mut Table<R>, index: usize, frame: &Frame<R>, perm: Perm) {
        let writes =
            self.slip == Slip::Write && perm == Perm::R && self.runner.hardware().is_shared(frame);
        let perm = if writes { Perm::RW } else { perm };
        self.runner.hardware().install(leaf, index, frame, perm);
    }

    fn clear(&self, leaf: &mut Table<R>, index: usize) {
        if self.slip != Slip::Clear {
            self.runner.hardware().clear(leaf, index);
        }
    }

    fn settle(&self, leaf: &mut Table<R>, index: usize) {
        self.runner.hardware().settle(leaf, index);
    }

    fn flush<M: IrqMask>(&self, at: At<'_, M>, space: usize, range: Span) {
        if self.slip != Slip::Flush {
            self.runner.hardware().flush(at, space, range);
        }
    }

    fn took_effect(&self, cpu: usize, step: Step) {
        self.runner.hardware().took_effect(cpu, step);
    }
}

/// What Frame saw, as the core asks for it.
pub(crate) const fn access_of(access: space::Access) -> Access {
    match access {
        space::Access::Read => Access::Read,
        space::Access::Write => Access::Write,
        space::Access::Execute => Access::Execute,
    }
}

/// How a program ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// It called the kernel, and this is what it had.
    Result(u64),
    /// It used an address without a mapping.
    NoMapping,
    /// It did what its mapping does not allow.
    Permission,
    /// Its space has gone.
    Gone,
    /// No program: the kernel's own call was refused.
    Refused(VmError),
}

impl End {
    const fn word(self) -> u64 {
        match self {
            Self::Result(value) => value,
            Self::NoMapping => u64::MAX - 1,
            Self::Permission => u64::MAX - 2,
            Self::Gone => u64::MAX - 3,
            Self::Refused(error) => u64::MAX - 16 - error as u64,
        }
    }
}

impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Result(value) => write!(f, "{value:#x}"),
            Self::NoMapping => f.write_str("nomapping"),
            Self::Permission => f.write_str("permission"),
            Self::Gone => f.write_str("gone"),
            Self::Refused(error) => f.write_str(name_of(*error)),
        }
    }
}

/// An answer that is not the expected one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Difference {
    pub worker: usize,
    pub step: &'static str,
    pub got: End,
    pub expected: End,
}

/// What a run showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub cpus: usize,
    pub workers: usize,
    pub families: usize,
    /// The answers that were compared, and a number made of all of them.
    pub steps: u64,
    pub digest: u64,
    pub together: u64,
    pub turns: u64,
    pub first: Option<Difference>,
    pub census: SpaceCensus,
    /// What the core's own records say, now that nothing is left.
    pub records: Result<(), &'static str>,
}

impl Report {
    pub fn passed(&self) -> bool {
        let shows = self.cpus == 1 || self.families == 1 || self.together != 0;
        self.first.is_none()
            && self.census == SpaceCensus::default()
            && self.records.is_ok()
            && shows
    }
}

/// More workers there never are (`docs/spec/smp.md`).
pub const MOST_WORKERS: usize = 16;
const MOST_FAMILIES: usize = 4;
/// The most members that a family has.
const MEMBERS: u64 = (MOST_WORKERS / MOST_FAMILIES) as u64;
/// Two for each family, and at the end one worker has them all.
const SPACES: usize = 2 * MOST_FAMILIES;
const PLACES: Places = Places {
    spaces: SPACES,
    roots: 1,
    // Of each family the code, the shared pages, the private ones and their copy. At
    // the end those of each space, the code and a copy.
    objects: 4 * MOST_FAMILIES,
    regions: 2 * MOST_FAMILIES,
};

/// Every space is these two megabytes, so it has one table of each level.
const START: u64 = slot_span(2) * 2;
const END: u64 = START + slot_span(2);
const CODE_AT: u64 = START;
const OWN_AT: u64 = CODE_AT + PAGE;
const SHARED_AT: u64 = OWN_AT + MEMBERS * PAGE;
const VIEW_AT: u64 = SHARED_AT + MEMBERS * PAGE;
const HOLE_AT: u64 = VIEW_AT + MEMBERS * PAGE;

const FAMILY_LOCK: u64 = 0x5052_4F47_0000_0000;
const FIRST_LOCK: u64 = FAMILY_LOCK + 0x100;
/// So long the families count until two were seen at the same time.
const TOGETHER_NS: u64 = 5_000_000_000;
/// A program that faults more often than this in one turn never gets on.
const MOST_FAULTS: usize = 256;
/// How far a program counts when nobody waits for it.
const BRIEF: u64 = 1000;
/// Odd, and its bits have no pattern (the golden ratio).
const MIX: u64 = 0x9E37_79B9_7F4A_7C15;
/// The part of a word that counting never gets to ([`Actor::value`]).
const WHOSE: u64 = !0xFFFF_FFFF;
/// More than a word can go up in a run.
const ENDLESS: u64 = u64::MAX;

/// Some threads wait for each other here, again and again.
#[derive(Default)]
struct Gate {
    come: AtomicUsize,
    opened: AtomicUsize,
}

/// What a family has in a round. Its lead writes this while the others wait.
#[derive(Clone, Copy)]
struct Scene {
    region: RegionKey,
    space: SpaceKey,
    /// The objects: code, private pages, shared pages.
    objects: [ObjectKey; 3],
    /// The copy of the space, its region and the copy of its private pages.
    copy: Option<(SpaceKey, RegionKey, ObjectKey)>,
    /// The partners' words in the copy.
    words: [u64; MEMBERS as usize],
}

struct Family {
    gate: Gate,
    scene: IrqSpinMutex<Option<Scene>>,
}

/// What is known of a worker.
#[derive(Default)]
struct Worker {
    /// Odd while its program is on its way in, runs, or is on its way out.
    stay: AtomicU64,
    steps: AtomicU64,
    digest: AtomicU64,
}

/// The programs of a run and their address spaces.
pub struct Play<R: Runner> {
    core: VmCore<Faulty<R>>,
    plan: Plan,
    families: Vec<Family>,
    workers: Vec<Worker>,
    all: Gate,
    together: AtomicU64,
    turns: AtomicU64,
    first: IrqSpinMutex<Option<Difference>>,
}

/// A worker with what it has to do with.
struct Actor<'a, R: Runner, P: Platform> {
    play: &'a Play<R>,
    kernel: &'a Kernel<P>,
    /// Its number, its family and its number there. The first one leads.
    me: usize,
    family: usize,
    member: usize,
}

fn refused<T>(got: Result<T, VmError>) -> End {
    got.map_or_else(End::Refused, |_| End::Result(0))
}

const fn name_of(error: VmError) -> &'static str {
    match error {
        VmError::Rights => "vm-rights",
        VmError::Range => "vm-range",
        VmError::Overlap => "vm-overlap",
        VmError::Rule => "vm-rule",
        VmError::Limit => "vm-limit",
        VmError::NoMemory => "vm-memory",
        VmError::Stale => "vm-stale",
        VmError::Busy => "vm-busy",
    }
}

impl<R: Runner> Play<R> {
    /// For a run with so many workers. Two is the least.
    pub fn try_new(
        runner: R,
        plan: Plan,
        workers: usize,
        budget: &mut AllocBudget,
    ) -> Result<Self, VmError> {
        if !(2..=MOST_WORKERS).contains(&workers) {
            return Err(VmError::Range);
        }
        let count = (workers / 2).min(MOST_FAMILIES);
        let (mut families, mut known) = (Vec::new(), Vec::new());
        let room = families.try_reserve_exact(count);
        room.map_err(|_| VmError::NoMemory)?;
        families.extend((0..count).map(|family| Family {
            gate: Gate::default(),
            scene: IrqSpinMutex::new(FAMILY_LOCK + family as u64, None),
        }));
        let room = known.try_reserve_exact(workers);
        room.map_err(|_| VmError::NoMemory)?;
        known.extend((0..workers).map(|_| Worker::default()));
        let slip = plan.slip;
        Ok(Self {
            core: VmCore::try_new(Faulty { runner, slip }, PLACES, budget)?,
            plan,
            families,
            workers: known,
            all: Gate::default(),
            together: AtomicU64::new(0),
            turns: AtomicU64::new(0),
            first: IrqSpinMutex::new(FIRST_LOCK, None),
        })
    }

    pub fn runner(&self) -> &R {
        &self.core.hardware().runner
    }

    /// Everybody is back and all spaces are gone. What the programs ran on is for others now.
    pub fn into_runner(self) -> R {
        self.core.into_hardware().runner
    }

    /// All that worker `me` has to do ([`Platform::work`]).
    pub fn act<P: Platform>(&self, kernel: &Kernel<P>, me: usize) {
        let (family, member) = (me % self.families.len(), me / self.families.len());
        let actor = Actor {
            play: self,
            kernel,
            me,
            family,
            member,
        };
        for round in 0..self.plan.rounds {
            actor.round(round);
        }
        actor.meet_all();
        if me == 0 {
            actor.count_pages();
        }
    }

    /// What the run showed. Everybody is back.
    pub fn report(&mut self, cpus: usize) -> Report {
        let records = self.core.census(|_, _, _| false, |_| false);
        let sum = |of: fn(&Worker) -> &AtomicU64| {
            let all = self.workers.iter().map(of);
            all.map(|one| one.load(Ordering::Relaxed))
        };
        Report {
            cpus,
            workers: self.workers.len(),
            families: self.families.len(),
            steps: sum(|worker| &worker.steps).sum(),
            digest: sum(|worker| &worker.digest).fold(0, mixed),
            together: self.together.load(Ordering::Relaxed),
            turns: self.turns.load(Ordering::Relaxed),
            first: *self.first.get_mut(),
            census: self.runner().census(),
            records,
        }
    }

    /// The words of its line (`docs/spec/smp.md`).
    pub fn tell(&self, report: &Report, out: &mut dyn Write) -> fmt::Result {
        write!(
            out,
            "cpus={} workers={} families={} rounds={} seed={} steps={} digest={:#018x} \
             together={} turns={} first=",
            report.cpus,
            report.workers,
            report.families,
            self.plan.rounds,
            self.plan.seed,
            report.steps,
            report.digest,
            report.together,
            report.turns,
        )?;
        match (report.first, report.records) {
            (None, Ok(())) => out.write_str("none")?,
            (None, Err(what)) => {
                out.write_str("records")?;
                for word in what.split(' ') {
                    write!(out, "-{word}")?;
                }
            }
            (Some(first), _) => {
                let (worker, step) = (first.worker, first.step);
                write!(out, "{worker}/{step}/{}/{}", first.got, first.expected)?;
            }
        }
        let census = &report.census;
        write!(
            out,
            " tables={} memory={} left={} refused={}",
            census.tables, census.memory, census.without_holder, census.refused
        )
    }
}

const fn mixed(digest: u64, word: u64) -> u64 {
    let digest = (digest ^ word).wrapping_mul(MIX);
    digest ^ digest >> 29
}

impl<R: Runner, P: Platform> Actor<'_, R, P> {
    fn leads(&self) -> bool {
        self.member == 0
    }

    fn at(&self) -> At<'_, P::Mask> {
        let at = self.kernel.platform.at();
        At {
            cpu: at.cpu,
            mask: at.mask,
            hook: at.hook,
        }
    }

    fn stop(&self, why: &'static str) -> ! {
        self.kernel.platform.stop(Stop::Work(why))
    }

    /// Let others run until it is so.
    fn until(&self, what: &'static str, done: impl Fn() -> bool) {
        let now = || self.kernel.platform.now_ns();
        let end = now().saturating_add(R::PATIENCE_NS);
        while !done() {
            if now() > end {
                self.stop(what);
            }
            self.kernel.pause();
        }
    }

    /// Sleep at this gate until all of `workers` have come. The last one wakes the others.
    fn meet(&self, gate: &Gate, workers: impl ExactSizeIterator<Item = usize>) {
        let opened = gate.opened.load(Ordering::Acquire);
        if gate.come.fetch_add(1, Ordering::AcqRel) + 1 != workers.len() {
            let is_open = || gate.opened.load(Ordering::Acquire) != opened;
            return self.kernel.sleep_until(self.me, is_open);
        }
        gate.come.store(0, Ordering::Relaxed);
        gate.opened.fetch_add(1, Ordering::Release);
        self.kernel.stamp();
        for worker in workers.filter(|&worker| worker != self.me) {
            self.kernel.wake_worker(worker);
        }
    }

    fn meet_all(&self) {
        self.meet(&self.play.all, 0..self.play.workers.len());
    }

    fn meet_family(&self) {
        let members = self.family..self.play.workers.len();
        let members = members.step_by(self.play.families.len());
        self.meet(&self.play.families[self.family].gate, members);
    }

    /// The numbers of the partners. Family `f` has every so many-th worker from `f` on.
    fn partners(&self) -> core::ops::Range<u64> {
        let families = self.play.families.len();
        1..(self.play.workers.len() - self.family).div_ceil(families) as u64
    }

    fn scene_of(&self, family: usize) -> Scene {
        let at = self.at();
        let scene = *self.play.families[family]
            .scene
            .lock(at.cpu, at.mask, at.hook);
        scene.unwrap_or_else(|| self.stop("no scene"))
    }

    fn set_scene(&self, scene: Scene) {
        let at = self.at();
        let own = &self.play.families[self.family].scene;
        *own.lock(at.cpu, at.mask, at.hook) = Some(scene);
    }

    /// Compare an answer, and add it to the worker's own if it follows from the plan.
    fn compare(&self, step: &'static str, got: End, expected: End) {
        if got != expected {
            let at = self.at();
            let mut first = self.play.first.lock(at.cpu, at.mask, at.hook);
            first.get_or_insert(Difference {
                worker: self.me,
                step,
                got,
                expected,
            });
        }
    }

    fn answer(&self, step: &'static str, got: End, expected: End) {
        self.compare(step, got, expected);
        let own = &self.play.workers[self.me];
        let digest = own.digest.load(Ordering::Relaxed);
        let named = step
            .bytes()
            .fold(digest, |all, byte| mixed(all, byte.into()));
        own.digest
            .store(mixed(named, got.word()), Ordering::Relaxed);
        own.steps.fetch_add(1, Ordering::Relaxed);
    }

    // The calls of the core.

    fn must<T>(&self, got: Result<T, VmError>) -> T {
        match got {
            Ok(value) => value,
            Err(error) => self.stop(name_of(error)),
        }
    }

    /// Call again while something else is under way there, or while there is no memory
    /// just now. The lab has that happen.
    fn insist<T>(
        &self,
        call: impl FnMut(At<'_, P::Mask>, &mut AllocBudget) -> Result<T, VmError>,
    ) -> Result<T, VmError> {
        let got = self.repeat(&[VmError::Busy, VmError::NoMemory], call);
        self.kernel.stamp();
        got
    }

    /// Call again as long as the answer is one of `errors`, but not without end. This is no stamp, because
    /// a call that is refused again and again gets nothing done.
    fn repeat<T>(
        &self,
        errors: &[VmError],
        mut call: impl FnMut(At<'_, P::Mask>, &mut AllocBudget) -> Result<T, VmError>,
    ) -> Result<T, VmError> {
        let now = || self.kernel.platform.now_ns();
        let end = now().saturating_add(R::PATIENCE_NS);
        loop {
            match call(self.at(), &mut self.kernel.platform.budget()) {
                Err(error) if errors.contains(&error) && now() <= end => self.kernel.pause(),
                other => return other,
            }
        }
    }

    fn map(
        &self,
        (space, region): (SpaceKey, RegionKey),
        (object, rights): (ObjectKey, Rights),
        (start, pages): (u64, u64),
        perm: Perm,
    ) {
        let request = Request {
            start,
            len: pages * PAGE,
            object,
            rights,
            offset: 0,
            perm,
            region,
        };
        let core = &self.play.core;
        self.must(self.insist(|at, alloc| core.map(at, space.area(), &request, alloc)));
    }

    /// Take one step at a time until nothing is left. Each call that is not the last one takes
    /// something away, so this ends.
    fn end<T>(
        &self,
        mut slice: impl FnMut(At<'_, P::Mask>, &mut AllocBudget) -> Result<Slice<T>, VmError>,
    ) {
        while self.must(self.insist(&mut slice)).end.is_none() {}
    }

    fn destroy_space(&self, space: SpaceKey) {
        let core = &self.play.core;
        self.end(|at, _| core.space_destroy(at, space, 1));
    }

    fn destroy_object(&self, object: ObjectKey) {
        let core = &self.play.core;
        self.end(|at, _| core.object_destroy(at, object, 1));
    }

    fn close_region(&self, region: RegionKey) {
        let core = &self.play.core;
        self.end(|at, alloc| core.region_close(at, region, 1, alloc));
    }

    /// A copy of the space, its region and the copy of its private object.
    fn fork(&self, space: SpaceKey) -> (SpaceKey, RegionKey, ObjectKey) {
        let core = &self.play.core;
        let region = self.must(core.region_create(u64::MAX));
        let forked = self.must(self.insist(|at, _| {
            let mut still = core.hold_still(at, space)?;
            // It stays still only for the calls that were there before. Without memory it is let go before the
            // next try, because a program of this space can be the one who gives some back.
            let fork =
                |at: At<'_, _>, alloc: &mut AllocBudget| core.fork(at, &mut still, region, alloc);
            let forked = self.repeat(&[VmError::Busy], fork);
            core.let_go(self.at(), still)?;
            forked
        }));
        match forked.objects.as_slice() {
            [(_, copy)] => (forked.space, region, *copy),
            _ => self.stop("fork with other objects"),
        }
    }

    // The programs.

    /// The stays of the other families' workers. One of this family has another word,
    /// which is even.
    fn others(&self) -> [u64; MOST_WORKERS] {
        let mut stays = [0; MOST_WORKERS];
        let families = self.play.families.len();
        for (worker, stay) in stays.iter_mut().enumerate().take(self.play.workers.len()) {
            if worker % families != self.family {
                *stay = self.play.workers[worker].stay.load(Ordering::SeqCst);
            }
        }
        stays
    }

    /// Run a program in this space until it ends.
    fn run(&self, space: SpaceKey, pc: u64, args: [u64; 3]) -> End {
        let runner = self.play.runner();
        let own = &self.play.workers[self.me].stay;
        let mut program = runner.program(pc, args);
        let mut faults = 0;
        let now = || self.kernel.platform.now_ns();
        let end = now().saturating_add(R::PATIENCE_NS);
        loop {
            own.fetch_add(1, Ordering::SeqCst);
            let before = self.others();
            let stop = self.play.core.enter(space, |_, place, is_open| {
                runner.enter(place, &mut program, is_open)
            });
            let after = self.others();
            own.fetch_add(1, Ordering::SeqCst);
            let mut both = before.iter().zip(&after);
            if stop.is_some() && both.any(|(before, after)| before == after && before & 1 == 1) {
                self.play.together.fetch_add(1, Ordering::Relaxed);
            }
            self.kernel.stamp();
            match stop {
                None => return End::Gone,
                Some(space::Stop::Call) => return End::Result(runner.result(&program)),
                Some(space::Stop::Turn) => {
                    self.play.turns.fetch_add(1, Ordering::Relaxed);
                    faults = 0;
                    if now() > end {
                        self.stop("nobody ends the program");
                    }
                }
                Some(space::Stop::Fault { address, access }) => {
                    match self.fault(space, address, access) {
                        Err(end) => return end,
                        Ok(true) => faults += 1,
                        // Another processor has the page. How often this asks for it says
                        // nothing: the host may not run that one just now.
                        Ok(false) if now() > end => self.stop("nobody gives the page back"),
                        Ok(false) => self.kernel.pause(),
                    }
                    if faults > MOST_FAULTS {
                        self.stop("faults without an end");
                    }
                }
                Some(space::Stop::Refused(_)) => self.stop("program refused"),
            }
        }
    }

    /// Whether the program has its page now, or else has to ask again. `Err` is its end.
    fn fault(&self, space: SpaceKey, address: u64, access: space::Access) -> Result<bool, End> {
        let access = access_of(access);
        let core = &self.play.core;
        match self.insist(|at, alloc| core.fault(at, space, address, access, alloc)) {
            Ok(Resolved::Mapped { .. }) => Ok(true),
            Ok(Resolved::Event(FaultEvent::NoMapping)) => Err(End::NoMapping),
            Ok(Resolved::Event(_)) => Err(End::Permission),
            Ok(Resolved::Parked) => Ok(false),
            Err(VmError::Stale) => Err(End::Gone),
            Err(error) => self.stop(name_of(error)),
        }
    }

    fn store(&self, space: SpaceKey, address: u64, value: u64) -> End {
        self.run(space, CODE_AT + STORE, [address, value, 0])
    }

    fn load(&self, space: SpaceKey, address: u64) -> End {
        self.run(space, CODE_AT + LOAD, [address, 0, 0])
    }

    /// Count up from `value`, which has to be there.
    fn count(&self, space: SpaceKey, address: u64, value: u64, times: u64) -> End {
        self.run(space, CODE_AT + COUNT, [address, value, times])
    }

    /// Wait until the word is not `value` any more.
    fn until_it_counts(&self, space: SpaceKey, address: u64, value: u64) {
        let counts = || self.load(space, address) != End::Result(value);
        self.until("nobody counts", counts);
    }

    /// Compute for a while, so that a program elsewhere would have gone on.
    fn dawdle(&self, space: SpaceKey, address: u64) {
        if let End::Result(value) = self.load(space, address) {
            let end = self.count(space, address, value, BRIEF);
            self.compare("dawdle", end, End::Result(value + BRIEF));
        }
    }

    // The scenes.

    /// The value of a member in this round. A word can go up from it for a long time
    /// before it gets to another one's.
    fn value(&self, round: u64, member: u64, which: u64) -> u64 {
        let who = (self.family as u64) << 24 | member << 16 | round << 8 | which;
        let word = (self.play.plan.seed << 32 | who).wrapping_mul(MIX);
        // Never zero, and never one of the words of an [`End`].
        (word | 1 << 62) & !(1 << 63) & WHOSE
    }

    fn open(&self, round: u64) -> Scene {
        let core = &self.play.core;
        let region = self.must(core.region_create(u64::MAX));
        let space = self.must(core.space_create(region, START, END));
        let image = self.must(core.code_create(region, 0, 1));
        let own = self.must(core.object_create(region, MEMBERS, Some(space)));
        let shared = self.must(core.object_create(region, MEMBERS, None));
        let to = (space, region);
        self.map(to, image, (CODE_AT, 1), Perm::RX);
        self.map(to, own, (OWN_AT, MEMBERS), Perm::RW);
        self.map(to, shared, (SHARED_AT, MEMBERS), Perm::RW);
        self.map(to, shared, (VIEW_AT, MEMBERS), Perm::R);
        let code = match (self.family as u64 + round) % 2 {
            0 => image.0,
            _ => self.load_code(to, image.0),
        };
        Scene {
            region,
            space,
            objects: [code, own.0, shared.0],
            copy: None,
            words: [0; MEMBERS as usize],
        }
    }

    /// Put a copy of the page of code in its place, as it is done with a program from a
    /// file: load the bytes into memory, seal it, and map what it is then.
    fn load_code(&self, to: (SpaceKey, RegionKey), image: ObjectKey) -> ObjectKey {
        let core = &self.play.core;
        let memory = self.must(core.object_create(to.1, 1, None)).0;
        let mut bytes = [0; 512];
        for offset in (0..PAGE).step_by(bytes.len()) {
            let from = CODE_AT + offset;
            let read = self.insist(|at, alloc| core.read(at, to.0, from, &mut bytes, alloc));
            if self.must(read).stopped.is_some() {
                self.stop("code cannot be read");
            }
            let load = |at: At<'_, P::Mask>, alloc: &mut AllocBudget| {
                core.object_write(at, memory, offset, &bytes, alloc)
            };
            self.must(self.insist(load));
        }
        let code = self.must(self.insist(|at, _| core.object_seal(at, memory)));
        let late = self.insist(|at, alloc| core.object_write(at, code.0, 0, &bytes, alloc));
        self.answer("sealed", refused(late), End::Refused(VmError::Rule));
        self.must(self.insist(|at, alloc| core.unmap(at, to.0.area(), CODE_AT, PAGE, alloc)));
        self.destroy_object(image);
        self.map(to, code, (CODE_AT, 1), Perm::RX);
        code.0
    }

    /// The space in which this worker runs its programs.
    fn own_space(&self) -> SpaceKey {
        let strays = self.play.plan.slip == Slip::Root && !self.leads();
        let family = self.family + usize::from(strays);
        self.scene_of(family % self.play.families.len()).space
    }

    fn round(&self, round: u64) {
        let page = self.member as u64 * PAGE;
        let (own, shared, view) = (OWN_AT + page, SHARED_AT + page, VIEW_AT + page);
        let value = |which| self.value(round, self.member as u64, which);
        if self.leads() {
            self.set_scene(self.open(round));
        }
        self.meet_all();

        // All at once in a space without a table.
        let space = self.own_space();
        let first = value(1);
        self.answer("store", self.store(space, own, first), End::Result(first));
        self.answer("load", self.load(space, own), End::Result(first));
        let end = self.load(space, HOLE_AT + page);
        self.answer("hole", end, End::NoMapping);
        self.answer("code", self.store(space, CODE_AT, 1), End::Permission);
        self.answer("jump", self.run(space, own, [0; 3]), End::Permission);

        // The same address in all families.
        self.meet_all();
        let now = || self.kernel.platform.now_ns();
        let limit = now().saturating_add(TOGETHER_NS);
        let alone = self.kernel.is_alone() || self.play.families.len() == 1;
        let mut word = first;
        loop {
            let end = self.count(space, own, word, BRIEF);
            word += BRIEF;
            self.compare("count", end, End::Result(word));
            let seen = self.play.together.load(Ordering::Relaxed) != 0;
            if alone || seen || end != End::Result(word) || now() > limit {
                break;
            }
        }
        let end = self.store(space, own, first + 1);
        self.answer("again", end, End::Result(first + 1));
        let shared_word = value(2);
        let end = self.store(space, shared, shared_word);
        self.answer("shared", end, End::Result(shared_word));
        self.answer("view", self.load(space, view), End::Result(shared_word));

        self.meet_family();
        if self.leads() {
            self.change(round);
        } else {
            let end = self.count(space, own, first + 1, ENDLESS);
            self.answer("unmapped", end, End::NoMapping);
            self.meet_family();
            let end = self.count(space, shared, shared_word, ENDLESS);
            self.answer("protected", end, End::Permission);
            self.meet_family();
            let scene = self.scene_of(self.family);
            let copy = scene.copy.unwrap_or_else(|| self.stop("no copy")).0;
            let end = self.count(copy, own, scene.words[self.member], ENDLESS);
            self.answer("destroyed", end, End::Gone);
        }
        self.meet_family();
        if self.leads() {
            let scene = self.scene_of(self.family);
            self.destroy_space(scene.space);
            for object in scene.objects {
                self.destroy_object(object);
            }
            self.close_region(scene.region);
        }
    }

    /// What the lead does to the spaces while its partners' programs run there.
    fn change(&self, round: u64) {
        let core = &self.play.core;
        let mut scene = self.scene_of(self.family);
        let space = scene.space;
        let first = |member| self.value(round, member, 1) + 1;
        let at = |member: u64| member * PAGE;

        for member in self.partners() {
            self.until_it_counts(space, OWN_AT + at(member), first(member));
        }
        // Nobody writes this word again, so the copy of the page has to have it.
        let beside = self.value(round, 0, 5);
        let end = self.store(space, OWN_AT + 8, beside);
        self.answer("beside", end, End::Result(beside));
        let copy = self.fork(space);
        scene.copy = Some(copy);
        for member in self.partners() {
            if let End::Result(word) = self.load(copy.0, OWN_AT + at(member)) {
                scene.words[member as usize] = word;
                let whose = End::Result(word & WHOSE);
                self.answer("whose", whose, End::Result(first(member) & WHOSE));
            }
        }
        // Each of the two spaces has the lead's page for itself from the first write on.
        let (old, new, other) = (first(0), self.value(round, 0, 3), self.value(round, 0, 4));
        let end = self.store(space, OWN_AT, new);
        self.answer("fork-new", end, End::Result(new));
        self.answer("fork-old", self.load(copy.0, OWN_AT), End::Result(old));
        let end = self.store(copy.0, OWN_AT, other);
        self.answer("fork-other", end, End::Result(other));
        self.answer("fork-kept", self.load(space, OWN_AT), End::Result(new));
        for place in [space, copy.0] {
            let end = self.load(place, OWN_AT + 8);
            self.answer("fork-beside", end, End::Result(beside));
        }
        // The partners go on in the old space, and in the copy nothing moves.
        for member in self.partners() {
            let (address, word) = (OWN_AT + at(member), scene.words[member as usize]);
            self.until_it_counts(space, address, word);
            self.compare("frozen", self.load(copy.0, address), End::Result(word));
        }
        let (start, len) = (OWN_AT + PAGE, (MEMBERS - 1) * PAGE);
        self.must(self.insist(|at, alloc| core.unmap(at, space.area(), start, len, alloc)));
        self.set_scene(scene);
        self.meet_family();

        for member in self.partners() {
            let word = self.value(round, member, 2);
            self.until_it_counts(space, VIEW_AT + at(member), word);
        }
        let len = MEMBERS * PAGE;
        self.must(
            self.insist(|at, alloc| core.protect(at, space.area(), SHARED_AT, len, Perm::R, alloc)),
        );
        for member in self.partners() {
            let still = self.load(space, VIEW_AT + at(member));
            self.dawdle(space, OWN_AT);
            let end = self.load(space, VIEW_AT + at(member));
            self.compare("still", end, still);
        }
        self.meet_family();

        for member in self.partners() {
            let word = scene.words[member as usize];
            self.until_it_counts(copy.0, OWN_AT + at(member), word);
        }
        self.destroy_space(copy.0);
        self.answer("dead", self.load(copy.0, OWN_AT), End::Gone);
        self.destroy_object(copy.2);
        self.close_region(copy.1);
    }

    /// The pages of memory, of tables, and the holders of the first, one after the other.
    fn pages(&self, step: &'static str, memory: u64, tables: u64, holders: u64) {
        let census = self.play.runner().census();
        let all = [
            (census.memory.into(), memory),
            (census.tables.into(), tables),
            (census.holders, holders),
        ];
        for (got, expected) in all {
            self.answer(step, End::Result(got), End::Result(expected));
        }
    }

    /// One worker alone, so every number is known.
    fn count_pages(&self) {
        let core = &self.play.core;
        let (limit, no_memory) = (
            End::Refused(VmError::Limit),
            End::Refused(VmError::NoMemory),
        );
        self.pages("nothing", 0, 0, 0);
        let region = self.must(core.region_create(u64::MAX));
        let code = self.must(core.code_create(region, 0, 1));
        let open = |region, start| {
            let space = core.space_create(region, start, END)?;
            let own = self.must(core.object_create(region, 1, Some(space)));
            self.map((space, region), code, (CODE_AT, 1), Perm::RX);
            self.map((space, region), own, (OWN_AT, 1), Perm::RW);
            Ok((space, own.0))
        };
        let mut spaces: [Option<(SpaceKey, ObjectKey)>; SPACES] = [None; SPACES];
        let value = |place: usize| self.value(0xFF, 0, place as u64);
        for (place, own) in spaces.iter_mut().enumerate() {
            let (space, object) = self.must(open(region, START));
            let end = self.store(space, OWN_AT, value(place));
            self.answer("many", end, End::Result(value(place)));
            *own = Some((space, object));
        }
        let one_more = refused(core.space_create(region, START, END));
        self.answer("one-more", one_more, limit);
        let all = SPACES as u64;
        // Each space has one table of each level, and its own word at the same address.
        // The page of code has a holder, too, once somebody has run it.
        self.pages("many-pages", all, 4 * all, all + 1);
        for (place, own) in spaces.iter().enumerate() {
            let space = own.unwrap_or_else(|| self.stop("no space")).0;
            let end = self.load(space, OWN_AT);
            self.answer("each", end, End::Result(value(place)));
        }

        let close = |own: Option<(SpaceKey, ObjectKey)>| {
            let (space, object) = own.unwrap_or_else(|| self.stop("no space"));
            self.destroy_space(space);
            self.destroy_object(object);
        };
        close(spaces[SPACES - 1].take());
        let first = spaces[0].unwrap_or_else(|| self.stop("no space")).0;
        self.pages("one-less", all - 1, 4 * (all - 1), all);
        let copy = self.fork(first);
        let census = self.play.runner().census();
        let memory = End::Result(census.memory.into());
        self.answer("fork", memory, End::Result(all - 1));
        let end = self.load(copy.0, OWN_AT);
        self.answer("fork-word", end, End::Result(value(0)));
        self.pages("both", all - 1, 4 * all, all + 1);
        let end = self.store(first, OWN_AT, value(100));
        self.answer("fork-write", end, End::Result(value(100)));
        self.pages("two", all, 4 * all, all + 1);
        let end = self.load(copy.0, OWN_AT);
        self.answer("fork-word", end, End::Result(value(0)));
        self.destroy_space(copy.0);
        self.destroy_object(copy.2);
        self.close_region(copy.1);

        // Enough for the space, its mappings and its tables, but for no page.
        let enough = AREA_BYTES + PAGE + 2 * MAPPING_BYTES + 3 * PAGE;
        let poor = self.must(core.region_create(enough));
        let (space, object) = self.must(open(poor, START));
        let hungry = || {
            let budget = &mut AllocBudget::unlimited();
            core.fault(self.at(), space, OWN_AT, Access::Write, budget)
        };
        self.answer("no-page", refused(hungry()), no_memory);
        self.pages("poor", all - 1, 4 * all, all);
        let end = self.load(first, OWN_AT);
        self.answer("unharmed", end, End::Result(value(100)));
        close(Some((space, object)));
        self.close_region(poor);

        for own in spaces.iter().filter(|own| own.is_some()) {
            close(*own);
        }
        self.destroy_object(code.0);
        self.close_region(region);
        self.pages("nothing", 0, 0, 0);
    }
}

/// The guest itself: Frame's address spaces as the [`Runner`], and the run at boot.
#[cfg(target_os = "uefi")]
pub mod guest {
    use super::*;
    use crate::threads::{self, guest as machine};

    #[cfg(target_arch = "aarch64")]
    use fos_frame_aarch64::{
        hw::{pl011_write_str as print, spaces as frame},
        markers::MarkerBuf,
        vectors::Program,
    };
    use fos_frame_api::mm::{HEAP_BLOCK_PAGES, HEAP_BLOCKS};
    use fos_frame_mm::BootFrames;
    #[cfg(target_arch = "x86_64")]
    use fos_frame_x86_64::{
        hw::{com1_write_str as print, spaces as frame},
        markers::MarkerBuf,
        user::Program,
    };

    pub struct Frame(frame::Programs);

    impl Runner for Frame {
        type Hardware = frame::Programs;
        type Program = Program;

        fn hardware(&self) -> &frame::Programs {
            &self.0
        }

        fn program(&self, pc: u64, args: [u64; 3]) -> Program {
            frame::program(pc, args)
        }

        fn enter(
            &self,
            place: usize,
            program: &mut Program,
            is_open: &dyn Fn() -> bool,
        ) -> Option<space::Stop> {
            frame::enter(&self.0, place, program, is_open)
        }

        fn result(&self, program: &Program) -> u64 {
            program.result()
        }

        fn census(&self) -> SpaceCensus {
            self.0.census()
        }
    }

    /// What the kernel's heap offers besides memory (`fos-7pojb`).
    #[derive(Clone, Copy)]
    pub struct Heap {
        /// How many pages it could still have given at the least.
        pub spare: fn() -> usize,
        /// Give the blocks that it does not need back to the pool.
        pub trim: fn(),
    }

    /// Take runs as large as a block until the heap refuses, and compare what was written into all
    /// of them. The result is how many there were. All are free again after that.
    #[inline(never)]
    fn fill_heap() -> Result<usize, &'static str> {
        const WORDS: usize = HEAP_BLOCK_PAGES * PAGE as usize / size_of::<usize>();
        let words = |at: usize| (at + 1) * WORDS..(at + 2) * WORDS;
        let mut runs = [const { Vec::<usize>::new() }; HEAP_BLOCKS + 1];
        for (at, run) in runs.iter_mut().enumerate() {
            if run.try_reserve_exact(WORDS).is_err() {
                break;
            }
            run.extend(words(at));
        }
        let taken = runs.iter().filter(|run| !run.is_empty()).count();
        let kept = (runs.iter().take(taken).enumerate())
            .all(|(at, run)| run.iter().copied().eq(words(at)));
        (kept && taken < runs.len()).then_some(taken).ok_or("heap")
    }

    /// Run the programs of `plan` on every CPU that is there, fill the heap once, and print what
    /// came of it. The programs are a run of threads of their own. When this returns, all pages of
    /// `pool` and all memory of the heap are free again, and Frame's address spaces are for others.
    #[inline(never)]
    pub fn run(
        attempt: &str,
        plan: Plan,
        pool: &BootFrames,
        heap: Heap,
    ) -> Result<frame::Programs, &'static str> {
        let mut line = MarkerBuf::<1024>::sized();
        let begun = write!(
            line,
            "FOS_VM:programs arch={} attempt={attempt} ",
            machine::ARCH
        );
        let ran = begun.map_err(|_| "line").and_then(|()| {
            let (cpus, online) = machine::machine()?;
            (heap.trim)();
            let before = pool.available();
            let workers = threads::workers(cpus);
            let budget = &mut AllocBudget::unlimited();
            let play = Play::try_new(Frame(frame::prepare()?), plan, workers, budget);
            let mut play = play.map_err(name_of)?;
            let guest = machine::Guest {
                attempt,
                programs: Some(&play),
            };
            let threads = threads::Plan {
                workers,
                rounds: 0,
                seed: plan.seed,
                slip: threads::Slip::None,
            };
            machine::go(guest, threads, (cpus, online), |_, _| ())?;
            let report = play.report(online.count_ones() as usize);
            let told = play.tell(&report, &mut line);
            // What it still has on the heap would keep whole blocks out of the pool.
            let programs = play.into_runner().0;
            let spare = (heap.spare)();
            let runs = fill_heap()?;
            (heap.trim)();
            let missing = before.saturating_sub(pool.available());
            told.and_then(|()| write!(line, " missing={missing} spare={spare} runs={runs}"))
                .map_err(|_| "line")?;
            Ok((report.passed() && missing == 0).then_some(programs))
        });
        let ended = match &ran {
            Ok(Some(_)) => line.write_str(" ok\n"),
            Ok(None) => line.write_str(" fail\n"),
            Err(reason) => writeln!(line, "reason={reason} fail"),
        };
        print(line.as_str());
        let programs = ran.ok().flatten().filter(|_| ended.is_ok());
        programs.ok_or("reason=programs")
    }
}
