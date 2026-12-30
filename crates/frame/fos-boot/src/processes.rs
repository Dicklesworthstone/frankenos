//! Loaded programs in address spaces of their own (`fos-gmu0o.3.3`, `docs/spec/vm.md`, 16).
//!
//! [`Processes`] answers the steps that the kernel gives a loaded program ([`LoadedStep`]). It runs on
//! the boot processor. The guest and the lab run this same code. Only the [`Runner`] differs.

use fos_frame_api::time::loaded_user_ns;
use fos_frame_api::trap::{
    BLOCK_PAGES, LOADED_BLOCKS, LOADED_SPANS, LOADED_SPARES, LOADED_WINDOW, LoadedCalls,
    LoadedEvent, LoadedImage, LoadedIsa, LoadedProgram, LoadedRecord, LoadedStep, LoadedStop,
    LoadedThreads, LoadedWindow, Machine, PageAccess, TICK_NS,
};
use fos_frame_sync::{AllocBudget, IrqMask, YieldHook};
use fos_nucleus_vm::shared::{
    At, FallibleVec, Hardware, ObjectKey, Places, RegionKey, Request, Resolved, SpaceKey, Span,
    VmCore,
};
use fos_nucleus_vm::{Access, FaultEvent, MAX_REGION_MAPPINGS, PAGE, Perm, Rights, VmError};

use crate::programs::access_of;

/// The live program, and the programs and threads that wait.
const PROCESSES: usize = LOADED_SPARES + 1;
/// Theirs, that of the planned program, and the kept one.
const MEMORIES: usize = PROCESSES + 2;
/// Most programs have one or two spans with code, and share them with their children. Who finds no place
/// is refused as if there were no memory.
const CODES: usize = 4 * MEMORIES;
/// A space has one mapping more than borders between two of them. Those are both ends of each span and of
/// the stack, where the access changes, and the places where another object begins: both ends of each span
/// that once was code, each border of two blocks, and the gateway. Code that can only be read now may lie
/// in the middle of a span, so none of these has to be one of the others.
const MAPPINGS: usize = 1 + 2 * (LOADED_SPANS + 1) + 2 * LOADED_SPANS + (LOADED_BLOCKS - 1) + 1;
const _: () = assert!(MEMORIES * MAPPINGS <= MAX_REGION_MAPPINGS);
const PLACES: Places = Places {
    spaces: MEMORIES,
    roots: 1,
    objects: MEMORIES * LOADED_BLOCKS + CODES,
    regions: 1,
};
/// A table of the loader grows by so many places.
const MORE: usize = 8;
/// So many steps of an end go in one call at most.
const FEW: usize = 8;
/// So often a call is made again while something else is under way there. Only another CPU can have
/// something under way, so this is never reached as long as the others run no programs.
pub const TURNS: u32 = 1 << 20;

const ORDER: &str = "reason=loaded_order";
const LAYOUT: &str = "reason=loaded_layout";
/// The core refuses what is never wrong here.
const RULE: &str = "reason=loaded_rule";

/// What a program loads when it goes on, and where it leaves its other registers.
pub type Entry<'a, I> = (
    <I as LoadedIsa>::Plan,
    &'a <I as LoadedIsa>::Regs,
    &'a mut <I as LoadedIsa>::Thread,
);

/// What a program leaves when it comes back from user mode.
pub struct Ran<I: LoadedIsa> {
    pub trap: I::Trap,
    /// The root of its address space.
    pub root: u64,
    /// So long it ran, if anybody asked for that.
    pub ns: u64,
}

/// What runs loaded programs: Frame on the boot processor, or a model of the machine in the lab.
pub trait Runner {
    type Isa: LoadedIsa + Clone;
    type Hardware: Hardware;
    type Mask: IrqMask;
    /// Where programs see their memory, unless their file asks for [`LoadedWindow::FIXED`].
    const WINDOW: LoadedWindow;
    /// Which page of the image's code is the call gateway of native programs.
    const GATEWAY: u64;

    fn cpu(&self) -> usize;
    fn mask(&self) -> &Self::Mask;
    fn hook(&self) -> &dyn YieldHook;
    fn budget(&self) -> AllocBudget {
        AllocBudget::unlimited()
    }
    /// What a new program has besides its integer registers.
    fn thread(&mut self) -> Result<<Self::Isa as LoadedIsa>::Thread, &'static str>;
    /// Run a program in the space at `place` until it stops ([`VmCore::enter`]). A timer ends that after
    /// `time` ns, if there is a time, and never before the program had a chance to run.
    fn enter(
        &mut self,
        hardware: &Self::Hardware,
        place: usize,
        entry: Entry<'_, Self::Isa>,
        time: Option<u64>,
        is_open: &dyn Fn() -> bool,
    ) -> Option<Result<Ran<Self::Isa>, &'static str>>;
    /// Nanoseconds since the machine started.
    fn now(&mut self) -> Result<u64, &'static str>;
    /// The processors, and the pages of the pool.
    fn machine(&self, hardware: &Self::Hardware) -> Machine;
    /// So many pages of the pool belong to address spaces, their tables included.
    fn in_use(&self, hardware: &Self::Hardware) -> u64;
}

/// The code of a span, which many programs can have.
struct Code {
    object: ObjectKey,
    rights: Rights,
    pages: u64,
    /// The first so many pages have been written. The others are still missing in the object.
    written: u64,
    sealed: bool,
    /// In so many memories.
    users: usize,
}

/// Where a memory has a span of code.
#[derive(Clone, Copy)]
struct Part {
    span: Span,
    code: usize,
}

/// What programs have between them: the parent and its child of `vfork` have the same, and so have the
/// threads of a program.
struct Memory {
    space: SpaceKey,
    /// What each page may do. Until the start that is only a plan: everything is writable then,
    /// and the code is mapped nowhere.
    image: LoadedImage,
    /// The private pages of each block that has been used.
    blocks: [Option<ObjectKey>; LOADED_BLOCKS],
    codes: [Option<Part>; LOADED_SPANS],
    gateway: Option<usize>,
    users: usize,
    /// The kernel has the name of the space, so it stays until that names it again.
    named: bool,
}

struct Process<I: LoadedIsa> {
    program: LoadedProgram<I>,
    memory: usize,
}

/// A program that is not live, or a thread that waits.
#[derive(Clone, Copy)]
struct Waiting {
    process: usize,
    /// All threads of a program have one, and the running one or the program has it.
    record: LoadedRecord,
}

/// The program that starts next.
struct Next {
    image: LoadedImage,
    /// It has one as soon as something is staged.
    memory: Option<usize>,
}

/// All loaded programs of the boot, one instance after the other.
pub struct Processes<R: Runner> {
    runner: R,
    core: VmCore<R::Hardware>,
    /// So many bytes an instance can have.
    limit: u64,
    /// The region of the instance, which pays for all that its programs have.
    region: Option<RegionKey>,
    memories: FallibleVec<Option<Memory>>,
    codes: FallibleVec<Option<Code>>,
    processes: FallibleVec<Option<Process<R::Isa>>>,
    live: Option<usize>,
    /// Of the live program, or of the next one if none is live.
    record: LoadedRecord,
    parked: FallibleVec<Option<Waiting>>,
    /// Which of them are threads, and whose.
    threads: LoadedThreads,
    /// What programs called since the first one began.
    calls: LoadedCalls,
    next: Option<Next>,
    /// The memory of a program that has not started, to start it again.
    kept: Option<usize>,
    /// The first program has ended, and what the instance has is not all back yet.
    over: bool,
    /// So long programs have run in user mode.
    user_ns: u64,
    /// What address spaces had of the pool before the first program.
    in_use: u64,
}

fn slots<T>(count: usize, budget: &mut AllocBudget) -> Option<FallibleVec<Option<T>>> {
    let mut slots = FallibleVec::try_with_capacity(count, budget).ok()?;
    for _ in 0..count {
        slots.try_push(None, budget).ok()?;
    }
    Some(slots)
}

fn free<T>(slots: &FallibleVec<Option<T>>) -> Option<usize> {
    slots.as_slice().iter().position(Option::is_none)
}

/// One empty slot more, if there are less than `most` and there is memory for it.
fn grow<T>(slots: &mut FallibleVec<Option<T>>, most: usize, budget: &mut AllocBudget) -> bool {
    let more = MORE.min(most.saturating_sub(slots.len()));
    let has_room = slots.len() < slots.capacity() || slots.try_reserve_exact(more, budget).is_ok();
    more != 0 && has_room && slots.try_push(None, budget).is_ok()
}

/// What is in a slot, by a number that says so.
fn at<T>(slots: &mut FallibleVec<Option<T>>, index: usize) -> Result<&mut T, &'static str> {
    let slot = slots.get_mut(index).and_then(Option::as_mut);
    slot.ok_or("reason=loaded_slot")
}

fn put<T>(slots: &mut FallibleVec<Option<T>>, index: usize, value: T) -> Result<(), &'static str> {
    let slot = slots.get_mut(index).filter(|slot| slot.is_none());
    *slot.ok_or("reason=loaded_slot")? = Some(value);
    Ok(())
}

fn take<T>(slots: &mut FallibleVec<Option<T>>, index: usize) -> Result<T, &'static str> {
    let slot = slots.get_mut(index).and_then(Option::take);
    slot.ok_or("reason=loaded_slot")
}

const fn perm(access: Option<PageAccess>) -> Perm {
    match access {
        None => Perm::None,
        Some(PageAccess::Read) => Perm::R,
        Some(PageAccess::ReadWrite) => Perm::RW,
        Some(PageAccess::ReadExecute) => Perm::RX,
    }
}

/// What an image has at `from`, and up to where that is so for certain, but not beyond `end`.
fn stretch(image: &LoadedImage, (from, end): Span) -> (Option<PageAccess>, u64) {
    let here = image.all_spans().find(|span| span.contains(from));
    let to = match here {
        Some(span) => span.end(),
        None => {
            let later = image.all_spans().map(|span| span.base);
            later.filter(|&base| base > from).min().unwrap_or(end)
        }
    };
    (here.map(|span| span.access), to.min(end))
}

/// From the first to the last page that `to` changes, and the access that all of them have then. `Err`
/// if they have more than one.
fn change(
    from: &LoadedImage,
    to: &LoadedImage,
    all: Span,
) -> Result<Option<(Span, Option<PageAccess>)>, &'static str> {
    let mut found: Option<Span> = None;
    let mut at = all.0;
    while at < all.1 {
        let (old, first) = stretch(from, (at, all.1));
        let (new, second) = stretch(to, (at, all.1));
        let next = first.min(second);
        if old != new {
            found = Some((found.map_or(at, |span| span.0), next));
        }
        at = next;
    }
    let Some(span) = found else {
        return Ok(None);
    };
    let (access, mut at) = stretch(to, span);
    while at < span.1 {
        let (other, next) = stretch(to, (at, span.1));
        if other != access {
            return Err(ORDER);
        }
        at = next;
    }
    Ok(Some((span, access)))
}

const fn meets(a: Span, b: Span) -> bool {
    a.0 < b.1 && b.0 < a.1
}

impl<R: Runner> Processes<R> {
    /// `limit` is what one instance can have, in bytes. `None` if there is no memory for this.
    pub fn try_new(
        runner: R,
        hardware: R::Hardware,
        limit: u64,
        budget: &mut AllocBudget,
    ) -> Option<Self> {
        let in_use = runner.in_use(&hardware);
        Some(Self {
            core: VmCore::try_new(hardware, PLACES, budget).ok()?,
            runner,
            limit,
            region: None,
            memories: slots(0, budget)?,
            codes: slots(0, budget)?,
            processes: slots(0, budget)?,
            live: None,
            record: LoadedRecord::default(),
            parked: slots(LOADED_SPARES, budget)?,
            threads: LoadedThreads::default(),
            calls: LoadedCalls::default(),
            next: None,
            kept: None,
            over: false,
            user_ns: 0,
            in_use,
        })
    }

    /// What happened to the live program, or to the first one after it has retired.
    pub fn record(&self) -> &LoadedRecord {
        &self.record
    }

    /// The Linux calls of all programs of the instance.
    pub fn calls(&self) -> &LoadedCalls {
        &self.calls
    }

    pub fn runner(&mut self) -> &mut R {
        &mut self.runner
    }

    /// The kernel gives a step. An error ends the boot.
    pub fn step(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        let last = match self.live {
            Some(_) => self.program()?.stop(),
            None => None,
        };
        let mut threads = self.threads;
        let ended = threads.change(R::Isa::ISA, &mut self.record, last, &step)?;
        let stop = self.answer_step(step)?;
        if !matches!(stop, LoadedStop::MemoryDenied | LoadedStop::NoMemory) {
            self.threads = threads;
            for slot in (0..LOADED_SPARES).filter(|slot| ended & (1 << slot) != 0) {
                let thread = self.parked.get_mut(slot).and_then(Option::take);
                let thread = thread.ok_or(ORDER)?;
                self.end_process(thread.process)?;
            }
        }
        Ok(stop)
    }

    fn answer_step(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        match step {
            LoadedStep::Plan(image) => self.plan(image),
            LoadedStep::Stage { va, src } => self.stage(va, src),
            LoadedStep::Keep => self.keep(),
            LoadedStep::Kept => self.stage_kept(),
            LoadedStep::Start(image) => {
                let stop = self.start(image)?;
                self.finish(step, stop)
            }
            LoadedStep::AfterYield
            | LoadedStep::AfterCall(..)
            | LoadedStep::AfterLinuxSyscall(_)
            | LoadedStep::AfterTick
            | LoadedStep::ResumeAt(_) => {
                if !self.program()?.resume(&step)? {
                    return Ok(LoadedStop::MemoryDenied);
                }
                let stop = self.run()?;
                self.finish(step, stop)
            }
            LoadedStep::ReadUser { va, dst } => self.read_user(va, dst),
            LoadedStep::WriteUser { va, src } => self.write_user(va, src),
            LoadedStep::Remap(image) => self.remap(image),
            LoadedStep::Release { va, pages } => self.release(va, pages),
            LoadedStep::Context(to) => {
                *to = self.program()?.context()?;
                Ok(LoadedStop::MemoryOk(0))
            }
            LoadedStep::SetThreadPointer(address) => {
                let set = self.program()?.set_thread_pointer(address)?;
                Ok(Self::answer(set))
            }
            LoadedStep::SetGsBase(address) => {
                let set = self.program()?.set_gs_base(address)?;
                Ok(Self::answer(set))
            }
            LoadedStep::Machine(to) => {
                *to = self.machine();
                Ok(LoadedStop::MemoryOk(0))
            }
            LoadedStep::Fork { slot, stack, lends } => self.fork(slot, stack, lends),
            LoadedStep::Thread { slot, stack, tls } => self.start_thread(slot, stack, tls),
            LoadedStep::SwitchThread { slot, ending } => self.switch_thread(slot, ending),
            LoadedStep::EndThreads => Ok(LoadedStop::MemoryOk(0)),
            LoadedStep::Swap { slot } => self.swap(slot),
            LoadedStep::Replace { slot } => self.replace(slot),
            LoadedStep::Discard { slot } => {
                let old = self.parked.get_mut(slot).ok_or(ORDER)?.take();
                let old = old.filter(|old| old.record.child).ok_or(ORDER)?;
                self.end_process(old.process)?;
                Ok(LoadedStop::MemoryOk(0))
            }
            LoadedStep::Reap => {
                let child = self.live.filter(|_| self.record.child).ok_or(ORDER)?;
                self.live = None;
                self.record = self.beside();
                self.end_process(child)?;
                Ok(LoadedStop::Retired)
            }
            LoadedStep::Clock { until } => LoadedStop::wait_until(until, || self.runner.now()),
            LoadedStep::CpuClock => Ok(LoadedStop::CpuClock {
                now: self.runner.now()?,
                user: self.user_ns,
            }),
            LoadedStep::Retire | LoadedStep::Kill => {
                self.leave()?;
                self.finish(step, LoadedStop::Retired)
            }
            LoadedStep::Space { slot } => self.name(slot),
            LoadedStep::EndSpace(name) => self.end_space(name),
            LoadedStep::Unload => self.unload(),
        }
    }

    const fn answer(done: bool) -> LoadedStop {
        if done {
            LoadedStop::MemoryOk(0)
        } else {
            LoadedStop::MemoryDenied
        }
    }

    fn finish(
        &mut self,
        step: LoadedStep<'_>,
        stop: LoadedStop,
    ) -> Result<LoadedStop, &'static str> {
        self.calls.finish(&mut self.record, step, stop)?;
        Ok(stop)
    }

    /// The live program.
    fn program(&mut self) -> Result<&mut LoadedProgram<R::Isa>, &'static str> {
        let live = self.live.ok_or(ORDER)?;
        Ok(&mut at(&mut self.processes, live)?.program)
    }

    /// The memory of the live program, if that waits for the kernel at such a stop.
    fn stopped(&mut self, at_stop: impl Fn(LoadedStop) -> bool) -> Result<usize, &'static str> {
        let live = at(&mut self.processes, self.live.ok_or(ORDER)?)?;
        let stop = live.program.stop().filter(|&stop| at_stop(stop));
        stop.map(|_| live.memory).ok_or(ORDER)
    }

    fn at_linux_call(&mut self) -> Result<usize, &'static str> {
        self.stopped(|stop| matches!(stop, LoadedStop::LinuxSyscall { .. }))
    }

    /// The record of the next program that starts.
    fn beside(&self) -> LoadedRecord {
        LoadedRecord::beside(self.parked.as_slice().iter().any(Option::is_some))
    }

    fn window(image: &LoadedImage) -> LoadedWindow {
        R::WINDOW.at(image.entry)
    }

    /// All blocks of a program's window, with the page of the gateway.
    fn all(image: &LoadedImage) -> Span {
        let base = Self::window(image).base;
        (base, base + (LOADED_WINDOW as u64 + 1) * PAGE)
    }

    fn machine(&self) -> Machine {
        let machine = self.runner.machine(self.core.hardware());
        let used = self
            .region
            .map_or(Ok(0), |region| self.core.charged(region));
        let left = self.limit.saturating_sub(used.unwrap_or(self.limit));
        let most = |bytes: u64| u32::try_from(bytes / PAGE).unwrap_or(u32::MAX);
        Machine {
            pages: machine.pages.min(most(self.limit)),
            free: machine.free.min(most(left)),
            ..machine
        }
    }
}

/// Calls of the core.
impl<R: Runner> Processes<R> {
    /// Who calls the core.
    fn here(&self) -> At<'_, R::Mask> {
        At {
            cpu: self.runner.cpu(),
            mask: self.runner.mask(),
            hook: self.runner.hook(),
        }
    }

    /// Call the core, and again while something else is under way there. `None` if there is no memory for
    /// it, or no room in a table of the core.
    fn ask<T>(
        &self,
        call: &mut impl FnMut(
            &VmCore<R::Hardware>,
            At<'_, R::Mask>,
            &mut AllocBudget,
        ) -> Result<T, VmError>,
    ) -> Result<Option<T>, &'static str> {
        let mut turns = 0;
        loop {
            match call(&self.core, self.here(), &mut self.runner.budget()) {
                Ok(done) => return Ok(Some(done)),
                Err(VmError::Busy) => self.wait(&mut turns)?,
                Err(VmError::NoMemory | VmError::Limit) => return Ok(None),
                Err(_) => return Err(RULE),
            }
        }
    }

    /// The same, but the kept program goes before anything is refused for want of memory.
    fn insist<T>(
        &mut self,
        mut call: impl FnMut(
            &VmCore<R::Hardware>,
            At<'_, R::Mask>,
            &mut AllocBudget,
        ) -> Result<T, VmError>,
    ) -> Result<Option<T>, &'static str> {
        loop {
            let done = self.ask(&mut call)?;
            if done.is_some() || !self.forget()? {
                return Ok(done);
            }
        }
    }

    /// An empty slot of a table that has `most` at most. `gives_up`: the kept program goes before there
    /// is none.
    fn place<T>(
        &mut self,
        gives_up: bool,
        table: impl Fn(&mut Self) -> &mut FallibleVec<Option<T>>,
        most: usize,
    ) -> Result<Option<usize>, &'static str> {
        loop {
            if let Some(index) = free(table(self)) {
                return Ok(Some(index));
            }
            let mut budget = self.runner.budget();
            if !grow(table(self), most, &mut budget) && !(gives_up && self.forget()?) {
                return Ok(None);
            }
        }
    }

    /// Let others run.
    fn wait(&self, turns: &mut u32) -> Result<(), &'static str> {
        *turns += 1;
        if *turns == TURNS {
            return Err("reason=loaded_busy");
        }
        self.runner.hook().yield_at("irq_spin_wait");
        core::hint::spin_loop();
        Ok(())
    }

    /// What only gives memory back is not refused for good.
    fn end<T>(
        &self,
        mut call: impl FnMut(
            &VmCore<R::Hardware>,
            At<'_, R::Mask>,
            &mut AllocBudget,
        ) -> Result<Option<T>, VmError>,
    ) -> Result<T, &'static str> {
        let mut turns = 0;
        loop {
            match self.ask(&mut call)? {
                Some(Some(done)) => return Ok(done),
                // It has come further, so this ends.
                Some(None) => {}
                None => self.wait(&mut turns)?,
            }
        }
    }

    fn end_object(&self, object: ObjectKey) -> Result<(), &'static str> {
        self.end(|core, at, _| Ok(core.object_destroy(at, object, FEW)?.end))
    }

    /// The region of the instance.
    fn region(&mut self) -> Result<RegionKey, &'static str> {
        if let Some(region) = self.region {
            return Ok(region);
        }
        let region = self.core.region_create(self.limit).map_err(|_| RULE)?;
        self.region = Some(region);
        Ok(region)
    }

    fn map(
        &mut self,
        space: SpaceKey,
        (object, rights): (ObjectKey, Rights),
        (start, end): Span,
        perm: Perm,
    ) -> Result<Option<()>, &'static str> {
        let request = Request {
            start,
            len: end - start,
            object,
            rights,
            offset: 0,
            perm,
            region: self.region()?,
        };
        self.insist(|core, at, alloc| core.map(at, space.area(), &request, alloc))
    }
}

/// The memory of programs.
impl<R: Runner> Processes<R> {
    /// The pages of a block of the window. The last page of the window is the gateway's.
    fn block(image: &LoadedImage, block: usize) -> Span {
        let start = Self::window(image).base + (block * LoadedWindow::BLOCK_BYTES) as u64;
        let pages = BLOCK_PAGES.min(LOADED_WINDOW - block * BLOCK_PAGES) as u64;
        (start, start + pages * PAGE)
    }

    /// Whether the image names a page of the block and not all of the block is `code`. Private pages of a
    /// block full of code would be mapped nowhere, so a copy would lack them.
    fn is_private(image: &LoadedImage, block: usize, code: impl Iterator<Item = Span>) -> bool {
        let (start, end) = Self::block(image, block);
        let inside = |span: Span| span.1.min(end).saturating_sub(span.0.max(start));
        image.blocks(R::WINDOW) & 1 << block != 0 && code.map(inside).sum::<u64>() != end - start
    }

    /// Give the memory a block of private pages, all mapped alike.
    fn back(
        &mut self,
        memory: usize,
        block: usize,
        perm: Perm,
    ) -> Result<Option<()>, &'static str> {
        let region = self.region()?;
        let Memory { space, image, .. } = at(&mut self.memories, memory)?;
        let (space, span) = (*space, Self::block(image, block));
        let pages = (span.1 - span.0) / PAGE;
        let made = self.insist(|core, _, _| core.object_create(region, pages, Some(space)))?;
        let Some((object, rights)) = made else {
            return Ok(None);
        };
        if self.map(space, (object, rights), span, perm)?.is_none() {
            self.end_object(object)?;
            return Ok(None);
        }
        at(&mut self.memories, memory)?.blocks[block] = Some(object);
        Ok(Some(()))
    }

    /// Give each span of code that has none yet an object, and take the private pages away there.
    fn make_codes(&mut self, memory: usize) -> Result<Option<()>, &'static str> {
        let region = self.region()?;
        for number in 0..LOADED_SPANS {
            let Memory {
                space,
                image,
                codes,
                ..
            } = at(&mut self.memories, memory)?;
            let is_code = |access| access == PageAccess::ReadExecute;
            let span = image.spans[number].filter(|span| is_code(span.access));
            let (Some(span), None) = (span, codes[number]) else {
                continue;
            };
            let (space, pages) = (*space, span.pages as u64);
            let Some(code) = self.place(true, |all| &mut all.codes, CODES)? else {
                return Ok(None);
            };
            let made = self.insist(|core, _, _| core.object_create(region, pages, None))?;
            let Some((object, rights)) = made else {
                return Ok(None);
            };
            let made = Code {
                object,
                rights,
                pages,
                written: 0,
                sealed: false,
                users: 1,
            };
            put(&mut self.codes, code, made)?;
            let span = (span.base, span.end());
            at(&mut self.memories, memory)?.codes[number] = Some(Part { span, code });
            let (start, len) = (span.0, span.1 - span.0);
            let cut =
                self.insist(|core, at, alloc| core.unmap(at, space.area(), start, len, alloc))?;
            if cut.is_none() {
                return Ok(None);
            }
        }
        Ok(Some(()))
    }

    /// The memory of a program that is loaded next: every page is zero and can be written, but its code is
    /// not mapped yet.
    fn make_memory(&mut self, image: &LoadedImage) -> Result<Option<usize>, &'static str> {
        let region = self.region()?;
        let (start, end) = Self::all(image);
        // The start has its place from now on, because it comes too late for a refusal.
        let has_place = self.place(true, |all| &mut all.processes, PROCESSES)?;
        let memory = self.place(true, |all| &mut all.memories, MEMORIES)?;
        let (Some(_), Some(memory)) = (has_place, memory) else {
            return Ok(None);
        };
        let made = self.insist(|core, _, _| core.space_create(region, start, end))?;
        let Some(space) = made else {
            return Ok(None);
        };
        let empty = Memory {
            space,
            image: *image,
            blocks: [None; LOADED_BLOCKS],
            codes: [None; LOADED_SPANS],
            gateway: None,
            users: 1,
            named: false,
        };
        put(&mut self.memories, memory, empty)?;
        let spans = image.spans.iter().flatten();
        let code = spans.filter(|span| span.access == PageAccess::ReadExecute);
        let code = code.map(|span| (span.base, span.end()));
        for block in 0..LOADED_BLOCKS {
            if Self::is_private(image, block, code.clone())
                && self.back(memory, block, Perm::RW)?.is_none()
            {
                self.drop_memory(memory)?;
                return Ok(None);
            }
        }
        if self.make_codes(memory)?.is_none() {
            self.drop_memory(memory)?;
            return Ok(None);
        }
        Ok(Some(memory))
    }

    /// A second memory with the same contents, which gets its own pages where somebody writes. Code that
    /// can still change stays with the first one.
    fn copy_memory(
        &mut self,
        memory: usize,
        gives_up: bool,
    ) -> Result<Option<usize>, &'static str> {
        let region = self.region()?;
        let space = at(&mut self.memories, memory)?.space;
        let Some(copy) = self.place(gives_up, |all| &mut all.memories, MEMORIES)? else {
            return Ok(None);
        };
        let hold = |core: &VmCore<R::Hardware>, at: At<'_, _>, _: &mut AllocBudget| {
            core.hold_still(at, space)
        };
        let Some(mut still) = self.ask(&mut { hold })? else {
            return Ok(None);
        };
        let fork = |core: &VmCore<R::Hardware>, at: At<'_, _>, alloc: &mut AllocBudget| {
            core.fork(at, &mut still, region, alloc)
        };
        let forked = if gives_up {
            self.insist(fork)
        } else {
            self.ask(&mut { fork })
        };
        // First this, whatever the answer is, or the first memory never changes or ends again.
        self.core.let_go(self.here(), still).map_err(|_| RULE)?;
        let Some(forked) = forked? else {
            return Ok(None);
        };
        let Memory {
            image,
            blocks,
            mut codes,
            ..
        } = *at(&mut self.memories, memory)?;
        // An object that no mapping reaches any more has no copy.
        let copied = |old: ObjectKey| forked.objects.iter().find(|pair| pair.0 == old);
        let blocks = blocks.map(|old| copied(old?).map(|pair| pair.1));
        for part in &mut codes {
            if let Some(code) = part.map(|part| part.code) {
                let code = at(&mut self.codes, code)?;
                if code.sealed {
                    code.users += 1;
                } else {
                    *part = None;
                }
            }
        }
        let copied = Memory {
            space: forked.space,
            image,
            blocks,
            codes,
            gateway: None,
            users: 1,
            named: false,
        };
        put(&mut self.memories, copy, copied)?;
        Ok(Some(copy))
    }

    /// One program less has this memory. It goes with the last one, unless the kernel has its name.
    fn drop_memory(&mut self, memory: usize) -> Result<(), &'static str> {
        let old = at(&mut self.memories, memory)?;
        old.users -= 1;
        if old.users != 0 || old.named {
            return Ok(());
        }
        self.end_memory(memory).map(drop)
    }

    /// Nobody has this memory any more. The answer is the name in the proof that its space is gone.
    fn end_memory(&mut self, memory: usize) -> Result<u64, &'static str> {
        let old = take(&mut self.memories, memory)?;
        // Nobody runs there: this is the only processor that runs loaded programs.
        let gone = self.end(|core, at, _| Ok(core.space_destroy(at, old.space, FEW)?.end))?;
        for object in old.blocks.into_iter().flatten() {
            self.end_object(object)?;
        }
        let parts = old.codes.into_iter().flatten().map(|part| part.code);
        for index in parts.chain(old.gateway) {
            let code = at(&mut self.codes, index)?;
            code.users -= 1;
            if code.users == 0 {
                let code = take(&mut self.codes, index)?;
                self.end_object(code.object)?;
            }
        }
        Ok(gone.space().pack())
    }

    /// The kernel lets a region own the space of the planned program or of the child in `slot`. There
    /// is one owner, so it asks once, and not for a space that a child has from its parent. Nobody
    /// gets into a space before.
    fn name(&mut self, slot: Option<usize>) -> Result<LoadedStop, &'static str> {
        let memory = match slot {
            None => self.next.as_ref().ok_or(ORDER)?.memory.ok_or(ORDER)?,
            Some(slot) => {
                let child = self.parked.get(slot).ok_or(ORDER)?;
                let child = child.filter(|child| child.record.child).ok_or(ORDER)?;
                at(&mut self.processes, child.process)?.memory
            }
        };
        let memory = at(&mut self.memories, memory)?;
        // A child in the space of its parent finds that it has its name.
        if core::mem::replace(&mut memory.named, true) {
            return Err(ORDER);
        }
        Ok(LoadedStop::Space(memory.space.pack()))
    }

    /// The owner of this space ends it. One that nobody has is still there only because it has a name.
    fn end_space(&mut self, name: u64) -> Result<LoadedStop, &'static str> {
        let is_it = |memory: &Memory| memory.users == 0 && memory.space.pack() == name;
        let mut memories = self.memories.as_slice().iter();
        let found = memories.position(|memory| memory.as_ref().is_some_and(is_it));
        self.end_memory(found.ok_or(ORDER)?).map(LoadedStop::Space)
    }

    fn end_process(&mut self, process: usize) -> Result<(), &'static str> {
        let memory = take(&mut self.processes, process)?.memory;
        self.drop_memory(memory)
    }

    /// Give up the kept program. False if there is none.
    fn forget(&mut self) -> Result<bool, &'static str> {
        let Some(kept) = self.kept.take() else {
            return Ok(false);
        };
        self.drop_memory(kept)?;
        Ok(true)
    }

    /// The program that was planned does not start.
    fn unplan(&mut self) -> Result<(), &'static str> {
        let next = self.next.take();
        let memory = next.and_then(|next| next.memory);
        memory.map_or(Ok(()), |memory| self.drop_memory(memory))
    }
}

/// How programs come and go.
impl<R: Runner> Processes<R> {
    fn plan(&mut self, image: &LoadedImage) -> Result<LoadedStop, &'static str> {
        if self.live.is_some() || self.over || !self.record.startable() {
            return Err(ORDER);
        }
        self.unplan()?;
        if !R::WINDOW.takes(image) {
            return Err(LAYOUT);
        }
        self.next = Some(Next {
            image: *image,
            memory: None,
        });
        Ok(LoadedStop::MemoryOk(0))
    }

    fn stage(&mut self, va: u64, src: &[u8]) -> Result<LoadedStop, &'static str> {
        let image = self.next.as_ref().ok_or(ORDER)?.image;
        let end = va.checked_add(src.len() as u64).ok_or(LAYOUT)?;
        let mut from = va;
        while from < end {
            let (access, to) = stretch(&image, (from, end));
            access.ok_or(LAYOUT)?;
            let bytes = &src[(from - va) as usize..(to - va) as usize];
            if self.stage_piece(&image, from, bytes)?.is_none() {
                // What is there is of no use without the rest.
                self.unplan()?;
                return Ok(LoadedStop::MemoryDenied);
            }
            from = to;
        }
        Ok(LoadedStop::MemoryOk(src.len()))
    }

    /// A piece within one span.
    fn stage_piece(
        &mut self,
        image: &LoadedImage,
        va: u64,
        src: &[u8],
    ) -> Result<Option<()>, &'static str> {
        let memory = match self.next.as_ref().ok_or(ORDER)?.memory {
            Some(memory) => memory,
            None => {
                let Some(memory) = self.make_memory(image)? else {
                    return Ok(None);
                };
                self.next.as_mut().ok_or(ORDER)?.memory = Some(memory);
                memory
            }
        };
        let Memory { space, codes, .. } = at(&mut self.memories, memory)?;
        let (space, end) = (*space, va + src.len() as u64);
        let mut parts = codes.iter().flatten();
        let part = parts.find(|part| meets(part.span, (va, end))).copied();
        match part {
            Some(part) => self.write_code(part.code, va - part.span.0, src),
            None => self.copy_in(space, va, src),
        }
    }

    /// Write into code that nothing maps yet. Its pages up to there are zero if nobody has written them.
    fn write_code(
        &mut self,
        index: usize,
        offset: u64,
        src: &[u8],
    ) -> Result<Option<()>, &'static str> {
        let code = at(&mut self.codes, index)?;
        let (object, sealed) = (code.object, code.sealed);
        if sealed {
            return Err(ORDER);
        }
        if self.write_zeros(index, offset / PAGE)?.is_none() {
            return Ok(None);
        }
        let done = self.insist(|core, at, alloc| core.object_write(at, object, offset, src, alloc));
        let code = at(&mut self.codes, index)?;
        let end = (offset + src.len() as u64).div_ceil(PAGE);
        code.written = code.written.max(end);
        done
    }

    /// Let the object have its first `pages` pages. A program can only run one that has all.
    fn write_zeros(&mut self, index: usize, pages: u64) -> Result<Option<()>, &'static str> {
        loop {
            let code = at(&mut self.codes, index)?;
            let (object, next) = (code.object, code.written);
            if next >= pages {
                return Ok(Some(()));
            }
            let zero = |core: &VmCore<R::Hardware>, at: At<'_, _>, alloc: &mut AllocBudget| {
                core.object_write(at, object, next * PAGE, &[0], alloc)
            };
            if self.insist(zero)?.is_none() {
                return Ok(None);
            }
            at(&mut self.codes, index)?.written = next + 1;
        }
    }

    /// Nobody writes to this code any more, not even the kernel.
    fn seal(&mut self, index: usize) -> Result<Option<()>, &'static str> {
        let code = at(&mut self.codes, index)?;
        let (object, pages) = (code.object, code.pages);
        if code.sealed {
            return Ok(Some(()));
        }
        if self.write_zeros(index, pages)?.is_none() {
            return Ok(None);
        }
        let Some((object, rights)) = self.insist(|core, at, _| core.object_seal(at, object))?
        else {
            return Ok(None);
        };
        let code = at(&mut self.codes, index)?;
        (code.object, code.rights, code.sealed) = (object, rights, true);
        Ok(Some(()))
    }

    fn keep(&mut self) -> Result<LoadedStop, &'static str> {
        let memory = self.next.as_ref().and_then(|next| next.memory);
        let memory = memory.ok_or(ORDER)?;
        self.forget()?;
        for part in at(&mut self.memories, memory)?.codes.into_iter().flatten() {
            // A span of which nothing is there does not come from the file.
            let written = at(&mut self.codes, part.code)?.written != 0;
            if written && self.seal(part.code)?.is_none() {
                return Ok(LoadedStop::MemoryDenied);
            }
        }
        self.kept = self.copy_memory(memory, true)?;
        Ok(Self::answer(self.kept.is_some()))
    }

    fn stage_kept(&mut self) -> Result<LoadedStop, &'static str> {
        let Some(&Next {
            image,
            memory: None,
        }) = self.next.as_ref()
        else {
            return Err(ORDER);
        };
        let Some(kept) = self.kept else {
            return Ok(LoadedStop::MemoryDenied);
        };
        // The stack is never a part of it, so it may begin elsewhere.
        let old = at(&mut self.memories, kept)?.image;
        if (LoadedImage {
            sp: image.sp,
            ..old
        }) != image
        {
            return Ok(LoadedStop::MemoryDenied);
        }
        // The start needs its place here too.
        let has_place = self.place(false, |all| &mut all.processes, PROCESSES)?;
        let copy = match has_place {
            Some(_) => self.copy_memory(kept, false)?,
            None => None,
        };
        let Some(memory) = copy else {
            // The file needs the room.
            self.forget()?;
            return Ok(LoadedStop::MemoryDenied);
        };
        at(&mut self.memories, memory)?.image = image;
        if self.make_codes(memory)?.is_none() {
            self.drop_memory(memory)?;
            return Ok(LoadedStop::MemoryDenied);
        }
        self.next = Some(Next {
            image,
            memory: Some(memory),
        });
        Ok(LoadedStop::MemoryOk(0))
    }

    fn start(&mut self, image: &LoadedImage) -> Result<LoadedStop, &'static str> {
        let Some(&Next {
            image: planned,
            memory: Some(memory),
        }) = self.next.as_ref()
        else {
            return Err(ORDER);
        };
        let planned = LoadedImage {
            initial_handle: image.initial_handle,
            service_handle: image.service_handle,
            ..planned
        };
        let owned = at(&mut self.memories, memory)?.named;
        if self.live.is_some() || !self.record.startable() || planned != *image || !owned {
            return Err(ORDER);
        }
        if !R::WINDOW.takes(image) {
            return Err(LAYOUT);
        }
        let process = free(&self.processes).ok_or(ORDER)?;
        let thread = self.runner.thread()?;
        let program = LoadedProgram::new(image, thread).ok_or("reason=loaded_plan")?;
        put(&mut self.processes, process, Process { program, memory })?;
        at(&mut self.memories, memory)?.image = *image;
        self.next = None;
        self.live = Some(process);
        if self.finish_memory(memory)?.is_none() {
            return Ok(LoadedStop::NoMemory);
        }
        self.run()
    }

    /// Every piece is there: map the code, and let each other page do only what the image says.
    fn finish_memory(&mut self, memory: usize) -> Result<Option<()>, &'static str> {
        let Memory {
            space,
            image,
            codes,
            ..
        } = *at(&mut self.memories, memory)?;
        for part in codes.into_iter().flatten() {
            if self.seal(part.code)?.is_none() {
                return Ok(None);
            }
            let Code { object, rights, .. } = *at(&mut self.codes, part.code)?;
            if self
                .map(space, (object, rights), part.span, Perm::RX)?
                .is_none()
            {
                return Ok(None);
            }
        }
        if !image.is_linux() && self.map_gateway(memory, image.gateway)?.is_none() {
            return Ok(None);
        }
        let all = Self::all(&image);
        let mut from = all.0;
        while from < all.1 {
            let (access, to) = stretch(&image, (from, all.1));
            let narrows = matches!(access, None | Some(PageAccess::Read));
            // The gateway is in no span of the image.
            let to = if from < image.gateway {
                to.min(image.gateway)
            } else {
                to
            };
            if narrows && (image.is_linux() || from != image.gateway) {
                let len = to - from;
                let done = self.insist(|core, at, alloc| {
                    core.protect(at, space.area(), from, len, perm(access), alloc)
                })?;
                if done.is_none() {
                    return Ok(None);
                }
            }
            from = to;
        }
        Ok(Some(()))
    }

    fn map_gateway(&mut self, memory: usize, at_page: u64) -> Result<Option<()>, &'static str> {
        let region = self.region()?;
        let space = at(&mut self.memories, memory)?.space;
        let Some(index) = self.place(true, |all| &mut all.codes, CODES)? else {
            return Ok(None);
        };
        let made = self.insist(|core, _, _| core.code_create(region, R::GATEWAY, 1))?;
        let Some((object, rights)) = made else {
            return Ok(None);
        };
        let gateway = Code {
            object,
            rights,
            pages: 1,
            written: 1,
            sealed: true,
            users: 1,
        };
        put(&mut self.codes, index, gateway)?;
        at(&mut self.memories, memory)?.gateway = Some(index);
        let span = (at_page, at_page + PAGE);
        self.map(space, (object, rights), span, Perm::RX)
    }

    fn fork(&mut self, slot: usize, stack: u64, lends: bool) -> Result<LoadedStop, &'static str> {
        let memory = self.at_linux_call()?;
        let record = self.record.forked().ok_or(ORDER)?;
        let Some(None) = self.parked.get(slot) else {
            return Err(ORDER);
        };
        let image = &at(&mut self.memories, memory)?.image;
        let room = image.user_slice_offset(R::WINDOW, stack.wrapping_sub(16), 16, true);
        if stack != 0 && room.is_none() {
            return Ok(LoadedStop::MemoryDenied);
        }
        let Some(process) = self.place(true, |all| &mut all.processes, PROCESSES)? else {
            return Ok(LoadedStop::MemoryDenied);
        };
        let program = self.program()?.clone();
        put(&mut self.processes, process, Process { program, memory })?;
        let child = &mut at(&mut self.processes, process)?.program;
        let taken = stack == 0 || child.set_stack(stack)?;
        let shared = if !taken {
            None
        } else if lends {
            at(&mut self.memories, memory)?.users += 1;
            Some(memory)
        } else {
            self.copy_memory(memory, true)?
        };
        let Some(memory) = shared else {
            take(&mut self.processes, process)?;
            return Ok(LoadedStop::MemoryDenied);
        };
        at(&mut self.processes, process)?.memory = memory;
        *self.parked.get_mut(slot).ok_or(ORDER)? = Some(Waiting { process, record });
        Ok(LoadedStop::MemoryOk(0))
    }

    /// A second return from the call of the live program, in the same memory.
    fn start_thread(
        &mut self,
        slot: usize,
        stack: u64,
        tls: Option<u64>,
    ) -> Result<LoadedStop, &'static str> {
        let memory = self.at_linux_call()?;
        let Some(None) = self.parked.get(slot) else {
            return Err(ORDER);
        };
        let image = &at(&mut self.memories, memory)?.image;
        let room = image.user_slice_offset(R::WINDOW, stack.wrapping_sub(16), 16, true);
        let thread = self.program()?.sibling(stack, tls)?;
        let Some(program) = thread.filter(|_| room.is_some()) else {
            return Ok(LoadedStop::MemoryDenied);
        };
        let Some(process) = self.place(true, |all| &mut all.processes, PROCESSES)? else {
            return Ok(LoadedStop::NoMemory);
        };
        put(&mut self.processes, process, Process { program, memory })?;
        at(&mut self.memories, memory)?.users += 1;
        let record = LoadedRecord::default();
        *self.parked.get_mut(slot).ok_or(ORDER)? = Some(Waiting { process, record });
        Ok(LoadedStop::MemoryOk(0))
    }

    /// Another thread of the live program goes on. This one waits, or it has ended.
    fn switch_thread(&mut self, slot: usize, ending: bool) -> Result<LoadedStop, &'static str> {
        let thread = self.parked.get_mut(slot).and_then(Option::as_mut);
        let next = &mut thread.ok_or(ORDER)?.process;
        let before = core::mem::replace(next, self.live.ok_or(ORDER)?);
        self.live = Some(before);
        if ending {
            let ended = self.parked.get_mut(slot).and_then(Option::take);
            let ended = ended.ok_or(ORDER)?;
            self.end_process(ended.process)?;
        }
        Ok(LoadedStop::MemoryOk(0))
    }

    fn swap(&mut self, slot: usize) -> Result<LoadedStop, &'static str> {
        let incoming = *self.parked.get(slot).ok_or(ORDER)?;
        let owned = match incoming {
            Some(waiting) => {
                let memory = at(&mut self.processes, waiting.process)?.memory;
                at(&mut self.memories, memory)?.named
            }
            None => self.live.is_some(),
        };
        if !owned {
            return Err(ORDER);
        }
        self.unplan()?;
        let leaving = self.live.take().map(|process| Waiting {
            process,
            record: self.record,
        });
        *self.parked.get_mut(slot).ok_or(ORDER)? = leaving;
        self.live = incoming.map(|waiting| waiting.process);
        self.record = incoming.map_or_else(|| self.beside(), |waiting| waiting.record);
        Ok(LoadedStop::MemoryOk(0))
    }

    fn replace(&mut self, slot: usize) -> Result<LoadedStop, &'static str> {
        let next = self.next.as_ref().and_then(|next| next.memory);
        let owned = at(&mut self.memories, next.ok_or(ORDER)?)?.named;
        if self.live.is_some() || !owned {
            return Err(ORDER);
        }
        let old = self.parked.get_mut(slot).ok_or(ORDER)?.take();
        let old = old.ok_or(ORDER)?;
        self.record = old.record.replaced().ok_or(ORDER)?;
        self.end_process(old.process)?;
        Ok(LoadedStop::MemoryOk(0))
    }

    /// The first program ends after every other.
    fn leave(&mut self) -> Result<(), &'static str> {
        if self.parked.as_slice().iter().any(Option::is_some) {
            return Err(ORDER);
        }
        let first = self.live.take().ok_or(ORDER)?;
        self.over = true;
        self.end_process(first)
    }

    /// The instance ends, also one whose first program never started.
    fn unload(&mut self) -> Result<LoadedStop, &'static str> {
        if self.live.is_some() || self.parked.as_slice().iter().any(Option::is_some) {
            return Err(ORDER);
        }
        self.unplan()?;
        self.forget()?;
        while let Some(memory) = self.memories.as_slice().iter().position(Option::is_some) {
            self.end_memory(memory)?;
        }
        if let Some(region) = self.region.take() {
            self.end(|core, at, alloc| Ok(core.region_close(at, region, FEW, alloc)?.end))?;
        }
        if self.runner.in_use(self.core.hardware()) != self.in_use {
            return Err("reason=loaded_frames");
        }
        self.over = false;
        Ok(LoadedStop::MemoryOk(0))
    }
}

/// What a program does with its memory.
impl<R: Runner> Processes<R> {
    /// The live program goes on until it stops for a reason that the kernel has to know.
    fn run(&mut self) -> Result<LoadedStop, &'static str> {
        let live = self.live.ok_or(ORDER)?;
        let memory = at(&mut self.processes, live)?.memory;
        let is_linux = at(&mut self.memories, memory)?.image.is_linux();
        let mut left = is_linux.then_some(TICK_NS);
        loop {
            let Memory { space, image, .. } = at(&mut self.memories, memory)?;
            let program = &mut at(&mut self.processes, live)?.program;
            let entry = program.entry().ok_or("reason=loaded_resume")?;
            let runner = &mut self.runner;
            let ran = self.core.enter(*space, |hardware, place, is_open| {
                runner.enter(hardware, place, entry, left, is_open)
            });
            let ran = ran.ok_or("reason=loaded_root")??;
            self.user_ns = loaded_user_ns(self.user_ns, 0, ran.ns)?;
            left = left.map(|left| left.saturating_sub(ran.ns));
            match program.came_back(&ran.trap, image, ran.root) {
                LoadedEvent::Stop(stop) => return Ok(stop),
                LoadedEvent::Fault { address, access } => {
                    if let Some(stop) = self.resolve(memory, address, access_of(access))? {
                        return Ok(stop);
                    }
                    // Who only asks for pages ends its turn too. What the kernel does for it
                    // does not count.
                    if left == Some(0) {
                        return self.program()?.end_turn();
                    }
                }
                // It goes on, however often one comes. Nobody waits for anything here.
                LoadedEvent::Interrupted => {}
            }
        }
    }

    /// Give the live program the page that it needs. If it cannot have that, this is how it stops.
    fn resolve(
        &mut self,
        memory: usize,
        address: u64,
        access: Access,
    ) -> Result<Option<LoadedStop>, &'static str> {
        let Memory { space, image, .. } = *at(&mut self.memories, memory)?;
        let mut turns = 0;
        loop {
            let fault = |core: &VmCore<R::Hardware>, at: At<'_, _>, alloc: &mut AllocBudget| {
                core.fault(at, space, address, access, alloc)
            };
            match self.insist(fault)? {
                Some(Resolved::Mapped { .. }) => return Ok(None),
                Some(Resolved::Parked) => self.wait(&mut turns)?,
                Some(Resolved::Event(FaultEvent::NoMapping | FaultEvent::Permission)) => {
                    let gateway = !image.is_linux() && address & !(PAGE - 1) == image.gateway;
                    let program = self.program()?;
                    // The space has only what the image says, so the processor was in another one.
                    if program.found_entry() && image.access(address).is_none() && !gateway {
                        return Err("reason=loaded_foreign_page");
                    }
                    return program.refuse().map(Some);
                }
                Some(Resolved::Event(FaultEvent::ExecNotPublished { .. })) => return Err(RULE),
                None => return self.program()?.starve().map(Some),
            }
        }
    }

    fn read_user(&mut self, va: u64, dst: &mut [u8]) -> Result<LoadedStop, &'static str> {
        let Some(space) = self.reach(va, dst.len(), false)? else {
            return Ok(LoadedStop::MemoryDenied);
        };
        let (mut done, mut turns) = (0, 0);
        while done < dst.len() {
            let (from, into) = (va + done as u64, &mut dst[done..]);
            let copied = self.insist(|core, at, alloc| core.read(at, space, from, into, alloc))?;
            let Some(copied) = copied else {
                return Ok(LoadedStop::NoMemory);
            };
            done += copied.bytes;
            self.goes_on(copied.stopped, &mut turns)?;
        }
        Ok(LoadedStop::MemoryOk(done))
    }

    fn write_user(&mut self, va: u64, src: &[u8]) -> Result<LoadedStop, &'static str> {
        let Some(space) = self.reach(va, src.len(), true)? else {
            return Ok(LoadedStop::MemoryDenied);
        };
        Ok(match self.copy_in(space, va, src)? {
            Some(()) => LoadedStop::MemoryOk(src.len()),
            None => LoadedStop::NoMemory,
        })
    }

    /// The space of the live program, if the image lets it do that there itself.
    fn reach(
        &mut self,
        va: u64,
        len: usize,
        writes: bool,
    ) -> Result<Option<SpaceKey>, &'static str> {
        let memory = self.stopped(|stop| {
            matches!(
                stop,
                LoadedStop::Call { .. } | LoadedStop::LinuxSyscall { .. } | LoadedStop::Tick
            )
        })?;
        let Memory { space, image, .. } = at(&mut self.memories, memory)?;
        let offset = image.user_slice_offset(R::WINDOW, va, len, writes);
        Ok(offset.map(|_| *space))
    }

    fn copy_in(
        &mut self,
        space: SpaceKey,
        va: u64,
        src: &[u8],
    ) -> Result<Option<()>, &'static str> {
        let (mut done, mut turns) = (0, 0);
        while done < src.len() {
            let (to, from) = (va + done as u64, &src[done..]);
            let copied = self.insist(|core, at, alloc| core.write(at, space, to, from, alloc))?;
            let Some(copied) = copied else {
                return Ok(None);
            };
            done += copied.bytes;
            self.goes_on(copied.stopped, &mut turns)?;
        }
        Ok(Some(()))
    }

    /// The image allows a copy, so only another CPU can have stopped it.
    fn goes_on(&self, stopped: Option<Resolved>, turns: &mut u32) -> Result<(), &'static str> {
        match stopped {
            None => Ok(()),
            Some(Resolved::Parked) => self.wait(turns),
            Some(_) => Err("reason=loaded_window"),
        }
    }

    fn remap(&mut self, to: &LoadedImage) -> Result<LoadedStop, &'static str> {
        let memory = self.at_linux_call()?;
        let Memory {
            space,
            image,
            blocks,
            codes,
            ..
        } = *at(&mut self.memories, memory)?;
        if !image.becomes(to) || !R::WINDOW.holds(to) {
            return Ok(LoadedStop::MemoryDenied);
        }
        let Some((span, access)) = change(&image, to, Self::all(&image))? else {
            return Ok(LoadedStop::MemoryOk(0));
        };
        // Code is sealed for good.
        let mut parts = codes.iter().flatten();
        if access == Some(PageAccess::ReadWrite) && parts.any(|part| meets(part.span, span)) {
            return Ok(LoadedStop::MemoryDenied);
        }
        let code = codes.iter().flatten().map(|part| part.span);
        let is_new =
            |block: &usize| blocks[*block].is_none() && Self::is_private(to, *block, code.clone());
        for block in (0..LOADED_BLOCKS).filter(is_new) {
            // Nobody may use it yet. If the change fails, it stays like one that was given up.
            if self.back(memory, block, Perm::None)?.is_none() {
                return Ok(LoadedStop::MemoryDenied);
            }
        }
        let (start, len) = (span.0, span.1 - span.0);
        let protect = |core: &VmCore<R::Hardware>, at: At<'_, _>, alloc: &mut AllocBudget| {
            core.protect(at, space.area(), start, len, perm(access), alloc)
        };
        if self.insist(protect)?.is_none() {
            return Ok(LoadedStop::MemoryDenied);
        }
        at(&mut self.memories, memory)?.image = *to;
        Ok(LoadedStop::MemoryOk(0))
    }

    /// Code stays until the last program that has it ends: others can have the same.
    fn release(&mut self, va: u64, pages: usize) -> Result<LoadedStop, &'static str> {
        let memory = self.at_linux_call()?;
        let Memory {
            space,
            image,
            codes,
            ..
        } = *at(&mut self.memories, memory)?;
        let len = pages.checked_mul(PAGE as usize).ok_or(ORDER)?;
        let inside = Self::window(&image).offset(va, len);
        if inside.is_none() || !va.is_multiple_of(PAGE) {
            return Err(ORDER);
        }
        let end = va + len as u64;
        let (mut from, mut turns) = (va, 0);
        while from < end {
            let parts = || codes.iter().flatten().map(|part| part.span);
            if let Some(span) = parts().find(|span| (span.0..span.1).contains(&from)) {
                from = span.1;
                continue;
            }
            let later = parts().map(|span| span.0).filter(|&start| start > from);
            let to = later.min().unwrap_or(end).min(end);
            let mut discard = |core: &VmCore<R::Hardware>, at: At<'_, _>, _: &mut AllocBudget| {
                core.discard(at, space.area(), from, to - from)
            };
            let bytes = self.ask(&mut discard)?.ok_or(RULE)?;
            if bytes == 0 {
                self.wait(&mut turns)?;
            }
            from += bytes;
        }
        Ok(LoadedStop::MemoryOk(0))
    }
}

/// Loaded programs of the guest, in Frame's address spaces.
#[cfg(target_os = "uefi")]
pub mod guest {
    use super::*;

    #[cfg(target_arch = "aarch64")]
    use fos_frame_aarch64::{
        hw::{
            spaces as frame,
            threads::{self, Interrupts},
        },
        vectors::LoadedArm as Isa,
    };
    use fos_frame_api::mm::{HEAP_BLOCK_PAGES, HEAP_BLOCKS};
    use fos_frame_api::trap::LoadedEntry;
    use fos_frame_mm::BootFrames;
    use fos_frame_sync::NoopYield;
    #[cfg(target_arch = "x86_64")]
    use fos_frame_x86_64::{
        hw::{
            spaces as frame,
            threads::{self, Interrupts},
        },
        user::LoadedX86 as Isa,
    };

    #[cfg(target_arch = "aarch64")]
    pub use fos_frame_aarch64::mmu::LOADED;
    #[cfg(target_arch = "x86_64")]
    pub use fos_frame_x86_64::paging::LOADED;
    pub use frame::LoadedCpu;

    struct Frame<'a> {
        cpu: &'a mut LoadedCpu,
        pool: &'a BootFrames,
        /// So many pages the pool had for the programs before the first one.
        pages: usize,
    }

    impl Runner for Frame<'_> {
        type Isa = Isa;
        type Hardware = frame::Programs;
        type Mask = Interrupts;
        const WINDOW: LoadedWindow = LOADED;
        const GATEWAY: u64 = 1;

        fn cpu(&self) -> usize {
            threads::cpu()
        }

        fn mask(&self) -> &Interrupts {
            &Interrupts
        }

        fn hook(&self) -> &dyn YieldHook {
            &NoopYield
        }

        fn thread(&mut self) -> Result<<Isa as LoadedIsa>::Thread, &'static str> {
            Ok(self.cpu.thread())
        }

        fn enter(
            &mut self,
            hardware: &frame::Programs,
            place: usize,
            entry: Entry<'_, Isa>,
            time: Option<u64>,
            is_open: &dyn Fn() -> bool,
        ) -> Option<Result<Ran<Isa>, &'static str>> {
            let came = self.cpu.enter(hardware, place, entry, time, is_open)?;
            Some(came.map(|frame::Came { trap, root, ns }| Ran { trap, root, ns }))
        }

        fn now(&mut self) -> Result<u64, &'static str> {
            self.cpu.now()
        }

        fn machine(&self, _: &frame::Programs) -> Machine {
            let count = |pages: usize| u32::try_from(pages).unwrap_or(u32::MAX);
            Machine {
                pages: count(self.pages),
                free: count(self.pool.available_numbered()),
                ..self.cpu.processors()
            }
        }

        fn in_use(&self, hardware: &frame::Programs) -> u64 {
            let census = hardware.census();
            u64::from(census.tables + census.memory + census.going)
        }
    }

    /// Let `go` run loaded programs on this processor, in the spaces of `hardware`. Together they can have
    /// the pages with a number that `pool` has free now, but for what the kernel's heap may still need.
    /// After `go` the record of the first program and the calls of all are in `cpu`, for Frame's lines.
    #[inline(never)]
    pub fn run<T>(
        cpu: &mut LoadedCpu,
        hardware: frame::Programs,
        pool: &BootFrames,
        go: impl FnOnce(&mut LoadedEntry<'_>) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        let heap = HEAP_BLOCKS * HEAP_BLOCK_PAGES;
        let pages = pool.available_numbered().saturating_sub(heap);
        let limit = pages as u64 * PAGE;
        let runner = Frame { cpu, pool, pages };
        let programs = Processes::try_new(runner, hardware, limit, &mut AllocBudget::unlimited());
        let mut programs = programs.ok_or("reason=loaded_memory")?;
        let ended = go(&mut |step| programs.step(step));
        if ended.is_err() {
            // The regions may not have closed. If no program is left, its pages go back anyway.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the boot ends with the first reason"
            )]
            let _ = programs.step(LoadedStep::Unload);
        }
        let (record, calls) = (*programs.record(), *programs.calls());
        let cpu = &mut programs.runner().cpu;
        (cpu.record, cpu.calls) = (record, calls);
        ended
    }
}
