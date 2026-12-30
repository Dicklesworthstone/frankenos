//! Regions that several CPUs use at the same time (`docs/spec/nucleus-objects.md`,
//! "Several processors", `fos-twuo4`, `fos-nljx8`).
//!
//! Every region has one lock, and all that belongs to it lies behind that lock. A
//! step takes the locks that it needs, the deepest region first, checks everything,
//! writes everything or nothing, and gives them back. No lock covers all regions, and
//! nothing is allocated, freed or awaited beneath one.

use core::mem;
use core::sync::atomic::{AtomicU32, Ordering};

use fos_frame_sync::{
    AllocBudget, AlreadyMaskedIrq, IrqMask, IrqSpinLock, IrqSpinMutex, IrqSpinMutexSet, LockClass,
    NoopYield, OnceSlot, YieldHook,
};
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_collections::slots::{
    Chain, ChainRoom, MAX_CHUNKS, Own, Room, Slots, chunk_len, chunk_of,
};
pub use fos_nucleus_object::{
    ConsumerKind, CreateOptions, EntryFlags, HandleValue, ObjectKind, RegionPhase, Rights,
};

use crate::{
    Budget, CancelKind, CancelRequest, CancelSubReason, CleanupState, ObligationKind,
    RegionAccount, RegionError, RegionOutcome, Traffic,
};

mod consumers;
mod objects;
mod recount;

pub use consumers::{Claim, ConsumerKey, Derive, Registration, Revoked, Taken, Use};
pub use objects::{Destination, Found, OBJECT_LOCK_BASE, ObjectKey, TableKey};
use objects::{Home, Object, Owned, Slot, Table};
pub use recount::{Census, CountTables, Miscount, RecountError};

/// Levels of regions below one another. The root is at depth 0.
pub const MAX_REGION_DEPTH: u32 = 32;
/// The lock of a region is this and its place (`docs/spec/locking.md`).
pub const REGION_LOCK_BASE: u64 = 0x4E55_4332_0000_0000;
/// The free places of a pool have a lock too. It is this and the number of the pool.
pub const POOL_LOCK_BASE: u64 = 0x4E55_4334_0000_0000;

/// The part of a place that counts within a depth.
const PLACE_BITS: u32 = 27;
/// How many places a pool can have.
const PLACES: u32 = 1 << PLACE_BITS;
/// Two ways up that end in the same root, and three more regions.
const MAX_HELD: usize = 2 * MAX_REGION_DEPTH as usize + 2;
/// Regions that a step can wait for at one time: those that it names and the parents
/// of two of them.
const MAX_WANTED: usize = 7;
const NONE: u32 = u32::MAX;

/// The name of a region. Its place says how deep it lies: the deepest regions have the
/// lowest places, and a step locks by ascending place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegionKey {
    place: u32,
    generation: u32,
}

impl RegionKey {
    pub const ROOT: Self = Self {
        place: (MAX_REGION_DEPTH - 1) << PLACE_BITS,
        generation: 0,
    };

    pub const fn depth(self) -> u32 {
        MAX_REGION_DEPTH - 1 - (self.place >> PLACE_BITS)
    }

    pub const fn pack(self) -> u64 {
        (self.generation as u64) << 32 | self.place as u64
    }

    pub const fn unpack(word: u64) -> Self {
        Self {
            place: word as u32,
            generation: (word >> 32) as u32,
        }
    }
}

/// A thread that works in a region. Every region has one from the start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberKey {
    pub region: RegionKey,
    slot: u32,
    serial: u64,
}

impl MemberKey {
    /// The one that comes with the region.
    pub const fn first(region: RegionKey) -> Self {
        Self {
            region,
            slot: 0,
            serial: 0,
        }
    }
}

/// The stay of a member in another region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestKey {
    pub home: MemberKey,
    pub region: RegionKey,
    slot: u32,
    serial: u64,
}

/// An obligation. Its record is gone once it is settled, so the kind lies here too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermitKey {
    pub holder: Holder,
    pub kind: ObligationKind,
    slot: u32,
    serial: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    Member(MemberKey),
    /// The scheduler holds a turn that this region pays for.
    Scheduler(RegionKey),
}

/// Who pays for a turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payer {
    Member(MemberKey),
    Guest(GuestKey),
}

/// Who makes a call, and what the regions need there.
pub struct At<'a, H: Host> {
    /// Where it began. Between two steps of a call its thread can go on elsewhere, so
    /// nothing may depend on this. The locks record it.
    pub cpu: usize,
    pub host: &'a H,
    /// That of the CPU which asks, so it is the right one there, too.
    pub mask: &'a H::Mask,
    pub hook: &'a dyn YieldHook,
}

/// What the regions need from the kernel or from the lab.
pub trait Host {
    /// What keeps interrupts away from a CPU.
    type Mask: IrqMask;

    /// The clock. It is read while the locks of a step are held.
    fn now(&self, cpu: usize) -> u64;

    /// Wake a thread whose region has been cancelled.
    fn wake(&self, cpu: usize, thread: u64);

    /// The time of a region is up, and this thread is still there, at home or as a guest. It has to
    /// enter the kernel, also if it computes and never asks. Then the kernel ends it with
    /// [`RegionTree::exit`], or its stay with [`RegionTree::cut_short`]. A host that only wakes it
    /// keeps the region open for as long as the thread computes.
    fn time_is_up(&self, cpu: usize, thread: u64) {
        self.wake(cpu, thread);
    }

    /// The last step of this CPU has left this record. It is handed over once and beneath
    /// no lock. Nothing here may wait or need memory.
    fn record(&self, cpu: usize, evidence: &Evidence);

    /// The step of this CPU takes effect now, or is refused now. It still holds all of
    /// its locks.
    fn took_effect(&self, _cpu: usize, _now: u64, _step: Step, _done: Result<(), RegionError>) {}

    /// This CPU has got this lock. The lab checks the order.
    fn locked(&self, _cpu: usize, _lock: LockClass) {}

    /// This CPU is about to give this lock back.
    fn unlocks(&self, _cpu: usize, _lock: LockClass) {}
}

/// What a step does within its call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// What the caller asked for.
    Call,
    /// The same, and it has made this region and maybe the object that stands for it.
    Opened(RegionKey, Option<ObjectKey>),
    /// The region has heard what its parent was told.
    Heard(RegionKey),
    /// The latest stay of a member that exits has ended.
    Returned(MemberKey),
    /// A permit of a member that exits is a leak.
    Leaked(MemberKey),
    /// Nothing is left of a member that exits.
    Left(MemberKey),
    /// The parent has given up the name of this region.
    GaveUp(RegionKey),
    /// What the caller asked for, and it has made this object.
    Created(ObjectKey),
    /// The cleanup of its owner has released this handle.
    Dropped(TableKey, HandleValue),
    /// The cleanup of its home has revoked this object.
    Voided(ObjectKey),
    /// The cleanup of its home has given this object back.
    GaveBack(ObjectKey),
    /// What the caller asked for, and it has made this consumer.
    Registered(ConsumerKey),
    /// The caller or the cleanup has claimed this consumer.
    Claimed(ConsumerKey),
    /// Nothing that anybody could see.
    Quiet,
}

/// What a step leaves for the evidence (plan §7.10). What it names can be gone by the time
/// somebody reads it, so it holds all that the reader needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// Its holder is gone, and the promise was neither kept nor taken back.
    Leaked { permit: PermitKey, amount: u64 },
    /// The time of the region was up, so the kernel has ended this thread, or only its stay there.
    Forced {
        region: RegionKey,
        thread: u64,
        stay: Option<GuestKey>,
    },
    Closed {
        region: RegionKey,
        parent: RegionKey,
        result: RegionResult,
    },
}

/// What was said to a region, a thread or a guest about a cancel. A fault ends all
/// grace, and a stronger request must not hide it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Told {
    request: CancelRequest,
    fault: bool,
    /// The time for the cleanup is up. From now on only the kernel acts there.
    over: bool,
}

impl Told {
    fn new(request: CancelRequest) -> Self {
        Self {
            request,
            fault: request.sub_reason == Some(CancelSubReason::ComponentFault),
            over: false,
        }
    }

    fn join(before: Option<Self>, new: Self) -> Self {
        before.map_or(new, |before| Self {
            request: before.request.strengthen(new.request),
            fault: before.fault || new.fault,
            over: before.over || new.over,
        })
    }

    /// What those below hear of it.
    fn for_descendant(self) -> Self {
        Self {
            request: self.request.for_descendant(),
            ..self
        }
    }
}

struct Child {
    region: RegionKey,
    told: Option<Told>,
}

struct Guest {
    region: RegionKey,
    serial: u64,
    /// Its place among the visitors there.
    visitor: u32,
}

struct Visitor {
    thread: u64,
    told: Option<Told>,
}

struct Permit {
    kind: ObligationKind,
    serial: u64,
    amount: u64,
}

struct Member {
    thread: u64,
    serial: u64,
    told: Option<Told>,
    /// It exits. Its rights are gone, and what it holds is given back step by step.
    leaving: bool,
    /// Where it is a guest, the present region first.
    guests: Chain<Guest>,
    permits: Chain<Permit>,
}

impl Member {
    const fn new(thread: u64, serial: u64) -> Self {
        Self {
            thread,
            serial,
            told: None,
            leaving: false,
            guests: Chain::new(),
            permits: Chain::new(),
        }
    }
}

/// All that belongs to a region.
struct Region {
    books: RegionAccount,
    parent: Option<RegionKey>,
    /// Its place among the children of the parent.
    in_parent: u32,
    /// Its own charges, and for each child the larger of the child's guarantee and load.
    load: u64,
    /// Its load once the step that holds it has taken effect.
    next_load: u64,
    /// The next serial number of a member, guest or permit.
    serial: u64,
    /// What the region itself was last told from above.
    heard: Option<Told>,
    /// What those below it have to be told.
    below: Option<Told>,
    fault: bool,
    /// Until when its drain may last. That counts for those below, too, also after its own threads
    /// have all gone.
    cutoff: Option<u64>,
    /// The cutoff has passed.
    late: bool,
    children: Chain<Child>,
    members: Chain<Member>,
    /// Those of them that exit. They are on the list until all that they held is back.
    leaving: usize,
    visitors: Chain<Visitor>,
    /// Turns that the scheduler holds.
    turns: Chain<Permit>,
    /// Permits of all members, and turns.
    unsettled: usize,
    leaked: u64,
    /// Leaks of closed regions below it.
    leaked_below: u64,
    /// How many threads of its own the kernel has ended and how many stays here it has cut short,
    /// because the time was up.
    forced: u64,
    outcome: RegionOutcome,
    /// Children that the kernel opened without a handle. This region holds their names.
    kept: Chain<RegionKey>,
    /// Its place among the names that the parent holds.
    kept_in_parent: Option<u32>,
    names: u32,
    tables: Chain<Table>,
    /// Entries that it owns, in its own tables or in those of a region above.
    owns: Chain<Owned>,
    /// Objects that it is the home of.
    objects: Chain<Home>,
    /// Its uses of objects. Those that can be claimed come first.
    consumers: Chain<ConsumerKey>,
    /// What the cleanup has found in use since it last got somewhere. It lasts from one
    /// slice to the next, so that a slice can be shorter than the list.
    stuck: usize,
}

impl Region {
    #[inline(never)] // Its frame would be part of the caller's while that one takes its step.
    fn try_new(thread: u64, budget: &mut AllocBudget) -> Result<Own<Self>, RegionError> {
        let mut members = Chain::new();
        members.grow(&mut ChainRoom::try_new(0, budget)?);
        if members.push_front(Member::new(thread, 0)).is_err() {
            return Err(RegionError::OutOfMemory);
        }
        let region = Self {
            books: RegionAccount::new(None, 0, Budget::cost(0)),
            parent: None,
            in_parent: NONE,
            load: 0,
            next_load: 0,
            serial: 1,
            heard: None,
            below: None,
            fault: false,
            cutoff: None,
            late: false,
            children: Chain::new(),
            members,
            leaving: 0,
            visitors: Chain::new(),
            turns: Chain::new(),
            unsettled: 0,
            leaked: 0,
            leaked_below: 0,
            forced: 0,
            outcome: RegionOutcome::Ok,
            kept: Chain::new(),
            kept_in_parent: None,
            names: 0,
            tables: Chain::new(),
            owns: Chain::new(),
            objects: Chain::new(),
            consumers: Chain::new(),
            stuck: 0,
        };
        Ok(Own::try_new(region, budget)?)
    }

    /// Bring it up to date. Every step does this first, so nobody has to walk over the
    /// regions when time passes.
    fn refresh(&mut self, now: u64) {
        if self.books.grant.deadline <= now {
            let request = CancelRequest::of(CancelKind::Deadline);
            self.books.request_cancel(request);
        }
        self.books.cleanup.sample(now);
        self.late |= self.cutoff.is_some_and(|cutoff| cutoff <= now);
    }

    fn hear(&mut self, told: Told) {
        if self.books.phase == RegionPhase::Closed {
            return;
        }
        self.books.request_cancel(told.request);
        if told.fault {
            self.fault = true;
            self.books.trim_grace(0);
        }
        // Whoever has finished in time needs none any more. Guests who are left alone cannot
        // spend the grace, but without any their time is up as well.
        if (told.over || self.books.cpu_grace == Some(0))
            && self.books.phase == RegionPhase::Draining
            && self.books.cleanup != CleanupState::Finished
        {
            self.books.cleanup = CleanupState::Expired;
        }
        self.below = Some(Told::join(self.below, told.for_descendant()));
    }

    /// Whether only the kernel may still act here, because the time for the cleanup is up.
    fn is_over(&self) -> bool {
        self.books.phase == RegionPhase::Draining && self.books.cleanup == CleanupState::Expired
    }

    /// Whether those below have no time any more either. Its own threads can have gone before.
    fn is_late(&self) -> bool {
        self.late || self.is_over()
    }

    /// What its threads and guests have to know.
    fn own(&self) -> Option<Told> {
        Some(Told {
            request: self.books.active_cancel()?,
            fault: self.fault,
            over: self.is_over(),
        })
    }

    /// What those below it have to be told. Time passes without a step, so nobody could write
    /// down here that it is up.
    fn below(&self) -> Option<Told> {
        match self.own() {
            Some(own) if self.is_late() => {
                let late = Told { over: true, ..own };
                Some(Told::join(self.below, late.for_descendant()))
            }
            _ => self.below,
        }
    }

    fn has_told_all(&self) -> bool {
        let own = self.own();
        self.members.front().is_none_or(|(_, one)| one.told == own)
            && self.visitors.front().is_none_or(|(_, one)| one.told == own)
            && self.has_told_children()
    }

    fn has_told_children(&self) -> bool {
        let first = self.children.front();
        first.is_none_or(|(_, child)| child.told == self.below())
    }

    fn open(&self) -> Result<(), RegionError> {
        match self.books.phase {
            RegionPhase::Open => Ok(()),
            _ => Err(RegionError::Closing),
        }
    }

    fn member(&mut self, key: MemberKey) -> Result<&mut Member, RegionError> {
        self.members
            .get_mut(key.slot as usize)
            .filter(|member| member.serial == key.serial)
            .ok_or(RegionError::Stale)
    }

    /// A member that is here and may act.
    fn at_home(&mut self, key: MemberKey) -> Result<&mut Member, RegionError> {
        let member = self.member(key)?;
        if member.leaving {
            return Err(RegionError::Closing);
        }
        if !member.guests.is_empty() {
            return Err(RegionError::Busy);
        }
        Ok(member)
    }

    fn payer(&mut self, key: MemberKey) -> Result<&mut RegionAccount, RegionError> {
        self.open()?;
        self.at_home(key)?;
        Ok(&mut self.books)
    }

    fn next_serial(&mut self) -> u64 {
        self.serial += 1;
        self.serial - 1
    }

    /// Whether a member can go now, and until when the drain waits if it is the last.
    fn may_leave(&self) -> Result<Option<u64>, RegionError> {
        match (self.books.phase, self.books.cleanup) {
            (RegionPhase::Draining, CleanupState::PendingUntil(until)) => Ok(Some(until)),
            (RegionPhase::Finalizing | RegionPhase::Closed, _) => Err(RegionError::WrongPhase),
            _ if self.members.len() - self.leaving > 1 && !self.books.cleanup.fenced() => Ok(None),
            _ => Err(RegionError::WrongPhase),
        }
    }

    /// The last member has gone. Only guests can still keep the drain waiting.
    fn left_alone(&mut self) {
        if let CleanupState::PendingUntil(until) = self.books.cleanup
            && self.members.is_empty()
        {
            self.books.cleanup = CleanupState::GuestsUntil(until);
            self.end_visit(None);
        }
    }

    fn end_visit(&mut self, visitor: Option<u32>) {
        if let Some(slot) = visitor {
            self.visitors.remove(slot as usize);
        }
        if matches!(self.books.cleanup, CleanupState::GuestsUntil(_)) && self.visitors.is_empty() {
            self.books.cleanup = CleanupState::Finished;
        }
    }
}

struct Record<T> {
    generation: u32,
    value: Option<T>,
}

struct Cell<T> {
    /// The next free place. The lock of the free list protects it.
    next: AtomicU32,
    record: IrqSpinMutex<Record<T>>,
}

struct Free {
    first: u32,
    /// Places from here on were never handed out.
    fresh: u32,
}

type Chunk<T> = OnceSlot<FallibleVec<Cell<T>>>;

/// Records that never move. Chunks are added and never given back. A pool that nobody has
/// used yet has no list of them either.
struct Pool<T> {
    chunks: OnceSlot<FallibleVec<Chunk<T>>>,
    free: IrqSpinMutex<Free>,
    lock_id: u64,
    /// The lock of the record at place 0.
    records: u64,
}

impl<T: Send> Pool<T> {
    const fn new(lock_id: u64, records: u64) -> Self {
        let free = Free {
            first: NONE,
            fresh: 0,
        };
        Self {
            chunks: OnceSlot::new(),
            free: IrqSpinMutex::new(lock_id, free),
            lock_id,
            records,
        }
    }

    fn cell(&self, index: u32) -> Option<&Cell<T>> {
        let (chunk, at) = chunk_of(index as usize);
        self.chunks.get()?.get(chunk)?.get()?.get(at)
    }

    /// Work on the free places. Whoever does this holds no other lock.
    fn with_free<H: Host, R>(&self, at: &At<'_, H>, work: impl FnOnce(&mut Free) -> R) -> R {
        at.hook.yield_at("region_pool");
        let lock = LockClass::IrqShared(self.lock_id);
        let mut free = self.free.lock(at.cpu, at.mask, at.hook);
        at.host.locked(at.cpu, lock);
        let done = work(&mut free);
        at.host.unlocks(at.cpu, lock);
        done
    }

    /// A free place. Nobody else gets it until it is given back.
    fn take<H: Host>(&self, at: &At<'_, H>, budget: &mut AllocBudget) -> Result<u32, RegionError> {
        loop {
            let place = self.with_free(at, |free| {
                if let Some(cell) = self.cell(free.first) {
                    let index = free.first;
                    free.first = cell.next.load(Ordering::Relaxed);
                    return Ok(index);
                }
                let index = free.fresh;
                if index < PLACES && self.cell(index).is_some() {
                    free.fresh += 1;
                    return Ok(index);
                }
                Err(index)
            });
            match place {
                Ok(index) => return Ok(index),
                Err(index) if index >= PLACES => return Err(RegionError::Exhausted),
                Err(index) => self.add_chunk(index, budget)?,
            }
        }
    }

    /// The chunk of a place, unless another CPU was faster.
    fn add_chunk(&self, index: u32, budget: &mut AllocBudget) -> Result<(), RegionError> {
        if self.chunks.get().is_none() {
            let mut chunks = FallibleVec::try_with_capacity(MAX_CHUNKS, budget)?;
            for _ in 0..MAX_CHUNKS {
                chunks.try_push(OnceSlot::new(), budget)?;
            }
            if let Err(late) = self.chunks.set(chunks) {
                drop(late);
            }
        }
        let (number, at) = chunk_of(index as usize);
        let base = index as usize - at;
        let mut cells = FallibleVec::try_with_capacity(chunk_len(number), budget)?;
        for at in 0..chunk_len(number) {
            let empty = Record {
                generation: 0,
                value: None,
            };
            let cell = Cell {
                next: AtomicU32::new(NONE),
                record: IrqSpinMutex::new(self.records + (base + at) as u64, empty),
            };
            cells.try_push(cell, budget)?;
        }
        if let Some(chunks) = self.chunks.get()
            && let Some(chunk) = chunks.get(number)
            && let Err(late) = chunk.set(cells)
        {
            drop(late);
        }
        Ok(())
    }

    fn give<H: Host>(&self, at: &At<'_, H>, index: u32) {
        if let Some(cell) = self.cell(index) {
            self.with_free(at, |free| {
                cell.next.store(free.first, Ordering::Relaxed);
                free.first = index;
            });
        }
    }
}

#[derive(Clone, Copy)]
struct Wanted {
    place: u32,
    /// By how much its children change its load.
    change: i128,
}

/// What a step does to the memory that a region counts.
#[derive(Clone, Copy)]
enum Change {
    By(RegionKey, i128),
    /// It becomes Closed and counts for nothing at its parent.
    Closes(RegionKey),
}

type Records<'a, T, M, const N: usize> = IrqSpinMutexSet<'a, Record<T>, M, N>;

/// The locks of one step.
struct Held<'a, H: Host> {
    tree: &'a RegionTree,
    at: &'a At<'a, H>,
    now: u64,
    step: Step,
    /// A limit above one of the changes does not allow it.
    over: bool,
    objects: Records<'a, Object, H::Mask, 2>,
    regions: Records<'a, Own<Region>, H::Mask, MAX_HELD>,
}

impl<'a, H: Host> Held<'a, H> {
    const fn new(tree: &'a RegionTree, at: &'a At<'a, H>) -> Self {
        Self {
            tree,
            at,
            now: 0,
            step: Step::Call,
            over: false,
            objects: IrqSpinMutexSet::new(at.cpu, at.mask),
            regions: IrqSpinMutexSet::new(at.cpu, at.mask),
        }
    }

    /// Lock these places, and above each change as many regions as it concerns. All of
    /// them come by ascending place, because a parent has a higher one than its children.
    fn lock(&mut self, places: &[u32], changes: &[Change]) {
        let mut wanted = [None; MAX_WANTED];
        for &place in places {
            want(&mut wanted, place, 0);
        }
        for change in changes {
            let (Change::By(key, _) | Change::Closes(key)) = *change;
            want(&mut wanted, key.place, 0);
        }
        let tree = self.tree;
        while let Some(next) = lowest(&mut wanted) {
            let Some(cell) = tree.cell(next.place) else {
                continue;
            };
            self.at.hook.yield_at("region_lock");
            let taken = self.regions.lock(&cell.record, self.at.hook);
            assert!(taken, "a step takes two ways up at most");
            let lock = LockClass::Region(u64::from(next.place));
            self.at.host.locked(self.at.cpu, lock);
            if let Some(record) = self.regions.get_mut(&cell.record)
                && let Some(region) = &mut record.value
            {
                let mut change = next.change;
                let mut closes = false;
                for one in changes {
                    match *one {
                        Change::By(key, by) if key.is(next.place, record.generation) => {
                            change += by;
                        }
                        Change::Closes(key) if key.is(next.place, record.generation) => {
                            closes = true;
                        }
                        _ => {}
                    }
                }
                let sum = i128::from(region.load) + change;
                let limit = region.books.grant.memory_limit;
                self.over |= change > 0 && sum > i128::from(limit);
                let load = u64::try_from(sum).unwrap_or(limit);
                region.next_load = load;
                let guarantee = region.books.grant.memory_guarantee;
                let before = i128::from(region.load.max(guarantee));
                let after = if closes {
                    0
                } else {
                    i128::from(load.max(guarantee))
                };
                if let Some(parent) = region.parent
                    && (closes || (after != before && !self.over))
                {
                    want(&mut wanted, parent.place, after - before);
                }
            }
        }
        let now = self.at.host.now(self.at.cpu);
        self.now = now;
        self.regions.for_each_mut(|record| {
            if let Some(region) = &mut record.value {
                region.refresh(now);
            }
        });
    }

    fn record(&mut self, place: u32) -> Option<&mut Record<Own<Region>>> {
        self.regions.get_mut(&self.tree.cell(place)?.record)
    }

    fn region(&mut self, key: RegionKey) -> Result<&mut Region, RegionError> {
        self.record(key.place)
            .filter(|record| record.generation == key.generation)
            .and_then(|record| record.value.as_deref_mut())
            .ok_or(RegionError::NoRegion)
    }

    fn open(&mut self, key: RegionKey) -> Result<&mut Region, RegionError> {
        let region = self.region(key)?;
        region.open()?;
        Ok(region)
    }

    /// Every limit up to the root allows the changes.
    fn fits(&self) -> Result<(), RegionError> {
        if self.over {
            return Err(RegionError::Exhausted);
        }
        Ok(())
    }

    fn guest(&mut self, key: GuestKey) -> Result<&Guest, RegionError> {
        let home = self.region(key.home.region);
        let home = home.map_err(|_| RegionError::Stale)?;
        let member = home.member(key.home)?;
        let guest = member.guests.get(key.slot as usize);
        if guest.is_none_or(|guest| guest.serial != key.serial || guest.region != key.region) {
            return Err(RegionError::Stale);
        }
        match member.guests.front() {
            Some((top, guest)) if top == key.slot as usize => Ok(guest),
            _ => Err(RegionError::Busy),
        }
    }

    /// The region that pays while its guest works.
    fn guest_payer(&mut self, key: GuestKey) -> Result<&mut Region, RegionError> {
        self.guest(key)?;
        self.open(key.home.region)?;
        self.open(key.region)
    }

    /// The stay of a guest ends, by its own will or because it is no more.
    fn end_guest(&mut self, key: GuestKey, paid: bool) -> Result<(), RegionError> {
        let visitor = self.guest(key)?.visitor;
        let home = self.region(key.home.region)?;
        home.member(key.home)?.guests.remove(key.slot as usize);
        let region = self.region(key.region)?;
        if paid {
            region.books.charge_teardown(1);
        } else {
            region.books.refund_teardown(1);
        }
        region.end_visit(Some(visitor));
        Ok(())
    }

    fn cancel(&mut self, key: RegionKey, request: CancelRequest) -> Result<(), RegionError> {
        if key == RegionKey::ROOT && request.kind == CancelKind::User {
            return Err(RegionError::Denied);
        }
        let region = self.region(key)?;
        if region.books.phase == RegionPhase::Closed {
            return Err(RegionError::WrongPhase);
        }
        region.hear(Told::new(request));
        Ok(())
    }

    fn result(&mut self, key: RegionKey) -> Result<RegionResult, RegionError> {
        let region = self.region(key)?;
        if region.books.phase != RegionPhase::Closed {
            return Err(RegionError::WrongPhase);
        }
        Ok(region.result())
    }

    /// Nobody names a closed region any more. Its place is free after the step, and its
    /// memory too.
    fn retire(&mut self, key: RegionKey, supply: &mut Supply) {
        if let Some(record) = self.record(key.place)
            && let Some(region) = &record.value
            && region.books.phase == RegionPhase::Closed
            && region.names == 0
        {
            supply.old = record.value.take();
            // A place that has used up its generations is not used again.
            if let Some(next) = record.generation.checked_add(1) {
                record.generation = next;
                supply.free = Some(key.place);
            }
        }
    }
}

impl<H: Host> Drop for Held<'_, H> {
    /// In the opposite order, because each lock restores the interrupt mask that it found.
    fn drop(&mut self) {
        let At { cpu, host, .. } = *self.at;
        let region = |lock: &IrqSpinLock| host.unlocks(cpu, LockClass::Region(place_of(lock)));
        while self.regions.unlock_last(region) {}
        let object = |lock: &IrqSpinLock| host.unlocks(cpu, LockClass::Object(place_of(lock)));
        while self.objects.unlock_last(object) {}
    }
}

/// The id of a record's lock ends with its place.
fn place_of(lock: &IrqSpinLock) -> u64 {
    lock.lock_id() & u64::from(u32::MAX)
}

fn want(wanted: &mut [Option<Wanted>; MAX_WANTED], place: u32, change: i128) {
    let same = |one: &Option<Wanted>| one.is_some_and(|one| one.place == place);
    let at = wanted.iter().position(same);
    let at = at.or_else(|| wanted.iter().position(Option::is_none));
    if let Some(slot) = at.and_then(|at| wanted.get_mut(at)) {
        let before = slot.map_or(0, |one| one.change);
        *slot = Some(Wanted {
            place,
            change: before + change,
        });
    }
}

fn lowest(wanted: &mut [Option<Wanted>; MAX_WANTED]) -> Option<Wanted> {
    let slots = wanted.iter_mut().filter(|slot| slot.is_some());
    slots
        .min_by_key(|slot| slot.map(|one| one.place))
        .and_then(Option::take)
}

impl RegionKey {
    const fn is(self, place: u32, generation: u32) -> bool {
        self.place == place && self.generation == generation
    }
}

/// Why a step stops before it has taken effect.
enum Stop {
    Refused(RegionError),
    Memory(Want),
    /// It has seen that it needs another lock.
    Again,
}

impl From<RegionError> for Stop {
    fn from(error: RegionError) -> Self {
        Self::Refused(error)
    }
}

/// A list that has to have free slots before a step writes anything.
trait Grows {
    /// See that it has so many. If memory for it has been fetched, it takes that.
    fn make_room(&mut self, free: usize, supply: &mut Supply) -> Result<(), Stop>;
}

macro_rules! lists {
    ($($name:ident: $list:ty, $room:ty;)*) => {
        /// The list that has no free slot, and the number of the chunk that it needs.
        #[derive(Clone, Copy)]
        enum Want {
            $($name(usize),)*
        }

        /// Memory for one more chunk of a list.
        enum Fetched {
            $($name($room),)*
        }

        impl Want {
            fn fetch(self, budget: &mut AllocBudget) -> Result<Fetched, RegionError> {
                Ok(match self {
                    $(Self::$name(number) => Fetched::$name(<$room>::try_new(number, budget)?),)*
                })
            }
        }

        $(impl Grows for $list {
            fn make_room(&mut self, free: usize, supply: &mut Supply) -> Result<(), Stop> {
                if let Some(Fetched::$name(room)) = &mut supply.fetched
                    && self.wants(free).is_some()
                {
                    self.grow(room);
                }
                match self.wants(free) {
                    None => Ok(()),
                    Some(chunk) => Err(Stop::Memory(Want::$name(chunk))),
                }
            }
        })*
    };
}

lists! {
    Children: Chain<Child>, ChainRoom<Child>;
    Kept: Chain<RegionKey>, ChainRoom<RegionKey>;
    Members: Chain<Member>, ChainRoom<Member>;
    Guests: Chain<Guest>, ChainRoom<Guest>;
    Visitors: Chain<Visitor>, ChainRoom<Visitor>;
    Permits: Chain<Permit>, ChainRoom<Permit>;
    Tables: Chain<Table>, ChainRoom<Table>;
    Slots: Slots<Slot>, Room<Slot>;
    Owns: Chain<Owned>, ChainRoom<Owned>;
    Objects: Chain<Home>, ChainRoom<Home>;
    Cells: Chain<consumers::Cell>, ChainRoom<consumers::Cell>;
    Uses: Slots<Option<consumers::Consumer>>, Room<Option<consumers::Consumer>>;
    Consumers: Chain<ConsumerKey>, ChainRoom<ConsumerKey>;
}

/// What a step takes before its locks and gives away after them.
#[derive(Default)]
struct Supply {
    /// For the list that stopped the last try. That list takes it before another one can stop
    /// the next try, so a step needs no more than this on its stack.
    fetched: Option<Fetched>,
    old: Option<Own<Region>>,
    left: Option<Member>,
    old_tables: Chain<Table>,
    old_object: Option<Object>,
    evidence: Option<Evidence>,
    free: Option<u32>,
    free_object: Option<u32>,
}

/// Put something into a list that has a free slot.
fn put<T>(list: &mut Chain<T>, value: T) -> u32 {
    let Ok(slot) = list.push_front(value) else {
        unreachable!("the step made room before")
    };
    slot as u32
}

/// What a region leaves behind (§7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionResult {
    pub outcome: RegionOutcome,
    pub cause: Option<CancelRequest>,
    pub spent: u64,
    pub cpu_spent: u64,
    pub traffic_spent: Traffic,
    pub leaked: u64,
    pub leaked_below: u64,
    /// How many of its threads the kernel has ended and how many stays there it has cut short,
    /// because the time was up. The stays of a thread that was ended are not counted.
    pub forced: u64,
}

/// A region that somebody opens. `thread` begins to work in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opening {
    pub thread: u64,
    pub grant: Budget,
    pub grace: Option<u64>,
}

/// The books of a region at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionView {
    pub phase: RegionPhase,
    pub cause: Option<CancelRequest>,
    pub cleanup: CleanupState,
    pub grant: Budget,
    pub free: u64,
    pub spent: u64,
    pub escrow: u64,
    pub memory_unassigned: u64,
    pub memory_local: u64,
    pub load: u64,
    pub cpu_free: u64,
    pub cpu_grace: Option<u64>,
    pub cpu_protected: Option<u64>,
    pub cpu_spent: u64,
    pub traffic_free: Traffic,
    pub traffic_spent: Traffic,
    pub children: usize,
    pub members: usize,
    pub visitors: usize,
    pub unsettled: usize,
    pub leaked: u64,
    pub names: u32,
    pub tables: usize,
    pub owns: usize,
    pub objects: usize,
    pub consumers: usize,
}

/// The regions of a system.
pub struct RegionTree {
    /// One pool for each depth, the deepest first.
    pools: FallibleVec<Pool<Own<Region>>>,
    objects: Pool<Object>,
}

impl RegionTree {
    /// `funded` regions pay for their close when they open. `thread` works in the root.
    pub fn try_new(
        thread: u64,
        grant: Budget,
        funded: bool,
        budget: &mut AllocBudget,
    ) -> Result<Self, RegionError> {
        if grant.memory_guarantee > grant.memory_limit {
            return Err(RegionError::Exhausted);
        }
        let mut pools = FallibleVec::try_with_capacity(MAX_REGION_DEPTH as usize, budget)?;
        for level in 0..u64::from(MAX_REGION_DEPTH) {
            let records = REGION_LOCK_BASE + (level << PLACE_BITS);
            let pool = Pool::new(POOL_LOCK_BASE + level, records);
            pools.try_push(pool, budget)?;
        }
        let mut books = RegionAccount::new(None, 0, grant);
        if funded {
            books.cpu_protected = Some(0);
            books.admit(0, 1)?;
        }
        let mut root = Region::try_new(thread, budget)?;
        root.books = books;
        root.names = 1;
        let lock = POOL_LOCK_BASE + u64::from(MAX_REGION_DEPTH);
        let objects = Pool::new(lock, OBJECT_LOCK_BASE);
        // Nobody else has seen any of this yet.
        let pool = pools.get_mut(MAX_REGION_DEPTH as usize - 1);
        let pool = pool.ok_or(RegionError::NoRegion)?;
        pool.add_chunk(0, budget)?;
        pool.free.get_mut().fresh = 1;
        let tree = Self { pools, objects };
        let cell = tree.cell(RegionKey::ROOT.place);
        let cell = cell.ok_or(RegionError::NoRegion)?;
        cell.record.lock(0, &AlreadyMaskedIrq, &NoopYield).value = Some(root);
        Ok(tree)
    }

    fn cell(&self, place: u32) -> Option<&Cell<Own<Region>>> {
        let pool = self.pools.get((place >> PLACE_BITS) as usize)?;
        pool.cell(place & ((1 << PLACE_BITS) - 1))
    }

    /// Run one step until it has taken effect or is refused. A try needs most of the stack, and a
    /// thread has four pages. An interrupt uses the same ones, so none may come on top of a try.
    /// Memory is fetched between two tries, when only this frame is left.
    #[inline(never)]
    fn step<R, H: Host>(
        &self,
        at: &At<'_, H>,
        budget: &mut AllocBudget,
        mut run: impl FnMut(&mut Held<'_, H>, &mut Supply) -> Result<R, Stop>,
    ) -> Result<R, RegionError> {
        let mut supply = Supply::default();
        loop {
            let masked = at.mask.save_and_mask();
            let done = self.attempt(at, &mut supply, &mut run);
            at.mask.restore(masked);
            match done {
                Err(Stop::Again) => {}
                Err(Stop::Memory(want)) => supply.fetched = Some(want.fetch(budget)?),
                Err(Stop::Refused(error)) => {
                    at.hook.yield_at("region_done");
                    return Err(error);
                }
                Ok(result) => {
                    at.hook.yield_at("region_done");
                    if let Some(evidence) = &supply.evidence {
                        at.host.record(at.cpu, evidence);
                    }
                    if let Some(place) = supply.free {
                        self.give(at, place);
                    }
                    if let Some(place) = supply.free_object {
                        self.objects.give(at, place);
                    }
                    return Ok(result);
                }
            }
        }
    }

    /// One try, with interrupts off. The locks end with its frame, where they are. To pass them
    /// on would copy them.
    #[inline(never)]
    fn attempt<R, H: Host>(
        &self,
        at: &At<'_, H>,
        supply: &mut Supply,
        run: &mut impl FnMut(&mut Held<'_, H>, &mut Supply) -> Result<R, Stop>,
    ) -> Result<R, Stop> {
        let mut held = Held::new(self, at);
        let done = run(&mut held, supply);
        let effect = match &done {
            Ok(_) => Some(Ok(())),
            Err(Stop::Refused(error)) => Some(Err(*error)),
            Err(_) => None,
        };
        if effect == Some(Ok(())) {
            held.regions.for_each_mut(|record| {
                if let Some(region) = &mut record.value {
                    region.load = region.next_load;
                }
            });
        }
        if let Some(effect) = effect {
            at.host.took_effect(at.cpu, held.now, held.step, effect);
        }
        done
    }

    /// A step that needs no memory.
    fn plain<R, H: Host>(
        &self,
        at: &At<'_, H>,
        mut run: impl FnMut(&mut Held<'_, H>) -> Result<R, RegionError>,
    ) -> Result<R, RegionError> {
        let none = &mut AllocBudget::fail_on(1);
        self.step(at, none, |held, _| Ok(run(held)?))
    }

    fn give<H: Host>(&self, at: &At<'_, H>, place: u32) {
        if let Some(pool) = self.pools.get((place >> PLACE_BITS) as usize) {
            pool.give(at, place & ((1 << PLACE_BITS) - 1));
        }
    }

    /// Open a region below that of `who`, for the kernel itself, in which `thread` works.
    /// The parent holds its name and pays for it until [`RegionTree::give_up`].
    pub fn open<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        thread: u64,
        grant: Budget,
        grace: Option<u64>,
        budget: &mut AllocBudget,
    ) -> Result<RegionKey, RegionError> {
        let new = Opening {
            thread,
            grant,
            grace,
        };
        Ok(self.open_as(at, who, new, None, budget)?.0)
    }

    /// Open a region below that of `who` and make a handle to it with the rights of `to`. The
    /// owner of the handle pays for it and for the object behind it, which is the region's name.
    pub fn open_with_handle<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        new: Opening,
        to: Destination,
        budget: &mut AllocBudget,
    ) -> Result<(RegionKey, HandleValue), RegionError> {
        self.check_owner(at, to.table, to.owner)?;
        let object = self.objects.take(at, budget)?;
        let opened = self.open_as(at, who, new, Some((to, object)), budget);
        if opened.is_err() {
            self.objects.give(at, object);
        }
        let (region, Some(handle)) = opened? else {
            unreachable!("it was asked for a handle")
        };
        Ok((region, handle))
    }

    fn open_as<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        new: Opening,
        to: Option<(Destination, u32)>,
        budget: &mut AllocBudget,
    ) -> Result<(RegionKey, Option<HandleValue>), RegionError> {
        let grant = new.grant;
        let depth = who.region.depth() + 1;
        if depth >= MAX_REGION_DEPTH {
            return Err(RegionError::TooDeep);
        }
        let level = MAX_REGION_DEPTH - 1 - depth;
        let pool = self.pools.get(level as usize);
        let pool = pool.ok_or(RegionError::TooDeep)?;
        let mut fresh = Some(Region::try_new(new.thread, budget)?);
        let index = pool.take(at, budget)?;
        let place = level << PLACE_BITS | index;
        let opened = self.step(at, budget, |held, supply| {
            // Without an object the parent holds the name.
            let units = i128::from(grant.memory_guarantee) + i128::from(to.is_none());
            let parent = Change::By(who.region, units);
            if let Some((to, object)) = to {
                held.lock_objects(object, None);
                let table = to.table.region.place;
                held.lock(&[place, table], &[parent, Change::By(to.owner, 2)]);
            } else {
                held.lock(&[place], &[parent]);
            }
            let (now, fits) = (held.now, held.fits());
            held.region(who.region)?.payer(who)?;
            if let Some((to, _)) = to {
                held.region_handle_room(supply, who, to)?;
            }
            let parent = held.region(who.region)?;
            let mut left = parent.books.clone();
            let child = fresh.as_mut().ok_or(RegionError::NoRegion)?;
            left.grant_to_child(&mut child.books, grant, new.grace, now, || fits)?;
            parent.children.make_room(1, supply)?;
            if to.is_none() {
                parent.kept.make_room(1, supply)?;
            }
            let Some(record) = held.record(place) else {
                return Err(Stop::Refused(RegionError::NoRegion));
            };
            let key = RegionKey {
                place,
                generation: record.generation,
            };
            let Some(mut child) = fresh.take() else {
                return Err(Stop::Refused(RegionError::NoRegion));
            };
            match to {
                None => left.memory_local += 1,
                Some((to, _)) if to.owner == who.region => {
                    left.admit(0, 2)?;
                    left.memory_local += 2;
                }
                Some((to, _)) => held.region(to.owner)?.pay(2, 2)?,
            }

            let parent = held.region(who.region)?;
            parent.books = left;
            child.parent = Some(who.region);
            child.names = 1;
            child.in_parent = put(
                &mut parent.children,
                Child {
                    region: key,
                    told: None,
                },
            );
            if to.is_none() {
                child.kept_in_parent = Some(put(&mut parent.kept, key));
            }
            let record = held.record(place).ok_or(RegionError::NoRegion)?;
            record.value = Some(child);
            let Some((to, object)) = to else {
                held.step = Step::Opened(key, None);
                return Ok((key, None));
            };
            let (object, handle) = held.name_region(key, object, to)?;
            held.step = Step::Opened(key, Some(object));
            Ok((key, Some(handle)))
        });
        if opened.is_err() {
            self.give(at, place);
        }
        opened
    }

    /// The kernel needs the result of this region no longer.
    pub fn give_up<H: Host>(&self, at: &At<'_, H>, region: RegionKey) -> Result<(), RegionError> {
        self.give_up_name(at, region, Step::Call)
    }

    fn give_up_name<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
        step: Step,
    ) -> Result<(), RegionError> {
        let mut parent = None;
        let none = &mut AllocBudget::fail_on(1);
        self.step(at, none, |held, supply| {
            held.step = step;
            match parent {
                None => held.lock(&[region.place], &[]),
                Some(parent) => held.lock(&[region.place], &[Change::By(parent, -1)]),
            }
            let child = held.region(region)?;
            let slot = child.kept_in_parent.ok_or(RegionError::Denied)?;
            let Some(above) = parent else {
                parent = child.parent;
                return Err(Stop::Again);
            };
            child.kept_in_parent = None;
            child.names -= 1;
            let parent = held.region(above)?;
            parent.kept.remove(slot as usize);
            parent.books.memory_local -= 1;
            held.retire(region, supply);
            Ok(())
        })
    }

    /// Another thread begins to work in a region.
    pub fn join<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
        thread: u64,
        budget: &mut AllocBudget,
    ) -> Result<MemberKey, RegionError> {
        self.step(at, budget, |held, supply| {
            held.lock(&[region.place], &[]);
            let home = held.open(region)?;
            home.members.make_room(1, supply)?;
            let serial = home.next_serial();
            let slot = put(&mut home.members, Member::new(thread, serial));
            Ok(MemberKey {
                region,
                slot,
                serial,
            })
        })
    }

    /// A member spends what its region has.
    pub fn spend<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        cost: u64,
        cpu: u64,
        traffic: Traffic,
    ) -> Result<(), RegionError> {
        self.plain(at, |held| {
            held.lock(&[who.region.place], &[]);
            let payer = held.region(who.region)?.payer(who)?;
            payer.spend(cost, cpu, traffic)
        })
    }

    /// A guest spends what the region has where it is.
    pub fn spend_as_guest<H: Host>(
        &self,
        at: &At<'_, H>,
        guest: GuestKey,
        cpu: u64,
        traffic: Traffic,
    ) -> Result<(), RegionError> {
        self.plain(at, |held| {
            held.lock(&[guest.home.region.place, guest.region.place], &[]);
            held.guest_payer(guest)?.books.spend(0, cpu, traffic)
        })
    }

    /// The grace pays. With the last of it the time of the region is up, and after that
    /// [`Self::tell`] has to go on.
    pub fn spend_cleanup<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        cpu: u64,
    ) -> Result<(), RegionError> {
        self.plain(at, |held| {
            held.lock(&[who.region.place], &[]);
            let region = held.region(who.region)?;
            region.at_home(who)?;
            region.books.spend_grace(cpu)
        })
    }

    /// Go to another region as a guest. From there the way leads only to its children.
    pub fn enter<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        region: RegionKey,
        budget: &mut AllocBudget,
    ) -> Result<GuestKey, RegionError> {
        let mut from = None;
        self.step(at, budget, |held, supply| {
            let outer = from.unwrap_or(region);
            held.lock(&[who.region.place, region.place, outer.place], &[]);
            let member = held.open(who.region)?.member(who)?;
            if member.leaving {
                return Err(Stop::Refused(RegionError::Closing));
            }
            let present = member.guests.front().map(|(_, guest)| guest.region);
            let thread = member.thread;
            let target = held.open(region)?;
            if region == who.region || target.books.cpu_protected.is_none() {
                return Err(Stop::Refused(RegionError::Denied));
            }
            let parent = target.parent;
            if let Some(present) = present {
                if from != Some(present) {
                    from = Some(present);
                    return Err(Stop::Again);
                }
                held.open(present)?;
                if parent != Some(present) {
                    return Err(Stop::Refused(RegionError::Denied));
                }
            }
            let target = held.region(region)?;
            target.books.can_admit(0, 1)?;
            target.visitors.make_room(1, supply)?;
            let home = held.region(who.region)?;
            home.member(who)?.guests.make_room(1, supply)?;

            let target = held.region(region)?;
            target.books.admit(0, 1)?;
            let visitor = put(&mut target.visitors, Visitor { thread, told: None });
            let home = held.region(who.region)?;
            let serial = home.next_serial();
            let guest = Guest {
                region,
                serial,
                visitor,
            };
            let slot = put(&mut home.member(who)?.guests, guest);
            Ok(GuestKey {
                home: who,
                region,
                slot,
                serial,
            })
        })
    }

    pub fn leave<H: Host>(&self, at: &At<'_, H>, guest: GuestKey) -> Result<(), RegionError> {
        self.plain(at, |held| {
            held.lock(&[guest.home.region.place, guest.region.place], &[]);
            held.guest(guest)?;
            let home = held.region(guest.home.region)?;
            if home.books.cleanup == CleanupState::Expired || home.member(guest.home)?.leaving {
                return Err(RegionError::Closing);
            }
            held.end_guest(guest, false)
        })
    }

    /// The kernel ends the present stay of a thread, because the time of that region is up. The
    /// thread is at a kernel entry, and it goes on where it was before the stay.
    pub fn cut_short<H: Host>(&self, at: &At<'_, H>, guest: GuestKey) -> Result<(), RegionError> {
        let none = &mut AllocBudget::fail_on(1);
        self.step(at, none, |held, supply| {
            held.lock(&[guest.home.region.place, guest.region.place], &[]);
            held.guest(guest)?;
            let member = held.region(guest.home.region)?.member(guest.home)?;
            let thread = member.thread;
            // The exit of a thread ends all its stays.
            if member.leaving {
                return Err(Stop::Refused(RegionError::Closing));
            }
            if !held.region(guest.region)?.is_over() {
                return Err(Stop::Refused(RegionError::WrongPhase));
            }
            held.end_guest(guest, true)?;
            held.region(guest.region)?.forced += 1;
            supply.evidence = Some(Evidence::Forced {
                region: guest.region,
                thread,
                stay: Some(guest),
            });
            Ok(())
        })
    }

    /// Promise something. `amount` lies in escrow until it is settled.
    pub fn reserve<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        kind: ObligationKind,
        amount: u64,
        budget: &mut AllocBudget,
    ) -> Result<PermitKey, RegionError> {
        if kind == ObligationKind::ServiceTurn {
            return Err(RegionError::Denied);
        }
        self.step(at, budget, |held, supply| {
            held.lock(&[who.region.place], &[]);
            let region = held.region(who.region)?;
            let payer = region.payer(who)?;
            let escrow = payer.escrow.checked_add(amount);
            let escrow = escrow.ok_or(RegionError::Exhausted)?;
            payer.can_admit(amount, 1)?;
            region.member(who)?.permits.make_room(1, supply)?;

            region.books.admit(amount, 1)?;
            region.books.escrow = escrow;
            region.unsettled += 1;
            let serial = region.next_serial();
            let permits = &mut region.member(who)?.permits;
            Ok(PermitKey {
                holder: Holder::Member(who),
                kind,
                slot: put(
                    permits,
                    Permit {
                        kind,
                        serial,
                        amount,
                    },
                ),
                serial,
            })
        })
    }

    /// Keep the promise or take it back. That can happen once.
    pub fn settle<H: Host>(
        &self,
        at: &At<'_, H>,
        permit: PermitKey,
        commit: bool,
    ) -> Result<(), RegionError> {
        let Holder::Member(who) = permit.holder else {
            return Err(RegionError::Denied);
        };
        self.plain(at, |held| {
            held.lock(&[who.region.place], &[]);
            let region = held.region(who.region);
            let region = region.map_err(|_| RegionError::Settled)?;
            let member = region.member(who).map_err(|_| RegionError::Settled)?;
            let record = member.permits.get(permit.slot as usize);
            let amount = match record {
                Some(record) if record.serial == permit.serial => record.amount,
                _ => return Err(RegionError::Settled),
            };
            if region.books.user_fenced() || (commit && region.open().is_err()) {
                return Err(RegionError::Closing);
            }
            region.at_home(who)?.permits.remove(permit.slot as usize);
            region.unsettled -= 1;
            region.books.escrow -= amount;
            region.books.refund_teardown(1);
            if commit {
                region.books.spent += amount;
            } else {
                region.books.free += amount;
            }
            Ok(())
        })
    }

    /// Put a turn into the hands of the scheduler.
    pub fn queue_turn<H: Host>(
        &self,
        at: &At<'_, H>,
        payer: Payer,
        budget: &mut AllocBudget,
    ) -> Result<PermitKey, RegionError> {
        self.step(at, budget, |held, supply| {
            let owner = match payer {
                Payer::Member(who) => {
                    held.lock(&[who.region.place], &[]);
                    held.region(who.region)?.payer(who)?;
                    who.region
                }
                Payer::Guest(guest) => {
                    held.lock(&[guest.home.region.place, guest.region.place], &[]);
                    held.guest_payer(guest)?;
                    guest.region
                }
            };
            let region = held.region(owner)?;
            if region.books.cpu_protected.is_none() {
                return Err(Stop::Refused(RegionError::Denied));
            }
            region.books.can_admit(0, 1)?;
            region.turns.make_room(1, supply)?;
            region.books.admit(0, 1)?;
            region.unsettled += 1;
            let serial = region.next_serial();
            let kind = ObligationKind::ServiceTurn;
            let turn = Permit {
                kind,
                serial,
                amount: 0,
            };
            Ok(PermitKey {
                holder: Holder::Scheduler(owner),
                kind,
                slot: put(&mut region.turns, turn),
                serial,
            })
        })
    }

    /// The scheduler gives a turn back, done or abandoned. An abandoned one is a leak.
    pub fn end_turn<H: Host>(
        &self,
        at: &At<'_, H>,
        turn: PermitKey,
        abandoned: bool,
    ) -> Result<(), RegionError> {
        let Holder::Scheduler(owner) = turn.holder else {
            return Err(RegionError::Denied);
        };
        let none = &mut AllocBudget::fail_on(1);
        self.step(at, none, |held, supply| {
            held.lock(&[owner.place], &[]);
            let region = held.region(owner).map_err(|_| RegionError::Settled)?;
            let record = region.turns.get(turn.slot as usize);
            if record.is_none_or(|record| record.serial != turn.serial) {
                return Err(Stop::Refused(RegionError::Settled));
            }
            region.turns.remove(turn.slot as usize);
            region.unsettled -= 1;
            if abandoned {
                region.books.charge_teardown(1);
                region.leaked += 1;
                supply.evidence = Some(Evidence::Leaked {
                    permit: turn,
                    amount: 0,
                });
            } else {
                region.books.refund_teardown(1);
            }
            Ok(())
        })
    }

    /// Cancel a region and all that lies below it. When this returns, all of it has been
    /// told, and nothing in there can happen any more that the cancel forbids.
    pub fn cancel<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
        request: CancelRequest,
    ) -> Result<(), RegionError> {
        self.begin_cancel(at, region, request)?;
        while !self.tell(at, region, usize::MAX) {}
        Ok(())
    }

    /// Cancel a region and leave it to [`Self::tell`] to tell those below it.
    pub fn begin_cancel<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
        request: CancelRequest,
    ) -> Result<(), RegionError> {
        self.plain(at, |held| {
            held.lock(&[region.place], &[]);
            held.cancel(region, request)
        })
    }

    /// Tell everybody below a region what it has heard. The lists keep who was told, so
    /// this needs no memory, and several walks share the work. It stops after it has told
    /// `most` threads, guests and regions. `true` says that there is nobody left to tell. A region
    /// that is still Closing has time until it drains, and then [`Self::drain`] tells its threads
    /// that the time is up.
    pub fn tell<H: Host>(&self, at: &At<'_, H>, top: RegionKey, most: usize) -> bool {
        let (mut here, mut above) = (top, None);
        let mut told = 0;
        // On the way down it always goes on: nothing says how far a walk has come until
        // it has told somebody.
        while told < most.max(1) {
            let next = self.plain(at, |held| {
                held.step = Step::Quiet;
                let up = above.unwrap_or(here);
                held.lock(&[here.place, up.place], &[]);
                let region = held.region(here)?;
                let own = region.own();
                if let Some((slot, member)) = region.members.front()
                    && member.told != own
                {
                    return Ok(Next::Wake(member.thread, false, slot as u32, own));
                }
                if let Some((slot, visitor)) = region.visitors.front()
                    && visitor.told != own
                {
                    return Ok(Next::Wake(visitor.thread, true, slot as u32, own));
                }
                if let Some((_, child)) = region.children.front()
                    && child.told != region.below()
                {
                    return Ok(Next::Down(child.region));
                }
                if here == top {
                    return Ok(Next::Done);
                }
                let (heard, slot) = (region.heard, region.in_parent as usize);
                let closed = region.books.phase == RegionPhase::Closed;
                let parent = region.parent.ok_or(RegionError::NoRegion)?;
                if above != Some(parent) {
                    return Ok(Next::Above(parent));
                }
                let parent_region = held.region(parent)?;
                if !closed
                    && heard == parent_region.below()
                    && let Some(child) = parent_region.children.get_mut(slot)
                {
                    child.told = heard;
                    parent_region.children.move_to_back(slot);
                }
                Ok(Next::Up(parent))
            });
            match next {
                Ok(Next::Wake(thread, guest, slot, own)) => {
                    if own.is_some_and(|own| own.over) {
                        at.host.time_is_up(at.cpu, thread);
                    } else {
                        at.host.wake(at.cpu, thread);
                    }
                    self.told(at, here, guest, slot, own);
                    told += 1;
                }
                Ok(Next::Down(child)) => {
                    let heard = self.plain(at, |held| {
                        held.step = Step::Heard(child);
                        held.lock(&[child.place, here.place], &[]);
                        let below = held.region(here)?.below();
                        let region = held.region(child)?;
                        region.heard = below;
                        if let Some(below) = below {
                            region.hear(below);
                        }
                        Ok(())
                    });
                    if heard.is_ok() {
                        (here, above) = (child, Some(here));
                    }
                }
                Ok(Next::Above(parent)) => above = Some(parent),
                Ok(Next::Up(parent)) => {
                    (here, above) = (parent, None);
                    told += 1;
                }
                Ok(Next::Done) => return true,
                // It is closed and gone. Go on from the top, if that is still there.
                Err(_) if here != top => (here, above) = (top, None),
                Err(_) => return true,
            }
        }
        false
    }

    /// Write down that a thread was woken, if it had to know no more than this.
    fn told<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
        guest: bool,
        slot: u32,
        told: Option<Told>,
    ) {
        let slot = slot as usize;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a region that is gone has nobody left to tell"
        )]
        let _ = self.plain(at, |held| {
            held.step = Step::Quiet;
            held.lock(&[region.place], &[]);
            let region = held.region(region)?;
            if region.own() != told {
                return Ok(());
            }
            // Nobody comes to a cancelled region, so this slot is still theirs or empty.
            if guest {
                if let Some(visitor) = region.visitors.get_mut(slot) {
                    visitor.told = told;
                    region.visitors.move_to_back(slot);
                }
            } else if let Some(member) = region.members.get_mut(slot) {
                member.told = told;
                region.members.move_to_back(slot);
            }
            Ok(())
        });
    }

    /// Let a cancelled region drain. With `until`, its members have to go by then. If the region
    /// has heard that the time above it is up, it gets none either. Who told it so has long gone
    /// on, so the drain itself tells everybody there before it returns.
    pub fn drain<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
        until: Option<u64>,
    ) -> Result<(), RegionError> {
        if !self.begin_drain(at, region, until)? {
            while !self.tell(at, region, usize::MAX) {}
        }
        Ok(())
    }

    /// The same without the walk after it. `false` says that there is no time from the start, and
    /// then it is left to [`Self::tell`] to tell those there. What is left of the walk of the
    /// cancel is done here in one piece, so whoever wants slices calls [`Self::tell`] before.
    pub fn begin_drain<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
        until: Option<u64>,
    ) -> Result<bool, RegionError> {
        loop {
            while !self.tell(at, region, usize::MAX) {}
            let drained = self.plain(at, |held| {
                held.lock(&[region.place], &[]);
                let now = held.now;
                let region = held.region(region)?;
                let books = &mut region.books;
                if (until.is_none() && books.cpu_grace.is_some())
                    || books.phase != RegionPhase::Closing
                {
                    return Err(RegionError::WrongPhase);
                }
                if !region.has_told_all() {
                    held.step = Step::Quiet;
                    return Ok(None);
                }
                let over = region.heard.is_some_and(|told| told.over);
                region.cutoff = until;
                let books = &mut region.books;
                books.phase = RegionPhase::Draining;
                if over {
                    books.cleanup = CleanupState::Expired;
                } else if let Some(until) = until {
                    books.cleanup = if books.cpu_grace == Some(0) {
                        CleanupState::Expired
                    } else {
                        CleanupState::PendingUntil(until)
                    };
                    books.cleanup.sample(now);
                }
                Ok(Some(!region.is_over()))
            })?;
            if let Some(all) = drained {
                return Ok(all);
            }
        }
    }

    /// The time for the cleanup is used up, says whoever measures it from outside. As long as a
    /// region with a grace has threads of its own, they spend that, and nobody else may say so.
    /// After this step [`Self::tell`] has to go on.
    pub fn expire_drain<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
    ) -> Result<(), RegionError> {
        self.plain(at, |held| {
            held.lock(&[region.place], &[]);
            let books = &mut held.region(region)?.books;
            if books.phase != RegionPhase::Draining
                || matches!(
                    books.cleanup,
                    CleanupState::Finished | CleanupState::Expired
                )
                || (books.cpu_grace.is_some()
                    && !matches!(books.cleanup, CleanupState::GuestsUntil(_)))
            {
                return Err(RegionError::WrongPhase);
            }
            books.cleanup = CleanupState::Expired;
            Ok(())
        })
    }

    /// A member goes and leaves nothing behind.
    pub fn finish<H: Host>(&self, at: &At<'_, H>, who: MemberKey) -> Result<(), RegionError> {
        let none = &mut AllocBudget::fail_on(1);
        self.step(at, none, |held, supply| {
            held.lock(&[who.region.place], &[]);
            let region = held.region(who.region)?;
            region.may_leave()?;
            let member = region.member(who)?;
            if member.leaving {
                return Err(Stop::Refused(RegionError::Closing));
            }
            let holds = !member.permits.is_empty() || !member.guests.is_empty();
            if holds || (region.members.len() == 1 && region.unsettled != 0) {
                return Err(Stop::Refused(RegionError::Busy));
            }
            supply.left = region.members.remove(who.slot as usize);
            region.left_alone();
            Ok(())
        })
    }

    /// A member is no more. Its rights end at once. What it held is given back one by
    /// one, and each permit is a leak. The answer is how many. Once the time of the region is up,
    /// the kernel ends every member like this, also the last one.
    pub fn exit<H: Host>(&self, at: &At<'_, H>, who: MemberKey) -> Result<u64, RegionError> {
        let none = &mut AllocBudget::fail_on(1);
        self.step(at, none, |held, supply| {
            held.lock(&[who.region.place], &[]);
            let region = held.region(who.region)?;
            let forced = region.is_over();
            if !forced {
                region.may_leave()?;
            }
            let member = region.member(who)?;
            if member.leaving {
                return Err(Stop::Refused(RegionError::Closing));
            }
            member.leaving = true;
            let thread = member.thread;
            region.leaving += 1;
            if forced {
                region.forced += 1;
                supply.evidence = Some(Evidence::Forced {
                    region: who.region,
                    thread,
                    stay: None,
                });
            }
            Ok(())
        })?;
        let mut leaked = 0;
        let mut there: Option<GuestKey> = None;
        loop {
            let none = &mut AllocBudget::fail_on(1);
            let left = self.step(at, none, |held, supply| {
                let other = there.map_or(who.region, |guest| guest.region);
                held.lock(&[who.region.place, other.place], &[]);
                let region = held.region(who.region)?;
                let member = region.member(who)?;
                if let Some((slot, guest)) = member.guests.front() {
                    let top = GuestKey {
                        home: who,
                        region: guest.region,
                        slot: slot as u32,
                        serial: guest.serial,
                    };
                    if there != Some(top) {
                        there = Some(top);
                        return Err(Stop::Again);
                    }
                    held.step = Step::Returned(who);
                    held.end_guest(top, true)?;
                    return Ok(false);
                }
                if let Some((slot, permit)) = member.permits.front() {
                    let amount = permit.amount;
                    let key = PermitKey {
                        holder: Holder::Member(who),
                        kind: permit.kind,
                        slot: slot as u32,
                        serial: permit.serial,
                    };
                    member.permits.remove(slot);
                    region.unsettled -= 1;
                    region.books.escrow -= amount;
                    region.books.free += amount;
                    region.books.charge_teardown(1);
                    region.leaked += 1;
                    leaked += 1;
                    supply.evidence = Some(Evidence::Leaked {
                        permit: key,
                        amount,
                    });
                    held.step = Step::Leaked(who);
                    return Ok(false);
                }
                supply.left = region.members.remove(who.slot as usize);
                region.leaving -= 1;
                region.left_alone();
                held.step = Step::Left(who);
                Ok(true)
            })?;
            if left {
                return Ok(leaked);
            }
        }
    }

    /// Nobody works in the region any more. From now on only the kernel touches it.
    pub fn finalize<H: Host>(&self, at: &At<'_, H>, region: RegionKey) -> Result<(), RegionError> {
        self.plain(at, |held| {
            held.lock(&[region.place], &[]);
            let region = held.region(region)?;
            if region.books.phase != RegionPhase::Draining {
                return Err(RegionError::WrongPhase);
            }
            let empty = region.members.is_empty() && region.visitors.is_empty();
            let waits = match region.books.cleanup {
                // The kernel has to end them first.
                CleanupState::Expired if !empty => {
                    return Err(RegionError::ForcedFinalizationRequired);
                }
                CleanupState::PendingUntil(_) | CleanupState::GuestsUntil(_) => true,
                CleanupState::Untimed | CleanupState::Finished | CleanupState::Expired => false,
            };
            // While a member is leaving, there is either another one or a time to wait for.
            let first = region.members.front();
            let away = first.is_some_and(|(_, member)| !member.guests.is_empty());
            if waits
                || away
                || region.members.len() > 1
                || region.unsettled != 0
                || !region.children.is_empty()
                || !region.visitors.is_empty()
            {
                return Err(RegionError::Busy);
            }
            region.books.phase = RegionPhase::Finalizing;
            Ok(())
        })
    }

    /// A slice of the cleanup: at most `steps` steps. It ends early with a claim, because
    /// what a consumer stands for can take longer than a slice, and it needs no lock.
    pub fn clean<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
        steps: usize,
    ) -> Result<Cleaned, RegionError> {
        for _ in 0..steps {
            let next = self.plain(at, |held| {
                held.step = Step::Quiet;
                held.lock(&[region.place], &[]);
                let region = held.region(region)?;
                if region.books.phase != RegionPhase::Finalizing {
                    return Err(RegionError::WrongPhase);
                }
                let name = region.kept.front().map(|(_, child)| Left::Name(*child));
                let entry = || region.owns.front().map(|(_, owned)| Left::Entry(*owned));
                // First all objects have their turn, and then its own uses of others.
                let (stuck, objects) = (region.stuck, region.objects.len());
                let object = region.objects.front().filter(|_| stuck < objects);
                let object = || object.map(|(_, one)| Left::Object(*one));
                let own = region.consumers.front().filter(|_| stuck <= objects);
                let own = || own.map(|(_, key)| Left::Consumer(*key));
                let left = name.or_else(entry).or_else(object).or_else(own);
                if left.is_none() {
                    region.stuck = 0;
                }
                let clean = region.is_clean();
                Ok(left.ok_or(if clean { Cleaned::All } else { Cleaned::InUse }))
            })?;
            let done = match next {
                Ok(Left::Name(child)) => {
                    let gave = self.give_up_name(at, child, Step::GaveUp(child));
                    gave.map(|()| Taken::Nothing)
                }
                Ok(Left::Entry(one)) => {
                    let dropped = self.drop_entry(at, one.table, one.handle, None);
                    dropped.map(|_| Taken::Nothing)
                }
                Ok(Left::Object(one)) => self.clean_object(at, region, one),
                Ok(Left::Consumer(key)) => self.clean_consumer(at, key),
                Err(cleaned) => return Ok(cleaned),
            };
            match done {
                Ok(Taken::Claim(claim)) => return Ok(Cleaned::Claimed(claim)),
                // Somebody else has just done it.
                Ok(_)
                | Err(
                    RegionError::NoRegion
                    | RegionError::NoTable
                    | RegionError::Denied
                    | RegionError::Stale,
                ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(Cleaned::More)
    }

    /// Close a clean region. What is left of its grant goes back to the parent.
    pub fn close<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
    ) -> Result<RegionResult, RegionError> {
        let none = &mut AllocBudget::fail_on(1);
        self.step(at, none, |held, supply| {
            held.lock(&[], &[Change::Closes(region)]);
            let child = held.region(region)?;
            if child.books.phase != RegionPhase::Finalizing {
                return Err(Stop::Refused(RegionError::WrongPhase));
            }
            let above = child.parent.ok_or(RegionError::Denied)?;
            if !child.is_clean() || child.books.memory_local != 0 {
                return Err(Stop::Refused(RegionError::Busy));
            }
            let (free, spent) = (child.books.traffic_free, child.books.traffic_spent);
            let parent = &held.region(above)?.books;
            let free = parent.traffic_free.checked_add(free)?;
            let traffic_spent = parent.traffic_spent.checked_add(spent)?;

            let child = held.region(region)?;
            child.outcome = match child.books.first_cancel {
                Some(kind) => RegionOutcome::Cancelled(kind),
                None if child.leaked > 0 => RegionOutcome::Faulted,
                None => RegionOutcome::Ok,
            };
            let returned = child.books.end();
            child.books.phase = RegionPhase::Closed;
            supply.old_tables = mem::take(&mut child.tables);
            let result = child.result();
            let slot = child.in_parent as usize;
            let parent = held.region(above)?;
            parent.children.remove(slot);
            parent.leaked_below += result.leaked + result.leaked_below;
            parent.books.take_back(returned);
            parent.books.traffic_free = free;
            parent.books.traffic_spent = traffic_spent;
            held.retire(region, supply);
            supply.evidence = Some(Evidence::Closed {
                region,
                parent: above,
                result,
            });
            Ok(result)
        })
    }

    /// When time next changes something here, if nobody does anything. Somebody has to
    /// look at the region then.
    pub fn next_look<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
    ) -> Result<Option<u64>, RegionError> {
        self.plain(at, |held| {
            held.lock(&[region.place], &[]);
            let region = held.region(region)?;
            let books = &region.books;
            // Once its own threads have gone, the cutoff is only for those below.
            let waits = books.cleanup != CleanupState::Finished || !region.children.is_empty();
            Ok(match books.phase {
                RegionPhase::Open => Some(books.grant.deadline),
                RegionPhase::Draining if waits && !region.is_late() => region.cutoff,
                _ => None,
            }
            .filter(|&until| until != u64::MAX))
        })
    }

    /// What a closed region has left behind.
    pub fn result<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
    ) -> Result<RegionResult, RegionError> {
        self.plain(at, |held| {
            held.lock(&[region.place], &[]);
            held.result(region)
        })
    }

    pub fn look<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
    ) -> Result<RegionView, RegionError> {
        self.plain(at, |held| {
            held.lock(&[region.place], &[]);
            Ok(held.region(region)?.view())
        })
    }
}

/// How far the cleanup of a region has come.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum Cleaned {
    All,
    More,
    /// The next consumer. Its region stays as it is until this one has come to its end.
    Claimed(Claim),
    /// A whole round has found only what waits for a device or for whoever has claimed
    /// it. The next slice begins another one.
    InUse,
}

/// What a region that is being cleaned still has.
enum Left {
    Name(RegionKey),
    Entry(Owned),
    Object(Home),
    Consumer(ConsumerKey),
}

enum Next {
    /// Whether it is a guest, and its slot.
    Wake(u64, bool, u32, Option<Told>),
    Down(RegionKey),
    Above(RegionKey),
    Up(RegionKey),
    Done,
}

impl Region {
    fn is_clean(&self) -> bool {
        self.kept.is_empty()
            && self.owns.is_empty()
            && self.objects.is_empty()
            && self.consumers.is_empty()
    }

    fn result(&self) -> RegionResult {
        RegionResult {
            outcome: self.outcome,
            cause: self.books.active_cancel(),
            spent: self.books.spent,
            cpu_spent: self.books.cpu_spent,
            traffic_spent: self.books.traffic_spent,
            leaked: self.leaked,
            leaked_below: self.leaked_below,
            forced: self.forced,
        }
    }

    fn view(&self) -> RegionView {
        RegionView {
            phase: self.books.phase,
            cause: self.books.active_cancel(),
            cleanup: self.books.cleanup,
            grant: self.books.grant,
            free: self.books.free,
            spent: self.books.spent,
            escrow: self.books.escrow,
            memory_unassigned: self.books.memory_unassigned,
            memory_local: self.books.memory_local,
            load: self.load,
            cpu_free: self.books.cpu_free,
            cpu_grace: self.books.cpu_grace,
            cpu_protected: self.books.cpu_protected,
            cpu_spent: self.books.cpu_spent,
            traffic_free: self.books.traffic_free,
            traffic_spent: self.books.traffic_spent,
            children: self.children.len(),
            members: self.members.len(),
            visitors: self.visitors.len(),
            unsettled: self.unsettled,
            leaked: self.leaked,
            names: self.names,
            tables: self.tables.len(),
            owns: self.owns.len(),
            objects: self.objects.len(),
            consumers: self.consumers.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use fos_frame_sync::AtomicIrqMask;

    use super::*;

    struct Quiet;

    impl Host for Quiet {
        type Mask = AtomicIrqMask;

        fn now(&self, _cpu: usize) -> u64 {
            0
        }

        fn wake(&self, _cpu: usize, _thread: u64) {}

        fn record(&self, _cpu: usize, _evidence: &Evidence) {}
    }

    /// As if all tenants of a free place but the last two had been there.
    fn age<T>(cell: Option<&Cell<T>>) {
        let mut record = cell.unwrap().record.lock(0, &AlreadyMaskedIrq, &NoopYield);
        assert!(record.value.is_none(), "somebody is there");
        record.generation = u32::MAX - 1;
    }

    #[test]
    fn fos_nljx8_a_place_without_generations_left_is_not_used_again() {
        let grant = Budget {
            cpu: 100,
            memory_guarantee: 50,
            memory_limit: 50,
            ..Budget::cost(10)
        };
        let alloc = &mut AllocBudget::unlimited();
        let tree = &RegionTree::try_new(0, grant, true, alloc).unwrap();
        let mask = AtomicIrqMask::new(false);
        let at = &At {
            cpu: 0,
            host: &Quiet,
            mask: &mask,
            hook: &NoopYield,
        };
        let root = MemberKey::first(RegionKey::ROOT);
        let table = tree
            .make_table(at, root.region, 4, u32::MAX, alloc)
            .unwrap();
        let cell = CreateOptions::value_cell(1);
        // Every region and every object goes before the next one comes.
        let mut tenants = || {
            let small = Budget {
                cpu: 2,
                ..Budget::cost(1)
            };
            let region = tree.open(at, root, 1, small, None, alloc).unwrap();
            let user = CancelRequest::of(CancelKind::User);
            tree.cancel(at, region, user).unwrap();
            tree.drain(at, region, Some(1)).unwrap();
            tree.finish(at, MemberKey::first(region)).unwrap();
            tree.finalize(at, region).unwrap();
            assert_eq!(tree.clean(at, region, 9), Ok(Cleaned::All));
            tree.close(at, region).unwrap();
            tree.give_up(at, region).unwrap();

            let one = tree.create(at, root, table, root.region, &cell, alloc);
            let one = one.unwrap();
            let object = tree.find(at, root, table, one, None, Rights::READ);
            let object = object.unwrap().object;
            tree.release(at, root, table, one).unwrap();
            ((region.place, region.generation), object)
        };
        let first = tenants();
        age(tree.cell(first.0.0));
        age(tree.objects.cell(first.1.place));
        let last = [tenants(), tenants()];
        let next = [tenants(), tenants()];

        let (region, object) = (first.0.0, first.1.place);
        let there = [u32::MAX - 1, u32::MAX];
        let named = |generation| ((region, generation), ObjectKey::at(object, generation));
        assert_eq!(last, there.map(named));
        assert_ne!(next[0].0.0, region);
        assert_ne!(next[0].1.place, object);
        // The new places are used again as before.
        let (other, thing) = (next[0].0, next[0].1.place);
        assert_eq!((other.1, next[1].0), (0, (other.0, 1)));
        assert_eq!(next[1].1, ObjectKey::at(thing, 1));
        // No name of the old place leads anywhere.
        for generation in [0, 1, u32::MAX - 1, u32::MAX] {
            let key = RegionKey {
                place: region,
                generation,
            };
            assert_eq!(tree.look(at, key), Err(RegionError::NoRegion));
        }
    }
}
