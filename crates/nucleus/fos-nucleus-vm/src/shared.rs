//! Address spaces that several CPUs change at the same time (`fos-i2be`,
//! `fos-gmu0o.3.3`, `docs/spec/vm.md`, objects 12 and 13).
//!
//! No lock covers a whole space (C9). Each root slot has its own, and an
//! operation takes those that it needs in ascending order. The rules are those
//! of [`crate::Vm`], which is the reference in `fos-fuzz/tests/nuc05_smp_lab.rs`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem::{self, ManuallyDrop};
use core::ops::{Deref, DerefMut, Range};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed, Ordering::SeqCst};

use fos_frame_api::mmu;
use fos_frame_api::space::{self, Machine, Over, Spaces};
use fos_frame_sync::{AllocBudget, IrqMask, IrqSpinMutex, IrqSpinMutexGuard, YieldHook};
pub use fos_nucleus_collections::FallibleVec;

use crate::table::{FANOUT_4K, LEVELS, slot_span};
use crate::{
    AREA_BYTES, Access, AreaRights, FaultEvent, MAPPING_BYTES, MAX_AREAS, MAX_REGION_MAPPINGS,
    MAX_SPACE_MAPPINGS, ObjectKind, PAGE, Perm, Rights, USER_END, USER_START, Vm, VmError,
    overlaps, span_with_page,
};

/// Root slots of the user half.
pub const ROOTS: usize = (USER_END / slot_span(LEVELS)) as usize;
/// The most root slots that one operation locks.
pub const MAX_LOCKED_ROOTS: usize = 8;
/// The lock of a root slot has this id, plus 256 for each place before that of
/// its space, plus the number of the slot.
pub const ROOT_LOCK_BASE: u64 = 0x4E55_4330_5100_0000;
/// The lock of an object has this id plus its place.
pub const OBJECT_LOCK_BASE: u64 = 0x4E55_4330_5200_0000;

/// The first address and the one after the last.
pub type Span = (u64, u64);

/// Where a call runs: its CPU, the interrupt mask and the lab's hook.
pub struct At<'a, M: IrqMask> {
    /// Where it began. The caller can be on another CPU before it ends, so nothing
    /// may depend on this. The locks record it.
    pub cpu: usize,
    /// That of the CPU which asks, so it is the right one there, too.
    pub mask: &'a M,
    pub hook: &'a dyn YieldHook,
}

impl<M: IrqMask> Clone for At<'_, M> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<M: IrqMask> Copy for At<'_, M> {}

/// What stands above a page table: the top table of the space in this place, or
/// another page table.
pub enum Above<'a, T> {
    Top(usize),
    Table(&'a mut T),
}

/// A moment in which an operation takes effect. It has all its locks then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The answer that the running call will give is settled.
    Answer,
    /// The space, the object or the region closes: nobody gets into it any more.
    Closed,
    /// The close of a region or the teardown of a space has removed the mapping
    /// with this range.
    Removed {
        space: SpaceKey,
        start: u64,
        end: u64,
    },
    /// The space of the running fork and this one have the same contents. The
    /// steps of the fork before that concern only this one, which nobody knows yet.
    Forked { child: SpaceKey },
    /// This page of the object is zero, and nobody has reached it since the discard
    /// has marked it.
    Discarded { object: ObjectKey, page: u64 },
}

/// The page tables, the page pool and the other CPUs, as Frame provides them.
///
/// Only [`Hardware::flush`], [`Hardware::close`], [`Hardware::flush_sealed`] and
/// [`Hardware::reclaim`] may wait for another CPU. All others can be called while a
/// lock is held.
pub trait Hardware {
    /// One page table. Whoever has the value has its page.
    type Table;
    /// One holder of a page of memory. As long as the value is there, the page
    /// does not go back to the pool.
    type Frame;

    /// Provide an empty top table for the space in this place.
    fn open(&self, space: usize) -> bool;
    /// No CPU uses that top table any more, and nothing hangs from it. This may wait
    /// for other CPUs, as [`Hardware::flush`] does.
    fn close<M: IrqMask>(&self, at: At<'_, M>, space: usize);
    /// Whether a CPU is inside this space.
    fn is_visited<M: IrqMask>(&self, at: At<'_, M>, space: usize) -> bool;
    /// An empty page table from the pool.
    fn take_table(&self) -> Option<Self::Table>;
    /// The table is out of the tree, and a flush has come since.
    fn give_table(&self, table: Self::Table);
    /// A page of zeros from the pool.
    fn take_frame(&self) -> Option<Self::Frame>;
    /// One holder of a page of code that is part of the image, if there is such a page.
    fn code(&self, which: u64) -> Option<Self::Frame>;
    /// The answer is whether that was the last holder of a page from the pool.
    fn give_frame(&self, frame: Self::Frame) -> bool;
    /// One holder more for the same page. There are never more than objects.
    fn share(&self, frame: &Self::Frame) -> Self::Frame;
    /// Whether the page has another holder, is sealed, or is one of code. If not, this
    /// CPU sees all that the others did with the page before they gave it back.
    fn is_shared(&self, frame: &Self::Frame) -> bool;
    /// Whether an entry of a page table names the page. One that has been cleared does
    /// so until it is settled, or until its table goes back.
    fn is_named(&self, frame: &Self::Frame) -> bool;
    /// Give one page the contents of another.
    fn copy(&self, from: &Self::Frame, to: &mut Self::Frame);
    /// Read bytes of a page, which a program can change meanwhile.
    fn read(&self, frame: &Self::Frame, at: usize, into: &mut [u8]);
    /// Write bytes of a page that has no other holder.
    fn write(&self, frame: &Self::Frame, at: usize, from: &[u8]);
    /// Take the kernel's own right to write to this page away for good. If the page has
    /// another holder, or an entry names it, it stays as it is.
    fn seal(&self, frame: &mut Self::Frame);
    /// Return when no CPU can write any more to what was sealed before this call, and
    /// every CPU that fetches instructions from there gets what is in the page.
    fn flush_sealed<M: IrqMask>(&self, at: At<'_, M>);
    /// Whether programs can run the page: a flush has come since it was sealed. Once
    /// the answer is yes it stays yes.
    fn is_code(&self, frame: &Self::Frame) -> bool;
    /// Sealed pages that nobody has any more go back to the pool.
    fn reclaim<M: IrqMask>(&self, at: At<'_, M>);
    /// Let the walk through this empty entry reach `below`, which is new.
    fn link(&self, above: Above<'_, Self::Table>, index: usize, below: &mut Self::Table);
    /// Let the walk through this entry, which leads to `below`, reach nothing.
    fn unlink(&self, above: Above<'_, Self::Table>, index: usize, below: &mut Self::Table);
    /// Let this entry of a leaf table translate to `frame`. An entry that is
    /// already there translates to the same one, maybe with another permission.
    fn install(&self, leaf: &mut Self::Table, index: usize, frame: &Self::Frame, perm: Perm);
    /// Let this entry of a leaf table translate to nothing. The page stays out of
    /// the pool because of it until it is settled, or until the table goes back.
    fn clear(&self, leaf: &mut Self::Table, index: usize);
    /// A flush has come since this entry was cleared, if it was.
    fn settle(&self, leaf: &mut Self::Table, index: usize);
    /// Return when no CPU uses a translation of a page in the range that was
    /// cleared before this call, nor walks through a table that was unlinked
    /// before it and stood above such a page.
    fn flush<M: IrqMask>(&self, at: At<'_, M>, space: usize, range: Span);
    /// For a recorder of histories.
    fn took_effect(&self, _cpu: usize, _step: Step) {}
}

impl<M: Machine, S: AsRef<[space::Space]>> Hardware for Spaces<M, S> {
    type Table = space::Table;
    type Frame = space::Page;

    fn open(&self, space: usize) -> bool {
        self.open(space)
    }

    fn close<M2: IrqMask>(&self, at: At<'_, M2>, space: usize) {
        self.close(at.cpu, space, &mut || at.hook.yield_at("vm_shootdown"));
    }

    fn is_visited<M2: IrqMask>(&self, _at: At<'_, M2>, space: usize) -> bool {
        self.is_visited(space)
    }

    fn take_table(&self) -> Option<Self::Table> {
        self.take_table()
    }

    fn give_table(&self, table: Self::Table) {
        self.give_table(table);
    }

    fn take_frame(&self) -> Option<Self::Frame> {
        self.take_page()
    }

    fn code(&self, which: u64) -> Option<Self::Frame> {
        self.code(u32::try_from(which).ok()?)
    }

    fn give_frame(&self, frame: Self::Frame) -> bool {
        self.give_page(frame)
    }

    fn share(&self, frame: &Self::Frame) -> Self::Frame {
        self.share(frame)
    }

    fn is_shared(&self, frame: &Self::Frame) -> bool {
        self.is_shared(frame)
    }

    fn is_named(&self, frame: &Self::Frame) -> bool {
        self.is_named(frame)
    }

    fn copy(&self, from: &Self::Frame, to: &mut Self::Frame) {
        self.copy(from, to);
    }

    fn read(&self, frame: &Self::Frame, at: usize, into: &mut [u8]) {
        self.read(frame, at, into);
    }

    fn write(&self, frame: &Self::Frame, at: usize, from: &[u8]) {
        self.write(frame, at, from);
    }

    fn seal(&self, frame: &mut Self::Frame) {
        self.seal(frame);
    }

    fn flush_sealed<M2: IrqMask>(&self, at: At<'_, M2>) {
        self.flush_sealed(at.cpu, &mut || at.hook.yield_at("vm_shootdown"));
    }

    fn is_code(&self, frame: &Self::Frame) -> bool {
        self.is_code(frame)
    }

    fn reclaim<M2: IrqMask>(&self, at: At<'_, M2>) {
        self.reclaim(at.cpu, &mut || at.hook.yield_at("vm_shootdown"));
    }

    fn link(&self, above: Above<'_, Self::Table>, index: usize, below: &mut Self::Table) {
        self.link(over(above), index, below);
    }

    fn unlink(&self, above: Above<'_, Self::Table>, index: usize, below: &mut Self::Table) {
        self.unlink(over(above), index, below);
    }

    fn install(&self, leaf: &mut Self::Table, index: usize, frame: &Self::Frame, perm: Perm) {
        let perm = match perm {
            Perm::None => mmu::Perm::None,
            Perm::R => mmu::Perm::Read,
            Perm::RW => mmu::Perm::ReadWrite,
            Perm::RX => mmu::Perm::ReadExec,
        };
        self.install(leaf, index, frame, perm);
    }

    fn clear(&self, leaf: &mut Self::Table, index: usize) {
        self.clear(leaf, index);
    }

    fn settle(&self, leaf: &mut Self::Table, index: usize) {
        self.settle(leaf, index);
    }

    fn flush<M2: IrqMask>(&self, at: At<'_, M2>, space: usize, _range: Span) {
        self.flush(at.cpu, space, &mut || at.hook.yield_at("vm_shootdown"));
    }
}

fn over(above: Above<'_, space::Table>) -> Over<'_> {
    match above {
        Above::Top(place) => Over::Top(place),
        Above::Table(table) => Over::Table(table),
    }
}

/// A place and how often it had been given back when it was given out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Key {
    place: u32,
    generation: u32,
}

impl Key {
    const fn pack(self) -> u64 {
        (self.generation as u64) << 32 | self.place as u64
    }

    const fn unpack(raw: u64) -> Self {
        Self {
            place: raw as u32,
            generation: (raw >> 32) as u32,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpaceKey(Key);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectKey(Key);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegionKey(Key);

impl SpaceKey {
    /// The number by which [`Hardware`] knows the space.
    pub const fn place(self) -> usize {
        self.0.place as usize
    }

    /// One number, for whoever keeps the key and need not know what it names. No two
    /// spaces ever have the same one.
    pub const fn pack(self) -> u64 {
        self.0.pack()
    }

    /// The area that is the whole space. It allows everything.
    pub const fn area(self) -> AreaKey {
        AreaKey {
            space: self,
            id: WHOLE,
            start: 0,
        }
    }
}

/// The number of the area that is the whole space. It has no record.
const WHOLE: u64 = 0;

/// Names an area of a space, which never gives a number out twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AreaKey {
    space: SpaceKey,
    id: u64,
    /// Where it begins, so that a call finds its record.
    start: u64,
}

impl AreaKey {
    pub const fn space(self) -> SpaceKey {
        self.space
    }
}

/// A range of a space with rights of its own. It stays as it is until its end. Each root slot
/// that it reaches has this record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Area {
    pub start: u64,
    pub end: u64,
    pub rights: AreaRights,
    /// Higher than that of each area around it.
    id: u64,
    /// The number of the area in which it was made.
    parent: u64,
}

impl Area {
    const fn span(&self) -> Span {
        (self.start, self.end)
    }

    const fn contains(&self, span: Span) -> bool {
        self.start <= span.0 && span.1 <= self.end
    }
}

/// What one call did to end a space, an object or a region.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "there can be more to do"]
pub struct Slice<T> {
    /// So many steps it took. In a region that is one mapping, in an object one node of its
    /// index, and in a space what [`VmCore::space_destroy`] says.
    pub steps: usize,
    /// `None` if there is more to do. Then the caller calls again.
    pub end: Option<T>,
}

impl<T> Slice<T> {
    /// A call ends early. The caller has to hear what it has done, so an error always
    /// means that this was nothing. If the reason stays, the next call names it.
    fn stopped(steps: usize, error: VmError) -> Result<Self, VmError> {
        if steps == 0 {
            return Err(error);
        }
        Ok(Self { steps, end: None })
    }
}

/// So many records of mappings go in one step of the end of a space.
pub const RECORDS_IN_A_STEP: usize = 64;

/// The space with this key has ended: no program runs there, and none ever will. Only
/// [`VmCore::space_destroy`] makes this.
#[derive(Debug, PartialEq, Eq)]
pub struct Gone(SpaceKey);

impl Gone {
    pub const fn space(&self) -> SpaceKey {
        self.0
    }
}

/// What `map` needs besides the area.
#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub start: u64,
    pub len: u64,
    pub object: ObjectKey,
    /// The rights of the handle.
    pub rights: Rights,
    pub offset: u64,
    pub perm: Perm,
    pub region: RegionKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolved {
    /// `committed` tells whether the object had no page there before.
    Mapped {
        committed: bool,
    },
    Event(FaultEvent),
    /// The space stands still for a fork, or another CPU is just copying the page.
    /// Nothing has changed. The caller lets others run and tries again.
    Parked,
}

/// How far a copy between the kernel and a program came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Copied {
    pub bytes: usize,
    /// Why it ended before the last byte: an address that the program cannot use that
    /// way either, or [`Resolved::Parked`].
    pub stopped: Option<Resolved>,
}

/// A space that stands still for a fork. Whoever has this gives it back with
/// [`VmCore::let_go`], also after a refusal, or the space never changes or ends again.
/// Only [`VmCore::hold_still`] makes one, and there is no second one for the same space.
#[derive(Debug)]
#[must_use = "the space stands still until `let_go`"]
pub struct Still(SpaceKey);

impl Still {
    pub const fn space(&self) -> SpaceKey {
        self.0
    }
}

/// What a fork has made.
#[derive(Debug)]
pub struct Forked {
    pub space: SpaceKey,
    /// The private objects of the old space, each with that of the new one.
    pub objects: Vec<(ObjectKey, ObjectKey)>,
    old: SpaceKey,
    /// The last number that the old space had given out. From here on both give out the same ones.
    last: u64,
}

impl Forked {
    /// The area of the new space that is the copy of this one. `None` if it is not of the old
    /// space, or was made after the fork. If it was not there in the moment of the fork, the new
    /// key is `Stale`.
    pub fn area(&self, old: AreaKey) -> Option<AreaKey> {
        let space = self.space;
        (old.space == self.old && old.id <= self.last).then_some(AreaKey { space, ..old })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub start: u64,
    pub end: u64,
    /// The offset of `start` in the object.
    pub offset: u64,
    pub object: ObjectKey,
    pub region: RegionKey,
    pub perm: Perm,
    /// The rights of the handle at map time.
    pub ceiling: Rights,
    /// All parts of what one map has made have the same number here, and nothing else in
    /// the space has it. A fork copies it.
    origin: u64,
}

impl Mapping {
    const fn span(&self) -> Span {
        (self.start, self.end)
    }

    /// The page of the object at this address.
    const fn page_number(&self, addr: u64) -> u64 {
        (self.offset + (addr - self.start)) / PAGE
    }

    /// The part from `start` on.
    const fn from(self, start: u64) -> Self {
        Self {
            start,
            offset: self.offset + (start - self.start),
            ..self
        }
    }
}

const FREE: u64 = 0;
/// One CPU has the place to itself. It sets it up or takes it apart.
const PRIVATE: u64 = 1;
const LIVE: u64 = 2;
/// Nobody joins any more.
const CLOSING: u64 = 3;

/// One mapping more in the low 16 bits of a [`Word`].
const MAPPING: u64 = 1;
/// One of anything else in the 14 bits after that. In a region: a space or an
/// object that it is home to, or a call that has a page on its account and has
/// not used it yet. In a space: an unmap, an area that is being made, a [`Still`], a page
/// that is being copied, a part of a discard, or a step of the end. In an object: a step
/// of the end.
const HOLD: u64 = 1 << 16;
const MAX_HOLDS: u64 = (1 << 14) - 1;
/// Spaces and objects leave room for the calls.
const MAX_HOMES: u64 = MAX_HOLDS / 2;
/// So many mappings has an object that one call has to itself.
const ALONE: u64 = 0xFFFF;
const MAX_OBJECT_MAPPINGS: usize = ALONE as usize - 1;

/// The state of a place, its generation and who still needs it, in one word.
/// Whoever joins changes the word that a close changes, so one of them is first.
struct Word(AtomicU64);

#[derive(Clone, Copy)]
struct Seen(u64);

impl Seen {
    const fn mappings(self) -> u64 {
        self.0 & 0xFFFF
    }

    const fn holds(self) -> u64 {
        self.0 >> 16 & MAX_HOLDS
    }

    const fn state(self) -> u64 {
        self.0 >> 30 & 3
    }

    const fn generation(self) -> u32 {
        (self.0 >> 32) as u32
    }

    const fn with(self, state: u64) -> u64 {
        self.0 & !(3 << 30) | state << 30
    }

    /// Whether `key` still names the place, and nobody has it to itself.
    fn is(self, key: Key) -> bool {
        self.generation() == key.generation && matches!(self.state(), LIVE | CLOSING)
    }
}

impl Word {
    fn read(&self) -> Seen {
        Seen(self.0.load(SeqCst))
    }

    fn change(&self, next: impl Fn(Seen) -> Option<u64>) -> Result<Seen, Seen> {
        self.0
            .try_update(SeqCst, SeqCst, |word| next(Seen(word)))
            .map(Seen)
            .map_err(Seen)
    }

    /// Take the place if it is free. The answer is its generation.
    fn claim(&self) -> Option<u32> {
        self.change(|seen| (seen.state() == FREE).then(|| seen.with(PRIVATE)))
            .ok()
            .map(Seen::generation)
    }

    /// Only for the one that has the place to itself.
    fn publish(&self) {
        self.0.store(self.read().with(LIVE), SeqCst);
    }

    /// Only for the one that has the place to itself. A place whose generations
    /// are used up is never free again.
    fn free(&self) {
        if let Some(next) = self.read().generation().checked_add(1) {
            self.0.store(u64::from(next) << 32, SeqCst);
        }
    }

    /// Only for the one that has the place to itself, which goes on under a new
    /// generation. `None` changes nothing: there is no generation left.
    fn renew(&self) -> Option<u32> {
        let next = self.read().generation().checked_add(1)?;
        self.0.store(u64::from(next) << 32 | LIVE << 30, SeqCst);
        Some(next)
    }

    /// Have an object that nothing maps for this call alone, until it leaves as
    /// [`ALONE`]. Everybody else gets `Busy` meanwhile.
    fn hold_alone(&self, key: Key) -> Result<(), VmError> {
        let ready = |seen: Seen| seen.is(key) && seen.state() == LIVE;
        match self.change(|seen| (ready(seen) && seen.mappings() == 0).then(|| seen.0 + ALONE)) {
            Ok(_) => Ok(()),
            Err(seen) if ready(seen) => Err(VmError::Busy),
            Err(_) => Err(VmError::Stale),
        }
    }

    /// Only for the call that has the object alone. The key is `Stale` from now on.
    fn own(&self) {
        self.0.store(self.read().with(PRIVATE), SeqCst);
    }

    /// One more of `what`, unless there are `most`. Someone who is already
    /// counted here (`counted`) may still join while the place closes.
    fn join(&self, key: Key, what: u64, most: u64, counted: bool) -> Result<(), VmError> {
        self.join_before(key, what, most, counted).map(|_| ())
    }

    fn join_before(&self, key: Key, what: u64, most: u64, counted: bool) -> Result<Seen, VmError> {
        let open = |seen: Seen| seen.is(key) && (counted || seen.state() == LIVE);
        let full = |seen: Seen| {
            most <= match what {
                MAPPING => seen.mappings(),
                _ => seen.holds(),
            }
        };
        match self.change(|seen| (open(seen) && !full(seen)).then_some(seen.0 + what)) {
            Ok(before) => Ok(before),
            Err(seen) if open(seen) && seen.mappings() == ALONE => Err(VmError::Busy),
            Err(seen) if open(seen) => Err(VmError::Limit),
            Err(_) => Err(VmError::Stale),
        }
    }

    fn leave(&self, what: u64) {
        self.0.fetch_sub(what, SeqCst);
    }

    /// Let nobody join any more, unless `busy`. The answer is whether this call did it.
    fn close(&self, key: Key, busy: impl Fn(Seen) -> bool) -> Result<bool, VmError> {
        let ready = |seen: Seen| seen.is(key) && seen.state() == LIVE;
        match self.change(|seen| (ready(seen) && !busy(seen)).then(|| seen.with(CLOSING))) {
            Ok(_) => Ok(true),
            Err(seen) if ready(seen) => Err(VmError::Busy),
            Err(seen) if seen.is(key) => Ok(false),
            Err(_) => Err(VmError::Stale),
        }
    }

    /// Take a closing place that nobody needs any more. Only one CPU gets it.
    fn finish(&self, key: Key) -> Result<(), VmError> {
        let unused = |seen: Seen| seen.mappings() == 0 && seen.holds() == 0;
        let closing = |seen: Seen| seen.is(key) && seen.state() == CLOSING;
        match self.change(|seen| (closing(seen) && unused(seen)).then(|| seen.with(PRIVATE))) {
            Ok(_) => Ok(()),
            Err(seen) if closing(seen) => Err(VmError::Busy),
            Err(_) => Err(VmError::Stale),
        }
    }
}

struct RegionCell {
    word: Word,
    limit: AtomicU64,
    /// Never above `limit`. Whoever has something charged here is counted in
    /// `word`, before the charge and until after the refund. So a region that
    /// nobody is counted in has no charge, and no late one meets the next region
    /// in this place.
    charged: AtomicU64,
}

impl RegionCell {
    fn charge(&self, bytes: u64) -> Result<(), VmError> {
        let limit = self.limit.load(Relaxed);
        let more = |charged: u64| charged.checked_add(bytes).filter(|&sum| sum <= limit);
        let done = self.charged.try_update(SeqCst, SeqCst, more);
        done.map(|_| ()).map_err(|_| VmError::NoMemory)
    }

    fn refund(&self, bytes: u64) {
        self.charged.fetch_sub(bytes, SeqCst);
    }

    /// For someone who is counted here as `what` and has had every refund.
    fn leave(&self, what: u64, hook: &dyn YieldHook) {
        hook.yield_at("vm_leave");
        self.word.leave(what);
    }
}

/// Room for `len` values, which the caller fills.
fn room_for<T>(len: usize, alloc: &mut AllocBudget) -> Result<Vec<T>, VmError> {
    let mut values = Vec::new();
    if len != 0 {
        alloc.charge().map_err(|_| VmError::NoMemory)?;
        values
            .try_reserve_exact(len)
            .map_err(|_| VmError::NoMemory)?;
    }
    Ok(values)
}

fn filled<T>(
    len: usize,
    make: impl FnMut() -> T,
    alloc: &mut AllocBudget,
) -> Result<Box<[T]>, VmError> {
    let mut values = room_for(len, alloc)?;
    values.extend(core::iter::repeat_with(make).take(len));
    Ok(values.into_boxed_slice())
}

/// One value in an allocation of its own. The array makes it one word long.
struct Link<T>(Box<[T; 1]>);

impl<T> Deref for Link<T> {
    type Target = T;

    fn deref(&self) -> &T {
        let [value] = &*self.0;
        value
    }
}

impl<T> DerefMut for Link<T> {
    fn deref_mut(&mut self) -> &mut T {
        let [value] = &mut *self.0;
        value
    }
}

/// A node in its place below a root or another node, or in a [`Chain`]. Dropping it there does
/// nothing: who takes a tree apart has one node after the other ([`Chain::fell`]). So nothing calls
/// itself as often as a tree is deep, and the stack of a caller has a bound that can be read off.
struct Hung<T>(ManuallyDrop<Link<T>>);

impl<T> Hung<T> {
    fn new(node: Link<T>) -> Self {
        Self(ManuallyDrop::new(node))
    }

    fn down(self) -> Link<T> {
        ManuallyDrop::into_inner(self.0)
    }
}

impl<T> Deref for Hung<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for Hung<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

/// A node of a tree with 512 slots in each. It is in the tree or in a
/// [`Chain`], and never in two places.
struct Node<S, X> {
    own: X,
    /// How many slots have something. Only page tables count it.
    used: u16,
    slots: Box<[S]>,
    /// Empty at the last level.
    below: Box<[Option<Hung<Self>>]>,
    next: Option<Hung<Self>>,
}

/// A page table with its companion. Each slot says which mapping owns all that
/// is below it, by its place in [`Root::entries`] plus one, or 0.
type Table<T> = Node<Owner, T>;
/// There are 512 of these for each table.
type Owner = u16;
/// The longest list of entries. A slot can name each of them.
const MOST_ENTRIES: usize = 1 << 15;
/// The pages of an object. Only the last level has slots.
type Index<F> = Node<Page<F>, ()>;

/// What an object has for one of its pages.
enum Page<F> {
    Nothing,
    Here(F),
    /// Another call decides what comes here: a write that copies the page and has the
    /// frame, or a discard where there was none.
    Away,
    /// A discard takes this frame out as soon as no CPU reaches it any more.
    Leaving(F),
}

impl<S, X> Node<S, X> {
    fn try_new(
        slots: usize,
        below: usize,
        empty: impl FnMut() -> S,
        own: impl FnOnce() -> Option<X>,
        alloc: &mut AllocBudget,
    ) -> Result<Link<Self>, VmError> {
        let slots = filled(slots, empty, alloc)?;
        let below = filled(below, || None, alloc)?;
        let mut cell = room_for(1, alloc)?;
        // The last thing that can fail, so there is nothing to give back.
        cell.push(Self {
            own: own().ok_or(VmError::NoMemory)?,
            used: 0,
            slots,
            below,
            next: None,
        });
        let cell = cell.into_boxed_slice().try_into().ok();
        Ok(Link(cell.expect("a link has one node")))
    }
}

impl<T> Link<Table<T>> {
    /// Only the page table is left. The companion goes back to the heap.
    fn into_own(self) -> T {
        let [node] = *self.0;
        node.own
    }
}

/// Nodes that are not in a tree, without memory of its own.
struct Chain<S, X> {
    first: Option<Hung<Node<S, X>>>,
    len: usize,
}

impl<S, X> Default for Chain<S, X> {
    fn default() -> Self {
        Self {
            first: None,
            len: 0,
        }
    }
}

impl<S, X> Chain<S, X> {
    fn push(&mut self, mut node: Link<Node<S, X>>) {
        node.next = self.first.take();
        self.first = Some(Hung::new(node));
        self.len += 1;
    }

    fn pop(&mut self) -> Option<Link<Node<S, X>>> {
        let mut node = self.first.take()?.down();
        self.first = node.next.take();
        self.len -= 1;
        Some(node)
    }

    /// The next node, without those below it. They are the next ones.
    fn fell(&mut self) -> Option<Link<Node<S, X>>> {
        let mut node = self.pop()?;
        for below in node.below.iter_mut().filter_map(Option::take) {
            self.push(below.down());
        }
        Some(node)
    }
}

impl<S, X> Drop for Chain<S, X> {
    fn drop(&mut self) {
        while self.fell().is_some() {}
    }
}

const fn index_at(addr: u64, level: u8) -> usize {
    (addr / slot_span(level)) as usize % FANOUT_4K
}

const fn root_slot(addr: u64) -> usize {
    (addr / slot_span(LEVELS)) as usize
}

/// The addresses of a root slot.
const fn root_span(slot: usize) -> Span {
    let start = slot as u64 * slot_span(LEVELS);
    (start, start + slot_span(LEVELS))
}

/// The first and the last root slot of a range that is not empty.
const fn roots_of(span: Span) -> (usize, usize) {
    (root_slot(span.0), root_slot(span.1 - 1))
}

/// For each level the table that has to be made there, by its first address.
type Missing = [Option<u64>; LEVELS as usize];

/// One slot above the last level.
struct Slot<'a, T> {
    above: Above<'a, T>,
    index: usize,
    used: &'a mut u16,
    owner: &'a mut Owner,
    below: &'a mut Option<Hung<Table<T>>>,
}

fn set_owner(used: &mut u16, owner: &mut Owner, id: Owner) {
    *used += u16::from(id != 0);
    *used -= u16::from(*owner != 0);
    *owner = id;
}

impl<T> Table<T> {
    fn slot(&mut self, index: usize) -> Slot<'_, T> {
        Slot {
            above: Above::Table(&mut self.own),
            index,
            used: &mut self.used,
            owner: &mut self.slots[index],
            below: &mut self.below[index],
        }
    }
}

impl<'a, T> Slot<'a, T> {
    /// The table below this slot. A new one belongs in all its slots to the
    /// mapping that this slot belonged to.
    fn deepen<H: Hardware<Table = T>>(
        self,
        hardware: &H,
        spare: &mut Chain<Owner, T>,
    ) -> &'a mut Table<T> {
        let Self {
            above,
            index,
            used,
            owner,
            below,
        } = self;
        below.get_or_insert_with(|| {
            let mut table = spare.pop().expect("the operation counted its tables");
            if *owner == 0 {
                *used += 1;
            } else {
                table.slots.fill(*owner);
                table.used = FANOUT_4K as u16;
                *owner = 0;
            }
            hardware.link(above, index, &mut table.own);
            Hung::new(table)
        })
    }

    /// Let `id` own `span`, whose borders are borders of slots. `base` is the
    /// first address of this slot.
    fn give(self, level: u8, base: u64, span: Span, id: Owner) {
        let Some(table) = self.below.as_deref_mut() else {
            return set_owner(self.used, self.owner, id);
        };
        let level = level - 1;
        let width = slot_span(level);
        let first = (span.0.max(base) - base) / width;
        let end = (span.1.min(base + width * FANOUT_4K as u64) - base).div_ceil(width);
        for index in first..end {
            let at = index as usize;
            if level == 1 {
                set_owner(&mut table.used, &mut table.slots[at], id);
            } else {
                table.slot(at).give(level, base + index * width, span, id);
            }
        }
    }

    /// Empty the hardware entries from `span.0` on, or settle them, in the slots of
    /// one table of each level at most. The answer is the address where it stopped.
    fn sweep<H: Hardware<Table = T>>(
        self,
        level: u8,
        base: u64,
        span: Span,
        hardware: &H,
        how: &mut Sweep<'_, T>,
    ) -> u64 {
        let Some(table) = self.below.as_deref_mut() else {
            if matches!(how, Sweep::TakeOut(_)) {
                set_owner(self.used, self.owner, 0);
            }
            return base + slot_span(level);
        };
        let level = level - 1;
        let width = slot_span(level);
        let mut at = span.0;
        for index in ((at - base) / width) as usize..FANOUT_4K {
            let here = base + index as u64 * width;
            let mut deeper = false;
            if level == 1 {
                match how {
                    Sweep::Settle => hardware.settle(&mut table.own, index),
                    _ => hardware.clear(&mut table.own, index),
                }
                if matches!(how, Sweep::TakeOut(_)) {
                    set_owner(&mut table.used, &mut table.slots[index], 0);
                }
                at = here + width;
            } else {
                deeper = table.below[index].is_some();
                let rest = (at, span.1);
                at = table.slot(index).sweep(level, here, rest, hardware, how);
            }
            if deeper || at >= span.1 {
                break;
            }
        }
        if let Sweep::TakeOut(gone) = how
            && table.used == 0
            && let Some(table) = self.below.take()
        {
            let mut table = table.down();
            hardware.unlink(self.above, self.index, &mut table.own);
            *self.used -= 1;
            gone.push(table);
        }
        at
    }
}

/// What [`Slot::sweep`] does with the entries of leaf tables.
enum Sweep<'a, T> {
    Clear,
    /// Clear them. The slots lose their owner too, and tables with nothing left move here.
    TakeOut(&'a mut Chain<Owner, T>),
    /// They have been cleared before a flush.
    Settle,
}

/// What a root slot knows about a mapping, about an area or about an unmap.
#[derive(Clone, Copy)]
enum Entry {
    Live(Mapping),
    Area(Area),
    /// Until the unmap with this ticket has ended, nothing new comes into `span`.
    /// If this was a whole mapping, `holds` says what it still needs.
    Fence {
        ticket: u64,
        span: Span,
        holds: Option<(RegionKey, ObjectKey)>,
    },
}

/// What the lock of a root slot covers. `used`, `owner` and `below` are those of
/// a table with this one slot.
struct Root<T> {
    used: u16,
    owner: Owner,
    below: Option<Hung<Table<T>>>,
    /// An entry keeps its place, because the slots name it by that.
    entries: FallibleVec<Option<Entry>>,
}

impl<T> Root<T> {
    const fn new() -> Self {
        Self {
            used: 0,
            owner: 0,
            below: None,
            entries: FallibleVec::new(),
        }
    }

    fn slot(&mut self, space: usize, index: usize) -> Slot<'_, T> {
        Slot {
            above: Above::Top(space),
            index,
            used: &mut self.used,
            owner: &mut self.owner,
            below: &mut self.below,
        }
    }

    /// Every mapping that meets `span`.
    fn live(&self, span: Span) -> impl Iterator<Item = &Mapping> {
        self.entries
            .as_slice()
            .iter()
            .filter_map(move |entry| match entry {
                Some(Entry::Live(m)) if overlaps(m.span(), span) => Some(m),
                _ => None,
            })
    }

    /// Every area that meets `span`, except the whole space.
    fn areas(&self, span: Span) -> impl Iterator<Item = &Area> {
        self.entries
            .as_slice()
            .iter()
            .filter_map(move |entry| match entry {
                Some(Entry::Area(a)) if overlaps(a.span(), span) => Some(a),
                _ => None,
            })
    }

    fn fenced(&self, range: Span) -> bool {
        self.entries
            .as_slice()
            .iter()
            .any(|entry| matches!(entry, Some(Entry::Fence { span, .. }) if overlaps(*span, range)))
    }

    /// The mapping at this address. The page table is the index (§9.5).
    fn at(&self, addr: u64) -> Option<&Mapping> {
        let (mut owner, mut below, mut level) = (self.owner, self.below.as_ref(), LEVELS);
        while let Some(table) = below {
            level -= 1;
            let index = index_at(addr, level);
            owner = table.slots[index];
            below = table.below.get(index).and_then(Option::as_ref);
        }
        let entry = self.entries.get((owner as usize).checked_sub(1)?)?;
        match entry {
            // The slots of a part that was cut off still name the mapping.
            Some(Entry::Live(m)) if m.start <= addr && addr < m.end => Some(m),
            _ => None,
        }
    }

    /// The tables that [`Root::split`] would make.
    fn missing(&self, addr: u64, to_leaf: bool) -> Missing {
        let mut missing = Missing::default();
        let (mut below, mut level) = (self.below.as_ref(), LEVELS);
        while level > 1 && (to_leaf || !addr.is_multiple_of(slot_span(level))) {
            if below.is_none() {
                missing[level as usize - 1] = Some(addr & !(slot_span(level) - 1));
            }
            level -= 1;
            below = below
                .and_then(|table| table.below.get(index_at(addr, level)))
                .and_then(Option::as_ref);
        }
        missing
    }

    /// Make `addr` a border of a slot, or make every table down to its leaf
    /// table, which is the answer then. No page changes its owner.
    fn split<H: Hardware<Table = T>>(
        &mut self,
        (space, index): (usize, usize),
        addr: u64,
        to_leaf: bool,
        hardware: &H,
        supply: &mut Supply<H>,
    ) -> Option<&mut Table<T>> {
        let mut slot = self.slot(space, index);
        let mut level = LEVELS;
        while to_leaf || !addr.is_multiple_of(slot_span(level)) {
            level -= 1;
            if level == 1 {
                return Some(slot.deepen(hardware, &mut supply.leaves));
            }
            slot = slot
                .deepen(hardware, &mut supply.uppers)
                .slot(index_at(addr, level));
        }
        None
    }

    /// How many entries fit in without an allocation.
    fn room(&self) -> usize {
        let empty = self.entries.as_slice().iter().filter(|e| e.is_none());
        empty.count() + self.entries.capacity() - self.entries.len()
    }

    /// Add an entry where there is room. The answer is what the slots call it.
    /// Nothing may be allocated here, because the lock of the root slot is held.
    fn put(&mut self, entry: Entry) -> Owner {
        let entries = self.entries.as_slice();
        let place = entries.iter().position(Option::is_none);
        let place = place.unwrap_or(entries.len());
        match self.entries.get_mut(place) {
            Some(empty) => *empty = Some(entry),
            None => self
                .entries
                .try_push(Some(entry), &mut AllocBudget::fail_on(1))
                .expect("the operation made room before"),
        }
        place as Owner + 1
    }

    fn set(&mut self, place: usize, entry: Option<Entry>) {
        if let Some(old) = self.entries.get_mut(place) {
            *old = entry;
        }
    }

    fn place_of(&self, m: &Mapping) -> Option<usize> {
        let same = |entry: &Option<Entry>| matches!(entry, Some(Entry::Live(live)) if live == m);
        self.entries.as_slice().iter().position(same)
    }

    /// Two parts of a mapping are two from now on, and both have pages of this root slot.
    /// The one with fewer of them gets another name. The answer is the one that keeps it.
    fn part(&mut self, (space, slot): (usize, usize), left: Mapping, right: Mapping) -> Mapping {
        let here = root_span(slot);
        let left_part = (left.start.max(here.0), left.end);
        let right_part = (right.start, right.end.min(here.1));
        let left_is_less = left_part.1 - left_part.0 < right_part.1 - right_part.0;
        let (kept, moved, part) = if left_is_less {
            (right, left, left_part)
        } else {
            (left, right, right_part)
        };
        let id = self.put(Entry::Live(moved));
        self.slot(space, slot).give(LEVELS, here.0, part, id);
        kept
    }

    /// The opposite: a mapping goes on over the next one.
    fn join(&mut self, (space, slot): (usize, usize), left: &Mapping, right: &Mapping) {
        let here = root_span(slot);
        let whole = Mapping {
            end: right.end,
            ..*left
        };
        let place = match (self.place_of(left), self.place_of(right)) {
            (Some(one), Some(other)) => {
                let left_part = (left.start.max(here.0), left.end);
                let right_part = (right.start, right.end.min(here.1));
                let left_is_less = left_part.1 - left_part.0 < right_part.1 - right_part.0;
                let (kept, gone, part) = if left_is_less {
                    (other, one, left_part)
                } else {
                    (one, other, right_part)
                };
                let id = kept as Owner + 1;
                self.slot(space, slot).give(LEVELS, here.0, part, id);
                self.set(gone, None);
                Some(kept)
            }
            (one, other) => one.or(other),
        };
        if let Some(place) = place {
            self.set(place, Some(Entry::Live(whole)));
        }
    }

    /// Move the entries to a larger list. The old one comes back, because memory
    /// is not freed under a lock.
    fn grow(&mut self, mut larger: FallibleVec<Option<Entry>>) -> FallibleVec<Option<Entry>> {
        if larger.capacity() <= self.entries.len() {
            return larger;
        }
        for entry in self.entries.as_slice() {
            larger
                .try_push(*entry, &mut AllocBudget::fail_on(1))
                .expect("it is larger");
        }
        mem::replace(&mut self.entries, larger)
    }
}

/// The locks of some root slots of one space.
struct Locked<'a, T, M: IrqMask> {
    first: usize,
    roots: [Option<IrqSpinMutexGuard<'a, Root<T>, M>>; MAX_LOCKED_ROOTS],
}

impl<T, M: IrqMask> Locked<'_, T, M> {
    fn root(&self, slot: usize) -> Option<&Root<T>> {
        let at = slot.checked_sub(self.first)?;
        self.roots.get(at)?.as_deref()
    }

    fn iter(&self) -> impl Iterator<Item = (usize, &Root<T>)> {
        let numbers = self.first..;
        numbers.zip(self.roots.iter().flatten().map(|root| &**root))
    }

    /// Whether this area is still there. Each locked root slot that `span` meets has to know it,
    /// and `span` lies in the area.
    fn has_area(&self, area: u64, span: Span) -> bool {
        let mut here = self
            .iter()
            .filter(|(slot, _)| overlaps(root_span(*slot), span));
        area == WHOLE || here.all(|(_, root)| root.areas(span).any(|a| a.id == area))
    }

    /// Whether a call through this area can have this range of it. `Overlap` if a part belongs
    /// to an area in it, which has a key of its own.
    fn check_area(&self, area: u64, span: Span) -> Result<(), VmError> {
        if !self.has_area(area, span) {
            return Err(VmError::Stale);
        }
        let mut areas = self.iter().flat_map(|(_, root)| root.areas(span));
        if areas.any(|a| a.parent == area) {
            return Err(VmError::Overlap);
        }
        Ok(())
    }

    /// The same for something new, which needs the range for itself.
    fn check_free(&self, area: u64, span: Span) -> Result<(), VmError> {
        self.check_area(area, span)?;
        let mut mappings = self.iter().flat_map(|(_, root)| root.live(span));
        mappings.next().map_or(Ok(()), |_| Err(VmError::Overlap))
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = (usize, &mut Root<T>)> {
        let numbers = self.first..;
        numbers.zip(self.roots.iter_mut().flatten().map(|root| &mut **root))
    }
}

impl<T, M: IrqMask> Drop for Locked<'_, T, M> {
    /// In the opposite order, because each lock restores the interrupt mask that
    /// it found.
    fn drop(&mut self) {
        for root in self.roots.iter_mut().rev() {
            *root = None;
        }
    }
}

/// What an operation lacks.
#[derive(Default)]
struct Need {
    leaves: usize,
    uppers: usize,
    /// Who pays for a page.
    frame: Option<RegionKey>,
    /// A node for that many pages of an object, and nodes above it.
    low: Option<usize>,
    highs: usize,
    /// The root slot whose list is too small, and how long it has to be.
    room: Option<(usize, usize)>,
}

impl Need {
    /// The tables for two addresses of one root slot. They can share some.
    fn tables(&mut self, missing: [Missing; 2]) {
        let [first, second] = missing;
        for (at, (one, other)) in first.into_iter().zip(second).enumerate() {
            let count = usize::from(one.is_some()) + usize::from(other.is_some() && other != one);
            // `missing[1]` is what lacks below a slot of the second level.
            if at == 1 {
                self.leaves += count;
            } else {
                self.uppers += count;
            }
        }
    }

    fn entries<T>(&mut self, slot: usize, root: &Root<T>, more: usize) {
        if root.room() < more {
            let len = (root.entries.len() + more).next_power_of_two().max(4);
            self.room = Some((slot, len));
        }
    }
}

/// What an operation got while it held no lock.
struct Supply<H: Hardware> {
    leaves: Chain<Owner, H::Table>,
    uppers: Chain<Owner, H::Table>,
    /// Who pays for the tables, and counts this operation until its end.
    home: Option<RegionKey>,
    frame: Option<H::Frame>,
    /// The same for the frame.
    payer: Option<RegionKey>,
    low: Option<Link<Index<H::Frame>>>,
    highs: Chain<Page<H::Frame>, ()>,
    room: Option<(usize, FallibleVec<Option<Entry>>)>,
    /// A list that was too small.
    old: FallibleVec<Option<Entry>>,
}

impl<H: Hardware> Supply<H> {
    fn new() -> Self {
        Self {
            leaves: Chain::default(),
            uppers: Chain::default(),
            home: None,
            frame: None,
            payer: None,
            low: None,
            highs: Chain::default(),
            room: None,
            old: FallibleVec::new(),
        }
    }

    fn covers(&self, need: &Need) -> bool {
        need.leaves <= self.leaves.len
            && need.uppers <= self.uppers.len
            && need.highs <= self.highs.len
            && need.room.is_none()
            && (need.frame.is_none() || self.has_frame_for(need.frame))
            && (need.low.is_none() || self.low.as_ref().map(|low| low.slots.len()) == need.low)
    }

    fn has_frame_for(&self, payer: Option<RegionKey>) -> bool {
        self.frame.is_some() && self.payer == payer
    }

    fn make_room<M: IrqMask>(&mut self, roots: &mut Locked<'_, H::Table, M>) {
        if let Some((slot, larger)) = self.room.take()
            && let Some((_, root)) = roots.iter_mut().find(|(at, _)| *at == slot)
        {
            self.old = root.grow(larger);
        }
    }
}

struct SpaceCell<T> {
    word: Word,
    start: AtomicU64,
    end: AtomicU64,
    home: AtomicU64,
    tickets: AtomicU64,
    /// How many areas there are, with the whole space. Whoever changes this has the locks of the
    /// root slots that the area reaches.
    areas: AtomicU64,
    /// There is a [`Still`] of this space. Then the mappings stay as they are, and so do
    /// the pages of the private objects. Whoever wants to change them looks here under the
    /// lock of a root slot.
    forking: AtomicBool,
    /// The first one is for the root slot in which the space begins.
    roots: FallibleVec<IrqSpinMutex<Root<T>>>,
}

impl<T> SpaceCell<T> {
    fn first_root(&self) -> usize {
        root_slot(self.start.load(SeqCst))
    }

    /// What there is of this root slot, unless the space cannot reach it.
    fn root_mut(&mut self, slot: usize) -> Option<&mut Root<T>> {
        let at = slot.checked_sub(self.first_root())?;
        self.roots.get_mut(at).map(|root| root.get_mut())
    }

    fn root_slots(&self) -> Range<usize> {
        let first = self.first_root();
        first..first + self.roots.len()
    }
}

/// The tables go one after the other, without a call within a call for each level.
impl<T> Drop for SpaceCell<T> {
    fn drop(&mut self) {
        let mut tables = Chain::default();
        for at in 0..self.roots.len() {
            let root = self.roots.get_mut(at).map(|root| root.get_mut());
            if let Some(first) = root.and_then(|root| root.below.take()) {
                tables.push(first.down());
            }
        }
    }
}

struct ObjectCell<F> {
    word: Word,
    pages: AtomicU64,
    home: AtomicU64,
    /// The only space that can map it, or [`ANY_SPACE`].
    owner: AtomicU64,
    /// The first of its pages in the image, or [`NO_CODE`].
    code: AtomicU64,
    /// It has all its pages, and nobody writes to them any more. This and the owner
    /// only change along with the key.
    sealed: AtomicBool,
    /// A failed [`VmCore::object_seal`] left some pages sealed; restrict mappings
    /// to a single mapping at a time so partial-seal COW never leaves stale aliases.
    partial_seal: AtomicBool,
    index: IrqSpinMutex<Option<Hung<Index<F>>>>,
}

/// The owner of an object that is the same one on both sides of a fork. No space
/// has this key, because it names the last of 2^32 places.
const ANY_SPACE: u64 = u64::MAX;

/// An object of memory. There is no page of code with this number.
const NO_CODE: u64 = u64::MAX;

impl<F> Drop for ObjectCell<F> {
    fn drop(&mut self) {
        let mut nodes = Chain::default();
        if let Some(first) = self.index.get_mut().take() {
            nodes.push(first.down());
        }
    }
}

impl<F> ObjectCell<F> {
    fn is_private(&self) -> bool {
        self.owner.load(SeqCst) != ANY_SPACE
    }

    fn kind(&self) -> ObjectKind {
        if self.code.load(SeqCst) == NO_CODE && !self.sealed.load(SeqCst) {
            ObjectKind::Anonymous
        } else {
            ObjectKind::Sealed
        }
    }
}

/// How many bits of a page number the nodes of a level stand for.
const INDEX_BITS: u32 = FANOUT_4K.trailing_zeros();

/// Levels above the last one in the index of an object of that many pages.
fn levels_above(pages: u64) -> u32 {
    let last = pages - 1;
    (u64::BITS - last.leading_zeros()).saturating_sub(1) / INDEX_BITS
}

const fn index_slot(page: u64, level: u32) -> usize {
    (page >> (INDEX_BITS * level)) as usize % FANOUT_4K
}

/// What the index says about a page. `need` learns which nodes lack.
fn page_at<'a, F>(
    index: &'a Option<Hung<Index<F>>>,
    pages: u64,
    page: u64,
    need: &mut Need,
) -> &'a Page<F> {
    let mut node = index.as_ref();
    for level in (1..=levels_above(pages)).rev() {
        need.highs += usize::from(node.is_none());
        node = node.and_then(|n| n.below[index_slot(page, level)].as_ref());
    }
    if node.is_none() {
        let first = page - page % FANOUT_4K as u64;
        need.low = Some((pages - first).min(FANOUT_4K as u64) as usize);
    }
    node.map_or(&Page::Nothing, |node| &node.slots[index_slot(page, 0)])
}

/// The slots of the node that has this page. The node is new if there was none.
fn slots_at<'a, H: Hardware>(
    mut index: &'a mut Option<Hung<Index<H::Frame>>>,
    pages: u64,
    page: u64,
    supply: &mut Supply<H>,
) -> &'a mut [Page<H::Frame>] {
    let counted = "the operation counted its nodes";
    for level in (1..=levels_above(pages)).rev() {
        let node = index.get_or_insert_with(|| Hung::new(supply.highs.pop().expect(counted)));
        index = &mut node.below[index_slot(page, level)];
    }
    let node = index.get_or_insert_with(|| Hung::new(supply.low.take().expect(counted)));
    &mut node.slots
}

/// The first node of the last level that begins at page `from` or later, with its first page.
/// `from` is where one can begin.
fn next_node<F>(
    index: &Option<Hung<Index<F>>>,
    pages: u64,
    mut from: u64,
) -> Option<(u64, &Index<F>)> {
    while from < pages {
        let (mut node, mut level) = (index.as_deref()?, levels_above(pages));
        while level != 0
            && let Some(below) = node.below[index_slot(from, level)].as_deref()
        {
            node = below;
            level -= 1;
        }
        if level == 0 {
            return Some((from, node));
        }
        // There is nothing below this slot.
        let width = 1 << (INDEX_BITS * level);
        from = (from / width + 1) * width;
    }
    None
}

/// The same for the page's node, where all of its nodes are there.
fn node_mut<F>(index: &mut Option<Hung<Index<F>>>, pages: u64, page: u64) -> Option<&mut Index<F>> {
    let mut node = index.as_deref_mut()?;
    for level in (1..=levels_above(pages)).rev() {
        node = node.below[index_slot(page, level)].as_deref_mut()?;
    }
    Some(node)
}

/// Take out a node that has none below it. So the rest is still a tree, and an index of which only a
/// part is left says itself how far its end has come.
fn take_node<F>(mut index: &mut Option<Hung<Index<F>>>) -> Option<Link<Index<F>>> {
    while let Some(slot) = index.as_ref()?.below.iter().position(Option::is_some) {
        index = &mut index.as_mut()?.below[slot];
    }
    index.take().map(Hung::down)
}

/// Every page that the object has itself.
fn frames<F>(index: &Option<Hung<Index<F>>>, pages: u64) -> impl Iterator<Item = &F> {
    let mut from = 0;
    let nodes = core::iter::from_fn(move || {
        let (first, node) = next_node(index, pages, from)?;
        from = first + FANOUT_4K as u64;
        Some(node)
    });
    nodes
        .flat_map(|node| node.slots.iter())
        .filter_map(|page| match page {
            Page::Here(frame) => Some(frame),
            Page::Nothing | Page::Away | Page::Leaving(_) => None,
        })
}

#[derive(Clone, Copy)]
struct Facts {
    start: u64,
    end: u64,
    home: RegionKey,
}

#[derive(Clone, Copy)]
enum Which {
    /// Whatever is in the range, in whole or in part. The call came through the area with this
    /// number.
    Range(u64),
    /// The area with this number, whose range this is, with each area and mapping in it.
    Area(u64),
    /// The mapping of this region with exactly this range, if it is still there. The close of a
    /// region asks for that.
    Mapping(RegionKey),
}

/// What an unmap gives back when no CPU can reach the range any more.
struct Cut {
    ticket: u64,
    /// Whole mappings.
    mappings: u64,
    /// The objects of mappings that lost a part.
    objects: [Option<ObjectKey>; 2],
}

/// How much a [`VmCore`] has room for.
#[derive(Clone, Copy, Debug)]
pub struct Places {
    pub spaces: usize,
    /// How many root slots a space can reach, from the one on in which it begins: 1 to [`ROOTS`].
    pub roots: usize,
    pub objects: usize,
    pub regions: usize,
}

/// Address spaces, objects and regions for several CPUs (`docs/spec/vm.md`,
/// objects 12 and 13).
///
/// Every call needs interrupts open, because it may wait until all CPUs have
/// answered a shootdown.
pub struct VmCore<H: Hardware> {
    hardware: H,
    spaces: FallibleVec<SpaceCell<H::Table>>,
    objects: FallibleVec<ObjectCell<H::Frame>>,
    regions: FallibleVec<RegionCell>,
}

fn cells<T>(
    count: usize,
    mut make: impl FnMut(u64, &mut AllocBudget) -> Result<T, VmError>,
    alloc: &mut AllocBudget,
) -> Result<FallibleVec<T>, VmError> {
    let mut cells = FallibleVec::try_with_capacity(count, alloc)?;
    for place in 0..count {
        let cell = make(place as u64, alloc)?;
        cells.try_push(cell, alloc)?;
    }
    Ok(cells)
}

impl<H: Hardware> VmCore<H> {
    pub fn try_new(hardware: H, places: Places, alloc: &mut AllocBudget) -> Result<Self, VmError> {
        if !(1..=ROOTS).contains(&places.roots) {
            return Err(VmError::Range);
        }
        let word = || Word(AtomicU64::new(0));
        let root = |space: u64, slot: u64| {
            let id = ROOT_LOCK_BASE + space * ROOTS as u64 + slot;
            Ok(IrqSpinMutex::new(id, Root::new()))
        };
        Ok(Self {
            hardware,
            spaces: cells(
                places.spaces,
                |space, alloc| {
                    Ok(SpaceCell {
                        word: word(),
                        start: AtomicU64::new(0),
                        end: AtomicU64::new(0),
                        home: AtomicU64::new(0),
                        tickets: AtomicU64::new(0),
                        areas: AtomicU64::new(0),
                        forking: AtomicBool::new(false),
                        roots: cells(places.roots, |slot, _| root(space, slot), alloc)?,
                    })
                },
                alloc,
            )?,
            objects: cells(
                places.objects,
                |place, _| {
                    Ok(ObjectCell {
                        word: word(),
                        pages: AtomicU64::new(0),
                        home: AtomicU64::new(0),
                        owner: AtomicU64::new(ANY_SPACE),
                        code: AtomicU64::new(NO_CODE),
                        sealed: AtomicBool::new(false),
                        partial_seal: AtomicBool::new(false),
                        index: IrqSpinMutex::new(OBJECT_LOCK_BASE + place, None),
                    })
                },
                alloc,
            )?,
            regions: cells(
                places.regions,
                |_, _| {
                    Ok(RegionCell {
                        word: word(),
                        limit: AtomicU64::new(0),
                        charged: AtomicU64::new(0),
                    })
                },
                alloc,
            )?,
        })
    }

    pub fn hardware(&self) -> &H {
        &self.hardware
    }

    /// Take the core apart, for one after it on the same hardware. The trees of spaces and objects that
    /// are still there go with their cells. Their pages stay with the hardware, which counts them.
    pub fn into_hardware(self) -> H {
        self.hardware
    }

    fn space(&self, key: SpaceKey) -> Result<&SpaceCell<H::Table>, VmError> {
        self.spaces.get(key.place()).ok_or(VmError::Stale)
    }

    fn object(&self, key: ObjectKey) -> Result<&ObjectCell<H::Frame>, VmError> {
        let place = key.0.place as usize;
        self.objects.get(place).ok_or(VmError::Stale)
    }

    fn region(&self, key: RegionKey) -> Result<&RegionCell, VmError> {
        let place = key.0.place as usize;
        self.regions.get(place).ok_or(VmError::Stale)
    }

    /// The region of a charge or a count, which keeps it.
    fn payer(&self, key: RegionKey) -> &RegionCell {
        self.region(key).expect("a key names a place")
    }

    fn effect<M: IrqMask>(&self, at: At<'_, M>, step: Step) {
        self.hardware.took_effect(at.cpu, step);
    }

    /// The word comes last: if it still has the generation of the key, then the
    /// values belong to that one.
    fn facts(&self, key: SpaceKey) -> Result<Facts, VmError> {
        let cell = self.space(key)?;
        let facts = Facts {
            start: cell.start.load(SeqCst),
            end: cell.end.load(SeqCst),
            home: RegionKey(Key::unpack(cell.home.load(SeqCst))),
        };
        let current = cell.word.read().is(key.0);
        current.then_some(facts).ok_or(VmError::Stale)
    }

    /// Lock these root slots of a space that is open. A close first changes the
    /// word and then takes every lock, so it finds what was done under this one.
    fn lock<'a, M: IrqMask>(
        &'a self,
        at: At<'a, M>,
        key: SpaceKey,
        (first, last): (usize, usize),
        also_closing: bool,
    ) -> Result<Locked<'a, H::Table, M>, VmError> {
        let cell = self.space(key)?;
        let mut locked = Locked {
            first,
            roots: [const { None }; MAX_LOCKED_ROOTS],
        };
        let base = cell.first_root();
        let here = first.checked_sub(base).zip(last.checked_sub(base));
        let roots = here.and_then(|(first, last)| cell.roots.as_slice().get(first..=last));
        let Some(roots) = roots else {
            // The next space in this place can begin elsewhere.
            self.facts(key)?;
            return Err(VmError::Range);
        };
        for (guard, root) in locked.roots.iter_mut().zip(roots) {
            at.hook.yield_at("vm_lock");
            *guard = Some(root.lock(at.cpu, at.mask, at.hook));
            at.hook.yield_at("vm_root");
        }
        let seen = cell.word.read();
        if seen.is(key.0) && (also_closing || seen.state() == LIVE) {
            Ok(locked)
        } else {
            Err(VmError::Stale)
        }
    }

    /// The root slot that answers for an address. No mapping lies before the first or
    /// beyond the last one, and each lock tells whether the space is open.
    fn slot_for(&self, space: SpaceKey, addr: u64) -> Result<usize, VmError> {
        let slots = self.space(space)?.root_slots();
        Ok(root_slot(addr).min(slots.end - 1).max(slots.start))
    }

    /// `Busy` while the space stands still. Whoever wants to change something there has the
    /// lock of a root slot, and [`Self::fork`] takes each of them after the mark.
    fn no_fork(&self, space: SpaceKey) -> Result<(), VmError> {
        let forking = self.space(space)?.forking.load(SeqCst);
        if forking { Err(VmError::Busy) } else { Ok(()) }
    }

    /// Count a call in the region that pays for what it gets, instead of in the
    /// one before that.
    fn count_in(
        &self,
        counted: &mut Option<RegionKey>,
        payer: RegionKey,
        hook: &dyn YieldHook,
    ) -> Result<&RegionCell, VmError> {
        let region = self.region(payer)?;
        if *counted != Some(payer) {
            region.word.join(payer.0, HOLD, MAX_HOLDS, false)?;
            if let Some(before) = counted.replace(payer) {
                self.payer(before).leave(HOLD, hook);
            }
            hook.yield_at("vm_counted");
        }
        Ok(region)
    }

    fn new_table(
        &self,
        payer: &RegionCell,
        below: usize,
        alloc: &mut AllocBudget,
    ) -> Result<Link<Table<H::Table>>, VmError> {
        payer.charge(PAGE)?;
        let own = || self.hardware.take_table();
        Node::try_new(FANOUT_4K, below, || 0, own, alloc).inspect_err(|_| payer.refund(PAGE))
    }

    fn give_tables(&self, home: RegionKey, tables: &mut Chain<Owner, H::Table>) {
        while let Some(table) = tables.pop() {
            self.hardware.give_table(table.into_own());
            self.payer(home).refund(PAGE);
        }
    }

    /// `payer` still counts the caller, or the object that had the frame.
    fn give_frame(&self, frame: H::Frame, payer: RegionKey) {
        if self.hardware.give_frame(frame) {
            self.payer(payer).refund(PAGE);
        }
    }

    /// The end of an index, with the frames that it has.
    fn give_index(&self, index: Option<Hung<Index<H::Frame>>>, home: RegionKey) {
        let mut nodes = Chain::default();
        index.into_iter().for_each(|node| nodes.push(node.down()));
        while let Some(node) = nodes.fell() {
            self.give_node(node, home);
        }
    }

    /// The end of one node, without those below it.
    fn give_node(&self, mut node: Link<Index<H::Frame>>, home: RegionKey) {
        for page in &mut node.slots {
            let page = mem::replace(page, Page::Nothing);
            if let Page::Here(frame) | Page::Leaving(frame) = page {
                self.give_frame(frame, home);
            }
        }
    }

    /// Get what `need` lacks. No lock is held here. `Stale` if a region that has
    /// to pay is closing or gone.
    fn get(
        &self,
        hook: &dyn YieldHook,
        home: RegionKey,
        need: &Need,
        supply: &mut Supply<H>,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        supply.old = FallibleVec::new();
        hook.yield_at("vm_need");
        if supply.leaves.len < need.leaves || supply.uppers.len < need.uppers {
            let payer = self.count_in(&mut supply.home, home, hook)?;
            while supply.leaves.len < need.leaves {
                supply.leaves.push(self.new_table(payer, 0, alloc)?);
            }
            while supply.uppers.len < need.uppers {
                let table = self.new_table(payer, FANOUT_4K, alloc)?;
                supply.uppers.push(table);
            }
        }
        if let Some(payer) = need.frame
            && !supply.has_frame_for(need.frame)
        {
            if let (Some(frame), Some(before)) = (supply.frame.take(), supply.payer) {
                self.give_frame(frame, before);
            }
            let region = self.count_in(&mut supply.payer, payer, hook)?;
            region.charge(PAGE)?;
            let Some(frame) = self.hardware.take_frame() else {
                region.refund(PAGE);
                return Err(VmError::NoMemory);
            };
            supply.frame = Some(frame);
        }
        if let Some(len) = need.low
            && supply.low.as_ref().is_none_or(|low| low.slots.len() != len)
        {
            supply.low = Some(Node::try_new(len, 0, || Page::Nothing, || Some(()), alloc)?);
        }
        while supply.highs.len < need.highs {
            let node = Node::try_new(0, FANOUT_4K, || Page::Nothing, || Some(()), alloc)?;
            supply.highs.push(node);
        }
        if let Some((slot, len)) = need.room {
            if len > MOST_ENTRIES {
                return Err(VmError::Limit);
            }
            supply.room = Some((slot, FallibleVec::try_with_capacity(len, alloc)?));
        }
        hook.yield_at("vm_supplied");
        Ok(())
    }

    /// The end of an operation: what it did not need, and its counts.
    fn give_back(&self, hook: &dyn YieldHook, mut supply: Supply<H>) {
        if let Some(home) = supply.home {
            self.give_tables(home, &mut supply.leaves);
            self.give_tables(home, &mut supply.uppers);
            self.payer(home).leave(HOLD, hook);
        }
        if let Some(payer) = supply.payer {
            if let Some(frame) = supply.frame.take() {
                self.give_frame(frame, payer);
            }
            self.payer(payer).leave(HOLD, hook);
        }
    }

    pub fn region_create(&self, limit: u64) -> Result<RegionKey, VmError> {
        for (place, cell) in (0..).zip(self.regions.as_slice()) {
            if let Some(generation) = cell.word.claim() {
                cell.limit.store(limit, SeqCst);
                cell.word.publish();
                return Ok(RegionKey(Key { place, generation }));
            }
        }
        Err(VmError::Limit)
    }

    /// Bytes charged to a region that is open or closing.
    pub fn charged(&self, region: RegionKey) -> Result<u64, VmError> {
        let cell = self.region(region)?;
        let charged = cell.charged.load(SeqCst);
        let current = cell.word.read().is(region.0);
        current.then_some(charged).ok_or(VmError::Stale)
    }

    /// Create an address space over `[start, end)`. Its home pays for the space
    /// and for every page table. `Limit` if there is no place for one, or not one
    /// with that many root slots.
    pub fn space_create(&self, home: RegionKey, start: u64, end: u64) -> Result<SpaceKey, VmError> {
        let len = end.wrapping_sub(start);
        let (start, end) = span_with_page(start, len, USER_START, USER_END, PAGE)?;
        let any = self.spaces.get(0).ok_or(VmError::Limit)?;
        let (first, last) = roots_of((start, end));
        if last - first >= any.roots.len() {
            return Err(VmError::Limit);
        }
        let region = self.region(home)?;
        region.word.join(home.0, HOLD, MAX_HOMES, false)?;
        let made = region.charge(AREA_BYTES + PAGE).and_then(|()| {
            self.open_space(home, start, end)
                .inspect_err(|_| region.refund(AREA_BYTES + PAGE))
        });
        made.inspect_err(|_| region.word.leave(HOLD))
    }

    fn open_space(&self, home: RegionKey, start: u64, end: u64) -> Result<SpaceKey, VmError> {
        for (place, cell) in (0..).zip(self.spaces.as_slice()) {
            let Some(generation) = cell.word.claim() else {
                continue;
            };
            if !self.hardware.open(place as usize) {
                cell.word.free();
                return Err(VmError::NoMemory);
            }
            cell.start.store(start, SeqCst);
            cell.end.store(end, SeqCst);
            cell.home.store(home.0.pack(), SeqCst);
            cell.areas.store(1, SeqCst);
            cell.word.publish();
            return Ok(SpaceKey(Key { place, generation }));
        }
        Err(VmError::Limit)
    }

    /// An anonymous object. Its home pays for each page from the first touch on.
    /// With an owner only that space can map it, once at a time, and a fork gives
    /// the new space an object of its own. Without one it is the same on both sides.
    pub fn object_create(
        &self,
        home: RegionKey,
        pages: u64,
        owner: Option<SpaceKey>,
    ) -> Result<(ObjectKey, Rights), VmError> {
        let region = self.region(home)?;
        region.word.join(home.0, HOLD, MAX_HOMES, false)?;
        self.open_object(home, pages, owner, NO_CODE)
            .inspect_err(|_| region.word.leave(HOLD))
    }

    /// A sealed object of `pages` pages of code from the image, beginning with page
    /// `first`. Nobody pays for them. `Range` if the image does not have them all.
    pub fn code_create(
        &self,
        home: RegionKey,
        first: u64,
        pages: u64,
    ) -> Result<(ObjectKey, Rights), VmError> {
        let end = first.checked_add(pages);
        let last = end.and_then(|end| self.hardware.code(end.checked_sub(1)?));
        self.hardware.give_frame(last.ok_or(VmError::Range)?);
        let region = self.region(home)?;
        region.word.join(home.0, HOLD, MAX_HOMES, false)?;
        self.open_object(home, pages, None, first)
            .inspect_err(|_| region.word.leave(HOLD))
    }

    fn open_object(
        &self,
        home: RegionKey,
        pages: u64,
        owner: Option<SpaceKey>,
        code: u64,
    ) -> Result<(ObjectKey, Rights), VmError> {
        if pages == 0 || pages.checked_mul(PAGE).is_none() {
            return Err(VmError::Range);
        }
        for (place, cell) in (0..).zip(self.objects.as_slice()) {
            if let Some(generation) = cell.word.claim() {
                let owner = owner.map_or(ANY_SPACE, |space| space.0.pack());
                cell.pages.store(pages, SeqCst);
                cell.home.store(home.0.pack(), SeqCst);
                cell.owner.store(owner, SeqCst);
                cell.code.store(code, SeqCst);
                cell.sealed.store(false, SeqCst);
                cell.partial_seal.store(false, SeqCst);
                let more = match cell.kind() {
                    ObjectKind::Sealed => Rights::EXECUTE,
                    _ => Rights::WRITE.union(Rights::MAP_WRITE),
                };
                cell.word.publish();
                let rights = Rights::READ.union(Rights::MAP_READ).union(more);
                return Ok((ObjectKey(Key { place, generation }), rights));
            }
        }
        Err(VmError::Limit)
    }

    /// Write into an anonymous object that nothing maps. Its home pays for the pages
    /// that it does not have yet. `Busy` if something maps the object or writes into it
    /// just now. `Rule` for a sealed one, and for a page that another object has too.
    pub fn object_write<M: IrqMask>(
        &self,
        at: At<'_, M>,
        object: ObjectKey,
        offset: u64,
        from: &[u8],
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let cell = self.object(object)?;
        // The kind stays the same as long as the key is good. So this refusal is for good, and
        // whoever tries again while the object is mapped has to hear it at once.
        if cell.kind() != ObjectKind::Anonymous && cell.word.read().is(object.0) {
            return Err(VmError::Rule);
        }
        // As a mapping counts: no seal, no destroy, and no map of a private object.
        let joined = cell.word.join(object.0, MAPPING, 1, false);
        joined.map_err(|error| match error {
            VmError::Limit => VmError::Busy,
            error => error,
        })?;
        let mut supply = Supply::new();
        let done = self.fill(at, cell, offset, from, &mut supply, alloc);
        self.give_back(at.hook, supply);
        self.leave_object(object);
        done
    }

    /// The object is counted, so it stays what it is.
    fn fill<M: IrqMask>(
        &self,
        at: At<'_, M>,
        cell: &ObjectCell<H::Frame>,
        offset: u64,
        from: &[u8],
        supply: &mut Supply<H>,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let pages = cell.pages.load(SeqCst);
        let end = offset.checked_add(from.len() as u64);
        if end.is_none_or(|end| end > pages * PAGE) {
            return Err(VmError::Range);
        }
        let payer = RegionKey(Key::unpack(cell.home.load(SeqCst)));
        for (number, first, part) in parts(offset, from.len()) {
            loop {
                let mut need = Need::default();
                {
                    let mut index = cell.index.lock(at.cpu, at.mask, at.hook);
                    at.hook.yield_at("vm_object");
                    match page_at(&index, pages, number, &mut need) {
                        Page::Nothing => need.frame = Some(payer),
                        Page::Here(frame) if self.hardware.is_shared(frame) => {
                            return Err(VmError::Rule);
                        }
                        Page::Here(_) => {}
                        Page::Away | Page::Leaving(_) => return Err(VmError::Busy),
                    }
                    if supply.covers(&need) {
                        let slots = slots_at(&mut index, pages, number, supply);
                        let here = &mut slots[index_slot(number, 0)];
                        if need.frame.is_some()
                            && let Some(frame) = supply.frame.take()
                        {
                            *here = Page::Here(frame);
                        }
                        if let Page::Here(frame) = here {
                            self.hardware.write(frame, first, &from[part]);
                        }
                        break;
                    }
                }
                self.get(at.hook, payer, &need, supply, alloc)?;
            }
        }
        Ok(())
    }

    /// Make an anonymous object that nothing maps a sealed one, which no space owns. The
    /// old key is `Stale` from then on. `Range` if the object lacks a page, `Rule` if
    /// another object has a page of it too, and `Busy` if something maps it or writes
    /// into it just now, or if another CPU still has a page table in hand that names a
    /// page of it. An object that is refused keeps its key and its contents. If the
    /// machine has sealed only some of its pages, which is `Rule` too, those stay sealed. A
    /// write to one through a mapping gets a copy. Until each of them has been replaced,
    /// another seal is refused, and so is an [`Self::object_write`] that meets one.
    ///
    /// Whoever asks has decided that a program may execute what is in the object.
    pub fn object_seal<M: IrqMask>(
        &self,
        at: At<'_, M>,
        object: ObjectKey,
    ) -> Result<(ObjectKey, Rights), VmError> {
        let cell = self.object(object)?;
        if cell.kind() != ObjectKind::Anonymous && cell.word.read().is(object.0) {
            return Err(VmError::Rule);
        }
        cell.word.hold_alone(object.0)?;
        // Nobody else gets at the object now, so its pages need no lock. Nothing maps it, so
        // no page of it gets a new entry.
        let mut index = cell.index.lock(at.cpu, at.mask, at.hook).take();
        let refused = if cell.word.read().generation() == u32::MAX {
            Some(VmError::Limit)
        } else {
            let pages = cell.pages.load(SeqCst);
            self.seal_pages(at, &mut index, pages).err()
        };
        if refused.is_none() {
            cell.word.own();
            self.effect(at, Step::Closed);
            cell.owner.store(ANY_SPACE, SeqCst);
            cell.sealed.store(true, SeqCst);
            cell.partial_seal.store(false, SeqCst);
        } else {
            let pages = cell.pages.load(SeqCst);
            if frames(&index, pages).any(|frame| self.hardware.is_shared(frame)) {
                cell.partial_seal.store(true, SeqCst);
            }
        }
        *cell.index.lock(at.cpu, at.mask, at.hook) = index;
        if let Some(error) = refused {
            cell.word.leave(ALONE);
            return Err(error);
        }
        let place = object.0.place;
        let generation = cell.word.renew().ok_or(VmError::Limit)?;
        let rights = Rights::READ.union(Rights::MAP_READ);
        let key = ObjectKey(Key { place, generation });
        Ok((key, rights.union(Rights::EXECUTE)))
    }

    /// Let programs run each page of an object that this call has to itself. A page that
    /// is sealed when this fails can be read as before, and a write to it gets a copy.
    fn seal_pages<M: IrqMask>(
        &self,
        at: At<'_, M>,
        index: &mut Option<Hung<Index<H::Frame>>>,
        pages: u64,
    ) -> Result<(), VmError> {
        let (mut count, mut named) = (0, false);
        for frame in frames(index, pages) {
            if self.hardware.is_shared(frame) {
                return Err(VmError::Rule);
            }
            named |= self.hardware.is_named(frame);
            count += 1;
        }
        if count != pages {
            return Err(VmError::Range);
        }
        // Another CPU still has a table in hand that nothing leads to any more. Its cleared
        // entries name pages until it goes back.
        if named {
            return Err(VmError::Busy);
        }
        for first in (0..pages).step_by(FANOUT_4K) {
            let node = node_mut(index, pages, first).ok_or(VmError::Range)?;
            for page in &mut node.slots {
                at.hook.yield_at("vm_seal");
                if let Page::Here(frame) = page {
                    self.hardware.seal(frame);
                }
            }
        }
        self.hardware.flush_sealed(at);
        let all = frames(index, pages).all(|frame| self.hardware.is_code(frame));
        all.then_some(()).ok_or(VmError::Rule)
    }

    /// Destroy an object that nothing maps, with its pages. A step gives back one node of its
    /// index, which has at most 512 pages, and one call takes at most `most` steps, which should
    /// not be 0. `Busy` without any change while a mapping or an unmap that is still running needs
    /// the object. `Busy` also while another CPU gives a node back. The object stays closed then,
    /// and the caller calls again. Any CPU can go on where another one has stopped.
    pub fn object_destroy<M: IrqMask>(
        &self,
        at: At<'_, M>,
        object: ObjectKey,
        most: usize,
    ) -> Result<Slice<()>, VmError> {
        let cell = self.object(object)?;
        let mapped = |seen: Seen| seen.mappings() != 0;
        if cell.word.close(object.0, mapped)? {
            self.effect(at, Step::Closed);
        }
        let mut steps = 0;
        loop {
            match self.end_node(at, object, steps < most) {
                Ok(true) => steps += 1,
                Ok(false) => break,
                Err(error) => return Slice::stopped(steps, error),
            }
        }
        if let Err(error) = cell.word.finish(object.0) {
            return Slice::stopped(steps, error);
        }
        self.effect(at, Step::Answer);
        let home = RegionKey(Key::unpack(cell.home.load(SeqCst)));
        cell.word.free();
        self.payer(home).leave(HOLD, at.hook);
        Ok(Slice {
            steps,
            end: Some(()),
        })
    }

    /// One step of the end of a closing object, or `Busy` if there is one and the caller may not
    /// take it. The answer is whether there was one.
    fn end_node<M: IrqMask>(
        &self,
        at: At<'_, M>,
        object: ObjectKey,
        may: bool,
    ) -> Result<bool, VmError> {
        let cell = self.object(object)?;
        let node = {
            let mut index = cell.index.lock(at.cpu, at.mask, at.hook);
            at.hook.yield_at("vm_object");
            if index.is_none() {
                return Ok(false);
            }
            if !may {
                return Err(VmError::Busy);
            }
            // The object ends only when nobody has a node of it in hand. If the node is one of the
            // next object in this place, the key says so.
            cell.word.join(object.0, HOLD, MAX_HOLDS, true)?;
            take_node(&mut index)
        };
        // From here on only that keeps the object, and with it the region that gets the refund.
        at.hook.yield_at("vm_object");
        let home = RegionKey(Key::unpack(cell.home.load(SeqCst)));
        node.into_iter().for_each(|node| self.give_node(node, home));
        self.hardware.reclaim(at);
        cell.word.leave(HOLD);
        Ok(true)
    }

    /// What an area is. This stays true until its end.
    pub fn area<M: IrqMask>(&self, at: At<'_, M>, area: AreaKey) -> Result<Area, VmError> {
        if area.id == WHOLE {
            let facts = self.facts(area.space)?;
            return Ok(Area {
                start: facts.start,
                end: facts.end,
                rights: AreaRights::ALL,
                id: WHOLE,
                parent: WHOLE,
            });
        }
        let slot = self.slot_for(area.space, area.start)?;
        let roots = self.lock(at, area.space, (slot, slot), false)?;
        let first = (area.start, area.start.saturating_add(PAGE));
        let mut areas = roots.iter().flat_map(|(_, root)| root.areas(first));
        let found = areas.find(|a| a.id == area.id).copied();
        found.ok_or(VmError::Stale)
    }

    /// The range that a call through this area wants to change, for which the area needs this
    /// right. Whether it is still there, and whether another area lies in the range, shows only
    /// under the locks of the call ([`Locked::check_area`]).
    fn within<M: IrqMask>(
        &self,
        at: At<'_, M>,
        area: AreaKey,
        right: AreaRights,
        (start, len): (u64, u64),
    ) -> Result<Span, VmError> {
        let around = self.area(at, area)?;
        if !around.rights.contains(right) {
            return Err(VmError::Rights);
        }
        span_with_page(start, len, around.start, around.end, PAGE)
    }

    /// Make an area in this one, which needs `SUBDIVIDE`. It can have the rights that this one
    /// has. From now on the range changes only through the new key, or goes as a whole.
    /// `Overlap` if something is there already. The home of the space pays for it.
    pub fn area_create<M: IrqMask>(
        &self,
        at: At<'_, M>,
        parent: AreaKey,
        (start, len): (u64, u64),
        rights: AreaRights,
        alloc: &mut AllocBudget,
    ) -> Result<AreaKey, VmError> {
        let space = parent.space;
        let needs = AreaRights::SUBDIVIDE.union(rights);
        let (start, end) = self.within(at, parent, needs, (start, len))?;
        let (first, last) = roots_of((start, end));
        if last - first >= MAX_LOCKED_ROOTS {
            return Err(VmError::Limit);
        }
        // The first number is 1, because the whole space has 0.
        let id = self.space(space)?.tickets.fetch_add(1, SeqCst) + 1;
        let area = Area {
            start,
            end,
            rights,
            id,
            parent: parent.id,
        };
        self.put_area(at, space, &area, alloc)?;
        Ok(AreaKey { space, id, start })
    }

    fn put_area<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        area: &Area,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let home = self.facts(space)?.home;
        let mut supply = Supply::new();
        let done = self.publish_area(at, (space, home), area, &mut supply, alloc);
        self.give_back(at.hook, supply);
        done
    }

    fn publish_area<M: IrqMask>(
        &self,
        at: At<'_, M>,
        (space, home): (SpaceKey, RegionKey),
        area: &Area,
        supply: &mut Supply<H>,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let span = area.span();
        loop {
            let mut need = Need::default();
            {
                let mut roots = self.lock(at, space, roots_of(span), false)?;
                self.no_fork(space)?;
                supply.make_room(&mut roots);
                if let Err(error) = roots.check_free(area.parent, span) {
                    self.effect(at, Step::Answer);
                    return Err(error);
                }
                for (slot, root) in roots.iter() {
                    need.entries(slot, root, 1);
                }
                if supply.covers(&need) {
                    self.count_area(space, home)?;
                    for (_, root) in roots.iter_mut() {
                        root.put(Entry::Area(*area));
                    }
                    self.effect(at, Step::Answer);
                    self.space(space)?.word.leave(HOLD);
                    return Ok(());
                }
            }
            self.get(at.hook, home, &need, supply, alloc)?;
        }
    }

    /// Count one more area in a space, and charge it. The space also counts the call, which
    /// leaves when its records are there. So whoever ends the space finds them.
    fn count_area(&self, space: SpaceKey, home: RegionKey) -> Result<(), VmError> {
        let cell = self.space(space)?;
        cell.word.join(space.0, HOLD, MAX_HOLDS, false)?;
        let more = |areas: u64| (areas < MAX_AREAS as u64).then_some(areas + 1);
        let counted = cell.areas.try_update(SeqCst, SeqCst, more);
        let done = counted.map_err(|_| VmError::Limit).and_then(|_| {
            self.payer(home).charge(AREA_BYTES).inspect_err(|_| {
                cell.areas.fetch_sub(1, SeqCst);
            })
        });
        done.inspect_err(|_| cell.word.leave(HOLD))
    }

    /// End an area with everything in it: its mappings, the areas in it and theirs. `parent` is
    /// the area in which it was made, and needs `UNMAP`. When this returns, no CPU reaches the
    /// range any more.
    pub fn area_destroy<M: IrqMask>(
        &self,
        at: At<'_, M>,
        parent: AreaKey,
        child: AreaKey,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let around = self.area(at, parent)?;
        let area = self.area(at, child)?;
        // The whole space lies in no area.
        if parent.space != child.space || child.id == WHOLE || area.parent != parent.id {
            return Err(VmError::Stale);
        }
        if !around.rights.contains(AreaRights::UNMAP) {
            return Err(VmError::Rights);
        }
        self.take_out(at, child.space, area.span(), Which::Area(child.id), alloc)?;
        Ok(())
    }

    /// The records of this area, whose range `span` is, and of all in it go. They are those that
    /// lie in the range. An area around it can be as large, but has a lower number.
    fn drop_areas<M: IrqMask>(
        &self,
        (space, home): (SpaceKey, RegionKey),
        (area, span): (u64, Span),
        roots: &mut Locked<'_, H::Table, M>,
    ) -> Result<(), VmError> {
        let mut gone = 0;
        for (slot, root) in roots.iter_mut() {
            for place in 0..root.entries.len() {
                if let Some(entry) = root.entries.get_mut(place)
                    && let Some(Entry::Area(a)) = *entry
                    && span.0 <= a.start
                    && a.end <= span.1
                    && area <= a.id
                {
                    gone += u64::from(root_slot(a.start) == slot);
                    *entry = None;
                }
            }
        }
        // The space may end as soon as it does not count them any more, and then its home too.
        self.payer(home).refund(gone * AREA_BYTES);
        self.space(space)?.areas.fetch_sub(gone, SeqCst);
        Ok(())
    }

    /// Count a new mapping in its space, its region and its object, and charge it.
    /// `counted`: it is a part of one that was counted already. `alone`: `Busy` if
    /// something else needs the object.
    fn admit(
        &self,
        space: SpaceKey,
        m: &Mapping,
        counted: bool,
        alone: bool,
    ) -> Result<(), VmError> {
        let obj_cell = self.object(m.object)?;
        let alone = alone || (!counted && obj_cell.partial_seal.load(SeqCst));
        let words = [
            (&self.space(space)?.word, space.0, MAX_SPACE_MAPPINGS),
            (
                &self.region(m.region)?.word,
                m.region.0,
                MAX_REGION_MAPPINGS,
            ),
            (
                &obj_cell.word,
                m.object.0,
                if alone { 1 } else { MAX_OBJECT_MAPPINGS },
            ),
        ];
        let mut obj_before = Seen(0);
        for (done, (word, key, most)) in words.iter().enumerate() {
            match word.join_before(*key, MAPPING, *most as u64, counted) {
                Ok(before) => {
                    if done == 2 {
                        obj_before = before;
                    }
                }
                Err(error) => {
                    words[..done]
                        .iter()
                        .for_each(|(word, ..)| word.leave(MAPPING));
                    // The object is the last of the three.
                    let taken = alone && done == 2 && error == VmError::Limit;
                    return Err(if taken { VmError::Busy } else { error });
                }
            }
        }
        if !counted && obj_before.mappings() != 0 && obj_cell.partial_seal.load(SeqCst) {
            words.iter().for_each(|(word, ..)| word.leave(MAPPING));
            return Err(VmError::Busy);
        }
        let region = self.payer(m.region);
        region
            .charge(MAPPING_BYTES)
            .inspect_err(|_| words.iter().for_each(|(word, ..)| word.leave(MAPPING)))
    }

    /// Map a part of an object at a fixed address of this area, which needs `MAP`.
    pub fn map<M: IrqMask>(
        &self,
        at: At<'_, M>,
        area: AreaKey,
        request: &Request,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let space = area.space;
        let around = self.area(at, area)?;
        let home = self.facts(space)?.home;
        let object = self.object(request.object)?;
        let size = object.pages.load(SeqCst) * PAGE;
        let (owner, kind) = (object.owner.load(SeqCst), object.kind());
        let region = self.region(request.region)?;
        if !object.word.read().is(request.object.0) || !region.word.read().is(request.region.0) {
            return Err(VmError::Stale);
        }
        let may_map = around.rights.contains(AreaRights::MAP);
        if !may_map || !request.rights.contains(request.perm.needs()) {
            return Err(VmError::Rights);
        }
        Vm::rule(kind, request.perm)?;
        let private = owner != ANY_SPACE;
        if private && owner != space.0.pack() {
            return Err(VmError::Rule);
        }
        let alone = private || object.partial_seal.load(SeqCst);
        let (start, end) =
            span_with_page(request.start, request.len, around.start, around.end, PAGE)?;
        let last = request.offset.checked_add(request.len);
        if !request.offset.is_multiple_of(PAGE) || last.is_none_or(|last| last > size) {
            return Err(VmError::Range);
        }
        let (first, last) = roots_of((start, end));
        if last - first >= MAX_LOCKED_ROOTS {
            return Err(VmError::Limit);
        }
        let mapping = Mapping {
            start,
            end,
            offset: request.offset,
            object: request.object,
            region: request.region,
            perm: request.perm,
            ceiling: request.rights,
            origin: self.space(space)?.tickets.fetch_add(1, SeqCst),
        };
        let mut supply = Supply::new();
        let done = self.publish(at, area, home, &mapping, alone, &mut supply, alloc);
        self.give_back(at.hook, supply);
        done
    }

    #[allow(clippy::too_many_arguments)]
    fn publish<M: IrqMask>(
        &self,
        at: At<'_, M>,
        area: AreaKey,
        home: RegionKey,
        mapping: &Mapping,
        alone: bool,
        supply: &mut Supply<H>,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let (space, span) = (area.space, mapping.span());
        loop {
            let mut need = Need::default();
            {
                let mut roots = self.lock(at, space, roots_of(span), false)?;
                self.no_fork(space)?;
                supply.make_room(&mut roots);
                if let Err(error) = roots.check_free(area.id, span) {
                    self.effect(at, Step::Answer);
                    return Err(error);
                }
                if roots.iter().any(|(_, root)| root.fenced(span)) {
                    return Err(VmError::Busy);
                }
                for (slot, root) in roots.iter() {
                    need.tables([span.0, span.1].map(|border| {
                        if root_slot(border) == slot {
                            root.missing(border, false)
                        } else {
                            Missing::default()
                        }
                    }));
                    need.entries(slot, root, 1);
                }
                if supply.covers(&need) {
                    self.admit(space, mapping, false, alone)?;
                    for (slot, root) in roots.iter_mut() {
                        let place = (space.place(), slot);
                        for border in [span.0, span.1] {
                            if root_slot(border) == slot {
                                root.split(place, border, false, &self.hardware, supply);
                            }
                        }
                        let id = root.put(Entry::Live(*mapping));
                        let base = root_span(slot).0;
                        root.slot(place.0, slot).give(LEVELS, base, span, id);
                    }
                    self.effect(at, Step::Answer);
                    return Ok(());
                }
            }
            self.get(at.hook, home, &need, supply, alloc)?;
        }
    }

    /// Remove, trim or split every mapping that meets the range. The area needs `UNMAP`.
    /// When this returns, no CPU reaches the range any more.
    pub fn unmap<M: IrqMask>(
        &self,
        at: At<'_, M>,
        area: AreaKey,
        start: u64,
        len: u64,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let span = self.within(at, area, AreaRights::UNMAP, (start, len))?;
        self.take_out(at, area.space, span, Which::Range(area.id), alloc)?;
        Ok(())
    }

    /// The answer is whether anything had to go.
    fn take_out<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        span: Span,
        which: Which,
        alloc: &mut AllocBudget,
    ) -> Result<bool, VmError> {
        let home = self.facts(space)?.home;
        let mut supply = Supply::new();
        let cut = self.cut(at, space, home, span, which, &mut supply, alloc);
        self.give_back(at.hook, supply);
        let Some(cut) = cut? else {
            return Ok(false);
        };
        let mut gone = Chain::default();
        self.sweep(at, space, span, Sweep::TakeOut(&mut gone))?;
        self.hardware.flush(at, space.place(), span);
        self.give_tables(home, &mut gone);
        // Such a table can have the last entry of a sealed page that another CPU has cleared, and
        // the object of that page can have gone since.
        self.hardware.reclaim(at);
        self.sweep(at, space, span, Sweep::Settle)?;
        self.lift(at, space, span, &cut)?;
        Ok(true)
    }

    /// Take the range out of the records of all its root slots in one step, and
    /// fence it. `None` if there is nothing to do.
    #[allow(clippy::too_many_arguments)]
    fn cut<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        home: RegionKey,
        span: Span,
        which: Which,
        supply: &mut Supply<H>,
        alloc: &mut AllocBudget,
    ) -> Result<Option<Cut>, VmError> {
        let mut slots = roots_of(span);
        loop {
            if slots.1 - slots.0 >= MAX_LOCKED_ROOTS {
                return Err(VmError::Limit);
            }
            let mut need = Need::default();
            {
                let closing = matches!(which, Which::Mapping(_));
                let mut roots = self.lock(at, space, slots, closing)?;
                self.no_fork(space)?;
                supply.make_room(&mut roots);
                let allowed = match which {
                    Which::Range(area) => roots.check_area(area, span),
                    Which::Area(area) if !roots.has_area(area, span) => Err(VmError::Stale),
                    Which::Area(_) | Which::Mapping(_) => Ok(()),
                };
                if let Err(error) = allowed {
                    self.effect(at, Step::Answer);
                    return Err(error);
                }
                let mut reach = slots;
                let mut live = false;
                for m in roots.iter().flat_map(|(_, root)| root.live(span)) {
                    let (first, last) = roots_of(m.span());
                    reach = (reach.0.min(first), reach.1.max(last));
                    live |= match which {
                        Which::Range(_) | Which::Area(_) => true,
                        Which::Mapping(region) => m.span() == span && m.region == region,
                    };
                }
                if !live && closing {
                    return Ok(None);
                }
                if !live && !roots.iter().any(|(_, root)| root.fenced(span)) {
                    if let Which::Area(area) = which {
                        self.drop_areas((space, home), (area, span), &mut roots)?;
                    }
                    self.effect(at, Step::Answer);
                    return Ok(None);
                }
                // A mapping changes in all its root slots or in none.
                if reach != slots {
                    slots = reach;
                    continue;
                }
                for (slot, root) in roots.iter() {
                    Self::count_cut(slot, root, span, &mut need);
                }
                if supply.covers(&need) {
                    let cut = self.commit_cut(space, span, &mut roots, supply)?;
                    if let Which::Area(area) = which {
                        self.drop_areas((space, home), (area, span), &mut roots)?;
                    }
                    match which {
                        Which::Range(_) | Which::Area(_) => self.effect(at, Step::Answer),
                        Which::Mapping(_) => {
                            let (start, end) = span;
                            self.effect(at, Step::Removed { space, start, end });
                        }
                    }
                    return Ok(Some(cut));
                }
            }
            self.get(at.hook, home, &need, supply, alloc)?;
        }
    }

    /// What it takes to cut `span` out of one root slot.
    fn count_cut(slot: usize, root: &Root<H::Table>, span: Span, need: &mut Need) {
        let here = root_span(slot);
        let inside = (span.0.max(here.0), span.1.min(here.1));
        let mut missing = [Missing::default(); 2];
        let mut fence = inside.0 < inside.1;
        let mut more = 0;
        for m in root.live(span) {
            for (missing, border) in missing.iter_mut().zip([span.0, span.1]) {
                if m.start < border && border < m.end && root_slot(border) == slot {
                    *missing = root.missing(border, false);
                }
            }
            match halves(m, span, here) {
                (Some(_), Some(_)) => more += 1,
                // The record itself becomes the fence.
                (None, None) if m.start <= inside.0 && inside.1 <= m.end => fence = false,
                _ => {}
            }
        }
        need.tables(missing);
        need.entries(slot, root, more + usize::from(fence));
    }

    fn commit_cut<M: IrqMask>(
        &self,
        space: SpaceKey,
        span: Span,
        roots: &mut Locked<'_, H::Table, M>,
        supply: &mut Supply<H>,
    ) -> Result<Cut, VmError> {
        let cell = self.space(space)?;
        let mut cut = Cut {
            ticket: cell.tickets.fetch_add(1, SeqCst),
            mappings: 0,
            objects: [None; 2],
        };
        // First all that can be refused. A mapping that loses a part keeps its
        // object for itself, so the part needs a count of its own.
        let undo = |cut: &Cut| {
            for object in cut.objects.into_iter().flatten() {
                self.leave_object(object);
            }
        };
        let mut split = None;
        for (slot, root) in roots.iter() {
            for m in root.live(span).filter(|m| root_slot(m.start) == slot) {
                if span.0 <= m.start && m.end <= span.1 {
                    cut.mappings += 1;
                    continue;
                }
                let most = MAX_OBJECT_MAPPINGS as u64;
                let word = &self.object(m.object)?.word;
                word.join(m.object.0, MAPPING, most, true)
                    .inspect_err(|_| undo(&cut))?;
                let free = usize::from(cut.objects[0].is_some());
                cut.objects[free] = Some(m.object);
                if m.start < span.0 && span.1 < m.end {
                    split = Some(*m);
                }
            }
        }
        cell.word
            .join(space.0, HOLD, MAX_HOLDS, true)
            .inspect_err(|_| undo(&cut))?;
        if let Some(m) = split {
            self.admit(space, &m, true, false).inspect_err(|_| {
                cell.word.leave(HOLD);
                undo(&cut);
            })?;
        }
        for (slot, root) in roots.iter_mut() {
            self.cut_root((space.place(), slot), root, span, cut.ticket, supply);
        }
        Ok(cut)
    }

    /// The change in one root slot. Nothing can be refused here.
    fn cut_root(
        &self,
        place: (usize, usize),
        root: &mut Root<H::Table>,
        span: Span,
        ticket: u64,
        supply: &mut Supply<H>,
    ) {
        let slot = place.1;
        let here = root_span(slot);
        let inside = (span.0.max(here.0), span.1.min(here.1));
        let mut fence = inside.0 < inside.1;
        for at in 0..root.entries.len() {
            let Some(Some(Entry::Live(m))) = root.entries.get(at).copied() else {
                continue;
            };
            if !overlaps(m.span(), span) {
                continue;
            }
            for border in [span.0, span.1] {
                if m.start < border && border < m.end && root_slot(border) == slot {
                    root.split(place, border, false, &self.hardware, supply);
                }
            }
            let entry = match halves(&m, span, here) {
                (Some(left), Some(right)) => Entry::Live(root.part(place, left, right)),
                (Some(half), None) | (None, Some(half)) => Entry::Live(half),
                (None, None) => {
                    let whole = span.0 <= m.start && m.end <= span.1;
                    let part = (m.start.max(span.0), m.end.min(span.1));
                    fence &= inside.0 < part.0 || part.1 < inside.1;
                    Entry::Fence {
                        ticket,
                        span: part,
                        holds: (whole && root_slot(m.start) == slot)
                            .then_some((m.region, m.object)),
                    }
                }
            };
            root.set(at, Some(entry));
        }
        if fence {
            root.put(Entry::Fence {
                ticket,
                span,
                holds: None,
            });
        }
    }

    /// Empty the tables of the range, one lock and one table at a time.
    fn sweep<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        span: Span,
        mut how: Sweep<'_, H::Table>,
    ) -> Result<(), VmError> {
        let mut from = span.0;
        while from < span.1 {
            let slot = root_slot(from);
            let mut roots = self.lock(at, space, (slot, slot), true)?;
            for (_, root) in roots.iter_mut() {
                let here = root_span(slot);
                let rest = (from, span.1.min(here.1));
                from = root.slot(space.place(), slot).sweep(
                    LEVELS,
                    here.0,
                    rest,
                    &self.hardware,
                    &mut how,
                );
            }
        }
        Ok(())
    }

    fn leave_object(&self, object: ObjectKey) {
        let cell = self.object(object).expect("a key names a place");
        cell.word.leave(MAPPING);
    }

    /// A mapping of this region, whose pages no CPU reaches any more, lets go of its object. The space
    /// still counts it.
    fn leave_mapping(&self, region: RegionKey, object: ObjectKey, hook: &dyn YieldHook) {
        self.leave_object(object);
        self.payer(region).refund(MAPPING_BYTES);
        self.payer(region).leave(MAPPING, hook);
    }

    /// The end of an unmap: the fence goes, and with it what the removed
    /// mappings still held. The space comes last, because it can go away then.
    fn lift<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        span: Span,
        cut: &Cut,
    ) -> Result<(), VmError> {
        let (first, last) = roots_of(span);
        for slot in first..=last {
            let mut roots = self.lock(at, space, (slot, slot), true)?;
            for (_, root) in roots.iter_mut() {
                for place in 0..root.entries.len() {
                    let Some(entry) = root.entries.get_mut(place) else {
                        continue;
                    };
                    if let Some(Entry::Fence { ticket, holds, .. }) = *entry
                        && ticket == cut.ticket
                    {
                        *entry = None;
                        if let Some((region, object)) = holds {
                            self.leave_mapping(region, object, at.hook);
                        }
                    }
                }
            }
        }
        for object in cut.objects.into_iter().flatten() {
            self.leave_object(object);
        }
        let word = &self.space(space)?.word;
        word.leave(cut.mappings * MAPPING + HOLD);
        Ok(())
    }

    /// Change the permission of all that is mapped in the range. The area needs `PROTECT`. A
    /// mapping that the range cuts is split, and parts of one map that are alike again become
    /// one mapping. When this returns, no CPU uses the old permission. The answer is how many
    /// mappings the range met.
    pub fn protect<M: IrqMask>(
        &self,
        at: At<'_, M>,
        area: AreaKey,
        start: u64,
        len: u64,
        perm: Perm,
        alloc: &mut AllocBudget,
    ) -> Result<usize, VmError> {
        let space = area.space;
        let span = self.within(at, area, AreaRights::PROTECT, (start, len))?;
        let home = self.facts(space)?.home;
        let mut supply = Supply::new();
        let count = self.change(at, area, home, (span, perm), &mut supply, alloc);
        self.give_back(at.hook, supply);
        let count = count?;
        // If the space is gone meanwhile, its teardown has done this.
        if count != 0 && self.sweep(at, space, span, Sweep::Clear).is_ok() {
            self.hardware.flush(at, space.place(), span);
        }
        Ok(count)
    }

    /// Change the records for a protect, in all their root slots in one step.
    fn change<M: IrqMask>(
        &self,
        at: At<'_, M>,
        area: AreaKey,
        home: RegionKey,
        (span, perm): (Span, Perm),
        supply: &mut Supply<H>,
        alloc: &mut AllocBudget,
    ) -> Result<usize, VmError> {
        let space = area.space;
        let mut slots = roots_of(span);
        loop {
            if slots.1 - slots.0 >= MAX_LOCKED_ROOTS {
                return Err(VmError::Limit);
            }
            let mut need = Need::default();
            {
                let mut roots = self.lock(at, space, slots, false)?;
                self.no_fork(space)?;
                supply.make_room(&mut roots);
                if let Err(error) = roots.check_area(area.id, span) {
                    self.effect(at, Step::Answer);
                    return Err(error);
                }
                let mut count = 0;
                let mut cuts = [None; 2];
                let mut reach = roots_of(span);
                for (slot, root) in roots.iter() {
                    for m in root.live(span) {
                        let allowed = if m.ceiling.contains(perm.needs()) {
                            Vm::rule(self.object(m.object)?.kind(), perm)
                        } else {
                            Err(VmError::Rights)
                        };
                        if let Err(error) = allowed {
                            self.effect(at, Step::Answer);
                            return Err(error);
                        }
                        count += usize::from(root_slot(m.start.max(span.0)) == slot);
                        for (cut, border) in cuts.iter_mut().zip([span.0, span.1]) {
                            if m.perm != perm && m.start < border && border < m.end {
                                *cut = Some((border, *m));
                                let (first, last) = roots_of(m.span());
                                reach = (reach.0.min(first), reach.1.max(last));
                            }
                        }
                    }
                }
                // A mapping changes in all its root slots or in none.
                if reach != slots {
                    slots = reach;
                    continue;
                }
                for (slot, root) in roots.iter() {
                    let here = root_span(slot);
                    let borders = cuts.map(|cut| {
                        let border = cut.map(|(border, _)| border);
                        border.filter(|border| here.0 < *border && *border < here.1)
                    });
                    need.tables(borders.map(|border| {
                        let missing = border.map(|border| root.missing(border, false));
                        missing.unwrap_or_default()
                    }));
                    need.entries(slot, root, borders.iter().flatten().count());
                }
                if supply.covers(&need) {
                    self.split_off(at, space, cuts, &mut roots, supply)?;
                    for (_, root) in roots.iter_mut() {
                        for place in 0..root.entries.len() {
                            if let Some(Some(Entry::Live(m))) = root.entries.get_mut(place)
                                && overlaps(m.span(), span)
                            {
                                m.perm = perm;
                            }
                        }
                    }
                    self.join_parts(at, space, (span, slots), &mut roots);
                    self.effect(at, Step::Answer);
                    return Ok(count);
                }
            }
            self.get(at.hook, home, &need, supply, alloc)?;
        }
    }

    /// Split these mappings, each at its border. All that can be refused comes first.
    fn split_off<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        cuts: [Option<(u64, Mapping)>; 2],
        roots: &mut Locked<'_, H::Table, M>,
        supply: &mut Supply<H>,
    ) -> Result<(), VmError> {
        for (done, cut) in cuts.iter().enumerate() {
            if let Some((_, m)) = cut {
                self.admit(space, m, true, false).inspect_err(|_| {
                    let before = cuts[..done].iter().flatten();
                    before.for_each(|(_, m)| self.dismiss(at, space, m));
                })?;
            }
        }
        for (slot, root) in roots.iter_mut() {
            let place = (space.place(), slot);
            for (border, _) in cuts.into_iter().flatten() {
                let cut = |m: &Mapping| m.start < border && border < m.end;
                let live = |entry: &Option<Entry>| matches!(entry, Some(Entry::Live(m)) if cut(m));
                let Some(at) = root.entries.as_slice().iter().position(live) else {
                    continue;
                };
                let Some(Some(Entry::Live(m))) = root.entries.get(at).copied() else {
                    continue;
                };
                let kept = match halves(&m, (border, border), root_span(slot)) {
                    (Some(left), Some(right)) => {
                        root.split(place, border, false, &self.hardware, supply);
                        root.part(place, left, right)
                    }
                    (left, right) => left.or(right).unwrap_or(m),
                };
                root.set(at, Some(Entry::Live(kept)));
            }
        }
        Ok(())
    }

    /// Make parts of one map one mapping again if nothing else tells them apart, at both
    /// ends of the range and at each border inside it. What reaches beyond the locked root
    /// slots stays as it is.
    fn join_parts<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        (span, slots): (Span, (usize, usize)),
        roots: &mut Locked<'_, H::Table, M>,
    ) {
        for slot in slots.0..=slots.1 {
            let mut place = 0;
            while let Some(&entry) = roots.root(slot).and_then(|root| root.entries.get(place)) {
                place += 1;
                let Some(Entry::Live(mut m)) = entry else {
                    continue;
                };
                // The last page before a border is in one root slot.
                while span.0 <= m.end
                    && m.end <= span.1
                    && root_slot(m.end - 1) == slot
                    && slots.0 <= root_slot(m.start)
                    && let Some(root) = roots.root(root_slot(m.end))
                    && let Some(&next) = root.at(m.end)
                    && next
                        == (Mapping {
                            end: next.end,
                            ..m.from(m.end)
                        })
                    && root_slot(next.end - 1) <= slots.1
                {
                    for (slot, root) in roots.iter_mut() {
                        root.join((space.place(), slot), &m, &next);
                    }
                    self.dismiss(at, space, &next);
                    m.end = next.end;
                }
            }
        }
    }

    /// The opposite of [`Self::admit`].
    fn dismiss<M: IrqMask>(&self, at: At<'_, M>, space: SpaceKey, m: &Mapping) {
        self.leave_object(m.object);
        self.payer(m.region).refund(MAPPING_BYTES);
        self.payer(m.region).leave(MAPPING, at.hook);
        let cell = self.space(space).expect("a key names a place");
        cell.word.leave(MAPPING);
    }

    /// Resolve a fault. A write to a page that another object has too copies it,
    /// and all CPUs drop their translations of it before that. The CPU on which the
    /// program stopped has dropped its own already, which may allow less.
    pub fn fault<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        addr: u64,
        access: Access,
        alloc: &mut AllocBudget,
    ) -> Result<Resolved, VmError> {
        let home = self.facts(space)?.home;
        let mut supply = Supply::new();
        let resolved = self.resolve(at, space, home, (addr, access), None, &mut supply, alloc);
        self.give_back(at.hook, supply);
        resolved
    }

    /// Copy from a program into the kernel, page by page, as far as the program could
    /// read itself. An error can come after some pages.
    pub fn read<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        addr: u64,
        into: &mut [u8],
        alloc: &mut AllocBudget,
    ) -> Result<Copied, VmError> {
        let len = into.len();
        self.each_page(
            at,
            space,
            (addr, Access::Read),
            len,
            alloc,
            &mut |hardware, frame, first, part| {
                // `each_page` cuts `len`, so the part is there. An index could panic by its types,
                // and that would count for the stack of every kernel thread.
                let into = into.get_mut(part);
                debug_assert!(into.is_some());
                if let Some(into) = into {
                    hardware.read(frame, first, into);
                }
            },
        )
    }

    /// Copy from the kernel into a program, page by page, as far as the program could
    /// write itself. An error can come after some pages.
    pub fn write<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        addr: u64,
        from: &[u8],
        alloc: &mut AllocBudget,
    ) -> Result<Copied, VmError> {
        let len = from.len();
        self.each_page(
            at,
            space,
            (addr, Access::Write),
            len,
            alloc,
            &mut |hardware, frame, first, part| {
                let from = from.get(part);
                debug_assert!(from.is_some());
                if let Some(from) = from {
                    hardware.write(frame, first, from);
                }
            },
        )
    }

    fn each_page<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        (addr, access): (u64, Access),
        len: usize,
        alloc: &mut AllocBudget,
        touch: TouchPart<'_, H>,
    ) -> Result<Copied, VmError> {
        let home = self.facts(space)?.home;
        for (number, first, part) in parts(addr, len) {
            let bytes = part.start;
            let mut supply = Supply::new();
            let mut here = |hardware: &H, frame: &H::Frame| {
                touch(hardware, frame, first, part.clone());
            };
            let page = (number * PAGE, access);
            let resolved = self.resolve(at, space, home, page, Some(&mut here), &mut supply, alloc);
            self.give_back(at.hook, supply);
            match resolved? {
                Resolved::Mapped { .. } => {}
                other => {
                    let stopped = Some(other);
                    return Ok(Copied { bytes, stopped });
                }
            }
        }
        Ok(Copied {
            bytes: len,
            stopped: None,
        })
    }

    /// Take back the pages that a program has in private memory there. The area needs
    /// `UNMAP`. The next access finds zeros, and when this returns no CPU reaches an old
    /// page. The answer is how many bytes are done, from the start on. If these are not
    /// all, the space stands still or another CPU has the next page away, and the caller lets
    /// others run and goes on from there. An error can come after some pages.
    pub fn discard<M: IrqMask>(
        &self,
        at: At<'_, M>,
        area: AreaKey,
        start: u64,
        len: u64,
    ) -> Result<u64, VmError> {
        let space = area.space;
        let (mut from, end) = self.within(at, area, AreaRights::UNMAP, (start, len))?;
        while from < end {
            let (to, marked) = self.mark(at, area, (from, end))?;
            if to == from {
                break;
            }
            if let Some((object, first)) = marked {
                self.hardware.flush(at, space.place(), (from, to));
                let settled = self.sweep(at, space, (from, to), Sweep::Settle);
                self.free_marked(at, object, first..first + (to - from) / PAGE);
                self.leave_object(object);
                self.space(space)?.word.leave(HOLD);
                self.hardware.reclaim(at);
                settled?;
            }
            from = to;
        }
        Ok(from - start)
    }

    /// Go on with a discard, as far as one mapping, one page table and one node of an
    /// index reach. The answer is how far that is, and the object with its first page
    /// there if it has any. Then all of them are marked, so nobody else gets at them, and
    /// this call holds the space and the object. If this comes no further than `from`,
    /// the space stands still or another CPU has the page away.
    fn mark<M: IrqMask>(
        &self,
        at: At<'_, M>,
        area: AreaKey,
        (from, end): Span,
    ) -> Result<(u64, Option<(ObjectKey, u64)>), VmError> {
        let (space, slot) = (area.space, root_slot(from));
        let end = end.min(root_span(slot).1);
        let mut roots = self.lock(at, space, (slot, slot), false)?;
        if let Err(error) = roots.check_area(area.id, (from, end)) {
            self.effect(at, Step::Answer);
            return Err(error);
        }
        let (_, root) = roots.iter_mut().next().ok_or(VmError::Stale)?;
        let next = root.live((from, end)).min_by_key(|m| m.start).copied();
        let Some(m) = next.filter(|m| m.start <= from) else {
            return Ok((next.map_or(end, |m| m.start), None));
        };
        let object = self.object(m.object)?;
        let refused = if !m.ceiling.contains(Perm::RW.needs()) {
            Some(VmError::Rights)
        } else if !object.is_private() {
            Some(VmError::Rule)
        } else {
            None
        };
        if let Some(error) = refused {
            self.effect(at, Step::Answer);
            return Err(error);
        }
        if self.no_fork(space).is_err() {
            return Ok((from, None));
        }
        let end = end.min(m.end);
        let address = |page: u64| {
            page.checked_mul(PAGE)
                .and_then(|bytes| bytes.checked_sub(m.offset))
                .and_then(|delta| m.start.checked_add(delta))
                .unwrap_or(u64::MAX)
        };
        let pages = object.pages.load(SeqCst);
        let number = m.page_number(from);
        let first = number - number % FANOUT_4K as u64;
        let mut index = object.index.lock(at.cpu, at.mask, at.hook);
        at.hook.yield_at("vm_object");
        // The object has nothing before its next node.
        let node = next_node(&index, pages, first).map(|(page, _)| page);
        if node != Some(first) {
            return Ok((node.map_or(end, |page| end.min(address(page))), None));
        }
        let table = slot_span(2);
        let end = end
            .min((from / table + 1) * table)
            .min(address(first + FANOUT_4K as u64));
        let node = node_mut(&mut index, pages, number).ok_or(VmError::Stale)?;
        let here = &mut node.slots[index_slot(number, 0)..][..((end - from) / PAGE) as usize];
        let taken = |page: &Page<_>| matches!(page, Page::Away | Page::Leaving(_));
        let free = here.iter().position(taken).unwrap_or(here.len());
        let (here, to) = (&mut here[..free], from + free as u64 * PAGE);
        if !here.iter().any(|page| matches!(page, Page::Here(_))) {
            return Ok((to, None));
        }
        self.hold(space, m.object)?;
        let mut leaf = None;
        if root.missing(from, true).iter().all(Option::is_none) {
            let place = (space.place(), slot);
            leaf = root.split(place, from, true, &self.hardware, &mut Supply::new());
        }
        for (entry, page) in (index_at(from, 1)..).zip(here) {
            if let Some(leaf) = &mut leaf {
                self.hardware.clear(&mut leaf.own, entry);
            }
            if let Page::Here(frame) = mem::replace(page, Page::Away) {
                *page = Page::Leaving(frame);
            }
        }
        Ok((to, Some((m.object, number))))
    }

    /// The pages that [`Self::mark`] has marked leave their object, a few for each time
    /// that this takes the lock. No CPU reaches one of them any more.
    fn free_marked<M: IrqMask>(&self, at: At<'_, M>, object: ObjectKey, pages: Range<u64>) {
        const FEW: usize = 16;
        let cell = self.object(object).expect("a key names a place");
        let home = RegionKey(Key::unpack(cell.home.load(SeqCst)));
        for first in pages.clone().step_by(FEW) {
            let mut gone = [const { None }; FEW];
            {
                let mut index = cell.index.lock(at.cpu, at.mask, at.hook);
                at.hook.yield_at("vm_object");
                let node = node_mut(&mut index, cell.pages.load(SeqCst), first);
                let node = node.expect("a marked page has a node");
                let slots = &mut node.slots[index_slot(first, 0)..];
                for ((page, slot), gone) in (first..pages.end).zip(slots).zip(&mut gone) {
                    if let Page::Leaving(frame) = mem::replace(slot, Page::Nothing) {
                        *gone = Some(frame);
                    }
                    self.effect(at, Step::Discarded { object, page });
                }
            }
            for frame in gone.into_iter().flatten() {
                self.give_frame(frame, home);
            }
        }
    }

    /// `touch` gets the page once, when the access is resolved and both locks are held.
    #[allow(clippy::too_many_arguments)]
    fn resolve<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        home: RegionKey,
        (addr, access): (u64, Access),
        mut touch: Option<Touch<'_, H>>,
        supply: &mut Supply<H>,
        alloc: &mut AllocBudget,
    ) -> Result<Resolved, VmError> {
        let page = addr & !(PAGE - 1);
        let slot = self.slot_for(space, page)?;
        loop {
            let mut need = Need::default();
            let mut away = None;
            {
                let mut roots = self.lock(at, space, (slot, slot), false)?;
                let (_, root) = roots.iter_mut().next().ok_or(VmError::Stale)?;
                let event = match root.at(page) {
                    None => Some(FaultEvent::NoMapping),
                    Some(m) if !allows(m.perm, access) => Some(FaultEvent::Permission),
                    Some(_) => None,
                };
                let (None, Some(m)) = (event, root.at(page).copied()) else {
                    self.effect(at, Step::Answer);
                    return Ok(Resolved::Event(event.unwrap_or(FaultEvent::NoMapping)));
                };
                need.tables([root.missing(page, true), Missing::default()]);
                let object = self.object(m.object)?;
                if object.is_private() && self.no_fork(space).is_err() {
                    return Ok(Resolved::Parked);
                }
                let pages = object.pages.load(SeqCst);
                let number = m.page_number(page);
                let mut index = object.index.lock(at.cpu, at.mask, at.hook);
                at.hook.yield_at("vm_object");
                let code = object.code.load(SeqCst);
                let (new, shared) = match page_at(&index, pages, number, &mut need) {
                    Page::Nothing => (true, false),
                    Page::Here(frame) => (false, self.hardware.is_shared(frame)),
                    Page::Away | Page::Leaving(_) => return Ok(Resolved::Parked),
                };
                let committed = new && code == NO_CODE;
                let copies = shared && access == Access::Write;
                if committed || copies {
                    need.frame = Some(RegionKey(Key::unpack(object.home.load(SeqCst))));
                }
                if supply.covers(&need) {
                    if copies {
                        self.hold(space, m.object)?;
                    }
                    let place = (space.place(), slot);
                    let entry = index_at(page, 1);
                    let leaf = root.split(place, page, true, &self.hardware, supply);
                    let slots = slots_at(&mut index, pages, number, supply);
                    let here = &mut slots[index_slot(number, 0)];
                    if copies {
                        if let Some(leaf) = leaf {
                            self.hardware.clear(&mut leaf.own, entry);
                        }
                        if let Page::Here(frame) = mem::replace(here, Page::Away) {
                            away = Some((m.object, number, frame));
                        }
                    } else {
                        let frame = match new {
                            true if committed => supply.frame.take(),
                            true => self.hardware.code(code + number),
                            false => None,
                        };
                        if let Some(frame) = frame {
                            *here = Page::Here(frame);
                        }
                        if let (Some(leaf), Page::Here(frame)) = (leaf, &*here) {
                            let kept = shared && m.perm.writable();
                            let perm = if kept { Perm::R } else { m.perm };
                            self.hardware.install(&mut leaf.own, entry, frame, perm);
                        }
                        self.effect(at, Step::Answer);
                        if let (Some(touch), Page::Here(frame)) = (&mut touch, &*here) {
                            touch(&self.hardware, frame);
                        }
                        return Ok(Resolved::Mapped { committed });
                    }
                }
            }
            if let Some((object, number, frame)) = away {
                let done = self.replace(at, space, page, (object, number), frame, supply)?;
                // For somebody who wants to touch it, the page is there to write to now.
                if done && touch.is_none() {
                    return Ok(Resolved::Mapped { committed: false });
                }
                continue;
            }
            match self.get(at.hook, home, &need, supply, alloc) {
                // The mapping, its object and the region of that have gone since,
                // or else the space has, which the lock finds out.
                Err(VmError::Stale) => {}
                got => got?,
            }
        }
    }

    /// The space and the object stay while a call has a page of the object.
    fn hold(&self, space: SpaceKey, object: ObjectKey) -> Result<(), VmError> {
        let cell = self.space(space)?;
        let word = &self.object(object)?.word;
        cell.word.join(space.0, HOLD, MAX_HOLDS, false)?;
        word.join(object.0, MAPPING, MAX_OBJECT_MAPPINGS as u64, true)
            .inspect_err(|_| cell.word.leave(HOLD))
    }

    /// Give a page that is [`Page::Away`] a copy of its `frame`. The answer is
    /// whether it is still mapped there for writing. If not, it has the old frame
    /// again, and nothing has changed.
    fn replace<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        page: u64,
        (object, number): (ObjectKey, u64),
        mut frame: H::Frame,
        supply: &mut Supply<H>,
    ) -> Result<bool, VmError> {
        let slot = root_slot(page);
        let cell = self.object(object)?;
        let word = &self.space(space)?.word;
        at.hook.yield_at("vm_copy");
        if let Some(new) = &mut supply.frame {
            self.hardware.copy(&frame, new);
        }
        self.hardware.flush(at, space.place(), (page, page + PAGE));
        let mut done = false;
        {
            let mut roots = self.lock(at, space, (slot, slot), true)?;
            let (_, root) = roots.iter_mut().next().ok_or(VmError::Stale)?;
            let pages = cell.pages.load(SeqCst);
            let mut index = cell.index.lock(at.cpu, at.mask, at.hook);
            at.hook.yield_at("vm_object");
            // Others can have unmapped or protected the page. The end of the space takes
            // this lock after it has begun, and finds what is here.
            let same = |m: &&Mapping| {
                m.object == object && m.page_number(page) == number && m.perm.writable()
            };
            let perm = root.at(page).filter(same).map(|m| m.perm);
            let has_leaf = root.missing(page, true).iter().all(Option::is_none);
            let none = &mut Supply::new();
            if has_leaf
                && let Some(perm) = perm
                && let Some(new) = &mut supply.frame
                && let Some(leaf) =
                    root.split((space.place(), slot), page, true, &self.hardware, none)
            {
                mem::swap(new, &mut frame);
                self.hardware
                    .install(&mut leaf.own, index_at(page, 1), &frame, perm);
                self.effect(at, Step::Answer);
                done = true;
            }
            slots_at(&mut index, pages, number, none)[index_slot(number, 0)] = Page::Here(frame);
        }
        // The old frame, which nobody here reads any more, or the copy, which nobody
        // needs. It is no page of zeros now, so the next try gets another one.
        if let (Some(frame), Some(payer)) = (supply.frame.take(), supply.payer) {
            self.give_frame(frame, payer);
        }
        self.leave_object(object);
        word.leave(HOLD);
        self.hardware.reclaim(at);
        Ok(done)
    }

    /// The mapping at an address.
    pub fn mapping_at<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        addr: u64,
    ) -> Result<Option<Mapping>, VmError> {
        let slot = self.slot_for(space, addr)?;
        let roots = self.lock(at, space, (slot, slot), false)?;
        Ok(roots.iter().find_map(|(_, root)| root.at(addr)).copied())
    }

    /// Some mapping of this region in this root slot.
    fn find<M: IrqMask>(
        &self,
        at: At<'_, M>,
        (place, slot): (usize, usize),
        region: RegionKey,
    ) -> Option<(SpaceKey, Span)> {
        let cell = self.spaces.get(place)?;
        at.hook.yield_at("vm_lock");
        let here = slot.checked_sub(cell.first_root())?;
        let root = cell.roots.get(here)?.lock(at.cpu, at.mask, at.hook);
        at.hook.yield_at("vm_find");
        let key = SpaceKey(Key {
            place: place as u32,
            generation: cell.word.read().generation(),
        });
        let found = root.live(root_span(slot)).find(|m| m.region == region)?;
        Some((key, found.span()))
    }

    /// Close a region: remove its mappings from every space, but not more than `most`
    /// in one call, which should not be 0. `Busy` without any change while it is home
    /// to a space or an object, or while another call has a page that it pays for.
    /// `Busy` also if another CPU is still removing one of its mappings. The region
    /// stays closed then, and the caller calls again. This waits for the CPUs with a
    /// program in a space from which it removes something, and for all of them if
    /// pages that were sealed are on their way back to the pool.
    pub fn region_close<M: IrqMask>(
        &self,
        at: At<'_, M>,
        region: RegionKey,
        most: usize,
        alloc: &mut AllocBudget,
    ) -> Result<Slice<()>, VmError> {
        let cell = self.region(region)?;
        if cell.word.close(region.0, |seen| seen.holds() != 0)? {
            self.effect(at, Step::Closed);
        }
        let mut steps = 0;
        let slots = (0..).zip(self.spaces.as_slice()).flat_map(|(place, cell)| {
            // A space with a mapping of this region has been there since before the close.
            let (start, end) = (cell.start.load(SeqCst), cell.end.load(SeqCst));
            let (first, last) = roots_of((start, end.max(start + 1)));
            (first..=last).map(move |slot| (place, slot))
        });
        for slot in slots {
            if cell.word.read().mappings() == 0 {
                break;
            }
            while let Some((space, span)) = self.find(at, slot, region) {
                if steps == most {
                    return Slice::stopped(steps, VmError::Busy);
                }
                match self.take_out(at, space, span, Which::Mapping(region), alloc) {
                    Ok(done) => steps += usize::from(done),
                    // The space has gone meanwhile, and the mapping with it.
                    Err(VmError::Stale) => {}
                    Err(error) => return Slice::stopped(steps, error),
                }
            }
        }
        if let Err(error) = cell.word.finish(region.0) {
            return Slice::stopped(steps, error);
        }
        self.effect(at, Step::Answer);
        cell.word.free();
        Ok(Slice {
            steps,
            end: Some(()),
        })
    }

    /// Destroy an address space with all its mappings. One call takes at most `most` steps, which
    /// should not be 0. A step empties one page table of the last level at most, takes out those
    /// tables that have nothing left, and flushes. If the root slot has no table any more, the
    /// records of up to [`RECORDS_IN_A_STEP`] of its mappings go too. This asks for no memory.
    ///
    /// `Busy` at once while a program is inside or the space stands still, and also if another CPU
    /// is still removing something there. The space stays closed then, so no program comes in any
    /// more, and the caller calls again. Any CPU can go on where another one has stopped. This waits
    /// for no program.
    pub fn space_destroy<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        most: usize,
    ) -> Result<Slice<Gone>, VmError> {
        let cell = self.space(space)?;
        if cell.word.close(space.0, |_| false)? {
            self.effect(at, Step::Closed);
        }
        // Whoever comes in from here on is told that the space is not open.
        if self.hardware.is_visited(at, space.place()) {
            return Err(VmError::Busy);
        }
        let facts = self.facts(space)?;
        let (home, (first, last)) = (facts.home, roots_of((facts.start, facts.end)));
        let mut steps = 0;
        // A mapping counts by its record in the first of its root slots, so that slot comes last.
        for slot in (first..=last).rev() {
            if cell.word.read().mappings() == 0 {
                break;
            }
            loop {
                match self.end_slot(at, (space, home), slot, steps < most) {
                    Ok(true) => steps += 1,
                    Ok(false) => break,
                    Err(error) => return Slice::stopped(steps, error),
                }
            }
        }
        if let Err(error) = cell.word.finish(space.0) {
            return Slice::stopped(steps, error);
        }
        self.effect(at, Step::Answer);
        self.hardware.close(at, space.place());
        let areas = 1 + Self::clear_areas(at, cell);
        cell.word.free();
        self.payer(home).refund(areas * AREA_BYTES + PAGE);
        self.payer(home).leave(HOLD, at.hook);
        Ok(Slice {
            steps,
            end: Some(Gone(space)),
        })
    }

    /// One step of the end of a closing space in this root slot, or `Busy` if there is one and the
    /// caller may not take it. The answer is whether there was one.
    ///
    /// Nobody brings a table or a mapping into a closing space, so the tree of tables only gets
    /// smaller, and what is left of it says how far the end has come. The records stay until nothing
    /// hangs from the root slot and a flush has come since. Another CPU can still have a table of it
    /// in hand then. It keeps the pages of its cleared entries, and this CPU's hold keeps the space.
    fn end_slot<M: IrqMask>(
        &self,
        at: At<'_, M>,
        (space, home): (SpaceKey, RegionKey),
        slot: usize,
        may: bool,
    ) -> Result<bool, VmError> {
        let (word, here) = (&self.space(space)?.word, root_span(slot));
        let mut gone = Chain::default();
        let is_bare = {
            let mut roots = self.lock(at, space, (slot, slot), true)?;
            // One that begins later finds the space closed before it reads anything.
            self.no_fork(space)?;
            let (_, root) = roots.iter_mut().next().ok_or(VmError::Stale)?;
            if root.used == 0 && root.live(here).next().is_none() {
                return Ok(false);
            }
            if !may {
                return Err(VmError::Busy);
            }
            word.join(space.0, HOLD, MAX_HOLDS, true)?;
            let mut how = Sweep::TakeOut(&mut gone);
            root.slot(space.place(), slot)
                .sweep(LEVELS, here.0, here, &self.hardware, &mut how);
            root.used == 0
        };
        // It also covers what another CPU has taken out before and not flushed yet.
        self.hardware.flush(at, space.place(), here);
        self.give_tables(home, &mut gone);
        // Another CPU can have ended the records meanwhile, and then a sealed object. Its pages
        // had their last entries in these tables.
        self.hardware.reclaim(at);
        let done = if is_bare {
            self.end_records(at, space, slot)
        } else {
            Ok(())
        };
        word.leave(HOLD);
        done.map(|()| true)
    }

    /// Take records of mappings out of a root slot of a closing space, which has no table any more
    /// and has been flushed since. The caller is counted in the space.
    fn end_records<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        slot: usize,
    ) -> Result<(), VmError> {
        let word = &self.space(space)?.word;
        let mut roots = self.lock(at, space, (slot, slot), true)?;
        for (_, root) in roots.iter_mut() {
            let mut left = RECORDS_IN_A_STEP;
            for place in 0..root.entries.len() {
                let Some(entry) = root.entries.get_mut(place) else {
                    continue;
                };
                let Some(Entry::Live(m)) = *entry else {
                    continue;
                };
                if left == 0 {
                    break;
                }
                left -= 1;
                *entry = None;
                // Its records in the later root slots have gone before.
                if root_slot(m.start) == slot {
                    let (start, end) = m.span();
                    self.effect(at, Step::Removed { space, start, end });
                    self.leave_mapping(m.region, m.object, at.hook);
                    word.leave(MAPPING);
                }
            }
        }
        Ok(())
    }

    /// Take the records of all areas out of a space that this call has to itself. The answer
    /// is how many areas there were besides the whole space.
    fn clear_areas<M: IrqMask>(at: At<'_, M>, cell: &SpaceCell<H::Table>) -> u64 {
        // Nobody makes one any more, and most spaces never had one.
        if cell.areas.load(SeqCst) == 1 {
            return 0;
        }
        let mut gone = 0;
        for (slot, root) in (cell.first_root()..).zip(cell.roots.as_slice()) {
            at.hook.yield_at("vm_lock");
            let mut root = root.lock(at.cpu, at.mask, at.hook);
            for place in 0..root.entries.len() {
                if let Some(entry) = root.entries.get_mut(place)
                    && let Some(Entry::Area(a)) = *entry
                {
                    gone += u64::from(root_slot(a.start) == slot);
                    *entry = None;
                }
            }
        }
        gone
    }

    /// Let a program run in a space. `enter` gets the machine, the place of the
    /// space and a question. It has to ask that as soon as the others can see that
    /// its CPU is inside, and may go on only if the answer is yes: `space` is still
    /// the one in this place, and it is open. A teardown first makes the answer no,
    /// and it goes on only once nobody is inside. So no program ever runs in the space
    /// that has the place after this one. `None` also if the space has gone.
    pub fn enter<R>(
        &self,
        space: SpaceKey,
        enter: impl FnOnce(&H, usize, &dyn Fn() -> bool) -> Option<R>,
    ) -> Option<R> {
        let word = &self.space(space).ok()?.word;
        let is_open = || {
            let seen = word.read();
            seen.is(space.0) && seen.state() == LIVE
        };
        enter(&self.hardware, space.place(), &is_open)
    }

    /// Let the mappings of a space and its private pages stay as they are, until
    /// [`Self::let_go`]. A call that is under way still comes to its end, and
    /// [`Self::fork`] waits for that. `Busy` if somebody else has the space like this.
    pub fn hold_still<M: IrqMask>(&self, at: At<'_, M>, space: SpaceKey) -> Result<Still, VmError> {
        let cell = self.space(space)?;
        let seen = cell.word.read();
        if !seen.is(space.0) || seen.state() != LIVE {
            return Err(VmError::Stale);
        }
        // Whoever comes too late does not get counted, or `fork` would wait for it.
        self.no_fork(space)?;
        at.hook.yield_at("vm_still");
        // Counted first: then the space keeps its place, so the mark is not that of the next one.
        cell.word.join(space.0, HOLD, MAX_HOLDS, false)?;
        at.hook.yield_at("vm_still");
        if cell.forking.swap(true, SeqCst) {
            cell.word.leave(HOLD);
            return Err(VmError::Busy);
        }
        Ok(Still(space))
    }

    /// The opposite of [`Self::hold_still`], on the core that gave the [`Still`]. It does not fail there,
    /// because the space keeps its place until now.
    pub fn let_go<M: IrqMask>(&self, at: At<'_, M>, still: Still) -> Result<(), VmError> {
        let cell = self.space(still.0)?;
        cell.forking.store(false, SeqCst);
        at.hook.yield_at("vm_still");
        cell.word.leave(HOLD);
        Ok(())
    }

    /// Make a space with the same areas, mappings and contents. `region` is its
    /// home and has its mappings. A private object gets a second one with the same
    /// home, and the two share their frames until one of them writes. `Busy` while
    /// a call that began before the space stood still changes a mapping or copies a
    /// page there. The space stands still after this too, whatever the answer is.
    pub fn fork<M: IrqMask>(
        &self,
        at: At<'_, M>,
        still: &mut Still,
        region: RegionKey,
        alloc: &mut AllocBudget,
    ) -> Result<Forked, VmError> {
        let mut made = None;
        let done = self.fork_marked(at, still.0, region, &mut made, alloc);
        match (made, done) {
            (Some(forked), Ok(())) => Ok(forked),
            (Some(forked), Err(error)) => self.take_back(at, forked).and(Err(error)),
            (None, done) => done.and(Err(VmError::Stale)),
        }
    }

    /// `made` gets the new space as soon as there is one, also if the rest is refused.
    #[inline(never)]
    fn fork_marked<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        region: RegionKey,
        made: &mut Option<Forked>,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let facts = self.facts(space)?;
        let (areas, mappings) = self.freeze(at, space, &facts, alloc)?;
        let last = self.space(space)?.tickets.load(SeqCst);
        let forked = made.insert(Forked {
            space: self.space_create(region, facts.start, facts.end)?,
            objects: Vec::new(),
            old: space,
            last,
        });
        // Each area and each mapping keeps its number, so parts of one map can become one again
        // there too. What the new space makes itself gets later ones.
        self.space(forked.space)?.tickets.fetch_max(last, SeqCst);
        self.fill_fork(at, (&areas, &mappings), region, forked, alloc)?;
        // Its contents are still those of the freeze, so this is the moment.
        if self.space(space)?.word.read().state() != LIVE {
            return Err(VmError::Stale);
        }
        let child = forked.space;
        self.effect(at, Step::Forked { child });
        Ok(())
    }

    /// What a refused fork has made goes again. On the stack this lies beside the frame of
    /// [`VmCore::fork_marked`] and not on top of it.
    #[inline(never)]
    fn take_back<M: IrqMask>(&self, at: At<'_, M>, forked: Forked) -> Result<(), VmError> {
        // Nobody knows the new space, so no call and no program needs it. But a CPU with the key of a
        // space that had this place before can look in. It is told that this is another one, and
        // leaves at once, with its interrupts masked until then.
        let gone = loop {
            match self.space_destroy(at, forked.space, usize::MAX) {
                Err(VmError::Busy) => at.hook.yield_at("vm_shootdown"),
                gone => break gone?,
            }
        };
        gone.end.ok_or(VmError::Busy)?;
        for (_, object) in forked.objects {
            let gone = self.object_destroy(at, object, usize::MAX)?;
            gone.end.ok_or(VmError::Busy)?;
        }
        Ok(())
    }

    /// Every area and every mapping of a space that stands still. When this returns, no CPU
    /// has a translation of a private page there, and none gets one before [`Self::let_go`].
    fn freeze<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        facts: &Facts,
        alloc: &mut AllocBudget,
    ) -> Result<(Vec<Area>, Vec<Mapping>), VmError> {
        let (first, last) = roots_of((facts.start, facts.end));
        // A call that saw no mark has left its lock when this has had it, and later
        // ones see the mark. So what is counted here stays as it is.
        let (mut most, mut most_areas) = (0, 0);
        for slot in first..=last {
            let roots = self.lock(at, space, (slot, slot), false)?;
            for (_, root) in roots.iter() {
                let here = root.live(root_span(slot));
                most += here.filter(|m| root_slot(m.start) == slot).count();
                let here = root.areas(root_span(slot));
                most_areas += here.filter(|a| root_slot(a.start) == slot).count();
            }
        }
        let mut areas: Vec<Area> = room_for(most_areas, alloc)?;
        let mut mappings: Vec<Mapping> = room_for(most, alloc)?;
        for slot in first..=last {
            let roots = self.lock(at, space, (slot, slot), false)?;
            for (_, root) in roots.iter() {
                let here = root.areas(root_span(slot));
                for a in here.filter(|a| root_slot(a.start) == slot) {
                    // Nothing may be allocated under the lock.
                    if areas.len() == most_areas {
                        return Err(VmError::Busy);
                    }
                    areas.push(*a);
                }
                let here = root.live(root_span(slot));
                for m in here.filter(|m| root_slot(m.start) == slot) {
                    if mappings.len() == most {
                        return Err(VmError::Busy);
                    }
                    mappings.push(*m);
                }
            }
        }
        // One hold is that of the `Still`.
        if self.space(space)?.word.read().holds() != 1 {
            return Err(VmError::Busy);
        }
        // A partially-sealed shared object cannot safely be mapped into two
        // spaces at once (replace() only flushes the faulting space).
        for m in &mappings {
            let cell = self.object(m.object)?;
            if !cell.is_private() && cell.partial_seal.load(SeqCst) {
                return Err(VmError::Busy);
            }
        }
        // Also what should be read-only: a protect may still be running.
        for m in &mappings {
            if self.object(m.object)?.is_private() {
                self.sweep(at, space, m.span(), Sweep::Clear)?;
            }
        }
        self.hardware
            .flush(at, space.place(), (facts.start, facts.end));
        Ok((areas, mappings))
    }

    fn fill_fork<M: IrqMask>(
        &self,
        at: At<'_, M>,
        (areas, mappings): (&[Area], &[Mapping]),
        region: RegionKey,
        forked: &mut Forked,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let space = forked.space;
        // In the order of their numbers, so each comes after the one in which it was made.
        let mut last = WHOLE;
        while let Some(area) = areas.iter().filter(|a| last < a.id).min_by_key(|a| a.id) {
            self.put_area(at, space, area, alloc)?;
            last = area.id;
        }
        forked.objects = room_for(mappings.len(), alloc)?;
        for m in mappings {
            let known = forked.objects.iter().find(|(old, _)| *old == m.object);
            let object = if let Some((_, copy)) = known {
                *copy
            } else if self.object(m.object)?.is_private() {
                let copy = self.fork_object(at, m.object, space, alloc)?;
                forked.objects.push((m.object, copy));
                copy
            } else {
                m.object
            };
            let mapping = Mapping {
                object,
                region,
                ..*m
            };
            // Of all areas around it, the one in which it lies has the highest number.
            let around = areas.iter().filter(|a| a.contains(m.span()));
            let area = around
                .max_by_key(|a| a.id)
                .map_or(space.area(), |a| AreaKey {
                    space,
                    id: a.id,
                    start: a.start,
                });
            let mut supply = Supply::new();
            let done = self.publish(at, area, region, &mapping, false, &mut supply, alloc);
            self.give_back(at.hook, supply);
            done?;
        }
        Ok(())
    }

    /// A private object for `owner` with the frames of `source`, whose space
    /// stands still.
    fn fork_object<M: IrqMask>(
        &self,
        at: At<'_, M>,
        source: ObjectKey,
        owner: SpaceKey,
        alloc: &mut AllocBudget,
    ) -> Result<ObjectKey, VmError> {
        let cell = self.object(source)?;
        let home = RegionKey(Key::unpack(cell.home.load(SeqCst)));
        let pages = cell.pages.load(SeqCst);
        let mut index = None;
        let made = self
            .share_pages(at, cell, home, &mut index, alloc)
            .and_then(|()| self.object_create(home, pages, Some(owner)));
        match made {
            Ok((copy, _)) => {
                *self.object(copy)?.index.lock(at.cpu, at.mask, at.hook) = index;
                Ok(copy)
            }
            Err(error) => {
                self.give_index(index, home);
                Err(error)
            }
        }
    }

    /// Give each frame of an object one holder more, one node at a time.
    fn share_pages<M: IrqMask>(
        &self,
        at: At<'_, M>,
        cell: &ObjectCell<H::Frame>,
        home: RegionKey,
        index: &mut Option<Hung<Index<H::Frame>>>,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let pages = cell.pages.load(SeqCst);
        let mut from = 0;
        loop {
            let first = {
                let source = cell.index.lock(at.cpu, at.mask, at.hook);
                next_node(&source, pages, from).map(|(first, _)| first)
            };
            let Some(first) = first else {
                return Ok(());
            };
            let mut need = Need::default();
            page_at(index, pages, first, &mut need);
            let mut supply = Supply::new();
            self.get(at.hook, home, &need, &mut supply, alloc)?;
            let slots = slots_at(index, pages, first, &mut supply);
            let source = cell.index.lock(at.cpu, at.mask, at.hook);
            for (page, slot) in (first..).zip(slots) {
                if let Page::Here(frame) = page_at(&source, pages, page, &mut need) {
                    *slot = Page::Here(self.hardware.share(frame));
                }
            }
            from = first + FANOUT_4K as u64;
        }
    }
}

/// What is below a root slot, whose first address is `base`: check the companions, and let `visit`
/// judge each slot without a table below it, by its entry in a leaf table, its addresses and its
/// owner. The answer is the number of tables.
fn count_tables<T>(
    first: &Table<T>,
    base: u64,
    visit: &mut impl FnMut(Option<(&T, usize)>, Span, Owner) -> bool,
) -> Option<u64> {
    let (mut tables, mut at) = (0, base);
    while at < base + slot_span(LEVELS) {
        // Down to the last table that has this address.
        let (mut table, mut level) = (first, LEVELS - 1);
        loop {
            // Each table is looked at once, when its first address comes.
            if at.is_multiple_of(slot_span(level + 1)) {
                if !counts_right(table) {
                    return None;
                }
                tables += 1;
            }
            let Some(Some(below)) = table.below.get(index_at(at, level)) else {
                break;
            };
            table = below;
            level -= 1;
        }
        // All slots up to the next one with a table below it.
        let width = slot_span(level);
        for index in index_at(at, level)..FANOUT_4K {
            if matches!(table.below.get(index), Some(Some(_))) {
                break;
            }
            let entry = (level == 1).then_some((&table.own, index));
            if !visit(entry, (at, at + width), table.slots[index]) {
                return None;
            }
            at += width;
        }
    }
    Some(tables)
}

/// Whether a table knows how many of its slots have something. It is not empty, and a slot has an
/// owner or a table below it, not both.
fn counts_right<T>(table: &Table<T>) -> bool {
    let mut used = 0;
    for (index, &owner) in table.slots.iter().enumerate() {
        let is_link = matches!(table.below.get(index), Some(Some(_)));
        if is_link && owner != 0 {
            return false;
        }
        used += u16::from(is_link || owner != 0);
    }
    used == table.used && used != 0
}

/// How many frames of an object `visit` accepts. `None` if a page is away.
fn count_frames<F>(
    index: &Option<Hung<Index<F>>>,
    pages: u64,
    visit: &mut impl FnMut(&F) -> bool,
) -> Option<u64> {
    let (mut count, mut from) = (0, 0);
    while let Some((first, node)) = next_node(index, pages, from) {
        for page in &node.slots {
            count += match page {
                Page::Nothing => 0,
                Page::Here(frame) => u64::from(visit(frame)),
                Page::Away | Page::Leaving(_) => return None,
            };
        }
        from = first + FANOUT_4K as u64;
    }
    Some(count)
}

/// Every mapping of a space once, by its record in its first root slot.
fn each_mapping<T>(cell: &mut SpaceCell<T>, mut visit: impl FnMut(&Mapping)) {
    for slot in cell.root_slots() {
        if let Some(root) = cell.root_mut(slot) {
            let first = root.live(root_span(slot));
            first
                .filter(|m| root_slot(m.start) == slot)
                .for_each(&mut visit);
        }
    }
}

/// Every area of a space once, except the whole space, by its record in its first root slot.
fn each_area<T>(cell: &mut SpaceCell<T>, mut visit: impl FnMut(&Area)) {
    for slot in cell.root_slots() {
        if let Some(root) = cell.root_mut(slot) {
            let first = root.areas(root_span(slot));
            first
                .filter(|a| root_slot(a.start) == slot)
                .for_each(&mut visit);
        }
    }
}

/// Check the areas of a space against each other, their count and the mappings.
fn census_areas<T>(cell: &mut SpaceCell<T>) -> Result<(), &'static str> {
    let mut count = 0;
    each_area(cell, |_| count += 1);
    let live = cell.word.read().state() == LIVE;
    if count != 0 && !live || live && cell.areas.load(SeqCst) != 1 + count {
        return Err("a space counts its areas wrong");
    }
    for slot in cell.root_slots() {
        let entries = cell.root_mut(slot).map_or(0, |root| root.entries.len());
        for at in 0..entries {
            let root = cell.root_mut(slot).ok_or("a root slot is missing")?;
            let Some(Some(Entry::Area(a))) = root.entries.get(at).copied() else {
                continue;
            };
            if !root.live(a.span()).all(|m| a.contains(m.span())) {
                return Err("an area and a mapping share a part");
            }
            // Each root slot that it reaches has one record of it, and no other one has.
            let (first, last) = roots_of(a.span());
            let copies = |root: &Root<T>| root.areas(a.span()).filter(|b| **b == a).count();
            if !(first..=last).contains(&slot)
                || !(first..=last).all(|slot| cell.root_mut(slot).is_some_and(|r| copies(r) == 1))
            {
                return Err("the records of an area differ");
            }
            // The areas around it were there before it, and the last one of them is its parent.
            let (mut parent, mut shares): (Option<Area>, bool) = (None, false);
            each_area(cell, |b| {
                if b.id < a.id && overlaps(a.span(), b.span()) {
                    shares |= !b.contains(a.span());
                    if parent.is_none_or(|parent| parent.id < b.id) {
                        parent = Some(*b);
                    }
                }
            });
            if shares {
                return Err("two areas share a part");
            }
            if parent.map_or(WHOLE, |parent| parent.id) != a.parent {
                return Err("an area lies in another one than it was made in");
            }
            if parent.is_some_and(|parent| !parent.rights.contains(a.rights)) {
                return Err("an area allows more than the one around it");
            }
        }
    }
    Ok(())
}

impl<H: Hardware> VmCore<H> {
    /// Check every count, charge and table against the mappings and areas alone, while no
    /// call is running and none was given up. `shows` says whether an entry of a
    /// leaf table translates to nothing, or to this frame with this permission.
    /// `is_first` sees every holder of every page once, and says whether it is the
    /// first one of its page. The caller compares how many there were.
    pub fn census(
        &mut self,
        shows: impl Fn(&H::Table, usize, Option<(&H::Frame, Perm)>) -> bool,
        mut is_first: impl FnMut(&H::Frame) -> bool,
    ) -> Result<(), &'static str> {
        let settled = |word: &Word| matches!(word.read().state(), FREE | LIVE);
        for place in 0..self.regions.len() {
            let (key, charged) = {
                let cell = &self.regions.as_slice()[place];
                if !settled(&cell.word) {
                    return Err("a region is half closed");
                }
                let generation = cell.word.read().generation();
                let place = place as u32;
                let key = RegionKey(Key { place, generation });
                (key, cell.charged.load(SeqCst))
            };
            let (mut mappings, mut holds, mut bytes) = (0, 0, 0);
            for at in 0..self.spaces.len() {
                let Some(cell) = self.spaces.get_mut(at) else {
                    continue;
                };
                each_mapping(cell, |m| mappings += u64::from(m.region == key));
                let live = cell.word.read().state() == LIVE;
                if live && cell.home.load(SeqCst) == key.0.pack() {
                    holds += 1;
                    bytes += AREA_BYTES + PAGE;
                    each_area(cell, |_| bytes += AREA_BYTES);
                    for slot in cell.root_slots() {
                        let root = cell.root_mut(slot).ok_or("a root slot is missing")?;
                        if let Some(first) = &root.below {
                            let base = root_span(slot).0;
                            let tables = count_tables(first, base, &mut |_, _, _| true);
                            bytes += PAGE * tables.ok_or("a page table is empty or miscounted")?;
                        }
                    }
                }
            }
            for at in 0..self.objects.len() {
                if let Some(cell) = self.objects.get_mut(at)
                    && cell.word.read().state() == LIVE
                    && cell.home.load(SeqCst) == key.0.pack()
                {
                    holds += 1;
                    let pages = cell.pages.load(SeqCst);
                    let frames = count_frames(cell.index.get_mut(), pages, &mut is_first);
                    let frames = frames.ok_or("a page is away")?;
                    if cell.code.load(SeqCst) == NO_CODE {
                        bytes += PAGE * frames;
                    }
                }
            }
            let seen = self.regions.as_slice()[place].word.read();
            if (seen.mappings(), seen.holds()) != (mappings, holds) {
                return Err("a region counts wrong");
            }
            if charged != bytes + mappings * MAPPING_BYTES {
                return Err("a region is charged wrong");
            }
        }
        for place in 0..self.objects.len() {
            let seen = {
                let cell = &self.objects.as_slice()[place];
                if !settled(&cell.word) {
                    return Err("an object is half destroyed");
                }
                cell.word.read()
            };
            let generation = seen.generation();
            let key = ObjectKey(Key {
                place: place as u32,
                generation,
            });
            let mut mappings = 0;
            for at in 0..self.spaces.len() {
                if let Some(cell) = self.spaces.get_mut(at) {
                    each_mapping(cell, |m| mappings += u64::from(m.object == key));
                }
            }
            if (seen.mappings(), seen.holds()) != (mappings, 0) {
                return Err("an object counts wrong");
            }
        }
        for place in 0..self.spaces.len() {
            self.census_space(place, &shows)?;
        }
        Ok(())
    }

    fn census_space(
        &mut self,
        place: usize,
        shows: impl Fn(&H::Table, usize, Option<(&H::Frame, Perm)>) -> bool,
    ) -> Result<(), &'static str> {
        let Self {
            spaces,
            objects,
            hardware,
            ..
        } = self;
        let cell = spaces.get_mut(place).ok_or("a space is missing")?;
        if cell.forking.load(SeqCst) {
            return Err("a space still stands still");
        }
        census_areas(cell)?;
        let seen = cell.word.read();
        let mut mappings = 0;
        each_mapping(cell, |_| mappings += 1);
        if (seen.mappings(), seen.holds()) != (mappings, 0) {
            return Err("a space counts wrong");
        }
        if seen.state() != LIVE && (seen.state() != FREE || mappings != 0) {
            return Err("a space is half destroyed");
        }
        for slot in cell.root_slots() {
            let here = root_span(slot);
            let root = cell.root_mut(slot).ok_or("a root slot is missing")?;
            if root.fenced((0, u64::MAX)) {
                return Err("a fence is left");
            }
            let live = || root.live((0, u64::MAX));
            let part = |m: &Mapping| (m.start.max(here.0), m.end.min(here.1));
            if live().any(|m| part(m).0 >= part(m).1) {
                return Err("a root slot has a record of a mapping elsewhere");
            }
            let mapped: u64 = live().map(|m| part(m).1 - part(m).0).sum();
            let mut owned = 0;
            let mut visit = |entry: Option<(&H::Table, usize)>, span: Span, owner: Owner| {
                let named = (owner as usize).checked_sub(1);
                let m = match named.map(|at| root.entries.get(at)) {
                    None => None,
                    Some(Some(Some(Entry::Live(m)))) if m.start <= span.0 && span.1 <= m.end => {
                        owned += span.1 - span.0;
                        Some(m)
                    }
                    Some(_) => return false,
                };
                let Some((table, index)) = entry else {
                    return true;
                };
                if shows(table, index, None) {
                    return true;
                }
                let object = m.and_then(|m| objects.get_mut(m.object.0.place as usize));
                m.zip(object).is_some_and(|(m, object)| {
                    let (pages, private) = (object.pages.load(SeqCst), object.is_private());
                    let single_holder = private || object.partial_seal.load(SeqCst);
                    let need = &mut Need::default();
                    let page = page_at(object.index.get_mut(), pages, m.page_number(span.0), need);
                    let Page::Here(frame) = page else {
                        return false;
                    };
                    let writes = m.perm.writable();
                    // The last holder can still have it read-only from before.
                    single_holder && writes && shows(table, index, Some((frame, Perm::R)))
                        || !(writes && hardware.is_shared(frame))
                            && shows(table, index, Some((frame, m.perm)))
                })
            };
            let good = match &root.below {
                Some(first) => {
                    root.owner == 0
                        && root.used == 1
                        && count_tables(first, here.0, &mut visit).is_some()
                }
                None => root.used == u16::from(root.owner != 0) && visit(None, here, root.owner),
            };
            if !good {
                return Err("a page table disagrees with the mappings");
            }
            // The mappings of a space do not overlap if each page has its owner.
            if owned != mapped {
                return Err("a page of a mapping has no owner, or two");
            }
        }
        for slot in cell.root_slots() {
            let copies = |at: usize, cell: &mut SpaceCell<H::Table>, m: &Mapping| {
                let root = cell.root_mut(at);
                root.is_some_and(|root| root.live(m.span()).any(|other| other == m))
            };
            let root = cell.root_mut(slot).ok_or("a root slot is missing")?;
            for at in 0..root.entries.len() {
                let root = cell.root_mut(slot).ok_or("a root slot is missing")?;
                let Some(Some(Entry::Live(m))) = root.entries.get(at).copied() else {
                    continue;
                };
                let (first, last) = roots_of(m.span());
                if !(first..=last).all(|other| copies(other, cell, &m)) {
                    return Err("the records of a mapping differ");
                }
            }
        }
        Ok(())
    }
}

/// What a copy does with a page that it has reached.
type Touch<'a, H> = &'a mut dyn FnMut(&H, &<H as Hardware>::Frame);
/// The same for one page of many: where the bytes begin in it, and which they are.
type TouchPart<'a, H> = &'a mut dyn FnMut(&H, &<H as Hardware>::Frame, usize, Range<usize>);

/// The pages that `len` bytes from `start` on meet: the number of each, where the bytes
/// begin in it, and which of them are there. It ends before an address that no number
/// can name.
fn parts(start: u64, len: usize) -> impl Iterator<Item = (u64, usize, Range<usize>)> {
    let mut done = 0;
    core::iter::from_fn(move || {
        let here = start.checked_add(done as u64).filter(|_| done < len)?;
        let first = (here % PAGE) as usize;
        let part = done..len.min(done + PAGE as usize - first);
        done = part.end;
        Some((here / PAGE, first, part))
    })
}

/// What is left of a mapping on both sides of `span`, if any of that is `here`.
fn halves(m: &Mapping, span: Span, here: Span) -> (Option<Mapping>, Option<Mapping>) {
    let left = Mapping { end: span.0, ..*m };
    let is_here = |start: u64, end: u64| start < end && overlaps((start, end), here);
    (
        is_here(m.start, span.0).then_some(left),
        is_here(span.1, m.end).then(|| m.from(span.1)),
    )
}

const fn allows(perm: Perm, access: Access) -> bool {
    match access {
        Access::Read => !matches!(perm, Perm::None),
        Access::Write => perm.writable(),
        Access::Execute => perm.executable(),
    }
}
