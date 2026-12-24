//! Address spaces that several CPUs change at the same time (`fos-i2be`,
//! `docs/spec/vm.md`, object 12).
//!
//! No lock covers a whole space (C9). Each root slot has its own, and an
//! operation takes those that it needs in ascending order. The rules are those
//! of [`crate::Vm`], which is the reference in `fos-fuzz/tests/nuc05_smp_lab.rs`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed, Ordering::SeqCst};

use fos_frame_sync::{AllocBudget, IrqMask, IrqSpinMutex, IrqSpinMutexGuard, YieldHook};
use fos_nucleus_collections::FallibleVec;

use crate::table::{FANOUT_4K, LEVELS, slot_span};
use crate::{
    AREA_BYTES, Access, FaultEvent, MAPPING_BYTES, MAX_REGION_MAPPINGS, MAX_SPACE_MAPPINGS,
    ObjectKind, PAGE, Perm, Rights, USER_END, USER_START, Vm, VmError, overlaps, span_with_page,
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

/// Where a call runs: its CPU, the interrupt mask of that CPU and the lab's hook.
pub struct At<'a, M: IrqMask> {
    pub cpu: usize,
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
}

/// The page tables, the page pool and the other CPUs, as Frame provides them.
///
/// Only [`Hardware::flush`] may wait for another CPU. All others can be called
/// while a lock is held.
pub trait Hardware {
    /// One page table. Whoever has the value has its page.
    type Table;
    /// One page of memory. Whoever has the value has the page.
    type Frame;

    /// Provide an empty top table for the space in this place.
    fn open(&self, space: usize) -> bool;
    /// No CPU uses that top table any more, and nothing hangs from it.
    fn close(&self, space: usize);
    /// An empty page table from the pool.
    fn take_table(&self) -> Option<Self::Table>;
    fn give_table(&self, table: Self::Table);
    /// A page of zeros from the pool.
    fn take_frame(&self) -> Option<Self::Frame>;
    fn give_frame(&self, frame: Self::Frame);
    /// Let the walk through this entry reach `below`, or nothing.
    fn link(&self, above: Above<'_, Self::Table>, index: usize, below: Option<&Self::Table>);
    /// Let this entry of a leaf table translate to `frame`. An entry that is
    /// already there translates to the same one.
    fn install(&self, leaf: &mut Self::Table, index: usize, frame: &Self::Frame, perm: Perm);
    /// Let this entry of a leaf table translate to nothing.
    fn clear(&self, leaf: &mut Self::Table, index: usize);
    /// Return when no CPU uses a translation of a page in the range that was
    /// cleared before this call, nor walks through a table that was unlinked
    /// before it and stood above such a page.
    fn flush<M: IrqMask>(&self, at: At<'_, M>, space: usize, range: Span);
    /// For a recorder of histories.
    fn took_effect(&self, _cpu: usize, _step: Step) {}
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
}

/// What `map` needs besides the space.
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
    /// `committed` tells whether this fault gave the object its page.
    Mapped {
        committed: bool,
    },
    Event(FaultEvent),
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
}

impl Mapping {
    const fn span(&self) -> Span {
        (self.start, self.end)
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
/// not used it yet. In a space: an unmap that is still running.
const HOLD: u64 = 1 << 16;
const MAX_HOLDS: u64 = (1 << 14) - 1;
/// Spaces and objects leave room for the calls.
const MAX_HOMES: u64 = MAX_HOLDS / 2;
const MAX_OBJECT_MAPPINGS: usize = u16::MAX as usize;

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

    /// One more of `what`, unless there are `most`. Someone who is already
    /// counted here (`counted`) may still join while the place closes.
    fn join(&self, key: Key, what: u64, most: u64, counted: bool) -> Result<(), VmError> {
        let open = |seen: Seen| seen.is(key) && (counted || seen.state() == LIVE);
        let full = |seen: Seen| {
            most <= match what {
                MAPPING => seen.mappings(),
                _ => seen.holds(),
            }
        };
        match self.change(|seen| (open(seen) && !full(seen)).then_some(seen.0 + what)) {
            Ok(_) => Ok(()),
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

/// One value in an allocation of its own.
struct Link<T>(Box<[T]>);

impl<T> Deref for Link<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0[0]
    }
}

impl<T> DerefMut for Link<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0[0]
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
    below: Box<[Option<Link<Self>>]>,
    next: Option<Link<Self>>,
}

/// A page table with its companion. Each slot says which mapping owns all that
/// is below it, by its place in [`Root::entries`] plus one, or 0.
type Table<T> = Node<u32, T>;
/// The pages of an object. Only the last level has slots.
type Index<F> = Node<Option<F>, ()>;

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
        Ok(Link(cell.into_boxed_slice()))
    }
}

impl<T> Link<Table<T>> {
    /// Only the page table is left. The companion goes back to the heap.
    fn into_own(self) -> T {
        let mut cell = self.0.into_vec();
        cell.pop().expect("a link has one node").own
    }
}

/// Nodes that are not in a tree, without memory of its own.
struct Chain<S, X> {
    first: Option<Link<Node<S, X>>>,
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
        self.first = Some(node);
        self.len += 1;
    }

    fn pop(&mut self) -> Option<Link<Node<S, X>>> {
        let mut node = self.first.take()?;
        self.first = node.next.take();
        self.len -= 1;
        Some(node)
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
    owner: &'a mut u32,
    below: &'a mut Option<Link<Table<T>>>,
}

fn set_owner(used: &mut u16, owner: &mut u32, id: u32) {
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
        spare: &mut Chain<u32, T>,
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
            hardware.link(above, index, Some(&table.own));
            table
        })
    }

    /// Let `id` own `span`, whose borders are borders of slots. `base` is the
    /// first address of this slot.
    fn give(self, level: u8, base: u64, span: Span, id: u32) {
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

    /// Empty the hardware entries from `span.0` on, in the slots of one table of
    /// each level at most. With `gone` the slots lose their owner too, and tables
    /// with nothing left move there. The answer is the address where it stopped.
    fn clear<H: Hardware<Table = T>>(
        self,
        level: u8,
        base: u64,
        span: Span,
        hardware: &H,
        mut gone: Option<&mut Chain<u32, T>>,
    ) -> u64 {
        let Some(table) = self.below.as_deref_mut() else {
            if gone.is_some() {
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
                hardware.clear(&mut table.own, index);
                if gone.is_some() {
                    set_owner(&mut table.used, &mut table.slots[index], 0);
                }
                at = here + width;
            } else {
                deeper = table.below[index].is_some();
                let rest = (at, span.1);
                at = table
                    .slot(index)
                    .clear(level, here, rest, hardware, gone.as_deref_mut());
            }
            if deeper || at >= span.1 {
                break;
            }
        }
        if let Some(gone) = gone
            && table.used == 0
            && let Some(table) = self.below.take()
        {
            hardware.link(self.above, self.index, None);
            *self.used -= 1;
            gone.push(table);
        }
        at
    }
}

/// What a root slot knows about a mapping or about an unmap.
#[derive(Clone, Copy)]
enum Entry {
    Live(Mapping),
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
    owner: u32,
    below: Option<Link<Table<T>>>,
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
    fn put(&mut self, entry: Entry) -> u32 {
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
        place as u32 + 1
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
    fn iter(&self) -> impl Iterator<Item = (usize, &Root<T>)> {
        let numbers = self.first..;
        numbers.zip(self.roots.iter().flatten().map(|root| &**root))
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
    leaves: Chain<u32, H::Table>,
    uppers: Chain<u32, H::Table>,
    /// Who pays for the tables, and counts this operation until its end.
    home: Option<RegionKey>,
    frame: Option<H::Frame>,
    /// The same for the frame.
    payer: Option<RegionKey>,
    low: Option<Link<Index<H::Frame>>>,
    highs: Chain<Option<H::Frame>, ()>,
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
    roots: FallibleVec<IrqSpinMutex<Root<T>>>,
}

struct ObjectCell<F> {
    word: Word,
    pages: AtomicU64,
    home: AtomicU64,
    index: IrqSpinMutex<Option<Link<Index<F>>>>,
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

/// The frame of a page. If there is none, `need` learns which nodes lack.
fn frame_at<'a, F>(
    index: &'a Option<Link<Index<F>>>,
    pages: u64,
    page: u64,
    need: &mut Need,
) -> Option<&'a F> {
    let mut node = index.as_ref();
    for level in (1..=levels_above(pages)).rev() {
        need.highs += usize::from(node.is_none());
        node = node.and_then(|n| n.below[index_slot(page, level)].as_ref());
    }
    if node.is_none() {
        let first = page - page % FANOUT_4K as u64;
        need.low = Some((pages - first).min(FANOUT_4K as u64) as usize);
    }
    node?.slots[index_slot(page, 0)].as_ref()
}

fn put_frame<H: Hardware>(
    mut index: &mut Option<Link<Index<H::Frame>>>,
    pages: u64,
    page: u64,
    supply: &mut Supply<H>,
) {
    let counted = "the operation counted its nodes";
    for level in (1..=levels_above(pages)).rev() {
        let node = index.get_or_insert_with(|| supply.highs.pop().expect(counted));
        index = &mut node.below[index_slot(page, level)];
    }
    let node = index.get_or_insert_with(|| supply.low.take().expect(counted));
    node.slots[index_slot(page, 0)] = supply.frame.take();
}

#[derive(Clone, Copy)]
struct Facts {
    start: u64,
    end: u64,
    home: RegionKey,
}

#[derive(Clone, Copy)]
enum Which {
    /// Whatever is in the range, in whole or in part.
    Range,
    /// The mapping with exactly this range, if it is still there. A close asks
    /// for that, with its region, and so does the teardown of a space.
    Mapping(Option<RegionKey>),
}

/// What an unmap gives back when no CPU can reach the range any more.
struct Cut {
    ticket: u64,
    /// Whole mappings.
    mappings: u64,
    /// The objects of mappings that lost a part.
    objects: [Option<ObjectKey>; 2],
}

/// Address spaces, objects and regions for several CPUs (`docs/spec/vm.md`, object 12).
///
/// Every call but [`VmCore::fault`] needs interrupts open, because it may wait
/// until all CPUs have answered a shootdown.
pub struct VmCore<H: Hardware> {
    hardware: H,
    spaces: FallibleVec<SpaceCell<H::Table>>,
    objects: FallibleVec<ObjectCell<H::Frame>>,
    regions: FallibleVec<RegionCell>,
}

fn places<T>(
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
    pub fn try_new(
        hardware: H,
        [spaces, objects, regions]: [usize; 3],
        alloc: &mut AllocBudget,
    ) -> Result<Self, VmError> {
        let word = || Word(AtomicU64::new(0));
        let root = |space: u64, slot: u64| {
            let id = ROOT_LOCK_BASE + space * ROOTS as u64 + slot;
            Ok(IrqSpinMutex::new(id, Root::new()))
        };
        Ok(Self {
            hardware,
            spaces: places(
                spaces,
                |space, alloc| {
                    Ok(SpaceCell {
                        word: word(),
                        start: AtomicU64::new(0),
                        end: AtomicU64::new(0),
                        home: AtomicU64::new(0),
                        tickets: AtomicU64::new(0),
                        roots: places(ROOTS, |slot, _| root(space, slot), alloc)?,
                    })
                },
                alloc,
            )?,
            objects: places(
                objects,
                |place, _| {
                    Ok(ObjectCell {
                        word: word(),
                        pages: AtomicU64::new(0),
                        home: AtomicU64::new(0),
                        index: IrqSpinMutex::new(OBJECT_LOCK_BASE + place, None),
                    })
                },
                alloc,
            )?,
            regions: places(
                regions,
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
        let roots = cell.roots.as_slice().get(first..=last);
        for (guard, root) in locked.roots.iter_mut().zip(roots.ok_or(VmError::Range)?) {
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

    fn give_tables(&self, home: RegionKey, tables: &mut Chain<u32, H::Table>) {
        while let Some(table) = tables.pop() {
            self.hardware.give_table(table.into_own());
            self.payer(home).refund(PAGE);
        }
    }

    /// `payer` still counts the caller, or the object that had the frame.
    fn give_frame(&self, frame: H::Frame, payer: RegionKey) {
        self.hardware.give_frame(frame);
        self.payer(payer).refund(PAGE);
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
            supply.low = Some(Node::try_new(len, 0, || None, || Some(()), alloc)?);
        }
        while supply.highs.len < need.highs {
            let node = Node::try_new(0, FANOUT_4K, || None, || Some(()), alloc)?;
            supply.highs.push(node);
        }
        if let Some((slot, len)) = need.room {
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
        while supply.highs.pop().is_some() {}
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
    /// and for every page table.
    pub fn space_create(&self, home: RegionKey, start: u64, end: u64) -> Result<SpaceKey, VmError> {
        let len = end.wrapping_sub(start);
        let (start, end) = span_with_page(start, len, USER_START, USER_END, PAGE)?;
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
            cell.word.publish();
            return Ok(SpaceKey(Key { place, generation }));
        }
        Err(VmError::Limit)
    }

    /// An anonymous object. Its home pays for each page from the first touch on.
    pub fn object_create(
        &self,
        home: RegionKey,
        pages: u64,
    ) -> Result<(ObjectKey, Rights), VmError> {
        let region = self.region(home)?;
        region.word.join(home.0, HOLD, MAX_HOMES, false)?;
        self.open_object(home, pages)
            .inspect_err(|_| region.word.leave(HOLD))
    }

    fn open_object(&self, home: RegionKey, pages: u64) -> Result<(ObjectKey, Rights), VmError> {
        if pages == 0 || pages.checked_mul(PAGE).is_none() {
            return Err(VmError::Range);
        }
        for (place, cell) in (0..).zip(self.objects.as_slice()) {
            if let Some(generation) = cell.word.claim() {
                cell.pages.store(pages, SeqCst);
                cell.home.store(home.0.pack(), SeqCst);
                cell.word.publish();
                let rights = Rights::READ
                    .union(Rights::WRITE)
                    .union(Rights::MAP_READ)
                    .union(Rights::MAP_WRITE);
                return Ok((ObjectKey(Key { place, generation }), rights));
            }
        }
        Err(VmError::Limit)
    }

    /// Destroy an object that nothing maps, with its pages. `Busy` while a
    /// mapping or an unmap that is still running needs it.
    pub fn object_destroy<M: IrqMask>(
        &self,
        at: At<'_, M>,
        object: ObjectKey,
    ) -> Result<(), VmError> {
        let cell = self.object(object)?;
        let mapped = |seen: Seen| seen.mappings() != 0;
        if !cell.word.close(object.0, mapped)? {
            return Err(VmError::Stale);
        }
        self.effect(at, Step::Closed);
        let home = RegionKey(Key::unpack(cell.home.load(SeqCst)));
        let mut nodes = Chain::default();
        let first = cell.index.lock(at.cpu, at.mask, at.hook).take();
        first.into_iter().for_each(|node| nodes.push(node));
        while let Some(mut node) = nodes.pop() {
            for below in node.below.iter_mut().filter_map(Option::take) {
                nodes.push(below);
            }
            for frame in node.slots.iter_mut().filter_map(Option::take) {
                self.give_frame(frame, home);
            }
        }
        cell.word.finish(object.0)?;
        cell.word.free();
        self.payer(home).leave(HOLD, at.hook);
        Ok(())
    }

    /// Count a new mapping in its space, its region and its object, and charge it.
    /// `counted`: it is a part of one that was counted already.
    fn admit(&self, space: SpaceKey, m: &Mapping, counted: bool) -> Result<(), VmError> {
        let words = [
            (&self.space(space)?.word, space.0, MAX_SPACE_MAPPINGS),
            (
                &self.region(m.region)?.word,
                m.region.0,
                MAX_REGION_MAPPINGS,
            ),
            (
                &self.object(m.object)?.word,
                m.object.0,
                MAX_OBJECT_MAPPINGS,
            ),
        ];
        for (done, (word, key, most)) in words.iter().enumerate() {
            if let Err(error) = word.join(*key, MAPPING, *most as u64, counted) {
                words[..done]
                    .iter()
                    .for_each(|(word, ..)| word.leave(MAPPING));
                return Err(error);
            }
        }
        let region = self.payer(m.region);
        region
            .charge(MAPPING_BYTES)
            .inspect_err(|_| words.iter().for_each(|(word, ..)| word.leave(MAPPING)))
    }

    /// Map a part of an object at a fixed address.
    pub fn map<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        request: &Request,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let facts = self.facts(space)?;
        let object = self.object(request.object)?;
        let size = object.pages.load(SeqCst) * PAGE;
        let region = self.region(request.region)?;
        if !object.word.read().is(request.object.0) || !region.word.read().is(request.region.0) {
            return Err(VmError::Stale);
        }
        if !request.rights.contains(request.perm.needs()) {
            return Err(VmError::Rights);
        }
        Vm::rule(ObjectKind::Anonymous, request.perm)?;
        let (start, end) =
            span_with_page(request.start, request.len, facts.start, facts.end, PAGE)?;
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
        };
        let mut supply = Supply::new();
        let done = self.publish(at, space, facts.home, &mapping, &mut supply, alloc);
        self.give_back(at.hook, supply);
        done
    }

    fn publish<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        home: RegionKey,
        mapping: &Mapping,
        supply: &mut Supply<H>,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let span = mapping.span();
        loop {
            let mut need = Need::default();
            {
                let mut roots = self.lock(at, space, roots_of(span), false)?;
                supply.make_room(&mut roots);
                if roots
                    .iter()
                    .any(|(_, root)| root.live(span).next().is_some())
                {
                    self.effect(at, Step::Answer);
                    return Err(VmError::Overlap);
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
                    self.admit(space, mapping, false)?;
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

    /// Remove, trim or split every mapping that meets the range. When this
    /// returns, no CPU reaches the range any more.
    pub fn unmap<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        start: u64,
        len: u64,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let facts = self.facts(space)?;
        let span = span_with_page(start, len, facts.start, facts.end, PAGE)?;
        self.take_out(at, space, span, Which::Range, alloc)?;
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
        self.clear(at, space, span, Some(&mut gone))?;
        self.hardware.flush(at, space.place(), span);
        self.give_tables(home, &mut gone);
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
                supply.make_room(&mut roots);
                let mut reach = slots;
                let mut live = false;
                for m in roots.iter().flat_map(|(_, root)| root.live(span)) {
                    let (first, last) = roots_of(m.span());
                    reach = (reach.0.min(first), reach.1.max(last));
                    live |= match which {
                        Which::Range => true,
                        Which::Mapping(region) => {
                            m.span() == span && region.is_none_or(|region| region == m.region)
                        }
                    };
                }
                if !live && closing {
                    return Ok(None);
                }
                if !live && !roots.iter().any(|(_, root)| root.fenced(span)) {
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
                    match which {
                        Which::Range => self.effect(at, Step::Answer),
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
            self.admit(space, &m, true).inspect_err(|_| {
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
                (Some(left), Some(right)) => {
                    // The half with fewer pages here gets another name.
                    let left_part = (left.start.max(here.0), left.end);
                    let right_part = (right.start, right.end.min(here.1));
                    let left_is_less = left_part.1 - left_part.0 < right_part.1 - right_part.0;
                    let (kept, moved, part) = if left_is_less {
                        (right, left, left_part)
                    } else {
                        (left, right, right_part)
                    };
                    let id = root.put(Entry::Live(moved));
                    root.slot(place.0, slot).give(LEVELS, here.0, part, id);
                    Entry::Live(kept)
                }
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
            if let Some(place) = root.entries.get_mut(at) {
                *place = Some(entry);
            }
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
    fn clear<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        span: Span,
        mut gone: Option<&mut Chain<u32, H::Table>>,
    ) -> Result<(), VmError> {
        let mut from = span.0;
        while from < span.1 {
            let slot = root_slot(from);
            let mut roots = self.lock(at, space, (slot, slot), true)?;
            for (_, root) in roots.iter_mut() {
                let here = root_span(slot);
                let rest = (from, span.1.min(here.1));
                from = root.slot(space.place(), slot).clear(
                    LEVELS,
                    here.0,
                    rest,
                    &self.hardware,
                    gone.as_deref_mut(),
                );
            }
        }
        Ok(())
    }

    fn leave_object(&self, object: ObjectKey) {
        let cell = self.object(object).expect("a key names a place");
        cell.word.leave(MAPPING);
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
                            self.leave_object(object);
                            self.payer(region).refund(MAPPING_BYTES);
                            self.payer(region).leave(MAPPING, at.hook);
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

    /// Change the permission of whole mappings. When this returns, no CPU uses
    /// the old one. The answer is how many mappings that were.
    pub fn protect<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        start: u64,
        len: u64,
        perm: Perm,
    ) -> Result<usize, VmError> {
        let facts = self.facts(space)?;
        let span = span_with_page(start, len, facts.start, facts.end, PAGE)?;
        let (first, last) = roots_of(span);
        if last - first >= MAX_LOCKED_ROOTS {
            return Err(VmError::Limit);
        }
        let mut count = 0;
        {
            let mut roots = self.lock(at, space, (first, last), false)?;
            self.effect(at, Step::Answer);
            for (slot, root) in roots.iter() {
                for m in root.live(span) {
                    if m.start < span.0 || span.1 < m.end {
                        return Err(VmError::Range);
                    }
                    if !m.ceiling.contains(perm.needs()) {
                        return Err(VmError::Rights);
                    }
                    Vm::rule(ObjectKind::Anonymous, perm)?;
                    count += usize::from(root_slot(m.start) == slot);
                }
            }
            for (_, root) in roots.iter_mut() {
                for place in 0..root.entries.len() {
                    if let Some(Some(Entry::Live(m))) = root.entries.get_mut(place)
                        && overlaps(m.span(), span)
                    {
                        m.perm = perm;
                    }
                }
            }
        }
        // If the space is gone meanwhile, its teardown has done this.
        if count != 0 && self.clear(at, space, span, None).is_ok() {
            self.hardware.flush(at, space.place(), span);
        }
        Ok(count)
    }

    /// Resolve a fault. This one can run with interrupts masked.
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
        let resolved = self.resolve(at, space, home, addr, access, &mut supply, alloc);
        self.give_back(at.hook, supply);
        resolved
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        home: RegionKey,
        addr: u64,
        access: Access,
        supply: &mut Supply<H>,
        alloc: &mut AllocBudget,
    ) -> Result<Resolved, VmError> {
        let page = addr & !(PAGE - 1);
        if page >= USER_END {
            return Ok(Resolved::Event(FaultEvent::NoMapping));
        }
        let slot = root_slot(page);
        loop {
            let mut need = Need::default();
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
                let pages = object.pages.load(SeqCst);
                let number = (m.offset + (page - m.start)) / PAGE;
                let mut index = object.index.lock(at.cpu, at.mask, at.hook);
                at.hook.yield_at("vm_object");
                let committed = frame_at(&index, pages, number, &mut need).is_none();
                if committed {
                    need.frame = Some(RegionKey(Key::unpack(object.home.load(SeqCst))));
                }
                if supply.covers(&need) {
                    if committed {
                        put_frame(&mut index, pages, number, supply);
                    }
                    let place = (space.place(), slot);
                    let leaf = root.split(place, page, true, &self.hardware, supply);
                    if let (Some(leaf), Some(frame)) =
                        (leaf, frame_at(&index, pages, number, &mut need))
                    {
                        let entry = index_at(page, 1);
                        self.hardware.install(&mut leaf.own, entry, frame, m.perm);
                    }
                    self.effect(at, Step::Answer);
                    return Ok(Resolved::Mapped { committed });
                }
            }
            match self.get(at.hook, home, &need, supply, alloc) {
                // The mapping, its object and the region of that have gone since,
                // or else the space has, which the lock finds out.
                Err(VmError::Stale) => {}
                got => got?,
            }
        }
    }

    /// The mapping at an address.
    pub fn mapping_at<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        addr: u64,
    ) -> Result<Option<Mapping>, VmError> {
        let slot = root_slot(addr);
        let roots = self.lock(at, space, (slot, slot), false)?;
        Ok(roots.iter().find_map(|(_, root)| root.at(addr)).copied())
    }

    /// Some mapping in this root slot that is `wanted`.
    fn find<M: IrqMask>(
        &self,
        at: At<'_, M>,
        (place, slot): (usize, usize),
        wanted: impl Fn(&Mapping) -> bool,
    ) -> Option<(SpaceKey, Span)> {
        let cell = self.spaces.get(place)?;
        at.hook.yield_at("vm_lock");
        let root = cell.roots.get(slot)?.lock(at.cpu, at.mask, at.hook);
        at.hook.yield_at("vm_find");
        let key = SpaceKey(Key {
            place: place as u32,
            generation: cell.word.read().generation(),
        });
        let found = root.live(root_span(slot)).find(|m| wanted(m))?;
        Some((key, found.span()))
    }

    /// Close a region: remove its mappings from every space. `Busy` without any
    /// change while it is home to a space or an object, or while another call has
    /// a page that it pays for. `Busy` also if another CPU is still removing one
    /// of its mappings. The region stays closed then, and the caller calls again.
    pub fn region_close<M: IrqMask>(
        &self,
        at: At<'_, M>,
        region: RegionKey,
        alloc: &mut AllocBudget,
    ) -> Result<usize, VmError> {
        let cell = self.region(region)?;
        if cell.word.close(region.0, |seen| seen.holds() != 0)? {
            self.effect(at, Step::Closed);
        }
        let mut removed = 0;
        let slots = (0..self.spaces.len()).flat_map(|place| (0..ROOTS).map(move |s| (place, s)));
        for slot in slots {
            if cell.word.read().mappings() == 0 {
                break;
            }
            while let Some((space, span)) = self.find(at, slot, |m| m.region == region) {
                match self.take_out(at, space, span, Which::Mapping(Some(region)), alloc) {
                    Ok(done) => removed += usize::from(done),
                    // The space has gone meanwhile, and the mapping with it.
                    Err(VmError::Stale) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        cell.word.finish(region.0)?;
        self.effect(at, Step::Answer);
        cell.word.free();
        Ok(removed)
    }

    /// Destroy an address space with all its mappings. `Busy` if another CPU is
    /// still unmapping something there. The space stays closed then, and the
    /// caller calls again. No thread may run in the space when this returns.
    pub fn space_destroy<M: IrqMask>(
        &self,
        at: At<'_, M>,
        space: SpaceKey,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let cell = self.space(space)?;
        if cell.word.close(space.0, |_| false)? {
            self.effect(at, Step::Closed);
        }
        let home = self.facts(space)?.home;
        for slot in 0..ROOTS {
            if cell.word.read().mappings() == 0 {
                break;
            }
            while let Some((space, span)) = self.find(at, (space.place(), slot), |_| true) {
                self.take_out(at, space, span, Which::Mapping(None), alloc)?;
            }
        }
        cell.word.finish(space.0)?;
        self.effect(at, Step::Answer);
        self.hardware.close(space.place());
        cell.word.free();
        self.payer(home).refund(AREA_BYTES + PAGE);
        self.payer(home).leave(HOLD, at.hook);
        Ok(())
    }
}

/// Check the companions from `node` down. `visit` judges each slot without a
/// table below it, by its entry in a leaf table, its addresses and its owner. The
/// answer is the number of tables.
fn count_tables<T>(
    node: &Table<T>,
    level: u8,
    base: u64,
    visit: &mut impl FnMut(Option<(&T, usize)>, Span, u32) -> bool,
) -> Option<u64> {
    let width = slot_span(level);
    let (mut used, mut tables) = (0, 1);
    for (index, &owner) in node.slots.iter().enumerate() {
        let here = base + index as u64 * width;
        let below = node.below.get(index).and_then(Option::as_ref);
        used += u16::from(owner != 0 || below.is_some());
        if let Some(below) = below {
            if owner != 0 {
                return None;
            }
            tables += count_tables(below, level - 1, here, visit)?;
        } else {
            let entry = (level == 1).then_some((&node.own, index));
            if !visit(entry, (here, here + width), owner) {
                return None;
            }
        }
    }
    (used == node.used && used != 0).then_some(tables)
}

fn count_frames<F>(node: &Index<F>) -> u64 {
    let below = node.below.iter().flatten();
    node.slots.iter().flatten().count() as u64 + below.map(|n| count_frames(n)).sum::<u64>()
}

/// Every mapping of a space once, by its record in its first root slot.
fn each_mapping<T>(cell: &mut SpaceCell<T>, mut visit: impl FnMut(&Mapping)) {
    for slot in 0..ROOTS {
        if let Some(root) = cell.roots.get_mut(slot) {
            let root = root.get_mut();
            let first = root.live(root_span(slot));
            first
                .filter(|m| root_slot(m.start) == slot)
                .for_each(&mut visit);
        }
    }
}

impl<H: Hardware> VmCore<H> {
    /// Check every count, charge and table against the mappings alone, while no
    /// call is running and none was given up. `shows` says whether an entry of a
    /// leaf table translates to nothing, or to this frame with this permission.
    pub fn census(
        &mut self,
        shows: impl Fn(&H::Table, usize, Option<(&H::Frame, Perm)>) -> bool,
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
                    for slot in 0..ROOTS {
                        let root = cell.roots.get_mut(slot).ok_or("a root slot is missing")?;
                        if let Some(first) = &root.get_mut().below {
                            let base = root_span(slot).0;
                            let tables = count_tables(first, LEVELS - 1, base, &mut |_, _, _| true);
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
                    let index = cell.index.get_mut().as_ref();
                    bytes += PAGE * index.map_or(0, |node| count_frames(node));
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
            spaces, objects, ..
        } = self;
        let cell = spaces.get_mut(place).ok_or("a space is missing")?;
        let seen = cell.word.read();
        let mut mappings = 0;
        each_mapping(cell, |_| mappings += 1);
        if (seen.mappings(), seen.holds()) != (mappings, 0) {
            return Err("a space counts wrong");
        }
        if seen.state() != LIVE && (seen.state() != FREE || mappings != 0) {
            return Err("a space is half destroyed");
        }
        for slot in 0..ROOTS {
            let here = root_span(slot);
            let root = cell.roots.get_mut(slot).ok_or("a root slot is missing")?;
            let root = root.get_mut();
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
            let mut visit = |entry: Option<(&H::Table, usize)>, span: Span, owner: u32| {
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
                let object = m.and_then(|m| objects.get_mut(m.object.0.place as usize));
                let frame = m.zip(object).and_then(|(m, object)| {
                    let pages = object.pages.load(SeqCst);
                    let number = (m.offset + (span.0 - m.start)) / PAGE;
                    let frame =
                        frame_at(object.index.get_mut(), pages, number, &mut Need::default());
                    frame.map(|frame| (frame, m.perm))
                });
                shows(table, index, None) || frame.is_some() && shows(table, index, frame)
            };
            let good = match &root.below {
                Some(first) => {
                    root.owner == 0
                        && root.used == 1
                        && count_tables(first, LEVELS - 1, here.0, &mut visit).is_some()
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
        for slot in 0..ROOTS {
            let copies = |at: usize, cell: &mut SpaceCell<H::Table>, m: &Mapping| {
                let root = cell.roots.get_mut(at).map(|root| root.get_mut());
                root.is_some_and(|root| root.live(m.span()).any(|other| other == m))
            };
            let root = cell.roots.get_mut(slot).ok_or("a root slot is missing")?;
            for at in 0..root.get_mut().entries.len() {
                let root = cell.roots.get_mut(slot).ok_or("a root slot is missing")?;
                let Some(Some(Entry::Live(m))) = root.get_mut().entries.get(at).copied() else {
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
