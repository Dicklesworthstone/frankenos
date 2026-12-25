//! `NUC.05` G1 (`fos-i2be`, `fos-gmu0o.3.3`): several virtual CPUs change and use the same address spaces.
//!
//! [`run`] gives each `fos-lab` CPU a seeded script of calls to one [`VmCore`]. The machine under
//! it is a fake: each CPU has a TLB and remembers leaf tables, a page walk reads one table at a
//! time, and a shootdown is a request that every CPU answers when its interrupts are open.
//!
//! The judge is the sequential [`Vm`]. Each call does there, in the moment in which it takes
//! effect, what it does in [`VmCore`], and both have to give the same answer. A CPU may use a
//! translation that the reference no longer has only until the call that revoked it returns. When
//! a call returns, all that was revoked in its range up to its own moment is out of reach.
//!
//! Each page has a value (`fos-gmu0o.3.3`). A CPU that writes stores a new one, there and in the
//! reference, which copies the values of the private objects in the moment of a fork. Whoever reads
//! compares the two.
//!
//! With a [`Slip`] the machine or a caller makes a mistake that the judge has to find.
//!
//! All evidence from here is Simulated.
#![forbid(unsafe_code)]

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, MutexGuard, PoisonError};

use fos_frame_sync::{AllocBudget, IrqMask, NoopYield, YieldHook};
use fos_lab::cpu::{self, ScheduleMode};
use fos_nucleus_vm::shared::{
    Above, At, Hardware, MAX_LOCKED_ROOTS, ObjectKey, ROOTS, RegionKey, Request, Resolved,
    SpaceKey, Span, Step, VmCore,
};
use fos_nucleus_vm::{
    self as vm, Access, AreaId, MapRequest, ObjectHandle, ObjectId, ObjectKind, PAGE, Perm,
    RegionId, Rights, Sharing, SpaceId, USER_END, USER_START, Vm, VmError,
};

use crate::frm04::LabYield;
use crate::minimize::DetRng;

const FANOUT: usize = 512;
/// What one leaf table translates.
const LEAF: u64 = PAGE << 9;
/// What one entry of the top table translates.
const ROOT: u64 = LEAF << 18;

/// What the CPUs of a run do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Campaign {
    /// Everything, in two spaces that share objects.
    Mixed,
    /// The same with a small pool and small budgets.
    Short,
    /// Each CPU stays in its own root slot of one space, with its own object.
    Apart,
    /// The control of [`Campaign::Apart`]: all of them in the same root slot.
    Together,
    /// Every CPU reads the same page of a reserved range at once.
    OnePage,
    /// Two CPUs with one part of [`PARTS`] each, around a single mapping of which both have used two
    /// pages before. They take [`Turns`]. See [`Campaign::cases`] for the seed.
    Pairs,
    /// The same with one part of [`FORK_PARTS`] each, in a space with a private and a shared object, or
    /// CPU 1 in the child that it has forked before.
    Forks,
}

impl Campaign {
    /// How many cases a small campaign has. Its seed is a case and this many times the step before
    /// which CPU 0 stops. The run counts "stopped" if CPU 0 has that many steps.
    #[must_use]
    pub const fn cases(self) -> Option<u64> {
        match self {
            Self::Pairs => Some(PARTS * PARTS),
            Self::Forks => Some(2 * FORK_PARTS * FORK_PARTS),
            _ => None,
        }
    }
}

/// What a CPU does in [`Campaign::Pairs`]: touch a page that nobody has touched yet, unmap everything
/// or the middle, protect, put a mapping of another region in the place of this one, close the
/// region of the mapping, destroy the space, resolve a fault while no thread is there, take away
/// the object with the region that pays for its pages, or read the two pages that are there: with
/// their translations at hand, with their leaf tables only, or with nothing.
pub const PARTS: u64 = 12;

/// What a CPU does in [`Campaign::Forks`]: write a page that both spaces have, write one that only the
/// parent has, read all three, fork and use the new space, unmap everything or the middle, protect,
/// close the region of the mappings, end the space with its object, put another private object in
/// the place of the first and end that one, write a page of the shared object, read all three with
/// only their leaf tables at hand, or resolve a write to the first page while no thread is there and
/// read it then.
pub const FORK_PARTS: u64 = 13;

/// Places for spaces, objects and regions.
const PLACES: [usize; 3] = [5, 12, 5];

/// A mistake of the machine or of a caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slip {
    None,
    /// No CPU is asked to forget its translations.
    NoShootdown,
    /// None is asked if the call found no translation in the tables.
    IdleShootdown,
    /// The call comes with interrupts masked, as under another lock.
    Masked,
    /// A page table is back in the pool as soon as nothing links to it.
    EarlyTable,
    /// A caller unmaps each root slot on its own.
    TwoSteps,
    /// A caller takes `Busy` for the end of a close.
    EarlyClose,
    /// The machine charges the reader of a page that is there already for a new one.
    TwoPages,
    /// The machine does not count another holder of a page.
    LostHolder,
    /// The machine lets a page be written that should only be read.
    StaysWritable,
    /// A copy has zeros and not the contents of the page.
    EmptyCopy,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub tally: BTreeMap<&'static str, u64>,
    pub fault: Option<String>,
}

/// One page table of the pool.
pub struct Sheet(usize);
/// One holder of a page of the pool.
pub struct Page(usize);

/// When the reference gave up a translation that is still in a table or a TLB.
type Revoked = Option<u64>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    Empty,
    Table(usize),
    Page(usize, Perm, Revoked),
    /// The table is back in the pool.
    Poison,
}

#[derive(Clone, Copy, Debug)]
struct Cached {
    place: usize,
    page: u64,
    frame: usize,
    perm: Perm,
    revoked: Revoked,
}

type Answer = Result<u64, VmError>;

#[derive(Clone, Copy, Debug)]
enum What {
    Map(SpaceKey, Request),
    Unmap(SpaceKey, Span),
    Protect(SpaceKey, Span, Perm),
    Fault(SpaceKey, u64, Access),
    CloseRegion(RegionKey),
    DestroySpace(SpaceKey),
    DestroyObject(ObjectKey),
    /// The new space is at home in this region.
    Fork(SpaceKey, RegionKey),
}

impl What {
    fn class(&self) -> &'static str {
        match self {
            Self::Map(..) => "map",
            Self::Unmap(..) => "unmap",
            Self::Protect(..) => "protect",
            Self::Fault(..) => "fault",
            Self::CloseRegion(_) => "region closed",
            Self::DestroySpace(_) => "space destroyed",
            Self::DestroyObject(_) => "object destroyed",
            Self::Fork(..) => "fork",
        }
    }
}

/// A call that has not returned yet.
struct Call {
    what: What,
    /// Something that it names was closed before it began.
    late: bool,
    /// Another call ran at the same time.
    company: bool,
    answer: Option<Answer>,
    removed: u64,
    /// The ranges in which other CPUs may still use what this call revoked, and when it did.
    leaves: Vec<(usize, Span, u64)>,
    /// The private objects of a space, each with its copy in the fork.
    born: Vec<(ObjectId, ObjectId)>,
}

#[derive(Default)]
struct Processor {
    tlb: Vec<Cached>,
    /// Leaf tables that a walk may start from: the space, the first address and the table.
    near: Vec<(usize, u64, usize)>,
    /// It has answered a request, so a walk that is under way starts again.
    again: bool,
    asked: Vec<(usize, usize, Span)>,
    /// How many CPUs have not answered its own request yet.
    waits: usize,
    /// Its call has removed a translation from the tables.
    cleared: bool,
    installed: Option<usize>,
    /// Its call has copied one page to another.
    copied: Option<(usize, usize)>,
    /// What its last fork has made: the space and its private objects.
    forked: Option<(SpaceKey, Vec<ObjectKey>)>,
    call: Option<Call>,
    /// At its last step it had its interrupts masked.
    masked: bool,
    /// The space in which its thread runs.
    inside: Option<SpaceKey>,
    done: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Life {
    Live,
    Closing,
    Gone,
}

/// Two CPUs take turns. CPU 0 begins, and stops before one of its steps. Then CPU 1 runs to its end,
/// or until it has to wait for CPU 0. From there on they change at every step.
struct Turns {
    /// How many steps CPU 0 has until it stops.
    left: u64,
    now: usize,
    each: bool,
}

struct Object {
    /// A fork names its objects when it returns.
    key: Option<ObjectKey>,
    id: ObjectId,
    home: RegionId,
    /// The only space that can map it.
    owner: Option<SpaceKey>,
    life: Life,
}

struct World {
    slip: Slip,
    short: bool,
    tops: Vec<Vec<Entry>>,
    tables: Vec<Vec<Entry>>,
    free_tables: Vec<usize>,
    /// Tables that [`Slip::EarlyTable`] has given back.
    early: BTreeSet<usize>,
    free_pages: Vec<usize>,
    /// How many holders each page has, and its value.
    pages: Vec<(u32, u64)>,
    /// The value that was stored last.
    stored: u64,
    /// Where each space begins and ends.
    ends: Span,
    cpus: Vec<Processor>,
    model: Vm,
    spaces: Vec<(SpaceKey, SpaceId, AreaId, Life)>,
    objects: Vec<Object>,
    regions: Vec<(RegionKey, RegionId, Life)>,
    /// The page that an object page has.
    backing: BTreeMap<(ObjectId, u64), usize>,
    /// The value of an object page in the reference, if it is not zero.
    values: BTreeMap<(ObjectId, u64), u64>,
    /// Counts the moments in which something was revoked.
    clock: u64,
    /// Spaces that nobody enters any more.
    doomed: Vec<SpaceKey>,
    /// No virtual CPU runs.
    alone: bool,
    turns: Option<Turns>,
    tally: BTreeMap<&'static str, u64>,
    fault: Option<String>,
}

fn unlimited() -> AllocBudget {
    AllocBudget::unlimited()
}

const fn contains(span: Span, page: u64) -> bool {
    span.0 <= page && page < span.1
}

/// The root slots that `span` meets.
const fn slots(span: Span) -> u64 {
    (span.1 - 1) / ROOT - span.0 / ROOT + 1
}

impl World {
    fn blame(&mut self, detail: impl FnOnce() -> String) {
        if self.fault.is_none() {
            self.fault = Some(detail());
        }
    }

    fn count(&mut self, class: &'static str) {
        *self.tally.entry(class).or_default() += 1;
    }

    fn outcome(&mut self) -> Outcome {
        Outcome {
            tally: std::mem::take(&mut self.tally),
            fault: self.fault.take(),
        }
    }

    fn space(&self, key: SpaceKey) -> Option<&(SpaceKey, SpaceId, AreaId, Life)> {
        self.spaces.iter().rev().find(|space| space.0 == key)
    }

    fn life_of_region(&self, key: RegionKey) -> Life {
        let region = self.regions.iter().rev().find(|region| region.0 == key);
        region.map_or(Life::Gone, |region| region.2)
    }

    fn object(&self, key: ObjectKey) -> Option<&Object> {
        let mut objects = self.objects.iter().rev();
        objects.find(|object| object.key == Some(key))
    }

    fn life_of_object(&self, key: ObjectKey) -> Life {
        self.object(key).map_or(Life::Gone, |object| object.life)
    }

    fn is_private(&self, id: ObjectId) -> bool {
        let mut objects = self.objects.iter();
        objects.any(|object| object.id == id && object.owner.is_some())
    }

    /// A map of a private object in another space, or while the object is mapped already.
    fn breaks_ownership(&self, what: &What) -> (bool, bool) {
        let What::Map(space, request) = what else {
            return (false, false);
        };
        let object = self.object(request.object);
        let Some((id, owner)) = object.and_then(|o| Some((o.id, o.owner?))) else {
            return (false, false);
        };
        let mapped = self.model.mappings().any(|(_, m)| m.object == id);
        (owner != *space, mapped)
    }

    fn life_of_space(&self, key: SpaceKey) -> Life {
        self.space(key).map_or(Life::Gone, |space| space.3)
    }

    /// Whether `Stale` is a right answer now.
    fn is_dead(&self, what: &What) -> bool {
        match what {
            What::Map(space, request) => {
                self.life_of_space(*space)
                    .max(self.life_of_object(request.object))
                    .max(self.life_of_region(request.region))
                    != Life::Live
            }
            What::Unmap(space, ..) | What::Protect(space, ..) | What::Fault(space, ..) => {
                self.life_of_space(*space) != Life::Live
            }
            What::CloseRegion(region) => self.life_of_region(*region) == Life::Gone,
            What::DestroySpace(space) => self.life_of_space(*space) == Life::Gone,
            What::DestroyObject(object) => self.life_of_object(*object) != Life::Live,
            What::Fork(space, region) => {
                self.life_of_space(*space).max(self.life_of_region(*region)) != Life::Live
            }
        }
    }

    /// The page of an object at this address, as the reference has it.
    fn mapped(&self, space: SpaceId, page: u64) -> Option<(&vm::Mapping, u64)> {
        let mut mappings = self.model.mappings().map(|(_, mapping)| mapping);
        let mapping = mappings.find(|m| m.space == space && contains((m.start, m.end), page))?;
        Some((mapping, (mapping.offset + (page - mapping.start)) / PAGE))
    }

    /// Every mapping of a space in the reference that meets a range.
    fn meets(&self, space: SpaceKey, span: Span) -> impl Iterator<Item = &vm::Mapping> {
        let space = self.space(space).map(|space| space.1);
        let mappings = self.model.mappings().map(|(_, mapping)| mapping);
        mappings.filter(move |m| Some(m.space) == space && m.start < span.1 && span.0 < m.end)
    }

    fn forget(&mut self, cpu: usize, place: usize, span: Span) {
        let cpu = &mut self.cpus[cpu];
        cpu.tlb
            .retain(|entry| entry.place != place || !contains(span, entry.page));
        cpu.near
            .retain(|&(at, base, _)| at != place || base + LEAF <= span.0 || span.1 <= base);
        cpu.again = true;
    }

    fn answer(&mut self, cpu: usize) {
        for (from, place, span) in std::mem::take(&mut self.cpus[cpu].asked) {
            self.forget(cpu, place, span);
            self.cpus[from].waits -= 1;
        }
    }

    /// Whether the reference has this translation.
    fn is_valid(&self, entry: &Cached) -> bool {
        let mut spaces = self.spaces.iter().rev();
        let space = spaces.find(|space| space.0.place() == entry.place);
        let found = space.and_then(|space| self.mapped(space.1, entry.page));
        found.is_some_and(|(mapping, number)| {
            let backing = self.backing.get(&(mapping.object, number));
            let writes = mapping.perm.writable();
            let shared = self.pages[entry.frame].0 > 1;
            // Only a write finds out that a private page can be written again.
            let less = writes && entry.perm == Perm::R && self.is_private(mapping.object);
            backing == Some(&entry.frame)
                && (less || mapping.perm == entry.perm && !(writes && shared))
        })
    }

    /// A holder has given `page` up. Each space in which a CPU reaches it needs one that is left.
    fn judge_holders(&mut self, page: usize) {
        let cached = self.cpus.iter().flat_map(|cpu| &cpu.tlb);
        let cached = cached.filter(|entry| entry.frame == page);
        let places: BTreeSet<_> = cached.map(|entry| entry.place).collect();
        let left = self.pages[page].0;
        if places.len() > left as usize {
            self.blame(|| {
                format!("page {page:x} has {left} holders left, and spaces {places:?} reach it")
            });
        }
    }

    /// CPU `cpu` uses `entry`. The reference has it too, or the call that revoked it still runs.
    fn judge_use(&mut self, cpu: usize, entry: Cached) {
        if self.free_pages.contains(&entry.frame) {
            return self.blame(|| format!("CPU {cpu} reaches {entry:x?}, which is in the pool"));
        }
        if entry.perm.writable() && self.pages[entry.frame].0 > 1 {
            return self.blame(|| format!("CPU {cpu} can write {entry:x?}, which has two holders"));
        }
        let calls = self.cpus.iter().filter_map(|cpu| cpu.call.as_ref());
        let mut leaves = calls.flat_map(|call| &call.leaves);
        let good = match entry.revoked {
            None => self.is_valid(&entry),
            Some(when) => leaves.any(|leave| leave.2 == when),
        };
        if !good {
            self.blame(|| format!("CPU {cpu} still reaches {entry:x?}"));
        }
    }

    /// CPU `cpu` reads or writes a word through `entry`.
    fn access(&mut self, cpu: usize, entry: Cached, access: Access) {
        self.judge_use(cpu, entry);
        self.count("access");
        if access == Access::Write {
            // A page that can be written has one holder. So this is the page of one object.
            self.stored += 1;
            self.pages[entry.frame].1 = self.stored;
            let backing = self.backing.iter();
            let here = backing.filter(|(_, frame)| **frame == entry.frame);
            self.values.extend(here.map(|(&key, _)| (key, self.stored)));
        } else if entry.revoked.is_none() {
            let mut spaces = self.spaces.iter().rev();
            let space = spaces.find(|space| space.0.place() == entry.place);
            let found = space.and_then(|space| self.mapped(space.1, entry.page));
            if let Some(key) = found.map(|(mapping, number)| (mapping.object, number)) {
                self.compare_value(cpu, entry.page, key, entry.frame);
            }
        }
    }

    fn compare_value(&mut self, cpu: usize, page: u64, key: (ObjectId, u64), frame: usize) {
        let wanted = self.values.get(&key).copied().unwrap_or(0);
        let value = self.pages[frame].1;
        if value != wanted {
            self.blame(|| format!("CPU {cpu}: {page:#x} has value {value}, reference {wanted}"));
        }
    }

    /// Every translation in a range of the tables: the table, the entry and what a TLB would keep.
    fn installed(&self, place: usize, span: Span) -> Vec<(usize, usize, Cached)> {
        let mut found = Vec::new();
        let mut tables = vec![(&self.tops[place], usize::MAX, 0, ROOT)];
        while let Some((entries, table, base, width)) = tables.pop() {
            let first = (span.0.max(base) - base) / width;
            let last = (span.1.min(base + width * entries.len() as u64) - base).div_ceil(width);
            for index in first..last {
                let page = base + index * width;
                match entries[index as usize] {
                    Entry::Table(below) => {
                        tables.push((&self.tables[below], below, page, width / FANOUT as u64));
                    }
                    Entry::Page(frame, perm, revoked) => {
                        let entry = Cached {
                            place,
                            page,
                            frame,
                            perm,
                            revoked,
                        };
                        found.push((table, index as usize, entry));
                    }
                    Entry::Empty | Entry::Poison => {}
                }
            }
        }
        found
    }

    /// Every CPU has used every page that is there, and remembers its leaf table.
    fn warm(&mut self, place: usize) {
        for (table, _, entry) in self.installed(place, (0, USER_END)) {
            for cpu in &mut self.cpus {
                cpu.tlb.push(entry);
                cpu.near.push((place, entry.page & !(LEAF - 1), table));
            }
        }
    }

    /// The reference has changed this range. Mark what it does not have any more.
    fn revoke(&mut self, place: usize, span: Span) -> (usize, Span, u64) {
        self.clock += 1;
        let now = Some(self.clock);
        for (table, index, entry) in self.installed(place, span) {
            if entry.revoked.is_none() && !self.is_valid(&entry) {
                self.tables[table][index] = Entry::Page(entry.frame, entry.perm, now);
            }
        }
        for cpu in 0..self.cpus.len() {
            for at in 0..self.cpus[cpu].tlb.len() {
                let entry = self.cpus[cpu].tlb[at];
                let here = entry.place == place && contains(span, entry.page);
                if here && entry.revoked.is_none() && !self.is_valid(&entry) {
                    self.cpus[cpu].tlb[at].revoked = now;
                }
            }
        }
        (place, span, self.clock)
    }

    /// CPU `cpu` is about to do a step. Say whose turn it is.
    fn take_turn(&mut self, cpu: usize, point: &str, masked: bool) {
        self.cpus[cpu].masked = masked;
        let done = self.cpus[cpu].done;
        let Some(turns) = self.turns.as_mut().filter(|turns| turns.now == cpu) else {
            return;
        };
        let waits = match point {
            // The other one answers without its turn, but not with interrupts masked.
            "vm_shootdown" => self.cpus[1 - cpu].masked,
            "irq_spin_wait" | "vm_idle" => true,
            _ => false,
        };
        if turns.each || done || waits {
            turns.each = true;
            turns.now = 1 - cpu;
        } else if cpu == 0 && turns.left == 0 {
            turns.now = 1;
            self.count("stopped");
        } else if cpu == 0 {
            turns.left -= 1;
        }
    }

    fn begin(&mut self, cpu: usize, what: What) {
        let late = self.is_dead(&what);
        let mut company = false;
        for call in self.cpus.iter_mut().filter_map(|cpu| cpu.call.as_mut()) {
            company = true;
            call.company = true;
        }
        self.cpus[cpu].cleared = false;
        self.cpus[cpu].copied = None;
        self.cpus[cpu].call = Some(Call {
            what,
            late,
            company,
            answer: None,
            removed: 0,
            leaves: Vec::new(),
            born: Vec::new(),
        });
    }

    fn ask_model(&mut self, what: &What) -> Answer {
        let alloc = &mut unlimited();
        match *what {
            What::Map(space, request) => {
                let area = self.space(space).ok_or(VmError::Stale)?.2;
                let object = self.object(request.object);
                let region = self.regions.iter().rev().find(|r| r.0 == request.region);
                let handle = ObjectHandle {
                    object: object.ok_or(VmError::Stale)?.id,
                    rights: request.rights,
                };
                let request = MapRequest {
                    start: request.start,
                    len: request.len,
                    offset: request.offset,
                    perm: request.perm,
                    sharing: Sharing::Shared,
                    region: region.ok_or(VmError::Stale)?.1,
                };
                let mapped = self.model.vm_map(area, handle, request, alloc);
                mapped.map(|_| 0)
            }
            What::Unmap(space, (start, end)) => {
                let area = self.space(space).ok_or(VmError::Stale)?.2;
                let unmapped = self.model.vm_unmap(area, start, end - start, alloc);
                unmapped.map(|()| 0)
            }
            What::Protect(space, (start, end), perm) => {
                let area = self.space(space).ok_or(VmError::Stale)?.2;
                let changed = self.model.vm_protect(area, start, end - start, perm);
                changed.map(|count| count as u64)
            }
            What::Fault(space, addr, access) => {
                let space = self.space(space).ok_or(VmError::Stale)?.1;
                let found = self.mapped(space, addr & !(PAGE - 1));
                let key = found.map(|(mapping, number)| (mapping.object, number));
                let had = key.is_some_and(|key| self.backing.contains_key(&key));
                Ok(match self.model.fault(space, addr, access, alloc)? {
                    // It calls a copy committed too.
                    vm::Resolved::Mapped { committed, .. } => 2 + u64::from(committed && !had),
                    vm::Resolved::Event(vm::FaultEvent::NoMapping) => 0,
                    _ => 1,
                })
            }
            What::CloseRegion(key) => {
                let region = self.regions.iter().rev().find(|r| r.0 == key);
                let region = region.ok_or(VmError::Stale)?.1;
                self.model.region_close(region).map(|left| left as u64)
            }
            What::DestroySpace(space) => {
                let space = self.space(space).ok_or(VmError::Stale)?.1;
                self.model.space_destroy(space).map(|()| 0)
            }
            What::DestroyObject(key) => {
                let object = self.object(key).ok_or(VmError::Stale)?.id;
                self.model.vmo_destroy(object)?;
                self.backing.retain(|key, _| key.0 != object);
                self.values.retain(|key, _| key.0 != object);
                Ok(0)
            }
            // See `fork`. It is never refused there.
            What::Fork(..) => Ok(0),
        }
    }

    /// The reference makes the same mappings in a new space, with a copy of each private object. The
    /// copy is at home where the object is.
    fn fork(
        &mut self,
        (space, region): (SpaceKey, RegionKey),
        child: SpaceKey,
    ) -> Result<Vec<(ObjectId, ObjectId)>, VmError> {
        if self.is_dead(&What::Fork(space, region)) {
            return Err(VmError::Stale);
        }
        let alloc = &mut unlimited();
        let parent = self.space(space).ok_or(VmError::Stale)?.1;
        let region = self.regions.iter().rev().find(|r| r.0 == region);
        let region = region.ok_or(VmError::Stale)?.1;
        let mappings = self.model.mappings().map(|(_, mapping)| *mapping);
        let mappings: Vec<_> = mappings.filter(|m| m.space == parent).collect();
        let (start, end) = self.ends;
        let (id, area) = self.model.space_create(region, start, end, alloc)?;
        self.spaces.push((child, id, area, Life::Live));
        let mut born: Vec<(ObjectId, ObjectId)> = Vec::new();
        for m in mappings {
            let known = born.iter().find(|pair| pair.0 == m.object);
            let object = if let Some(pair) = known {
                pair.1
            } else if self.is_private(m.object) {
                let source = self.objects.iter().find(|object| object.id == m.object);
                let home = source.ok_or(VmError::Stale)?.home;
                let handle = ObjectHandle {
                    object: m.object,
                    rights: Rights::READ,
                };
                let id = self.model.vmo_clone(handle, home, alloc)?.object;
                self.objects.push(Object {
                    key: None,
                    id,
                    home,
                    owner: Some(child),
                    life: Life::Live,
                });
                born.push((m.object, id));
                id
            } else {
                m.object
            };
            let handle = ObjectHandle {
                object,
                rights: m.ceiling,
            };
            let request = MapRequest {
                start: m.start,
                len: m.end - m.start,
                offset: m.offset,
                perm: m.perm,
                sharing: Sharing::Shared,
                region,
            };
            self.model.vm_map(area, handle, request, alloc)?;
        }
        for &(old, new) in &born {
            let same = |key: ObjectId| (key == old).then_some(new);
            let backing = self.backing.iter();
            let backing: Vec<_> = backing
                .filter_map(|(key, frame)| Some(((same(key.0)?, key.1), *frame)))
                .collect();
            self.backing.extend(backing);
            let values = self.values.iter();
            let values: Vec<_> = values
                .filter_map(|(key, value)| Some(((same(key.0)?, key.1), *value)))
                .collect();
            self.values.extend(values);
        }
        Ok(born)
    }

    /// The fork of `cpu` returns with these objects.
    fn name_objects(&mut self, cpu: usize, space: SpaceKey, objects: &[(ObjectKey, ObjectKey)]) {
        let call = self.cpus[cpu].call.as_ref();
        let born = call.map_or(Vec::new(), |call| call.born.clone());
        for (old, new) in objects {
            let old = self.object(*old).map(|object| object.id);
            let copy = born.iter().find(|pair| Some(pair.0) == old);
            let copy = copy.and_then(|pair| self.objects.iter_mut().find(|o| o.id == pair.1));
            match copy {
                Some(copy) if copy.key.is_none() => copy.key = Some(*new),
                _ => self.blame(|| format!("CPU {cpu}: {new:?} is a copy of nothing")),
            }
        }
        if objects.len() != born.len() {
            self.blame(|| format!("CPU {cpu}: {objects:?}, reference {born:?}"));
        }
        self.cpus[cpu].forked = Some((space, objects.iter().map(|pair| pair.1).collect()));
    }

    fn live(&mut self, what: &What, now: Life) {
        match what {
            What::CloseRegion(key) => {
                let mut regions = self.regions.iter_mut().rev();
                regions.find(|r| r.0 == *key).expect("made here").2 = now;
            }
            What::DestroySpace(key) => {
                let mut spaces = self.spaces.iter_mut().rev();
                spaces.find(|s| s.0 == *key).expect("made here").3 = now;
            }
            What::DestroyObject(key) => {
                let mut objects = self.objects.iter_mut().rev();
                let object = objects.find(|o| o.key == Some(*key));
                object.expect("made here").life = now;
            }
            _ => {}
        }
    }

    fn step(&mut self, cpu: usize, step: Step) {
        let Some(mut call) = self.cpus[cpu].call.take() else {
            return self.blame(|| format!("CPU {cpu}: {step:x?} without a call"));
        };
        match step {
            Step::Forked { child } => {
                let made = match call.what {
                    What::Fork(space, region) if call.answer.is_none() => {
                        let made = self.fork((space, region), child);
                        call.leaves.push(self.revoke(space.place(), self.ends));
                        made
                    }
                    _ => Err(VmError::Rule),
                };
                match made {
                    Ok(born) => call.born = born,
                    Err(error) => {
                        self.blame(|| format!("CPU {cpu}: {:x?} forks, {error:?}", call.what));
                    }
                }
                call.answer = Some(Ok(0));
            }
            // What a fork does to its new space before that, nobody else can see.
            _ if matches!(call.what, What::Fork(..)) => {}
            Step::Closed => {
                self.live(&call.what, Life::Closing);
                if matches!(call.what, What::DestroyObject(_)) {
                    call.answer = Some(self.ask_model(&call.what));
                }
            }
            Step::Removed { space, start, end } => {
                let met = self.meets(space, (start, end));
                let owners: Vec<_> = met.map(|mapping| mapping.region).collect();
                let region = match call.what {
                    What::CloseRegion(key) => self.regions.iter().rev().find(|r| r.0 == key),
                    _ => None,
                };
                // The end of a region leaves the mappings of every other one alone.
                let own = region.is_none_or(|region| owners.iter().all(|&owner| owner == region.1));
                let removed = self.ask_model(&What::Unmap(space, (start, end)));
                if removed != Ok(0) || !own {
                    self.blame(|| {
                        format!("CPU {cpu}: {step:x?} of {owners:?}, reference {removed:?}")
                    });
                }
                call.removed += owners.len() as u64;
                let leaves = self.revoke(space.place(), (start, end));
                call.leaves.push(leaves);
            }
            Step::Answer if call.answer.is_some() => {
                if self.slip != Slip::TwoSteps {
                    self.blame(|| format!("CPU {cpu}: {:x?} took effect twice", call.what));
                }
            }
            Step::Answer => {
                let broken = self.breaks_ownership(&call.what);
                let mut answer = self.ask_model(&call.what);
                if answer.is_ok() && broken != (false, false) {
                    self.blame(|| format!("CPU {cpu}: {:x?} breaks {broken:?}", call.what));
                }
                match call.what {
                    // Its object can have gone since. Then two rules refuse it.
                    What::Map(space, request) if answer == Err(VmError::Stale) => {
                        let range = (request.start, request.start + request.len);
                        if self.meets(space, range).next().is_some() {
                            answer = Err(VmError::Overlap);
                        }
                    }
                    What::Unmap(space, span) if answer.is_ok() => {
                        let leaves = self.revoke(space.place(), span);
                        call.leaves.push(leaves);
                    }
                    // Without a mapping there it promises nothing.
                    What::Protect(space, span, _) if matches!(answer, Ok(1..)) => {
                        let leaves = self.revoke(space.place(), span);
                        call.leaves.push(leaves);
                    }
                    What::Fault(space, addr, _) if matches!(answer, Ok(2..)) => {
                        let page = addr & !(PAGE - 1);
                        if self.check_page(cpu, space, page, answer == Ok(3)) {
                            // Nobody has a translation to the page before that.
                            let leaves = self.revoke(space.place(), (page, page + PAGE));
                            call.leaves.push(leaves);
                        }
                    }
                    _ => {}
                }
                if answer.is_ok() {
                    self.live(&call.what, Life::Gone);
                }
                call.answer = Some(match call.what {
                    What::CloseRegion(_) => answer.map(|left| left + call.removed),
                    _ => answer,
                });
            }
        }
        self.cpus[cpu].call = Some(call);
    }

    /// The fault has installed the one page that the object has there, or now has a copy of it there.
    /// The answer is whether it is a copy.
    fn check_page(&mut self, cpu: usize, space: SpaceKey, page: u64, first: bool) -> bool {
        let installed = self.cpus[cpu].installed.take();
        let copied = self.cpus[cpu].copied.take();
        let space = self.space(space).map(|space| space.1);
        let found = space.and_then(|space| self.mapped(space, page));
        let key = found.map(|(mapping, number)| (mapping.object, number));
        let had = key.and_then(|key| self.backing.get(&key).copied());
        let is_copy = !first && had.is_some() && copied == had.zip(installed);
        if let (true, Some(key), Some(frame)) = (first && had.is_none() || is_copy, key, installed)
        {
            self.backing.insert(key, frame);
        } else if first || had.is_none() || had != installed {
            self.blame(|| {
                format!("CPU {cpu}: page {page:#x} got {installed:?}, had {had:?}, first {first}")
            });
        }
        if let (Some(key), Some(frame)) = (key, installed) {
            self.compare_value(cpu, page, key, frame);
        }
        is_copy
    }

    /// Whether a fork of this space can lack a place.
    fn is_full(&self, space: SpaceKey) -> bool {
        let spaces = self.spaces.iter().filter(|space| space.3 != Life::Gone);
        let objects = self.objects.iter().filter(|o| o.life != Life::Gone);
        let own = self.objects.iter().filter(|o| o.owner == Some(space));
        spaces.count() >= PLACES[0] || objects.count() + own.count() > PLACES[1]
    }

    /// The call of `cpu` has returned with `got`.
    fn end(&mut self, cpu: usize, got: Answer) {
        let Some(call) = self.cpus[cpu].call.take() else {
            return self.blame(|| format!("CPU {cpu} returns from no call"));
        };
        let shape = |answer: &Answer| {
            matches!(
                answer,
                Err(VmError::Range | VmError::Rights | VmError::Rule)
            )
        };
        let right = match (&call.answer, got) {
            // If several rules refuse it, either may be named.
            (Some(expected), _) => {
                *expected == got
                    || matches!(call.what, What::Protect(..)) && shape(expected) && shape(&got)
            }
            // The thread has to wait until another CPU has forked the space or copied the page.
            (None, Ok(4)) if matches!(call.what, What::Fault(..)) => {
                self.count("parked");
                call.company
            }
            (None, Ok(_) | Err(VmError::Overlap)) => false,
            (None, Err(VmError::Stale)) => self.is_dead(&call.what),
            (None, Err(VmError::Busy)) => {
                self.count("busy");
                call.company
                    || self.breaks_ownership(&call.what).1
                    || self.ask_model(&call.what) == got
            }
            (None, Err(VmError::Rule)) if self.breaks_ownership(&call.what).0 => {
                self.count("object of another space");
                true
            }
            (None, Err(VmError::NoMemory)) => {
                self.count("no memory");
                // The end of something needs none.
                self.short
                    && !matches!(
                        call.what,
                        What::CloseRegion(_) | What::DestroySpace(_) | What::DestroyObject(_)
                    )
            }
            (None, Err(VmError::Limit)) => {
                self.count("too many root slots");
                match call.what {
                    What::Map(_, r) => slots((r.start, r.start + r.len)) > MAX_LOCKED_ROOTS as u64,
                    What::Protect(_, span, _) => slots(span) > MAX_LOCKED_ROOTS as u64,
                    What::Unmap(space, span) => {
                        let met = self.meets(space, span);
                        let met = met.fold(span, |all, m| (all.0.min(m.start), all.1.max(m.end)));
                        call.company || slots(met) > MAX_LOCKED_ROOTS as u64
                    }
                    What::Fork(space, _) => call.company || self.is_full(space),
                    _ => false,
                }
            }
            (None, Err(_)) => {
                let expected = self.ask_model(&call.what);
                expected == got || expected == Err(VmError::Stale)
            }
        };
        if !right || (call.late && got.is_ok()) {
            let state = (call.late, call.company, call.answer);
            self.blame(|| {
                format!(
                    "CPU {cpu}: {:x?} gave {got:?}, late, company and reference {state:?}",
                    call.what
                )
            });
        }
        if got.is_ok() {
            self.live(&call.what, Life::Gone);
        }
        // What was revoked there up to its own moment is out of reach now.
        for (place, span, when) in call.leaves {
            let old = |entry: &Cached| entry.revoked.is_some_and(|revoked| revoked <= when);
            let tables = self.installed(place, span).into_iter();
            let mut left = tables.map(|(.., entry)| entry).find(old);
            for cpu in &self.cpus {
                let mut here = cpu
                    .tlb
                    .iter()
                    .filter(|e| e.place == place && contains(span, e.page));
                left = left.or_else(|| here.find(|entry| old(entry)).copied());
            }
            if let Some(entry) = left {
                self.blame(|| format!("CPU {cpu} returns, and one still reaches {entry:x?}"));
            }
        }
    }
}

thread_local! {
    /// The virtual CPU that this thread is.
    static CPU: Cell<usize> = const { Cell::new(0) };
}

/// The fake machine.
pub struct Board(Mutex<World>);

impl Board {
    fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().expect("a virtual CPU panicked")
    }
}

impl World {
    fn table(&mut self, above: Above<'_, Sheet>) -> &mut Vec<Entry> {
        match above {
            Above::Top(place) => &mut self.tops[place],
            Above::Table(sheet) => &mut self.tables[sheet.0],
        }
    }

    fn poison(&mut self, table: usize) {
        self.tables[table].fill(Entry::Poison);
        self.free_tables.push(table);
    }
}

impl Hardware for Board {
    type Table = Sheet;
    type Frame = Page;

    fn open(&self, space: usize) -> bool {
        self.world().tops[space].fill(Entry::Empty);
        true
    }

    fn close(&self, space: usize) {
        let mut world = self.world();
        if world.tops[space].iter().any(|entry| *entry != Entry::Empty) {
            world.blame(|| format!("the top table of place {space} is not empty"));
        }
        world.tops[space].fill(Entry::Poison);
    }

    fn take_table(&self) -> Option<Sheet> {
        let mut world = self.world();
        let table = world.free_tables.pop()?;
        world.tables[table].fill(Entry::Empty);
        Some(Sheet(table))
    }

    fn give_table(&self, Sheet(table): Sheet) {
        let mut world = self.world();
        if world.early.remove(&table) {
            return;
        }
        if world.tables[table]
            .iter()
            .any(|entry| *entry != Entry::Empty)
        {
            world.blame(|| format!("table {table} goes back and is not empty"));
        }
        world.poison(table);
    }

    fn take_frame(&self) -> Option<Page> {
        let mut world = self.world();
        world.count("page taken");
        let page = world.free_pages.pop()?;
        world.pages[page] = (1, 0);
        Some(Page(page))
    }

    fn give_frame(&self, Page(page): Page) -> bool {
        let mut world = self.world();
        let holders = world.pages[page].0;
        world.pages[page].0 = holders.saturating_sub(1);
        if holders > 1 {
            world.judge_holders(page);
            return false;
        }
        world.count("page given back");
        let owner = world.backing.iter().find(|(_, backing)| **backing == page);
        if let Some(owner) = owner.map(|(key, _)| *key) {
            world.blame(|| format!("page {page:x} goes back, and {owner:?} still has it"));
        }
        if holders == 0 {
            world.blame(|| format!("page {page:x} goes back a second time"));
            return false;
        }
        world.judge_holders(page);
        world.free_pages.push(page);
        true
    }

    fn share(&self, page: &Page) -> Page {
        let mut world = self.world();
        if world.slip != Slip::LostHolder {
            world.pages[page.0].0 += 1;
        }
        Page(page.0)
    }

    fn is_shared(&self, page: &Page) -> bool {
        self.world().pages[page.0].0 > 1
    }

    fn copy(&self, from: &Page, to: &mut Page) {
        let mut world = self.world();
        let me = CPU.get();
        world.count("page copied");
        let ((holders, value), new) = (world.pages[from.0], world.pages[to.0]);
        let alone = world.cpus[me].call.as_ref().is_some_and(|c| !c.company);
        if holders == 0 || new.0 != 1 || holders == 1 && alone {
            world.blame(|| format!("CPU {me} copies {:x} with {holders} holders", from.0));
        }
        let empty = world.slip == Slip::EmptyCopy;
        world.pages[to.0].1 = if empty { 0 } else { value };
        world.cpus[me].copied = Some((from.0, to.0));
    }

    fn link(&self, above: Above<'_, Sheet>, index: usize, below: Option<&Sheet>) {
        let mut world = self.world();
        let new = below.map_or(Entry::Empty, |sheet| Entry::Table(sheet.0));
        let old = std::mem::replace(&mut world.table(above)[index], new);
        if (old == Entry::Empty) == (new == Entry::Empty) {
            world.blame(|| format!("entry {index} was {old:?} and becomes {new:?}"));
        }
        if let (Entry::Table(table), Slip::EarlyTable) = (old, world.slip) {
            world.early.insert(table);
            world.poison(table);
        }
    }

    fn install(&self, leaf: &mut Sheet, index: usize, page: &Page, perm: Perm) {
        let mut world = self.world();
        let writes = world.slip == Slip::StaysWritable && perm == Perm::R;
        let perm = if writes { Perm::RW } else { perm };
        let entry = &mut world.tables[leaf.0][index];
        let old = std::mem::replace(entry, Entry::Page(page.0, perm, None));
        if !matches!(old, Entry::Empty) && !matches!(old, Entry::Page(at, ..) if at == page.0) {
            world.blame(|| format!("page {} replaces {old:?}", page.0));
        }
        world.cpus[CPU.get()].installed = Some(page.0);
    }

    fn clear(&self, leaf: &mut Sheet, index: usize) {
        let mut world = self.world();
        let old = std::mem::replace(&mut world.tables[leaf.0][index], Entry::Empty);
        world.cpus[CPU.get()].cleared |= old != Entry::Empty;
    }

    fn flush<M: IrqMask>(&self, at: At<'_, M>, space: usize, range: Span) {
        let me = at.cpu;
        at.hook.yield_at("vm_flush");
        {
            let mut world = self.world();
            if at.mask.is_masked() {
                world.blame(|| format!("CPU {me} waits for the others with interrupts masked"));
            }
            let cleared = std::mem::take(&mut world.cpus[me].cleared);
            let skipped = match world.slip {
                Slip::NoShootdown => true,
                Slip::IdleShootdown => !cleared,
                _ => false,
            };
            if skipped {
                return;
            }
            world.count(if cleared {
                "shootdown"
            } else {
                "shootdown without a translation of its own"
            });
            world.forget(me, space, range);
            for other in (0..world.cpus.len()).filter(|&other| other != me) {
                if world.alone {
                    world.forget(other, space, range);
                } else {
                    world.cpus[other].asked.push((me, space, range));
                    world.cpus[me].waits += 1;
                }
            }
        }
        loop {
            let world = self.world();
            if world.cpus[me].waits == 0 || world.fault.is_some() {
                break;
            }
            drop(world);
            at.hook.yield_at("vm_shootdown");
        }
    }

    fn took_effect(&self, cpu: usize, step: Step) {
        self.world().step(cpu, step);
    }
}

/// Counts how many locks a CPU has, as the interrupt mask of a real one does.
#[derive(Default)]
struct Nest(Cell<u32>);

impl IrqMask for Nest {
    fn save_and_mask(&self) -> bool {
        self.0.replace(self.0.get() + 1) != 0
    }

    fn restore(&self, _prev_masked: bool) {
        self.0.set(self.0.get() - 1);
    }

    fn is_masked(&self) -> bool {
        self.0.get() != 0
    }
}

/// Between two steps of this CPU others run, and then it takes its interrupts.
struct Hook<'a> {
    lab: LabYield<'a>,
    mask: &'a Nest,
    board: &'a Board,
}

impl YieldHook for Hook<'_> {
    fn yield_at(&self, point: &'static str) {
        if std::thread::panicking() {
            return;
        }
        let (me, masked) = (CPU.get(), self.mask.is_masked());
        let mut waits = matches!(point, "irq_spin_wait" | "vm_shootdown" | "vm_idle");
        let mut world = self.board.world();
        if point == "irq_spin_wait" {
            world.count("wait for a lock");
        }
        world.take_turn(me, point, masked);
        loop {
            let mine = world.turns.as_ref().is_none_or(|turns| turns.now == me);
            waits |= !mine;
            drop(world);
            self.lab
                .yield_at(if waits { "irq_spin_wait" } else { point });
            world = self.board.world();
            if !masked {
                world.answer(me);
            }
            let over = self.lab.finish().is_err();
            if over {
                world.blame(|| format!("the schedule ended at {point}"));
            }
            let turns = world.turns.as_ref().filter(|_| world.fault.is_none());
            let mine = turns.is_none_or(|turns| turns.now == me);
            if mine || over {
                drop(world);
                // What runs in circles goes on without the schedule, so it has to be stopped here.
                // `run` makes a finding of it.
                assert!(!over, "the schedule ended at {point}");
                break;
            }
        }
    }
}

/// What the scripts name. A slot can hold something that is gone.
struct Slots {
    spaces: Vec<SpaceKey>,
    objects: Vec<(ObjectKey, Rights)>,
    /// Nobody closes the first.
    regions: Vec<RegionKey>,
}

struct Script<'a, M: IrqMask> {
    campaign: Campaign,
    core: &'a VmCore<Board>,
    slots: &'a Mutex<Slots>,
    at: At<'a, M>,
    rng: DetRng,
}

/// Addresses at which ranges begin and end.
const EDGES: [u64; 13] = [
    ROOT - 2 * LEAF,
    ROOT - LEAF,
    ROOT - 2 * PAGE,
    ROOT - PAGE,
    ROOT,
    ROOT + PAGE,
    ROOT + 3 * PAGE,
    ROOT + LEAF,
    ROOT + LEAF + PAGE,
    ROOT + 2 * LEAF,
    2 * ROOT,
    2 * ROOT + PAGE,
    11 * ROOT,
];

/// Half of one root slot and half of the next.
const HALVES: Span = (ROOT / 2, ROOT / 2 + ROOT);

/// The mapping of the small campaigns.
fn whole((object, rights): (ObjectKey, Rights), region: RegionKey) -> Request {
    Request {
        start: HALVES.0,
        len: HALVES.1 - HALVES.0,
        object,
        rights,
        offset: 0,
        perm: Perm::RW,
        region,
    }
}

/// Make a call, and let the judge see its beginning and its end.
fn call<M: IrqMask>(
    core: &VmCore<Board>,
    at: At<'_, M>,
    what: What,
    alloc: &mut AllocBudget,
) -> Answer {
    let slip = {
        let mut world = core.hardware().world();
        world.begin(at.cpu, what);
        world.slip
    };
    let got = match what {
        What::Map(space, request) => core.map(at, space, &request, alloc).map(|()| 0),
        What::Unmap(space, (start, end)) => {
            let middle = end & !(ROOT - 1);
            let split = slip == Slip::TwoSteps && start < middle && middle < end;
            let first = if split { middle } else { end };
            let mut unmapped = core.unmap(at, space, start, first - start, alloc);
            if split && unmapped.is_ok() {
                unmapped = core.unmap(at, space, middle, end - middle, alloc);
            }
            unmapped.map(|()| 0)
        }
        What::Protect(space, (start, end), perm) => core
            .protect(at, space, start, end - start, perm)
            .map(|count| count as u64),
        What::Fault(space, addr, access) => {
            core.fault(at, space, addr, access, alloc)
                .map(|resolved| match resolved {
                    Resolved::Mapped { .. } if slip == Slip::TwoPages => 3,
                    Resolved::Mapped { committed } => 2 + u64::from(committed),
                    Resolved::Event(vm::FaultEvent::NoMapping) => 0,
                    Resolved::Event(_) => 1,
                    Resolved::Parked => 4,
                })
        }
        What::CloseRegion(region) => core
            .region_close(at, region, alloc)
            .map(|removed| removed as u64),
        What::DestroySpace(space) => core.space_destroy(at, space, alloc).map(|()| 0),
        What::DestroyObject(object) => core.object_destroy(at, object).map(|()| 0),
        What::Fork(space, region) => core.fork(at, space, region, alloc).map(|forked| {
            let mut world = core.hardware().world();
            world.name_objects(at.cpu, forked.space, &forked.objects);
            0
        }),
    };
    let closes = matches!(what, What::CloseRegion(_) | What::DestroySpace(_));
    let got = if slip == Slip::EarlyClose && closes && got == Err(VmError::Busy) {
        Ok(0)
    } else {
        got
    };
    core.hardware().world().end(at.cpu, got);
    got
}

impl<M: IrqMask> Script<'_, M> {
    fn below(&mut self, limit: u64) -> u64 {
        (self.rng.next_u64() >> 16) % limit
    }

    fn one_in(&mut self, count: u64) -> bool {
        self.below(count) == 0
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.core.hardware().world()
    }

    fn slots(&self) -> MutexGuard<'_, Slots> {
        self.slots.lock().expect("a virtual CPU panicked")
    }

    fn call(&mut self, what: What) -> Answer {
        // One of its first allocations is refused.
        let refuses = self.campaign == Campaign::Short && self.one_in(4);
        let mut alloc = if refuses {
            let forks = matches!(what, What::Fork(..));
            AllocBudget::fail_on(1 + self.below(if forks { 24 } else { 6 }) as usize)
        } else {
            unlimited()
        };
        call(self.core, self.at, what, &mut alloc)
    }

    /// The thread of this CPU reads or writes one word.
    fn touch(&mut self, space: SpaceKey, addr: u64, access: Access) {
        let (me, place, page) = (self.at.cpu, space.place(), addr & !(PAGE - 1));
        {
            // In the small campaigns the part says it.
            let forget = self.campaign.cases().is_none() && self.one_in(4);
            let mut world = self.world();
            if world.doomed.contains(&space) {
                return;
            }
            world.cpus[me].inside = Some(space);
            if forget {
                world.cpus[me].tlb.clear();
            }
        }
        let allows = |perm: Perm| match access {
            Access::Write => perm.writable(),
            _ => perm != Perm::None,
        };
        // Others can take the page away again after each fault.
        let mut tries = 0;
        while tries < 8 {
            tries += 1;
            self.at.hook.yield_at("vm_user");
            let mut world = self.world();
            let mut cached = world.cpus[me].tlb.iter();
            let hit = cached.find(|entry| entry.place == place && entry.page == page);
            let hit = hit.copied();
            if let Some(entry) = hit.filter(|entry| allows(entry.perm)) {
                world.access(me, entry, access);
                break;
            }
            drop(world);
            // One that allows less stays there until somebody drops it.
            if hit.is_none() && self.walk(place, page).is_some_and(allows) {
                continue;
            }
            match self.call(What::Fault(space, addr, access)) {
                Ok(4) => {
                    tries -= 1;
                    if self.world().fault.is_some() {
                        break;
                    }
                    self.at.hook.yield_at("vm_idle");
                }
                Ok(2..) => {
                    let mut world = self.world();
                    let tlb = &mut world.cpus[me].tlb;
                    tlb.retain(|old| (old.place, old.page) != (place, page));
                }
                Ok(0) => {
                    self.world().count("fault without a mapping");
                    break;
                }
                Ok(_) => {
                    self.world().count("fault without the right");
                    break;
                }
                Err(_) => break,
            }
        }
        self.world().cpus[me].inside = None;
    }

    /// Read the tables from the top, or from a leaf table that this CPU remembers.
    fn walk(&self, place: usize, page: u64) -> Option<Perm> {
        let me = self.at.cpu;
        let base = page & !(LEAF - 1);
        'again: loop {
            let mut world = self.world();
            world.cpus[me].again = false;
            let mut near = world.cpus[me].near.iter();
            let near = near.find(|near| (near.0, near.1) == (place, base));
            let near = near.map(|near| near.2);
            let (mut table, mut level) = (near, if near.is_some() { 1 } else { 4 });
            loop {
                let index = (page / (PAGE << (9 * (level - 1)))) as usize % FANOUT;
                let entry = match table {
                    Some(table) => world.tables[table][index],
                    None => world.tops[place][index],
                };
                match entry {
                    Entry::Empty => return None,
                    Entry::Poison => {
                        world.blame(|| {
                            format!("CPU {me} walks to {page:#x} through a table of the pool")
                        });
                        return None;
                    }
                    Entry::Page(frame, perm, revoked) => {
                        let entry = Cached {
                            place,
                            page,
                            frame,
                            perm,
                            revoked,
                        };
                        world.judge_use(me, entry);
                        let cpu = &mut world.cpus[me];
                        cpu.tlb.retain(|old| (old.place, old.page) != (place, page));
                        cpu.tlb.push(entry);
                        return Some(perm);
                    }
                    Entry::Table(below) => {
                        level -= 1;
                        table = Some(below);
                        if level == 1 {
                            world.cpus[me].near.push((place, base, below));
                        }
                    }
                }
                drop(world);
                self.at.hook.yield_at("vm_walk");
                world = self.world();
                if world.fault.is_some() {
                    return None;
                }
                if world.cpus[me].again {
                    world.count("walk that starts again");
                    continue 'again;
                }
            }
        }
    }

    /// Put something new where the scripts found something that is gone.
    fn revive(&mut self) {
        let budget = match self.campaign {
            Campaign::Short => 24 * PAGE,
            _ => u64::MAX,
        };
        let pick = self.below(3) as usize;
        let mut slots = self.slots();
        let mut world = self.world();
        for at in 1..slots.regions.len() {
            if world.life_of_region(slots.regions[at]) == Life::Gone
                && let Ok(key) = self.core.region_create(budget)
            {
                let charged = self.core.charged(key);
                if charged != Ok(0) {
                    world.blame(|| format!("a new region pays already: {charged:?}"));
                }
                let id = world.model.region_open(u64::MAX, &mut unlimited());
                let id = id.expect("the reference has room");
                world.regions.push((key, id, Life::Live));
                slots.regions[at] = key;
            }
        }
        let home = slots.regions[pick % slots.regions.len()];
        // Behind these are the ones of forks. They come with a fork only.
        let mixed = matches!(self.campaign, Campaign::Mixed | Campaign::Short);
        let ours = if mixed { 5 } else { slots.objects.len() };
        for at in 0..ours {
            if world.life_of_object(slots.objects[at].0) == Life::Gone {
                let pages = [1 << 28, 1 << 28, 600][at % 3];
                let owner = (at >= 3).then(|| slots.spaces[at - 3]);
                if owner.is_none_or(|owner| world.life_of_space(owner) == Life::Live) {
                    self.new_object(&mut world, &mut slots.objects[at], home, pages, owner);
                }
            }
        }
        for at in 0..slots.spaces.len().min(2) {
            if world.life_of_space(slots.spaces[at]) == Life::Gone {
                drop(world);
                self.new_space(&mut slots.spaces[at], home);
                world = self.world();
            }
        }
    }

    fn new_object(
        &self,
        world: &mut World,
        slot: &mut (ObjectKey, Rights),
        home: RegionKey,
        pages: u64,
        owner: Option<SpaceKey>,
    ) {
        match self.core.object_create(home, pages, owner) {
            Ok(made) => {
                let region = world.regions.iter().rev().find(|r| r.0 == home);
                let region = region.expect("made here").1;
                let alloc = &mut unlimited();
                let model = &mut world.model;
                let handle = model.vmo_create(region, pages, ObjectKind::Anonymous, false, alloc);
                let handle = handle.expect("the reference has room");
                if world.life_of_region(home) != Life::Live || handle.rights != made.1 {
                    world.blame(|| format!("{made:?} in a region that is closed"));
                }
                world.objects.push(Object {
                    key: Some(made.0),
                    id: handle.object,
                    home: region,
                    owner,
                    life: Life::Live,
                });
                *slot = made;
            }
            Err(VmError::Limit) => {}
            Err(VmError::Stale) if world.life_of_region(home) != Life::Live => {}
            Err(error) => world.blame(|| format!("no new object: {error:?}")),
        }
    }

    fn new_space(&self, slot: &mut SpaceKey, home: RegionKey) {
        // This one asks the machine for a top table.
        let (start, end) = self.world().ends;
        let made = self.core.space_create(home, start, end);
        let mut world = self.world();
        match made {
            Ok(key) => {
                let region = world.regions.iter().rev().find(|r| r.0 == home);
                let region = region.expect("made here").1;
                let alloc = &mut unlimited();
                let space = world.model.space_create(region, start, end, alloc);
                let (space, area) = space.expect("the reference has room");
                if world.life_of_region(home) != Life::Live {
                    world.blame(|| format!("{key:?} in a region that is closed"));
                }
                world.spaces.push((key, space, area, Life::Live));
                *slot = key;
            }
            Err(VmError::Limit) => {}
            Err(VmError::NoMemory) if world.short => {}
            Err(VmError::Stale) if world.life_of_region(home) != Life::Live => {}
            Err(error) => world.blame(|| format!("no new space: {error:?}")),
        }
    }

    fn range(&mut self) -> Span {
        if matches!(self.campaign, Campaign::Apart | Campaign::Together) {
            let slot = match self.campaign {
                Campaign::Apart => 1 + self.at.cpu as u64,
                _ => 1,
            };
            let start = slot * ROOT + LEAF + self.below(4) * PAGE - 2 * PAGE;
            return (start, start + (1 + self.below(3)) * PAGE);
        }
        let edges = EDGES.len() as u64;
        let first = self.below(edges - 1);
        let more = 1 + self.below(4.min(edges - 1 - first));
        let mut end = EDGES[(first + more) as usize];
        // Most ranges fit into the root slots of one operation.
        if end == 11 * ROOT && !self.one_in(4) {
            end = 9 * ROOT;
        }
        (EDGES[first as usize], end)
    }

    fn page(&mut self) -> u64 {
        let (start, end) = self.range();
        if self.one_in(2) { start } else { end - PAGE }
    }

    /// The first or the last page of a mapping of `space`, or any page if it has none.
    fn page_of(&mut self, space: SpaceKey) -> u64 {
        let (other, first) = (self.page(), self.one_in(2));
        let pick = self.below(1 << 20) as usize;
        let world = self.world();
        let all = || world.meets(space, (USER_START, USER_END));
        let mapping = all().nth(pick % all().count().max(1));
        mapping.map_or(other, |m| if first { m.start } else { m.end - PAGE })
    }

    /// One step of the mixed script.
    fn act(&mut self) {
        let closes = matches!(self.campaign, Campaign::Mixed | Campaign::Short);
        let dice = self.below(if closes { 108 } else { 84 });
        let pick = self.below(1 << 20) as usize;
        let (space, object, region) = {
            let (slots, world) = (self.slots(), self.world());
            let old = closes && pick.is_multiple_of(16);
            let spaces = &world.spaces;
            let space = if old {
                spaces[pick / 16 % spaces.len()].0
            } else {
                slots.spaces[pick % slots.spaces.len()]
            };
            let object = match self.campaign {
                Campaign::Apart => self.at.cpu,
                _ => pick / 2 % slots.objects.len(),
            };
            let object = slots.objects[object % slots.objects.len()];
            // Most maps of a private object are in its space.
            let owner = world.object(object.0).and_then(|object| object.owner);
            let own = (45..63).contains(&dice) && !pick.is_multiple_of(8);
            (
                owner.filter(|_| own).unwrap_or(space),
                object,
                slots.regions[pick / 8 % slots.regions.len()],
            )
        };
        match dice {
            0..45 => {
                let page = if closes && !self.one_in(4) {
                    self.page_of(space)
                } else {
                    self.page()
                };
                let page = page + 8 * self.below(PAGE / 8);
                let access = if self.one_in(2) {
                    Access::Read
                } else {
                    Access::Write
                };
                self.touch(space, page, access);
            }
            45..63 => {
                let (start, end) = self.range();
                let offset = [0, 1, 512, start / PAGE % (1 << 18)][self.below(4) as usize];
                let perm = [Perm::R, Perm::RW, Perm::RW, Perm::RW, Perm::None, Perm::RX];
                let less = self.one_in(6);
                let request = Request {
                    start,
                    len: end - start,
                    object: object.0,
                    rights: if less { Rights::MAP_READ } else { object.1 },
                    offset: offset * PAGE,
                    perm: perm[self.below(6) as usize],
                    region,
                };
                self.make(What::Map(space, request));
            }
            63..76 => {
                let range = self.range();
                self.make(What::Unmap(space, range));
            }
            76..84 => {
                let range = self.range();
                let perm = [Perm::R, Perm::RW, Perm::None][self.below(3) as usize];
                if let Ok(1..) = self.call(What::Protect(space, range, perm)) {
                    self.world().count("protect");
                }
            }
            84..90 if region != self.slots().regions[0] => {
                self.make(What::CloseRegion(region));
            }
            90..94 => self.leave(space),
            94..100 => {
                self.make(What::DestroyObject(object.0));
            }
            100.. => {
                self.fork(space, region);
            }
            _ => {}
        }
        self.revive();
    }

    fn part(&mut self, part: u64) {
        let (space, object, region, other) = {
            let slots = self.slots();
            let regions = &slots.regions;
            (slots.spaces[0], slots.objects[0], regions[1], regions[0])
        };
        if part == 4 {
            self.make(What::Unmap(space, HALVES));
        }
        let what = match part {
            0 => return self.touch(space, ROOT + 5 * LEAF, Access::Write),
            1 => What::Unmap(space, HALVES),
            2 => What::Unmap(space, (ROOT - LEAF, ROOT + LEAF)),
            3 => What::Protect(space, HALVES, Perm::R),
            4 => What::Map(space, whole(object, other)),
            5 => What::CloseRegion(region),
            6 => return self.destroy_space(space),
            7 => What::Fault(space, ROOT - 5 * LEAF, Access::Read),
            8 => return self.take_away(space, object.0),
            _ => {
                let mut world = self.world();
                let cpu = &mut world.cpus[self.at.cpu];
                if part > 9 {
                    cpu.tlb.clear();
                }
                if part > 10 {
                    cpu.near.clear();
                }
                drop(world);
                self.touch(space, ROOT - PAGE, Access::Read);
                return self.touch(space, ROOT, Access::Read);
            }
        };
        self.make(what);
    }

    /// Fork, and put the new space where the scripts find it, or end it if there are too many.
    fn fork(&mut self, space: SpaceKey, region: RegionKey) -> Option<SpaceKey> {
        self.call(What::Fork(space, region)).ok()?;
        let me = self.at.cpu;
        let (child, objects) = {
            let mut world = self.world();
            world.count("fork");
            world.cpus[me].forked.take()?
        };
        let kept = {
            let (mut slots, world) = (self.slots(), self.world());
            let gone = |space: &&mut SpaceKey| world.life_of_space(**space) == Life::Gone;
            let kept = if slots.spaces.len() < 4 {
                slots.spaces.push(child);
                true
            } else if let Some(space) = slots.spaces.iter_mut().skip(2).find(gone) {
                *space = child;
                true
            } else {
                false
            };
            let rights = slots.objects[0].1;
            for &object in objects.iter().filter(|_| kept) {
                let mut old = slots.objects.iter_mut().skip(5);
                match old.find(|old| world.life_of_object(old.0) == Life::Gone) {
                    Some(old) => old.0 = object,
                    None => slots.objects.push((object, rights)),
                }
            }
            kept
        };
        if !kept {
            self.leave(child);
        }
        Some(child)
    }

    /// The space goes, and then the objects that only it could map.
    fn leave(&mut self, space: SpaceKey) {
        self.destroy_space(space);
        for object in self.own_objects(space) {
            self.make(What::DestroyObject(object));
        }
    }

    fn own_objects(&self, space: SpaceKey) -> Vec<ObjectKey> {
        let world = self.world();
        let own = world.objects.iter();
        let own = own.filter(|o| o.owner == Some(space) && o.life == Life::Live);
        own.filter_map(|object| object.key).collect()
    }

    /// Try again while something in the same space is under way.
    fn insist(&mut self, what: What) -> Answer {
        loop {
            let got = self.call(what);
            if got != Err(VmError::Busy) || self.world().fault.is_some() {
                return got;
            }
            self.at.hook.yield_at("vm_idle");
        }
    }

    /// A part of [`Campaign::Forks`], in the parent or in its child.
    fn fork_part(&mut self, part: u64, side: usize) {
        let (space, region, payer) = {
            let slots = self.slots();
            let region = slots.regions[[1, 3][side]];
            (slots.spaces[side], region, slots.regions[2])
        };
        match part {
            0 => self.touch(space, ROOT, Access::Write),
            1 => self.touch(space, ROOT + PAGE, Access::Write),
            2 | 11 => {
                if part == 11 {
                    self.world().cpus[self.at.cpu].tlb.clear();
                }
                for page in [ROOT - PAGE, ROOT, ROOT + PAGE] {
                    self.touch(space, page, Access::Read);
                }
            }
            3 => {
                if self.insist(What::Fork(space, payer)).is_err() {
                    return;
                }
                self.world().count("fork");
                let forked = self.world().cpus[self.at.cpu].forked.take();
                let Some((child, _)) = forked else { return };
                self.touch(child, ROOT, Access::Write);
                for space in [child, space] {
                    self.touch(space, ROOT + PAGE, Access::Read);
                }
            }
            4 => self.make(What::Unmap(space, HALVES)),
            5 => self.make(What::Unmap(space, (ROOT - LEAF, ROOT + LEAF))),
            6 => self.make(What::Protect(space, HALVES, Perm::R)),
            7 => self.make(What::CloseRegion(region)),
            8 => self.leave(space),
            9 => {
                let old = self.own_objects(space);
                if self.insist(What::Unmap(space, HALVES)).is_err() {
                    return;
                }
                // The pages of this one are zero, whoever is just copying one of the other.
                let mut made = self.slots().objects[1];
                let mut world = self.world();
                self.new_object(&mut world, &mut made, payer, 1 << 28, Some(space));
                drop(world);
                self.make(What::Map(space, whole(made, region)));
                self.touch(space, ROOT + PAGE, Access::Read);
                // Another CPU can still copy a page of the first. It gets the time to come back and find
                // the new one. It can also map one that it has just made in the same way.
                for object in old {
                    let what = What::DestroyObject(object);
                    for tries in 1.. {
                        let got = self.call(what);
                        if got.is_ok() {
                            self.world().count(what.class());
                        }
                        if got != Err(VmError::Busy) || self.world().fault.is_some() {
                            break;
                        }
                        if tries % 64 == 0 {
                            self.make(What::Unmap(space, HALVES));
                        }
                        self.at.hook.yield_at("vm_idle");
                    }
                }
            }
            12 => {
                self.make(What::Fault(space, ROOT, Access::Write));
                self.touch(space, ROOT, Access::Read);
            }
            _ => {
                self.touch(space, 2 * ROOT, Access::Write);
                self.touch(space, 2 * ROOT, Access::Read);
            }
        }
    }

    /// The object goes, and then the region that pays for its pages. The next one in that place
    /// comes at once.
    fn take_away(&mut self, space: SpaceKey, object: ObjectKey) {
        let payer = self.slots().regions[2];
        for what in [What::DestroyObject(object), What::CloseRegion(payer)] {
            loop {
                if matches!(what, What::DestroyObject(_)) {
                    self.make(What::Unmap(space, HALVES));
                }
                if self.call(what) != Err(VmError::Busy) || self.world().fault.is_some() {
                    break;
                }
                self.world().count("busy with a part");
                self.at.hook.yield_at("vm_idle");
            }
        }
        self.revive();
    }

    /// Make a call, and count it if it was not refused.
    fn make(&mut self, what: What) {
        if self.call(what).is_ok() {
            self.world().count(what.class());
        }
    }

    /// First no thread may run there any more.
    fn destroy_space(&mut self, space: SpaceKey) {
        self.world().doomed.push(space);
        loop {
            let world = self.world();
            if world.cpus.iter().all(|cpu| cpu.inside != Some(space)) {
                break;
            }
            drop(world);
            self.at.hook.yield_at("vm_idle");
        }
        self.make(What::DestroySpace(space));
    }
}

/// A machine whose CPUs have not done anything yet.
fn machine(cpus: usize, short: bool, slip: Slip) -> Board {
    let (tables, pages) = if short { (24, 7) } else { (320, 256) };
    Board(Mutex::new(World {
        slip,
        short,
        tops: vec![vec![Entry::Poison; ROOTS]; PLACES[0]],
        tables: vec![vec![Entry::Poison; FANOUT]; tables],
        free_tables: (0..tables).collect(),
        early: BTreeSet::new(),
        free_pages: (0..pages).collect(),
        pages: vec![(0, 0); pages],
        stored: 0,
        ends: (USER_START, USER_END),
        cpus: (0..cpus).map(|_| Processor::default()).collect(),
        model: Vm::new(),
        spaces: Vec::new(),
        objects: Vec::new(),
        regions: Vec::new(),
        backing: BTreeMap::new(),
        values: BTreeMap::new(),
        clock: 0,
        doomed: Vec::new(),
        alone: true,
        turns: None,
        tally: BTreeMap::new(),
        fault: None,
    }))
}

/// Make one region home to as many objects as it takes, and then touch a page that it pays for.
/// The answer is how many objects that were, and whether the page came.
pub fn crowded_region() -> Result<(usize, bool), VmError> {
    let (alloc, mask) = (&mut unlimited(), Nest::default());
    let core = VmCore::try_new(machine(1, false, Slip::None), [1, 1 << 14, 1], alloc)?;
    let region = core.region_create(u64::MAX)?;
    let space = core.space_create(region, USER_START, USER_END)?;
    let object = core.object_create(region, 1 << 28, None)?;
    let mut objects = 1;
    loop {
        match core.object_create(region, 1, None) {
            Ok(_) => objects += 1,
            Err(VmError::Limit) => break,
            Err(error) => return Err(error),
        }
    }
    core.map(rest(&mask), space, &whole(object, region), alloc)?;
    let got = core.fault(rest(&mask), space, ROOT, Access::Write, alloc)?;
    Ok((objects, matches!(got, Resolved::Mapped { committed: true })))
}

/// Run one campaign with one seed. `Err` says that the run itself did not come to its end.
pub fn run(campaign: Campaign, seed: u64, slip: Slip) -> Result<Outcome, String> {
    let cpus = match campaign.cases() {
        Some(_) => 2,
        None => 2 + (seed % 3) as usize,
    };
    let board = machine(cpus, campaign == Campaign::Short, slip);
    if campaign == Campaign::Forks {
        // A fork looks at each root slot, so there are only a few.
        board.world().ends = (USER_START, 4 * ROOT);
    }
    let failed = |error: VmError| format!("no core: {error:?}");
    let mut core = VmCore::try_new(board, PLACES, &mut unlimited()).map_err(failed)?;
    let slots = Mutex::new(first_slots(&core, campaign, cpus).map_err(failed)?);

    let steps = match campaign {
        Campaign::OnePage | Campaign::Pairs | Campaign::Forks => 1,
        _ => 40,
    };
    // PCT stops a CPU once, at one of so many yields. A CPU that waits makes no progress then. The
    // small campaigns choose the CPU themselves.
    let pct = |depth| ScheduleMode::pct(depth, 1 << 13).map_err(|e| format!("PCT mode: {e:?}"));
    let mode = match campaign.cases() {
        Some(_) => pct(1)?,
        None if seed.is_multiple_of(2) => ScheduleMode::Uniform,
        None => pct(2)?,
    };
    {
        let mut world = core.hardware().world();
        world.alone = false;
        world.turns = campaign.cases().map(|cases| Turns {
            left: seed / cases,
            now: 0,
            each: false,
        });
    }
    let on_cpu = |vcpu: &mut cpu::Cpu| {
        let id = vcpu.id();
        CPU.set(id);
        let mask = Nest::default();
        let hook = Hook {
            lab: LabYield::new(vcpu),
            mask: &mask,
            board: core.hardware(),
        };
        if slip == Slip::Masked {
            mask.0.set(1);
        }
        let mut script = Script {
            campaign,
            core: &core,
            slots: &slots,
            at: At {
                cpu: id,
                mask: &mask,
                hook: &hook,
            },
            rng: DetRng::new(
                (seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    ^ ((id as u64 + 1) << 32 | campaign as u64),
            ),
        };
        if campaign.cases().is_some() {
            hook.yield_at("vm_start");
        }
        for _ in 0..steps {
            if script.world().fault.is_some() {
                break;
            }
            match campaign {
                Campaign::Pairs => script.part(seed / PARTS.pow(id as u32) % PARTS),
                Campaign::Forks => {
                    let part = seed / FORK_PARTS.pow(id as u32) % FORK_PARTS;
                    let other = seed / (FORK_PARTS * FORK_PARTS) % 2;
                    script.fork_part(part, id * other as usize);
                }
                Campaign::OnePage => {
                    let space = script.slots().spaces[0];
                    script.touch(space, ROOT + 5 * LEAF, Access::Write);
                }
                _ => script.act(),
            }
        }
        // It still answers the others.
        script.world().cpus[id].done = true;
        loop {
            let mut world = script.world();
            if world.fault.is_some() || world.cpus.iter().all(|cpu| cpu.done) {
                // Whoever still waits for its turn would not get it from a CPU that has left.
                world.turns = None;
                break;
            }
            drop(world);
            hook.yield_at("vm_idle");
        }
        hook.lab.finish()
    };
    let explore = || cpu::explore_with_mode(cpus, mode, seed, 1 << 17, on_cpu);
    let Ok(ran) = catch_unwind(AssertUnwindSafe(explore)) else {
        let world = core.hardware().0.lock();
        let mut world = world.unwrap_or_else(PoisonError::into_inner);
        world.blame(|| "a virtual CPU panicked".to_owned());
        return Ok(world.outcome());
    };
    if ran.is_err() && core.hardware().world().fault.is_none() {
        return Err(format!("fos-lab stopped: {:?}", ran.err()));
    }
    if core.hardware().world().fault.is_none() {
        core.hardware().world().alone = true;
        clean_up(&mut core);
    }
    let outcome = core.hardware().world().outcome();
    Ok(outcome)
}

fn first_slots(core: &VmCore<Board>, campaign: Campaign, cpus: usize) -> Result<Slots, VmError> {
    let alloc = &mut unlimited();
    let limit = match campaign {
        Campaign::Short => 24 * PAGE,
        _ => u64::MAX,
    };
    let (regions, objects, spaces) = match campaign {
        Campaign::Mixed | Campaign::Short => (3, 3, 2),
        Campaign::Apart | Campaign::Together => (2, cpus, 1),
        Campaign::OnePage => (2, 1, 1),
        Campaign::Pairs => (3, 1, 1),
        Campaign::Forks => (4, 1, 1),
    };
    let owners = match campaign {
        Campaign::Mixed | Campaign::Short => 2,
        Campaign::Forks => 1,
        _ => 0,
    };
    let mut slots = Slots {
        spaces: Vec::new(),
        objects: Vec::new(),
        regions: Vec::new(),
    };
    for _ in 0..regions {
        let key = core.region_create(limit)?;
        let mut world = core.hardware().world();
        let id = world.model.region_open(u64::MAX, alloc)?;
        world.regions.push((key, id, Life::Live));
        slots.regions.push(key);
    }
    let home = (slots.regions[0], 0);
    let owner = match campaign {
        Campaign::Pairs | Campaign::Forks => (slots.regions[2], 2),
        _ => home,
    };
    for _ in 0..spaces {
        let (start, end) = core.hardware().world().ends;
        let key = core.space_create(home.0, start, end)?;
        let mut world = core.hardware().world();
        let (space, area) = world.model.space_create(home.1, start, end, alloc)?;
        world.spaces.push((key, space, area, Life::Live));
        slots.spaces.push(key);
    }
    let private = slots.spaces.iter().take(owners).map(|space| Some(*space));
    for (at, only) in std::iter::repeat_n(None, objects)
        .chain(private)
        .enumerate()
    {
        let pages = if at == 2 && regions == 3 {
            600
        } else {
            1 << 28
        };
        let made = core.object_create(owner.0, pages, only)?;
        let mut world = core.hardware().world();
        let model = &mut world.model;
        let handle = model.vmo_create(owner.1, pages, ObjectKind::Anonymous, false, alloc)?;
        world.objects.push(Object {
            key: Some(made.0),
            id: handle.object,
            home: owner.1,
            owner: only,
            life: Life::Live,
        });
        slots.objects.push(made);
    }
    if campaign == Campaign::Forks {
        first_fork(core, &mut slots)?;
    }
    if matches!(campaign, Campaign::OnePage | Campaign::Pairs) {
        let (mask, space) = (Nest::default(), slots.spaces[0]);
        let what = What::Map(space, whole(slots.objects[0], slots.regions[1]));
        call(core, rest(&mask), what, alloc)?;
        if campaign == Campaign::Pairs {
            // So there is something to clear on both sides of the border.
            for page in [ROOT - PAGE, ROOT] {
                call(
                    core,
                    rest(&mask),
                    What::Fault(space, page, Access::Write),
                    alloc,
                )?;
            }
            core.hardware().world().warm(space.place());
        }
    }
    Ok(slots)
}

/// A space with a private and a shared object, and its child. Both have the page on each side of the
/// border, and the parent has written a third one since. Every CPU has used all of them.
fn first_fork(core: &VmCore<Board>, slots: &mut Slots) -> Result<(), VmError> {
    let (mask, parent) = (Nest::default(), slots.spaces[0]);
    let go = |what| call(core, rest(&mask), what, &mut unlimited());
    let write = |page| {
        go(What::Fault(parent, page, Access::Write))?;
        let mut world = core.hardware().world();
        for (.., entry) in world.installed(parent.place(), (page, page + PAGE)) {
            world.access(0, entry, Access::Write);
        }
        Ok::<(), VmError>(())
    };
    let shared = whole(slots.objects[0], slots.regions[1]);
    go(What::Map(parent, whole(slots.objects[1], slots.regions[1])))?;
    let (start, len) = (2 * ROOT, LEAF);
    go(What::Map(
        parent,
        Request {
            start,
            len,
            ..shared
        },
    ))?;
    let both = [ROOT - PAGE, ROOT, 2 * ROOT];
    both.into_iter().try_for_each(write)?;
    go(What::Fork(parent, slots.regions[3]))?;
    let forked = core.hardware().world().cpus[0].forked.take();
    let child = forked.ok_or(VmError::Stale)?.0;
    slots.spaces.push(child);
    write(ROOT + PAGE)?;
    for space in [parent, child] {
        for page in both {
            go(What::Fault(space, page, Access::Read))?;
        }
        core.hardware().world().warm(space.place());
    }
    Ok(())
}

/// Where a call runs when no virtual CPU does.
fn rest(mask: &Nest) -> At<'_, Nest> {
    At {
        cpu: 0,
        mask,
        hook: &NoopYield,
    }
}

/// No virtual CPU runs any more. Compare all that is left, and then take it apart.
fn clean_up(core: &mut VmCore<Board>) {
    CPU.set(0);
    take_apart(core, Life::Closing);
    compare(core);
    census(core);
    take_apart(core, Life::Live);
    census(core);
    let mut world = core.hardware().world();
    let left = (
        world.tables.len() - world.free_tables.len(),
        world.pages.len() - world.free_pages.len(),
        world.cpus.iter().map(|cpu| cpu.tlb.len()).sum::<usize>(),
    );
    if left != (0, 0, 0) {
        world.blame(|| format!("left behind, tables, pages and translations: {left:?}"));
    }
}

/// Close all that is in this state. Nobody else is there, so nothing is busy.
fn take_apart(core: &VmCore<Board>, state: Life) {
    let world = core.hardware().world();
    let spaces = world.spaces.iter().filter(|space| space.3 == state);
    let objects = world.objects.iter().filter(|object| object.life == state);
    let regions = world.regions.iter().filter(|region| region.2 == state);
    let all: Vec<_> = spaces
        .map(|space| What::DestroySpace(space.0))
        .chain(objects.filter_map(|object| Some(What::DestroyObject(object.key?))))
        .chain(regions.map(|region| What::CloseRegion(region.0)))
        .collect();
    drop(world);
    let mask = Nest::default();
    for what in all {
        if let Err(error) = call(core, rest(&mask), what, &mut unlimited()) {
            let mut world = core.hardware().world();
            world.blame(|| format!("{what:?} gives {error:?} with nobody else there"));
        }
    }
}

fn census(core: &mut VmCore<Board>) {
    let tables = core.hardware().world().tables.clone();
    let shows = |table: &Sheet, index: usize, expected: Option<(&Page, Perm)>| {
        tables[table.0][index]
            == expected.map_or(Entry::Empty, |(page, perm)| Entry::Page(page.0, perm, None))
    };
    let mut seen = vec![0; core.hardware().world().pages.len()];
    let result = core.census(shows, |page| {
        seen[page.0] += 1;
        seen[page.0] == 1
    });
    let mut world = core.hardware().world();
    if let Err(fault) = result {
        world.blame(|| fault.to_string());
    }
    let holders: Vec<u32> = world.pages.iter().map(|page| page.0).collect();
    if holders != seen {
        world.blame(|| format!("pages have {holders:?} holders, and objects have {seen:?}"));
    }
}

/// Both have the same mappings, and both charge the same for them.
fn compare(core: &VmCore<Board>) {
    let mask = Nest::default();
    let mut world = core.hardware().world();
    let spaces: Vec<_> = world
        .spaces
        .iter()
        .filter(|s| s.3 == Life::Live)
        .copied()
        .collect();
    for (key, id, ..) in spaces {
        let ends = EDGES.iter().flat_map(|&edge| [edge - PAGE, edge]);
        for page in ends.chain([9 * ROOT - PAGE, 9 * ROOT, USER_START]) {
            drop(world);
            let found = core.mapping_at(rest(&mask), key, page);
            world = core.hardware().world();
            let wanted = world.mapped(id, page).map(|(m, _)| *m);
            let same = match (found, wanted) {
                (Ok(None), None) => true,
                (Ok(Some(m)), Some(w)) => {
                    let object = world.object(m.object);
                    let region = world.regions.iter().rev().find(|r| r.0 == m.region);
                    (m.start, m.end, m.offset, m.perm, m.ceiling)
                        == (w.start, w.end, w.offset, w.perm, w.ceiling)
                        && object.is_some_and(|o| o.id == w.object)
                        && region.is_some_and(|r| r.1 == w.region)
                }
                _ => false,
            };
            if !same {
                world.blame(|| format!("{page:#x}: {found:x?}, reference {wanted:x?}"));
            }
        }
    }
    for at in 0..world.regions.len() {
        let (key, id, life) = world.regions[at];
        let (charged, wanted) = (core.charged(key).ok(), world.model.region_charged(id));
        if life == Life::Live && charged != wanted {
            world.blame(|| format!("{key:?} pays {charged:?}, reference {wanted:?}"));
        }
    }
}
