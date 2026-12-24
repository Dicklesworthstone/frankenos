//! `NUC.05` G1 (`fos-i2be`): several virtual CPUs change and use the same address spaces.
//!
//! [`run`] gives each `fos-lab` CPU a seeded script of calls to one [`VmCore`]. The machine under
//! it is a fake: each CPU has a TLB and remembers leaf tables, a page walk reads one table at a
//! time, and a shootdown is a request that every CPU answers when its interrupts are open.
//!
//! The judge is the sequential [`Vm`]. Each call does there, in the moment in which it takes
//! effect, what it does in [`VmCore`], and both have to give the same answer. A CPU may use a
//! translation that the reference no longer has only until the call that revoked it returns. When
//! a call returns, all that was revoked in its range up to its own moment is out of reach.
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
}

impl Campaign {
    /// How many cases a small campaign has. Its seed is a case and this many times the step before
    /// which CPU 0 stops. The run counts "stopped" if CPU 0 has that many steps.
    #[must_use]
    pub const fn cases(self) -> Option<u64> {
        match self {
            Self::Pairs => Some(PARTS * PARTS),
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
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub tally: BTreeMap<&'static str, u64>,
    pub fault: Option<String>,
}

/// One page table of the pool.
pub struct Sheet(usize);
/// One page of the pool.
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

struct World {
    slip: Slip,
    short: bool,
    tops: Vec<Vec<Entry>>,
    tables: Vec<Vec<Entry>>,
    free_tables: Vec<usize>,
    /// Tables that [`Slip::EarlyTable`] has given back.
    early: BTreeSet<usize>,
    free_pages: Vec<usize>,
    pages: usize,
    cpus: Vec<Processor>,
    model: Vm,
    spaces: Vec<(SpaceKey, SpaceId, AreaId, Life)>,
    objects: Vec<(ObjectKey, ObjectId, Life)>,
    regions: Vec<(RegionKey, RegionId, Life)>,
    /// The page that an object page has.
    backing: BTreeMap<(ObjectId, u64), usize>,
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

    fn life_of_object(&self, key: ObjectKey) -> Life {
        let object = self.objects.iter().rev().find(|object| object.0 == key);
        object.map_or(Life::Gone, |object| object.2)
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
            mapping.perm == entry.perm && backing == Some(&entry.frame)
        })
    }

    /// CPU `cpu` uses `entry`. The reference has it too, or the call that revoked it still runs.
    fn judge_use(&mut self, cpu: usize, entry: Cached) {
        if self.free_pages.contains(&entry.frame) {
            return self.blame(|| format!("CPU {cpu} reaches {entry:x?}, which is in the pool"));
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
        self.cpus[cpu].call = Some(Call {
            what,
            late,
            company,
            answer: None,
            removed: 0,
            leaves: Vec::new(),
        });
    }

    fn ask_model(&mut self, what: &What) -> Answer {
        let alloc = &mut unlimited();
        match *what {
            What::Map(space, request) => {
                let area = self.space(space).ok_or(VmError::Stale)?.2;
                let object = self.objects.iter().rev().find(|o| o.0 == request.object);
                let region = self.regions.iter().rev().find(|r| r.0 == request.region);
                let handle = ObjectHandle {
                    object: object.ok_or(VmError::Stale)?.1,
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
                Ok(match self.model.fault(space, addr, access, alloc)? {
                    vm::Resolved::Mapped { committed, .. } => 2 + u64::from(committed),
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
                let object = self.objects.iter().rev().find(|o| o.0 == key);
                let object = object.ok_or(VmError::Stale)?.1;
                self.model.vmo_destroy(object).map(|()| 0)
            }
        }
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
                objects.find(|o| o.0 == *key).expect("made here").2 = now;
            }
            _ => {}
        }
    }

    fn step(&mut self, cpu: usize, step: Step) {
        let Some(mut call) = self.cpus[cpu].call.take() else {
            return self.blame(|| format!("CPU {cpu}: {step:x?} without a call"));
        };
        match step {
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
                let mut answer = self.ask_model(&call.what);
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
                        self.check_page(cpu, space, addr & !(PAGE - 1), answer == Ok(3));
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

    /// The fault has installed the one page that the object has there.
    fn check_page(&mut self, cpu: usize, space: SpaceKey, page: u64, first: bool) {
        let installed = self.cpus[cpu].installed.take();
        let space = self.space(space).map(|space| space.1);
        let found = space.and_then(|space| self.mapped(space, page));
        let key = found.map(|(mapping, number)| (mapping.object, number));
        let had = key.and_then(|key| self.backing.get(&key).copied());
        if let (true, None, Some(key), Some(frame)) = (first, had, key, installed) {
            self.backing.insert(key, frame);
        } else if first || had.is_none() || had != installed {
            self.blame(|| {
                format!("CPU {cpu}: page {page:#x} got {installed:?}, had {had:?}, first {first}")
            });
        }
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
            (None, Ok(_) | Err(VmError::Overlap)) => false,
            (None, Err(VmError::Stale)) => self.is_dead(&call.what),
            (None, Err(VmError::Busy)) => {
                self.count("busy");
                call.company || self.ask_model(&call.what) == got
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
        world.free_pages.pop().map(Page)
    }

    fn give_frame(&self, Page(page): Page) {
        let mut world = self.world();
        world.count("page given back");
        world.backing.retain(|_, backing| *backing != page);
        world.free_pages.push(page);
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
                })
        }
        What::CloseRegion(region) => core
            .region_close(at, region, alloc)
            .map(|removed| removed as u64),
        What::DestroySpace(space) => core.space_destroy(at, space, alloc).map(|()| 0),
        What::DestroyObject(object) => core.object_destroy(at, object).map(|()| 0),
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
            AllocBudget::fail_on(1 + self.below(6) as usize)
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
        for _ in 0..8 {
            self.at.hook.yield_at("vm_user");
            let mut world = self.world();
            let mut cached = world.cpus[me].tlb.iter();
            let hit = cached.find(|entry| entry.place == place && entry.page == page);
            if let Some(entry) = hit.copied().filter(|entry| allows(entry.perm)) {
                world.judge_use(me, entry);
                world.count("access");
                break;
            }
            drop(world);
            if self.walk(place, page).is_some_and(allows) {
                continue;
            }
            match self.call(What::Fault(space, addr, access)) {
                Ok(2..) => {}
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
        for at in 0..slots.objects.len() {
            if world.life_of_object(slots.objects[at].0) == Life::Gone {
                let pages = [1 << 28, 1 << 28, 600][at % 3];
                self.new_object(&mut world, &mut slots.objects[at], home, pages);
            }
        }
        for at in 0..slots.spaces.len() {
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
    ) {
        match self.core.object_create(home, pages) {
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
                world.objects.push((made.0, handle.object, Life::Live));
                *slot = made;
            }
            Err(VmError::Limit) => {}
            Err(VmError::Stale) if world.life_of_region(home) != Life::Live => {}
            Err(error) => world.blame(|| format!("no new object: {error:?}")),
        }
    }

    fn new_space(&self, slot: &mut SpaceKey, home: RegionKey) {
        // This one asks the machine for a top table.
        let made = self.core.space_create(home, USER_START, USER_END);
        let mut world = self.world();
        match made {
            Ok(key) => {
                let region = world.regions.iter().rev().find(|r| r.0 == home);
                let region = region.expect("made here").1;
                let alloc = &mut unlimited();
                let space = world
                    .model
                    .space_create(region, USER_START, USER_END, alloc);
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

    /// One step of the mixed script.
    fn act(&mut self) {
        let closes = matches!(self.campaign, Campaign::Mixed | Campaign::Short);
        let dice = self.below(if closes { 100 } else { 84 });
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
            (
                space,
                slots.objects[object % slots.objects.len()],
                slots.regions[pick / 8 % slots.regions.len()],
            )
        };
        match dice {
            0..45 => {
                let page = self.page() + 8 * self.below(PAGE / 8);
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
            90..94 => self.destroy_space(space),
            94.. => {
                self.make(What::DestroyObject(object.0));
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
    let (tables, pages) = if short { (16, 5) } else { (160, 256) };
    Board(Mutex::new(World {
        slip,
        short,
        tops: vec![vec![Entry::Poison; ROOTS]; 3],
        tables: vec![vec![Entry::Poison; FANOUT]; tables],
        free_tables: (0..tables).collect(),
        early: BTreeSet::new(),
        free_pages: (0..pages).collect(),
        pages,
        cpus: (0..cpus).map(|_| Processor::default()).collect(),
        model: Vm::new(),
        spaces: Vec::new(),
        objects: Vec::new(),
        regions: Vec::new(),
        backing: BTreeMap::new(),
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
    let object = core.object_create(region, 1 << 28)?;
    let mut objects = 1;
    loop {
        match core.object_create(region, 1) {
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
    let cpus = match campaign {
        Campaign::Pairs => 2,
        _ => 2 + (seed % 3) as usize,
    };
    let board = machine(cpus, campaign == Campaign::Short, slip);
    let failed = |error: VmError| format!("no core: {error:?}");
    let mut core = VmCore::try_new(board, [3, 6, 5], &mut unlimited()).map_err(failed)?;
    let slots = Mutex::new(first_slots(&core, campaign, cpus).map_err(failed)?);

    let steps = match campaign {
        Campaign::OnePage | Campaign::Pairs => 1,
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
        Campaign::Pairs => (slots.regions[2], 2),
        _ => home,
    };
    for at in 0..objects {
        let pages = if at == 2 && regions == 3 {
            600
        } else {
            1 << 28
        };
        let made = core.object_create(owner.0, pages)?;
        let mut world = core.hardware().world();
        let model = &mut world.model;
        let handle = model.vmo_create(owner.1, pages, ObjectKind::Anonymous, false, alloc)?;
        world.objects.push((made.0, handle.object, Life::Live));
        slots.objects.push(made);
    }
    for _ in 0..spaces {
        let key = core.space_create(home.0, USER_START, USER_END)?;
        let mut world = core.hardware().world();
        let model = &mut world.model;
        let (space, area) = model.space_create(home.1, USER_START, USER_END, alloc)?;
        world.spaces.push((key, space, area, Life::Live));
        slots.spaces.push(key);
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
        world.pages - world.free_pages.len(),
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
    let objects = world.objects.iter().filter(|object| object.2 == state);
    let regions = world.regions.iter().filter(|region| region.2 == state);
    let all: Vec<_> = spaces
        .map(|space| What::DestroySpace(space.0))
        .chain(objects.map(|object| What::DestroyObject(object.0)))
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
    let result = core.census(|table, index, expected| {
        tables[table.0][index]
            == expected.map_or(Entry::Empty, |(page, perm)| Entry::Page(page.0, perm, None))
    });
    if let Err(fault) = result {
        core.hardware().world().blame(|| fault.to_string());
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
                    let object = world.objects.iter().rev().find(|o| o.0 == m.object);
                    let region = world.regions.iter().rev().find(|r| r.0 == m.region);
                    (m.start, m.end, m.offset, m.perm, m.ceiling)
                        == (w.start, w.end, w.offset, w.perm, w.ceiling)
                        && object.is_some_and(|o| o.1 == w.object)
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
