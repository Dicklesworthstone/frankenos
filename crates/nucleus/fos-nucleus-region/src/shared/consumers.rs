//! Revocation cells and consumers for several CPUs.
//!
//! A cell stands between an object and the handles that were derived through it, so they
//! can be revoked without the others. A consumer is a use that goes on after the call: a
//! mapping, a buffer or a device. Both lie in the record of the object.
//!
//! What a consumer stands for cannot be taken down beneath a lock. So somebody claims it,
//! does the work and ends it (`docs/spec/nucleus-objects.md`, "Consumers").

use core::mem;

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::slots::{Chain, Slots};
use fos_nucleus_object::{
    ConsumerKind, EntryFlags, HandleValue, MAX_FOREIGN_CONSUMERS, MAX_REVOCATION_CHAIN_DEPTH,
    ObjectKind, RegionPhase, Rights,
};

use super::objects::{Ask, Entry, Needs, Object, ObjectKey, TableKey};
use super::{At, Change, Grows, Held, Host, MemberKey, RegionKey, RegionTree, Step, Stop, put};
use crate::RegionError;

/// The name of a consumer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConsumerKey {
    pub object: ObjectKey,
    /// The region that uses the object and pays for that.
    pub region: RegionKey,
    slot: u32,
    serial: u64,
}

/// Who uses an object, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Use {
    /// It pays. The kernel has checked before that the caller may use it for this, for
    /// example because the address space of the mapping belongs to it.
    pub region: RegionKey,
    pub kind: ConsumerKind,
    /// A device works with it from the start.
    pub device: bool,
}

/// What a derived handle may do, and whether its revocation takes consumers down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Derive {
    pub mask: Rights,
    pub unmaps: bool,
}

/// A consumer that is paid for and not in use yet. Whoever has this does the work and then
/// calls [`RegionTree::installed`].
#[must_use]
#[derive(Debug)]
pub struct Registration(ConsumerKey);

impl Registration {
    pub const fn key(&self) -> ConsumerKey {
        self.0
    }
}

/// Whoever has this takes down what the consumer stands for, beneath no lock and in as many
/// slices as that takes. When no CPU and no device uses the object through it any more, they
/// call [`RegionTree::end`]. There is never a second one for the same consumer.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Claim {
    key: ConsumerKey,
    kind: ConsumerKind,
    value: u64,
}

impl Claim {
    pub const fn key(&self) -> ConsumerKey {
        self.key
    }

    pub const fn kind(&self) -> ConsumerKind {
        self.kind
    }

    /// The value of the object when this was claimed. It says what has to go, also when no
    /// handle leads there any more.
    pub const fn value(&self) -> u64 {
        self.value
    }
}

/// What was revoked: an object, or what was derived through one of its cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revoked {
    object: ObjectKey,
    cell: Option<u32>,
    /// Of the cell, whose slot can be used again when nobody names it any more.
    serial: u64,
    /// No consumer was left when it was revoked.
    pub retired: bool,
}

/// The next consumer of something that was revoked.
#[derive(Debug)]
pub enum Taken {
    Claim(Claim),
    /// Some are left, and none of them can be claimed now.
    InUse,
    Nothing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Installing,
    Installed,
    Claimed,
}

/// Each consumer is in the list of its object and in those of the cells above it.
const LEVELS: usize = 1 + MAX_REVOCATION_CHAIN_DEPTH;

pub(super) struct Consumer {
    region: RegionKey,
    /// Its place in the list of its region.
    in_region: u32,
    serial: u64,
    kind: ConsumerKind,
    cell: Option<u32>,
    state: State,
    device: bool,
    links: [Link; LEVELS],
}

impl Consumer {
    fn can_be_claimed(&self) -> bool {
        self.state == State::Installed && !self.device
    }
}

pub(super) struct Cell {
    serial: u64,
    above: Option<u32>,
    /// From 1 for a cell that was derived from the object itself.
    level: usize,
    unmaps: bool,
    revoked: bool,
    /// Entries, consumers, its revoker and the cells that were derived through it.
    names: usize,
    below: List,
}

#[derive(Clone, Copy, Default)]
struct Link {
    before: Option<u32>,
    after: Option<u32>,
}

type Consumers = Slots<Option<Consumer>>;

fn link(all: &mut Consumers, level: usize, slot: Option<u32>) -> Option<&mut Link> {
    let one = all.get_mut(slot? as usize)?.as_mut()?;
    one.links.get_mut(level)
}

/// A list through the consumers of an object. Those that can be claimed come first.
#[derive(Default)]
struct List {
    first: Option<u32>,
    last: Option<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Put {
    New,
    First,
    Last,
    Out,
}

impl List {
    fn put(&mut self, all: &mut Consumers, level: usize, slot: u32, to: Put) {
        if to != Put::New {
            let own = link(all, level, Some(slot)).map(mem::take);
            let Link { before, after } = own.unwrap_or_default();
            match link(all, level, before) {
                Some(before) => before.after = after,
                None => self.first = after,
            }
            match link(all, level, after) {
                Some(after) => after.before = before,
                None => self.last = before,
            }
        }
        let new = match to {
            Put::Out => return,
            Put::First => Link {
                before: None,
                after: self.first,
            },
            Put::New | Put::Last => Link {
                before: self.last,
                after: None,
            },
        };
        if let Some(own) = link(all, level, Some(slot)) {
            *own = new;
        }
        match link(all, level, new.before) {
            Some(before) => before.after = Some(slot),
            None => self.first = Some(slot),
        }
        match link(all, level, new.after) {
            Some(after) => after.before = Some(slot),
            None => self.last = Some(slot),
        }
    }
}

/// The cells and consumers of an object.
#[derive(Default)]
pub(super) struct Uses {
    cells: Chain<Cell>,
    consumers: Consumers,
    all: List,
    serial: u64,
}

impl Uses {
    fn cell(&self, cell: Option<u32>) -> Option<&Cell> {
        self.cells.get(cell? as usize)
    }

    /// This cell and those above it.
    fn up(&self, cell: Option<u32>) -> impl Iterator<Item = &Cell> {
        core::iter::successors(self.cell(cell), |cell| self.cell(cell.above))
    }

    pub(super) fn is_revoked(&self, cell: Option<u32>) -> bool {
        self.up(cell).any(|cell| cell.revoked)
    }

    fn next_serial(&mut self) -> u64 {
        self.serial += 1;
        self.serial
    }

    /// One more entry, consumer or cell names this cell.
    pub(super) fn name(&mut self, cell: Option<u32>) {
        if let Some(cell) = cell.and_then(|cell| self.cells.get_mut(cell as usize)) {
            cell.names += 1;
        }
    }

    /// One of them is gone. A cell that nobody names goes too.
    pub(super) fn forget(&mut self, mut cell: Option<u32>) {
        while let Some(slot) = cell {
            let Some(here) = self.cells.get_mut(slot as usize) else {
                return;
            };
            here.names -= 1;
            if here.names != 0 {
                return;
            }
            cell = here.above;
            self.cells.remove(slot as usize);
        }
    }

    /// How many consumers the object has.
    pub(super) fn len(&self) -> usize {
        self.consumers.len()
    }

    /// The first consumer of the object, or of what is below a cell.
    pub(super) fn first(&self, object: ObjectKey, cell: Option<u32>) -> Option<ConsumerKey> {
        let list = match cell {
            Some(_) => &self.cell(cell)?.below,
            None => &self.all,
        };
        let slot = list.first?;
        let one = self.consumers.get(slot as usize)?.as_ref()?;
        Some(ConsumerKey {
            object,
            region: one.region,
            slot,
            serial: one.serial,
        })
    }

    fn put(&mut self, slot: u32, to: Put) {
        let own = self.consumers.get(slot as usize);
        let Some(own) = own.and_then(Option::as_ref) else {
            return;
        };
        let mut cell = own.cell;
        self.all.put(&mut self.consumers, 0, slot, to);
        while let Some(here) = cell.and_then(|cell| self.cells.get_mut(cell as usize)) {
            here.below.put(&mut self.consumers, here.level, slot, to);
            cell = here.above;
        }
    }

    /// Whether this item of the list of a region can be claimed. `None` if it is not in
    /// this place there.
    pub(super) fn is_ready(&self, key: ConsumerKey, region: RegionKey, slot: u32) -> Option<bool> {
        let one = self.consumers.get(key.slot as usize)?.as_ref()?;
        let same = one.serial == key.serial && one.region == region && one.in_region == slot;
        same.then(|| one.can_be_claimed())
    }

    /// Count the names of each cell and go through all lists. `named` says how many
    /// entries and revokers a cell has. Not for a lock with interrupts off.
    pub(super) fn recount(&self, named: impl Fn(u32) -> usize) -> Result<(), &'static str> {
        let consumers = || {
            let slots = self.consumers.iter();
            slots.filter_map(|(slot, one)| Some((slot as u32, one.as_ref()?)))
        };
        if consumers().count() != self.len() {
            return Err("consumers of an object");
        }
        self.walk(&self.all, 0, self.len())?;
        for (slot, cell) in self.cells.iter() {
            let slot = slot as u32;
            let above = cell
                .above
                .map_or(Some(0), |above| Some(self.cell(Some(above))?.level));
            if above.is_none_or(|above| cell.level != above + 1) {
                return Err("the level of a cell");
            }
            let users = consumers().filter(|(_, one)| one.cell == Some(slot));
            let cells = self.cells.iter();
            let cells = cells.filter(|(_, below)| below.above == Some(slot));
            let names = named(slot) + users.count() + cells.count();
            if cell.names != names || names == 0 {
                return Err("names of a cell");
            }
            let below = consumers().filter(|(_, one)| {
                let next = |cell: &u32| self.cell(Some(*cell))?.above;
                core::iter::successors(one.cell, next).any(|cell| cell == slot)
            });
            self.walk(&cell.below, cell.level, below.count())?;
        }
        Ok(())
    }

    /// A list has so many consumers, and those that can be claimed come first.
    fn walk(&self, list: &List, level: usize, count: usize) -> Result<(), &'static str> {
        let (mut before, mut next, mut late) = (None, list.first, false);
        for _ in 0..count {
            let one = next.and_then(|slot| self.consumers.get(slot as usize)?.as_ref());
            let link = one.and_then(|one| one.links.get(level));
            let (Some(one), Some(link)) = (one, link) else {
                return Err("a list of consumers");
            };
            let ready = one.can_be_claimed();
            if link.before != before || (ready && late) {
                return Err("a list of consumers");
            }
            late = !ready;
            (before, next) = (next, link.after);
        }
        if next.is_some() || list.last != before {
            return Err("a list of consumers");
        }
        Ok(())
    }

    /// Out of all lists.
    fn remove(&mut self, slot: u32) {
        self.put(slot, Put::Out);
        let one = self.consumers.get_mut(slot as usize);
        if let Some(one) = one.and_then(Option::take) {
            self.consumers.give(slot as usize);
            self.forget(one.cell);
        }
    }
}

const fn needed(kind: ConsumerKind) -> Rights {
    match kind {
        ConsumerKind::Mapping => Rights::MAP_READ,
        ConsumerKind::IoBuffer => Rights::READ,
        ConsumerKind::DeviceDma => Rights::DMA_READ,
    }
}

impl<H: Host> Held<'_, H> {
    fn consumer(&mut self, key: ConsumerKey) -> Result<&mut Consumer, RegionError> {
        let object = self.object(key.object).ok_or(RegionError::Stale)?;
        let one = object.uses.consumers.get_mut(key.slot as usize);
        let one = one.and_then(Option::as_mut);
        // The step has locked the region that the key names.
        one.filter(|one| one.serial == key.serial && one.region == key.region)
            .ok_or(RegionError::Stale)
    }

    /// A consumer has changed. What can be claimed comes first in all of its lists.
    fn sort(&mut self, key: ConsumerKey) -> Result<(), RegionError> {
        let one = self.consumer(key)?;
        let (first, in_region) = (one.can_be_claimed(), one.in_region as usize);
        if let Some(object) = self.object(key.object) {
            object
                .uses
                .put(key.slot, if first { Put::First } else { Put::Last });
        }
        let list = &mut self.region(key.region)?.consumers;
        if first {
            list.move_to_front(in_region);
        } else {
            list.move_to_back(in_region);
        }
        Ok(())
    }

    /// A revoker ends what was derived through its cell, any other handle the whole object.
    pub(super) fn revoke(&mut self, entry: &Entry) -> Result<Revoked, RegionError> {
        let (key, cell) = match entry.behind {
            Some((object, cell)) => (object, Some(cell)),
            None => {
                self.void(entry.object)?;
                (entry.object, None)
            }
        };
        let mut revoked = Revoked {
            object: key,
            cell,
            serial: 0,
            retired: true,
        };
        // The object behind a revoker can be gone.
        if let Some(object) = self.object(key) {
            let cells = &mut object.uses.cells;
            if let Some(cell) = cell.and_then(|cell| cells.get_mut(cell as usize)) {
                cell.revoked = true;
                revoked.serial = cell.serial;
            }
            revoked.retired = object.uses.first(key, cell).is_none();
        }
        Ok(revoked)
    }

    /// The locks of the object and of the region are held.
    pub(super) fn claim(&mut self, key: ConsumerKey) -> Result<Claim, RegionError> {
        let one = self.consumer(key)?;
        if !one.can_be_claimed() {
            return Err(RegionError::Busy);
        }
        one.state = State::Claimed;
        self.sort(key)?;
        self.claim_to(key)
    }

    /// Only for the step that has just made this consumer `Claimed`.
    fn claim_to(&mut self, key: ConsumerKey) -> Result<Claim, RegionError> {
        let kind = self.consumer(key)?.kind;
        let value = self.object(key.object).ok_or(RegionError::Stale)?.value;
        Ok(Claim { key, kind, value })
    }
}

impl RegionTree {
    /// A second handle, which can be revoked without the first, and the revoker for it.
    pub fn derive<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        new: Derive,
        budget: &mut AllocBudget,
    ) -> Result<(HandleValue, HandleValue), RegionError> {
        let place = self.objects.take(at, budget)?;
        let rights = Rights::DUPLICATE.union(Rights::DERIVE_REVOCABLE);
        let made = self.by_handle(
            at,
            Ask {
                new: Some(place),
                ..Ask::call(table, handle)
            },
            budget,
            |entry, _| Needs::change(entry.owner, 3),
            |held, supply, entry| {
                held.authorize(who, table, entry, None, rights)?;
                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                let once = entry.flags.one_shot || entry.flags.nondelegable;
                if once || !object.kind.allows_derive_revocable() {
                    return Err(Stop::Refused(RegionError::Denied));
                }
                let level = object.uses.cell(entry.cell).map_or(0, |cell| cell.level) + 1;
                if level > MAX_REVOCATION_CHAIN_DEPTH {
                    return Err(Stop::Refused(RegionError::TooDeep));
                }
                held.entry_room(supply, table, entry.owner, 2)?;
                held.region(entry.owner)?.objects.make_room(1, supply)?;
                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                object.uses.cells.make_room(1, supply)?;
                held.fits()?;
                held.region(entry.owner)?.pay(3, 3)?;

                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                object.uses.name(entry.cell);
                let cell = Cell {
                    serial: object.uses.next_serial(),
                    above: entry.cell,
                    level,
                    unmaps: new.unmaps,
                    revoked: false,
                    names: 2,
                    below: List::default(),
                };
                let cell = put(&mut object.uses.cells, cell);
                object.entries += 1;
                let derived = Entry {
                    // Nothing that a cell can take back changes the home (§7.3).
                    rights: entry.rights.intersect(new.mask).without(Rights::REHOME),
                    cell: Some(cell),
                    ..*entry
                };
                let derived = held.publish(table, derived)?;
                let behind = Some((entry.object, cell));
                let revoker = Object::revoker(entry.owner, behind);
                let object = held.insert_object(place, revoker)?;
                held.step = Step::Created(object);
                let rights = Rights::REVOKE.union(Rights::WAIT).union(Rights::INSPECT);
                let revoker = Entry {
                    behind,
                    ..Entry::first(entry.owner, object, rights, EntryFlags::ordinary())
                };
                Ok((derived, held.publish(table, revoker)?))
            },
        );
        if made.is_err() {
            self.objects.give(at, place);
        }
        made
    }

    /// Whether what this revoker stands for is revoked and nobody uses it any more. Its
    /// memory can be used again after that.
    pub fn is_retired<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
    ) -> Result<bool, RegionError> {
        self.by_handle(
            at,
            Ask::call(table, handle),
            &mut AllocBudget::fail_on(1),
            |entry, _| Needs::change(entry.owner, 0),
            |held, _, entry| {
                let kind = Some(ObjectKind::Revoker);
                held.authorize(who, table, entry, kind, Rights::WAIT)?;
                let (object, cell) = entry.behind.ok_or(RegionError::WrongKind)?;
                let Some(behind) = held.object(object) else {
                    return Ok(true);
                };
                let left = behind.uses.first(object, Some(cell)).is_some();
                Ok(behind.is_revoked(Some(cell)) && !left)
            },
        )
    }

    /// Pay for a use of an object that goes on after this call, and for its end (§7.5).
    pub fn register<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        new: Use,
        budget: &mut AllocBudget,
    ) -> Result<Registration, RegionError> {
        self.by_handle(
            at,
            Ask::call(table, handle),
            budget,
            |_, _| Needs::change(new.region, 1),
            |held, supply, entry| {
                held.authorize(who, table, entry, None, needed(new.kind))?;
                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                // It has nothing that a device or a mapping could use.
                if object.kind == ObjectKind::Region {
                    return Err(Stop::Refused(RegionError::WrongKind));
                }
                let home = object.home;
                // Whoever uses an object goes on with that without a handle.
                let flags = entry.flags;
                let bound = object.custody_bound
                    || flags.borrowed
                    || flags.per_activation
                    || flags.custody_bound
                    || flags.nondelegable;
                if flags.one_shot || (bound && new.region != entry.owner) {
                    return Err(Stop::Refused(RegionError::Denied));
                }
                for region in [entry.owner, home, new.region] {
                    held.open(region)?;
                }
                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                if object.uses.len() >= MAX_FOREIGN_CONSUMERS {
                    return Err(Stop::Refused(RegionError::Exhausted));
                }
                // A revocation of any cell above it has to be able to take it down.
                if !object.uses.up(entry.cell).all(|cell| cell.unmaps) {
                    return Err(Stop::Refused(RegionError::Denied));
                }
                object.uses.consumers.make_room(1, supply)?;
                held.region(new.region)?.consumers.make_room(1, supply)?;
                held.fits()?;
                held.region(new.region)?.pay(1, 1)?;

                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                let slot = object.uses.consumers.take();
                let slot = slot.ok_or(RegionError::Exhausted)? as u32;
                let key = ConsumerKey {
                    object: entry.object,
                    region: new.region,
                    slot,
                    serial: object.uses.next_serial(),
                };
                let consumers = &mut held.region(new.region)?.consumers;
                let in_region = put(consumers, key);
                consumers.move_to_back(in_region as usize);
                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                if let Some(place) = object.uses.consumers.get_mut(slot as usize) {
                    *place = Some(Consumer {
                        region: new.region,
                        in_region,
                        serial: key.serial,
                        kind: new.kind,
                        cell: entry.cell,
                        state: State::Installing,
                        device: new.device,
                        links: [Link::default(); LEVELS],
                    });
                }
                object.uses.name(entry.cell);
                object.uses.put(slot, Put::New);
                held.step = Step::Registered(key);
                Ok(Registration(key))
            },
        )
    }

    /// A step on a consumer that needs no handle.
    fn by_consumer<R, H: Host>(
        &self,
        at: &At<'_, H>,
        key: ConsumerKey,
        mut run: impl FnMut(&mut Held<'_, H>) -> Result<R, RegionError>,
    ) -> Result<R, RegionError> {
        self.plain(at, |held| {
            held.lock_objects(key.object.place, None);
            held.lock(&[key.region.place], &[]);
            run(held)
        })
    }

    /// The work for a new consumer is done. If what it uses was revoked in the meantime, the
    /// caller gets the claim and takes its work back.
    pub fn installed<H: Host>(
        &self,
        at: &At<'_, H>,
        new: Registration,
    ) -> Result<Option<Claim>, RegionError> {
        let key = new.0;
        self.by_consumer(at, key, |held| {
            let cell = held.consumer(key)?.cell;
            let object = held.object(key.object).ok_or(RegionError::Stale)?;
            let revoked = object.is_revoked(cell);
            held.consumer(key)?.state = if revoked {
                State::Claimed
            } else {
                State::Installed
            };
            held.sort(key)?;
            revoked.then(|| held.claim_to(key)).transpose()
        })
    }

    /// The device does not work with it any more. The driver says so, in any phase.
    pub fn done<H: Host>(&self, at: &At<'_, H>, key: ConsumerKey) -> Result<(), RegionError> {
        self.by_consumer(at, key, |held| {
            held.consumer(key)?.device = false;
            held.sort(key)
        })
    }

    /// A device works with it again.
    pub fn resume<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        key: ConsumerKey,
    ) -> Result<(), RegionError> {
        self.by_handle(
            at,
            Ask::call(table, handle),
            &mut AllocBudget::fail_on(1),
            |_, _| Needs::change(key.region, 0),
            |held, _, entry| {
                held.authorize(who, table, entry, None, Rights::DMA_READ)?;
                if entry.object != key.object || who.region != key.region {
                    return Err(Stop::Refused(RegionError::Denied));
                }
                let one = held.consumer(key)?;
                if one.kind != ConsumerKind::DeviceDma {
                    return Err(Stop::Refused(RegionError::WrongKind));
                }
                if entry.cell != one.cell {
                    return Err(Stop::Refused(RegionError::Denied));
                }
                let (cell, ready) = (one.cell, one.can_be_claimed());
                let object = held.object(key.object).ok_or(RegionError::Stale)?;
                if object.is_revoked(cell) {
                    return Err(Stop::Refused(RegionError::Revoked));
                }
                held.open(key.region)?;
                if !ready {
                    return Err(Stop::Refused(RegionError::Busy));
                }
                held.consumer(key)?.device = true;
                Ok(held.sort(key)?)
            },
        )
    }

    /// The region that uses an object ends that, for example with an unmap.
    pub fn give_back<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        key: ConsumerKey,
    ) -> Result<Claim, RegionError> {
        self.by_consumer(at, key, |held| {
            held.consumer(key)?;
            let books = &held.region(key.region)?.books;
            let ends = matches!(books.phase, RegionPhase::Finalizing | RegionPhase::Closed);
            if ends || books.user_fenced() {
                return Err(RegionError::Closing);
            }
            if who.region != key.region {
                return Err(RegionError::Denied);
            }
            held.region(key.region)?.at_home(who)?;
            let claim = held.claim(key)?;
            held.step = Step::Claimed(key);
            Ok(claim)
        })
    }

    /// Claim the next consumer of something that was revoked.
    pub fn take<H: Host>(&self, at: &At<'_, H>, what: Revoked) -> Result<Taken, RegionError> {
        self.plain(at, |held| {
            held.lock_objects(what.object.place, None);
            let object = held.object(what.object);
            let first = object.and_then(|object| {
                let cell = object.uses.cell(what.cell);
                let same = cell.is_none_or(|cell| cell.serial == what.serial);
                let revoked = same && object.is_revoked(what.cell);
                object
                    .uses
                    .first(what.object, what.cell)
                    .filter(|_| revoked)
            });
            let Some(key) = first else {
                held.lock(&[], &[]);
                return Ok(Taken::Nothing);
            };
            held.lock(&[key.region.place], &[]);
            match held.claim(key) {
                Ok(claim) => {
                    held.step = Step::Claimed(key);
                    Ok(Taken::Claim(claim))
                }
                Err(RegionError::Busy) => Ok(Taken::InUse),
                Err(error) => Err(error),
            }
        })
    }

    /// The work is done. Nobody uses the object through this consumer any more.
    pub fn end<H: Host>(&self, at: &At<'_, H>, claim: Claim) -> Result<(), RegionError> {
        let key = claim.key;
        self.step(at, &mut AllocBudget::fail_on(1), |held, supply| {
            held.lock_objects(key.object.place, None);
            let object = held.object(key.object);
            let last = object.filter(|object| object.entries == 0 && object.uses.len() == 1);
            let (home, units) = last.map_or((key.region, 0), |last| (last.home, last.units()));
            let changes = [Change::By(key.region, -1), Change::By(home, -units)];
            held.lock(&[], &changes);
            let in_region = held.consumer(key)?.in_region;
            let object = held.object(key.object).ok_or(RegionError::Stale)?;
            object.uses.remove(key.slot);
            let ends = object.is_unreachable();
            let region = held.region(key.region)?;
            region.consumers.remove(in_region as usize);
            // It has paid for its end when it was registered, and that is spent now (§7.5).
            region.books.memory_local -= 1;
            region.books.charge_teardown(1);
            if ends {
                held.end_object(key.object, supply)?;
            }
            Ok(())
        })
    }

    /// The cleanup of a region takes the first use that the region has.
    pub(super) fn clean_consumer<H: Host>(
        &self,
        at: &At<'_, H>,
        key: ConsumerKey,
    ) -> Result<Taken, RegionError> {
        self.by_consumer(at, key, |held| {
            held.step = Step::Quiet;
            let region = held.region(key.region)?;
            if region.books.phase != RegionPhase::Finalizing {
                return Err(RegionError::WrongPhase);
            }
            // Another CPU was faster.
            if region
                .consumers
                .front()
                .is_none_or(|(_, first)| *first != key)
            {
                return Err(RegionError::Stale);
            }
            let stuck = mem::take(&mut region.stuck);
            match held.claim(key) {
                Ok(claim) => {
                    held.step = Step::Claimed(key);
                    Ok(Taken::Claim(claim))
                }
                Err(RegionError::Busy) => {
                    held.region(key.region)?.stuck = stuck + 1;
                    Ok(Taken::InUse)
                }
                Err(error) => Err(error),
            }
        })
    }
}
