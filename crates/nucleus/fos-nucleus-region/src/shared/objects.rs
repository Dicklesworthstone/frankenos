//! Handle tables and objects for several CPUs.
//!
//! A table lies in the record of its region, and the lock of that region protects it.
//! An object has a record and a lock of its own. A call by handle first looks which
//! object the entry names, because the lock of an object comes before those of the
//! regions. If somebody has changed the entry by the time it holds all of its locks, it
//! begins again.

use core::mem;

use fos_frame_sync::{AllocBudget, LockClass};
use fos_nucleus_collections::slots::Slots;
use fos_nucleus_object::{
    CreateOptions, EntryFlags, HandleValue, ObjectGeneration, ObjectKind, RegionPhase, Rights,
};

use super::consumers::{Taken, Uses};
use super::{
    At, Change, Grows, Held, Host, MemberKey, Record, Region, RegionKey, RegionResult, RegionTree,
    Revoked, Step, Stop, Supply, put,
};
use crate::{CancelRequest, RegionError};

/// The lock of an object is this and its place (`docs/spec/locking.md`).
pub const OBJECT_LOCK_BASE: u64 = 0x4E55_4333_0000_0000;
pub(super) const FIRST_GENERATION: ObjectGeneration = ObjectGeneration(1);

/// The name of an object. Its place gives its lock a position in the order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ObjectKey {
    pub(super) place: u32,
    generation: u32,
}

impl ObjectKey {
    pub(super) const fn at(place: u32, generation: u32) -> Self {
        Self { place, generation }
    }

    pub const fn pack(self) -> u64 {
        (self.generation as u64) << 32 | self.place as u64
    }
}

/// A handle table. It belongs to a region and goes with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TableKey {
    pub region: RegionKey,
    number: u32,
}

/// Where a handle goes, and which rights it keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Destination {
    pub table: TableKey,
    pub owner: RegionKey,
    pub mask: Rights,
}

/// What a handle leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    pub object: ObjectKey,
    pub kind: ObjectKind,
    pub home: RegionKey,
    pub owner: RegionKey,
    pub rights: Rights,
    pub flags: EntryFlags,
    pub label: u64,
    pub value: u64,
    pub page_charge: u64,
    pub sealed_executable: bool,
    /// The one that a Region object stands for.
    pub region: Option<RegionKey>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Entry {
    pub owner: RegionKey,
    /// Its place in the list of the owner.
    pub in_owner: u32,
    pub object: ObjectKey,
    pub object_generation: ObjectGeneration,
    pub rights: Rights,
    pub flags: EntryFlags,
    /// The cell of the object through which it was derived.
    pub cell: Option<u32>,
    /// For a revoker, the object behind it and the cell there.
    pub behind: Option<(ObjectKey, u32)>,
}

impl Entry {
    /// The first handle to a new object.
    pub(super) const fn first(
        owner: RegionKey,
        object: ObjectKey,
        rights: Rights,
        flags: EntryFlags,
    ) -> Self {
        Self {
            owner,
            in_owner: 0,
            object,
            object_generation: FIRST_GENERATION,
            rights,
            flags,
            cell: None,
            behind: None,
        }
    }
}

#[derive(Default)]
pub(super) struct Slot {
    /// Of the latest handle that this slot had. A slot that has used up its generations
    /// stays taken.
    generation: u64,
    entry: Option<Entry>,
}

pub(super) struct Table {
    max_slots: usize,
    max_generation: u64,
    slots: Slots<Slot>,
}

impl Table {
    fn entry(&self, handle: HandleValue) -> Option<Entry> {
        let slot = self.slots.get(handle.slot);
        slot.filter(|slot| slot.generation == handle.generation.0)?
            .entry
    }

    /// Not for a lock with interrupts off.
    pub(super) fn entries(&self) -> usize {
        let slots = self.slots.iter();
        slots.filter(|(_, slot)| slot.entry.is_some()).count()
    }
}

/// An entry that a region owns.
#[derive(Clone, Copy)]
pub(super) struct Owned {
    pub table: TableKey,
    pub handle: HandleValue,
}

/// An object in the list of its home. For a revoker the cleanup needs both locks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Home {
    pub object: ObjectKey,
    behind: Option<ObjectKey>,
}

pub(super) struct Object {
    pub kind: ObjectKind,
    pub home: RegionKey,
    /// Its place in the list of the home. Those that are revoked come last.
    in_home: u32,
    label: u64,
    generation: ObjectGeneration,
    revoked: bool,
    pub entries: usize,
    pub uses: Uses,
    pub behind: Option<(ObjectKey, u32)>,
    /// The region that a Region object stands for. It keeps its place as long as this
    /// object has one.
    pub region: Option<RegionKey>,
    pub value: u64,
    page_charge: u64,
    pinned: bool,
    pub custody_bound: bool,
    sealed_executable: bool,
}

impl Object {
    fn new(home: RegionKey, options: &CreateOptions) -> Self {
        Self {
            kind: options.kind,
            home,
            in_home: 0,
            label: options.label,
            generation: FIRST_GENERATION,
            revoked: false,
            entries: 1,
            uses: Uses::default(),
            behind: None,
            region: None,
            value: options.initial_value,
            page_charge: options.page_charge,
            pinned: options.pinned,
            custody_bound: options.custody_bound,
            sealed_executable: options.sealed_executable,
        }
    }

    pub(super) fn revoker(home: RegionKey, behind: Option<(ObjectKey, u32)>) -> Self {
        Self {
            kind: ObjectKind::Revoker,
            behind,
            ..Self::new(home, &CreateOptions::value_cell(0))
        }
    }

    /// What the home pays for it.
    pub(super) fn units(&self) -> i128 {
        1 + i128::from(self.page_charge)
    }

    /// For handles and consumers behind this cell, or for all.
    pub(super) fn is_revoked(&self, cell: Option<u32>) -> bool {
        self.revoked || self.uses.is_revoked(cell)
    }

    pub(super) fn is_unreachable(&self) -> bool {
        self.entries == 0 && self.uses.len() == 0
    }

    /// Whether this is its item in the list of its home.
    pub(super) fn is_listed_as(&self, slot: u32, item: Home) -> bool {
        self.in_home == slot && self.behind.map(|(object, _)| object) == item.behind
    }
}

/// A call by handle.
pub(super) struct Ask {
    pub step: Step,
    pub table: TableKey,
    pub handle: HandleValue,
    /// The place of an object that the call makes.
    pub new: Option<u32>,
}

impl Ask {
    pub(super) const fn call(table: TableKey, handle: HandleValue) -> Self {
        Self {
            step: Step::Call,
            table,
            handle,
            new: None,
        }
    }
}

/// What it needs beside the regions of the table, the owner and the home.
pub(super) struct Needs {
    regions: [RegionKey; 2],
    changes: [Change; 2],
}

impl Needs {
    pub(super) const fn change(region: RegionKey, units: i128) -> Self {
        Self {
            regions: [region; 2],
            changes: [Change::By(region, units), Change::By(region, 0)],
        }
    }
}

impl Region {
    pub(super) fn entry(&self, table: TableKey, handle: HandleValue) -> Option<Entry> {
        self.tables.get(table.number as usize)?.entry(handle)
    }

    /// Whether somebody may use what this region has, with these rights.
    fn admits(&self, rights: Rights) -> Result<(), RegionError> {
        match self.books.phase {
            RegionPhase::Open => Ok(()),
            RegionPhase::Draining
                if !self.books.user_fenced() && rights.is_admitted_cleanup_subset() =>
            {
                Ok(())
            }
            _ => Err(RegionError::Closing),
        }
    }

    /// Pay for something and for its end. The step has looked at the limits before.
    pub(super) fn pay(&mut self, units: i128, items: u64) -> Result<(), RegionError> {
        let units = u64::try_from(units).map_err(|_| RegionError::Exhausted)?;
        self.books.admit(0, items)?;
        self.books.memory_local += units;
        Ok(())
    }

    /// Something has ended. What a region ends with is spent and not given back (§7.5).
    fn stop_paying(&mut self, units: i128, items: u64) {
        self.books.memory_local -= u64::try_from(units).unwrap_or(0);
        if self.books.phase == RegionPhase::Finalizing {
            self.books.charge_teardown(items);
        } else {
            self.books.refund_teardown(items);
        }
    }
}

impl<H: Host> Held<'_, H> {
    /// At most two by ascending place. Objects come before all regions.
    pub(super) fn lock_objects(&mut self, one: u32, other: Option<u32>) {
        let places = match other {
            Some(other) if other < one => [Some(other), Some(one)],
            Some(other) if other > one => [Some(one), Some(other)],
            _ => [Some(one), None],
        };
        let tree = self.tree;
        for place in places.into_iter().flatten() {
            if let Some(cell) = tree.objects.cell(place) {
                self.at.hook.yield_at("object_lock");
                let taken = self.objects.lock(&cell.record, self.at.hook);
                assert!(taken, "a step takes two objects at most");
                let lock = LockClass::Object(u64::from(place));
                self.at.host.locked(self.at.cpu, lock);
            }
        }
    }

    fn object_record(&mut self, place: u32) -> Option<&mut Record<Object>> {
        self.objects.get_mut(&self.tree.objects.cell(place)?.record)
    }

    /// It is gone if its place has another generation now.
    pub(super) fn object(&mut self, key: ObjectKey) -> Option<&mut Object> {
        self.object_record(key.place)
            .filter(|record| record.generation == key.generation)
            .and_then(|record| record.value.as_mut())
    }

    pub(super) fn table(&mut self, key: TableKey) -> Result<&mut Table, RegionError> {
        let tables = &mut self.region(key.region)?.tables;
        let table = tables.get_mut(key.number as usize);
        table.ok_or(RegionError::NoTable)
    }

    fn entry(&mut self, table: TableKey, handle: HandleValue) -> Result<Entry, RegionError> {
        let entry = self.table(table)?.entry(handle);
        entry.ok_or(RegionError::Stale)
    }

    /// The thread that makes a call works in the region of the table or of the entry, and
    /// it is there and not away as a guest.
    fn caller(
        &mut self,
        who: MemberKey,
        table: TableKey,
        owner: RegionKey,
    ) -> Result<(), RegionError> {
        if who.region != table.region && who.region != owner {
            return Err(RegionError::Denied);
        }
        self.region(who.region)?.at_home(who)?;
        Ok(())
    }

    /// The checks of a call by handle, in the order of `docs/spec/nucleus-objects.md`. The
    /// entry has been found.
    pub(super) fn authorize(
        &mut self,
        who: MemberKey,
        table: TableKey,
        entry: &Entry,
        kind: Option<ObjectKind>,
        rights: Rights,
    ) -> Result<(), RegionError> {
        let object = self
            .object(entry.object)
            .filter(|object| object.generation == entry.object_generation)
            .filter(|object| !object.is_revoked(entry.cell))
            .ok_or(RegionError::Revoked)?;
        let (home, is) = (object.home, object.kind);
        for region in [entry.owner, home] {
            self.region(region)?.admits(rights)?;
        }
        if kind.is_some_and(|kind| kind != is) {
            return Err(RegionError::WrongKind);
        }
        if !entry.rights.contains(rights) {
            return Err(RegionError::Denied);
        }
        self.caller(who, table, entry.owner)
    }

    /// See that the table and the owner have room for so many more entries. The lowest slots
    /// are taken first, so none that is taken lies above the limit.
    pub(super) fn entry_room(
        &mut self,
        supply: &mut Supply,
        table: TableKey,
        owner: RegionKey,
        entries: usize,
    ) -> Result<(), Stop> {
        let table = self.table(table)?;
        if table.max_slots - table.slots.len() < entries {
            return Err(Stop::Refused(RegionError::NoSlot));
        }
        table.slots.make_room(entries, supply)?;
        self.region(owner)?.owns.make_room(entries, supply)
    }

    /// Put a new object into its place and into the list of its home, which has room.
    pub(super) fn insert_object(
        &mut self,
        place: u32,
        mut object: Object,
    ) -> Result<ObjectKey, RegionError> {
        let record = self.object_record(place).ok_or(RegionError::Exhausted)?;
        let key = ObjectKey {
            place,
            generation: record.generation,
        };
        let new = Home {
            object: key,
            behind: object.behind.map(|(behind, _)| behind),
        };
        object.in_home = put(&mut self.region(object.home)?.objects, new);
        if let Some(record) = self.object_record(place) {
            record.value = Some(object);
        }
        Ok(key)
    }

    /// Put an entry into the lowest free slot. It is paid for, and there is room.
    pub(super) fn publish(
        &mut self,
        table: TableKey,
        mut entry: Entry,
    ) -> Result<HandleValue, RegionError> {
        let slot = self.table(table)?.slots.take();
        let slot = slot.ok_or(RegionError::NoSlot)?;
        let place = self.table(table)?.slots.get_mut(slot);
        let place = place.ok_or(RegionError::NoSlot)?;
        place.generation += 1;
        let handle = HandleValue::new(slot, place.generation);
        let owns = &mut self.region(entry.owner)?.owns;
        entry.in_owner = put(owns, Owned { table, handle });
        if let Some(place) = self.table(table)?.slots.get_mut(slot) {
            place.entry = Some(entry);
        }
        Ok(handle)
    }

    fn unpublish(&mut self, table: TableKey, handle: HandleValue) -> Result<(), RegionError> {
        let table = self.table(table)?;
        let place = table.slots.get_mut(handle.slot);
        let place = place.ok_or(RegionError::Stale)?;
        let entry = place.entry.take().ok_or(RegionError::Stale)?;
        if place.generation < table.max_generation {
            table.slots.give(handle.slot);
        }
        let owner = self.region(entry.owner)?;
        owner.owns.remove(entry.in_owner as usize);
        Ok(())
    }

    /// No handle to this object is good any more.
    pub(super) fn void(&mut self, key: ObjectKey) -> Result<(), RegionError> {
        let object = self.object(key).ok_or(RegionError::Revoked)?;
        object.revoked = true;
        object.generation.0 += 1;
        let (home, slot) = (object.home, object.in_home as usize);
        self.region(home)?.objects.move_to_back(slot);
        Ok(())
    }

    /// Nobody can reach this object any more, or its home gives it back.
    pub(super) fn end_object(
        &mut self,
        key: ObjectKey,
        supply: &mut Supply,
    ) -> Result<(), RegionError> {
        let object = self
            .object_record(key.place)
            .filter(|record| record.generation == key.generation)
            .and_then(|record| {
                let object = record.value.take()?;
                // A place that has used up its generations is not used again.
                if let Some(next) = record.generation.checked_add(1) {
                    record.generation = next;
                    supply.free_object = Some(key.place);
                }
                Some(object)
            })
            .ok_or(RegionError::Stale)?;
        let home = self.region(object.home)?;
        home.objects.remove(object.in_home as usize);
        home.stop_paying(object.units(), 1);
        if let Some((behind, cell)) = object.behind
            && let Some(behind) = self.object(behind)
        {
            behind.uses.forget(Some(cell));
        }
        if let Some(region) = object.region {
            self.region(region)?.names -= 1;
            self.retire(region, supply);
        }
        supply.old_object = Some(object);
        Ok(())
    }

    /// See that a handle to a region that is opened now can go there. It costs its owner
    /// two units and two teardowns.
    pub(super) fn region_handle_room(
        &mut self,
        supply: &mut Supply,
        who: MemberKey,
        to: Destination,
    ) -> Result<(), Stop> {
        self.open(to.owner)?;
        self.caller(who, to.table, to.owner)?;
        let rights = region_object(to.mask).checked_rights();
        rights.map_err(RegionError::from)?;
        self.entry_room(supply, to.table, to.owner, 1)?;
        self.region(to.owner)?.objects.make_room(1, supply)
    }

    /// Make the object that stands for a region, and the first handle to it. They are paid
    /// for, and there is room.
    pub(super) fn name_region(
        &mut self,
        region: RegionKey,
        place: u32,
        to: Destination,
    ) -> Result<(ObjectKey, HandleValue), RegionError> {
        let object = Object {
            region: Some(region),
            ..Object::new(to.owner, &region_object(to.mask))
        };
        let object = self.insert_object(place, object)?;
        let entry = Entry::first(to.owner, object, to.mask, EntryFlags::ordinary());
        Ok((object, self.publish(to.table, entry)?))
    }
}

const fn region_object(rights: Rights) -> CreateOptions {
    CreateOptions {
        kind: ObjectKind::Region,
        initial_rights: rights,
        ..CreateOptions::value_cell(0)
    }
}

impl RegionTree {
    /// A handle table for a region. The kernel makes it, so nobody pays for it. Its limits
    /// keep every handle within the 64 bits that a program gets.
    pub fn make_table<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
        max_slots: u32,
        max_generation: u32,
        budget: &mut AllocBudget,
    ) -> Result<TableKey, RegionError> {
        self.step(at, budget, |held, supply| {
            held.lock(&[region.place], &[]);
            let home = held.open(region)?;
            if max_slots == 0 || max_generation == 0 {
                return Err(Stop::Refused(RegionError::Denied));
            }
            home.tables.make_room(1, supply)?;
            let table = Table {
                max_slots: max_slots as usize,
                max_generation: u64::from(max_generation),
                slots: Slots::new(),
            };
            Ok(TableKey {
                region,
                number: put(&mut home.tables, table),
            })
        })
    }

    /// The owner of an entry is the region of the table or lies below it. What lies above a
    /// region never changes, so this can be looked up before the step.
    pub(super) fn check_owner<H: Host>(
        &self,
        at: &At<'_, H>,
        table: TableKey,
        owner: RegionKey,
    ) -> Result<(), RegionError> {
        let mut here = owner;
        while here != table.region {
            here = self.plain(at, |held| {
                held.lock(&[here.place], &[]);
                let parent = held.region(here)?.parent;
                let parent = parent.filter(|_| here.depth() > table.region.depth());
                let parent = parent.ok_or(RegionError::Denied)?;
                held.step = Step::Quiet;
                Ok(parent)
            })?;
        }
        Ok(())
    }

    /// Make an object with `owner` as its home, and its first handle.
    pub fn create<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        owner: RegionKey,
        options: &CreateOptions,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, RegionError> {
        self.check_owner(at, table, owner)?;
        let place = self.objects.take(at, budget)?;
        let units = 1 + i128::from(options.page_charge);
        let created = self.step(at, budget, |held, supply| {
            held.lock_objects(place, None);
            let changes = [Change::By(owner, units + 1)];
            held.lock(&[table.region.place, owner.place], &changes);
            held.open(owner)?;
            held.caller(who, table, owner)?;
            let rights = options.checked_rights().map_err(RegionError::from)?;
            // These come with the region or the cell that they stand for.
            if matches!(options.kind, ObjectKind::Region | ObjectKind::Revoker) {
                return Err(Stop::Refused(RegionError::WrongKind));
            }
            held.entry_room(supply, table, owner, 1)?;
            held.region(owner)?.objects.make_room(1, supply)?;
            held.fits()?;
            held.region(owner)?.pay(units + 1, 2)?;

            let object = held.insert_object(place, Object::new(owner, options))?;
            let mut flags = options.entry_flags;
            flags.one_shot |= options.kind.is_one_shot();
            flags.custody_bound |= options.custody_bound;
            held.step = Step::Created(object);
            Ok(held.publish(table, Entry::first(owner, object, rights, flags))?)
        });
        if created.is_err() {
            self.objects.give(at, place);
        }
        created
    }

    /// A call by handle. `needs` hears which entry it is and gets its object, unless that
    /// is gone.
    pub(super) fn by_handle<R, H: Host>(
        &self,
        at: &At<'_, H>,
        ask: Ask,
        budget: &mut AllocBudget,
        needs: impl Fn(&Entry, Option<&Object>) -> Needs,
        mut run: impl FnMut(&mut Held<'_, H>, &mut Supply, &Entry) -> Result<R, Stop>,
    ) -> Result<R, RegionError> {
        let (table, handle) = (ask.table, ask.handle);
        let mut seen: Option<Entry> = None;
        self.step(at, budget, |held, supply| {
            held.step = ask.step;
            let Some(entry) = seen else {
                held.lock(&[table.region.place], &[]);
                seen = Some(held.entry(table, handle)?);
                return Err(Stop::Again);
            };
            let behind = entry.behind.map(|(object, _)| object.place);
            held.lock_objects(entry.object.place, ask.new.or(behind));
            let object = held.object(entry.object).map(|object| &*object);
            let home = object.map_or(entry.owner, |object| object.home);
            let Needs { regions, changes } = needs(&entry, object);
            let [first, second] = regions;
            let regions = [table.region, entry.owner, home, first, second];
            held.lock(&regions.map(|region| region.place), &changes);
            if held.entry(table, handle)? != entry {
                seen = None;
                return Err(Stop::Again);
            }
            run(held, supply, &entry)
        })
    }

    /// What a handle leads to, if it has these rights.
    pub fn find<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        kind: Option<ObjectKind>,
        rights: Rights,
    ) -> Result<Found, RegionError> {
        let none = &mut AllocBudget::fail_on(1);
        self.by_handle(
            at,
            Ask::call(table, handle),
            none,
            |entry, _| Needs::change(entry.owner, 0),
            |held, _, entry| {
                held.authorize(who, table, entry, kind, rights)?;
                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                Ok(Found {
                    object: entry.object,
                    kind: object.kind,
                    home: object.home,
                    owner: entry.owner,
                    rights: entry.rights,
                    flags: entry.flags,
                    label: object.label,
                    value: object.value,
                    page_charge: object.page_charge,
                    sealed_executable: object.sealed_executable,
                    region: object.region,
                })
            },
        )
    }

    pub fn write<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        value: u64,
    ) -> Result<(), RegionError> {
        let none = &mut AllocBudget::fail_on(1);
        self.by_handle(
            at,
            Ask::call(table, handle),
            none,
            |entry, _| Needs::change(entry.owner, 0),
            |held, _, entry| {
                held.authorize(who, table, entry, None, Rights::WRITE)?;
                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                object.value = value;
                Ok(())
            },
        )
    }

    /// A second handle in the same table with at most the rights of the first (FOS-INV-03).
    pub fn duplicate<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        mask: Rights,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, RegionError> {
        self.by_handle(
            at,
            Ask::call(table, handle),
            budget,
            |entry, _| Needs::change(entry.owner, 1),
            |held, supply, entry| {
                held.authorize(who, table, entry, None, Rights::DUPLICATE)?;
                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                let once = entry.flags.one_shot || entry.flags.nondelegable;
                if once || !object.kind.allows_duplicate() {
                    return Err(Stop::Refused(RegionError::Denied));
                }
                held.entry_room(supply, table, entry.owner, 1)?;
                held.fits()?;
                held.region(entry.owner)?.pay(1, 1)?;
                if let Some(object) = held.object(entry.object) {
                    object.entries += 1;
                    object.uses.name(entry.cell);
                }
                let rights = entry.rights.intersect(mask);
                Ok(held.publish(table, Entry { rights, ..*entry })?)
            },
        )
    }

    /// The same handle with fewer rights and a new generation. The old one is stale.
    pub fn replace<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        mask: Rights,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, RegionError> {
        self.by_handle(
            at,
            Ask::call(table, handle),
            budget,
            |entry, _| Needs::change(entry.owner, 0),
            |held, supply, entry| {
                held.authorize(who, table, entry, None, Rights::NONE)?;
                let rights = entry.rights.intersect(mask);
                let entry = Entry { rights, ..*entry };
                let slots = held.table(table)?;
                if handle.generation.0 < slots.max_generation
                    && let Some(slot) = slots.slots.get_mut(handle.slot)
                {
                    slot.generation += 1;
                    slot.entry = Some(entry);
                    let new = HandleValue::new(handle.slot, slot.generation);
                    let owns = &mut held.region(entry.owner)?.owns;
                    if let Some(owned) = owns.get_mut(entry.in_owner as usize) {
                        owned.handle = new;
                    }
                    return Ok(new);
                }
                held.entry_room(supply, table, entry.owner, 1)?;
                let new = held.publish(table, entry)?;
                held.unpublish(table, handle)?;
                Ok(new)
            },
        )
    }

    /// The handle goes to another table or owner. Who gets it pays first.
    pub fn transfer<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        to: Destination,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, RegionError> {
        self.pass(at, who, (table, handle), to, false, budget)
    }

    /// A copy of the handle goes to another table or owner.
    pub fn duplicate_to<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        to: Destination,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, RegionError> {
        self.pass(at, who, (table, handle), to, true, budget)
    }

    fn pass<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        (table, handle): (TableKey, HandleValue),
        to: Destination,
        copy: bool,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, RegionError> {
        self.check_owner(at, to.table, to.owner)?;
        let mut rights = Rights::TRANSFER;
        if copy {
            rights = rights.union(Rights::DUPLICATE);
        }
        self.by_handle(
            at,
            Ask::call(table, handle),
            budget,
            |entry, _| {
                let pays = i128::from(copy || entry.owner != to.owner);
                let saves = if copy { 0 } else { pays };
                Needs {
                    regions: [to.table.region, to.owner],
                    changes: [Change::By(to.owner, pays), Change::By(entry.owner, -saves)],
                }
            },
            |held, supply, entry| {
                held.authorize(who, table, entry, None, rights)?;
                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                let (kind, flags) = (object.kind, entry.flags);
                let bound = object.custody_bound
                    || flags.borrowed
                    || flags.per_activation
                    || flags.custody_bound;
                let leaves = to.table != table || to.owner != entry.owner;
                let once = copy && (!kind.allows_duplicate() || flags.one_shot);
                if !kind.allows_transfer() || flags.nondelegable || once || (leaves && bound) {
                    return Err(Stop::Refused(RegionError::Denied));
                }
                held.table(to.table)?;
                let pays = copy || entry.owner != to.owner;
                if pays {
                    held.open(to.owner)?;
                }
                held.entry_room(supply, to.table, to.owner, 1)?;
                held.fits()?;
                if pays {
                    held.region(to.owner)?.pay(1, 1)?;
                }
                let new = Entry {
                    owner: to.owner,
                    rights: entry.rights.intersect(to.mask),
                    ..*entry
                };
                let new = held.publish(to.table, new)?;
                if copy {
                    if let Some(object) = held.object(entry.object) {
                        object.entries += 1;
                        object.uses.name(entry.cell);
                    }
                } else {
                    held.unpublish(table, handle)?;
                    if pays {
                        held.region(entry.owner)?.stop_paying(1, 1);
                    }
                }
                Ok(new)
            },
        )
    }

    /// The object gets another home, which pays for it from now on (DEC-52).
    pub fn rehome<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        to: RegionKey,
        budget: &mut AllocBudget,
    ) -> Result<(), RegionError> {
        self.by_handle(
            at,
            Ask::call(table, handle),
            budget,
            |_, object| {
                let moves = object.filter(|object| object.home != to);
                let (home, units) = moves.map_or((to, 0), |object| (object.home, object.units()));
                Needs {
                    regions: [to; 2],
                    changes: [Change::By(to, units), Change::By(home, -units)],
                }
            },
            |held, supply, entry| {
                held.authorize(who, table, entry, None, Rights::REHOME)?;
                let flags = entry.flags;
                let bound = flags.borrowed
                    || flags.per_activation
                    || flags.custody_bound
                    || flags.nondelegable;
                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                let stays = object.pinned || object.custody_bound;
                if !object.kind.is_rehome_allowlisted() || stays || bound {
                    return Err(Stop::Refused(RegionError::Denied));
                }
                let (home, slot, units) = (object.home, object.in_home, object.units());
                let one = Home {
                    object: entry.object,
                    behind: None,
                };
                let new = held.open(to)?;
                new.objects.make_room(1, supply)?;
                held.open(home)?;
                if home == to {
                    return Ok(());
                }
                held.fits()?;
                let new = held.region(to)?;
                new.pay(units, 1)?;
                let in_home = put(&mut new.objects, one);
                let old = held.region(home)?;
                old.objects.remove(slot as usize);
                old.stop_paying(units, 1);
                if let Some(object) = held.object(entry.object) {
                    (object.home, object.in_home) = (to, in_home);
                }
                Ok(())
            },
        )
    }

    /// End all handles to this object at once, or with a revoker those that were derived
    /// with it. The caller can take the consumers down with [`RegionTree::take`]. What it
    /// leaves, the close of the home takes down.
    pub fn revoke<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
    ) -> Result<Revoked, RegionError> {
        let none = &mut AllocBudget::fail_on(1);
        self.by_handle(
            at,
            Ask::call(table, handle),
            none,
            |entry, _| Needs::change(entry.owner, 0),
            |held, _, entry| {
                held.authorize(who, table, entry, None, Rights::REVOKE)?;
                Ok(held.revoke(entry)?)
            },
        )
    }

    /// The entry belongs from now on to the region that `to` names (`handle_rehome`). That one
    /// lies above the present owner and can own entries of this table. Nothing else about the
    /// handle or its object changes.
    pub fn promote<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        to: HandleValue,
        budget: &mut AllocBudget,
    ) -> Result<(), RegionError> {
        // Both entries, and how far the way up from the owner has been looked at. What lies
        // above a region never changes.
        let mut seen: Option<(Entry, Entry, RegionKey)> = None;
        self.step(at, budget, |held, supply| {
            let Some((entry, above, here)) = seen else {
                held.lock(&[table.region.place], &[]);
                let entry = held.entry(table, handle)?;
                seen = Some((entry, held.entry(table, to)?, entry.owner));
                return Err(Stop::Again);
            };
            held.lock_objects(entry.object.place, Some(above.object.place));
            let home = held.object(entry.object).map(|object| object.home);
            let named = held.object(above.object);
            let named = named.map(|object| (object.home, object.region));
            let new = named.and_then(|(_, region)| region).unwrap_or(entry.owner);
            if here.depth() > new.depth() {
                held.lock(&[here.place], &[]);
                let parent = held.region(here).ok().and_then(|region| region.parent);
                seen = parent.map(|parent| (entry, above, parent));
                return Err(Stop::Again);
            }
            let regions = [
                table.region,
                entry.owner,
                home.unwrap_or(entry.owner),
                above.owner,
                named.map_or(above.owner, |(home, _)| home),
                new,
            ];
            let moves = i128::from(new != entry.owner);
            let changes = [Change::By(new, moves), Change::By(entry.owner, -moves)];
            held.lock(&regions.map(|region| region.place), &changes);
            if held.entry(table, handle)? != entry || held.entry(table, to)? != above {
                seen = None;
                return Err(Stop::Again);
            }
            held.authorize(who, table, &entry, None, Rights::TRANSFER)?;
            let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
            let bound = object.custody_bound || !entry.flags.permits_entry_rehome();
            if !object.kind.allows_transfer() || object.kind.is_one_shot() || bound {
                return Err(Stop::Refused(RegionError::Denied));
            }
            let kind = Some(ObjectKind::Region);
            held.authorize(who, table, &above, kind, Rights::ACCEPT_ENTRY)?;
            if here != new || new == entry.owner || new.depth() < table.region.depth() {
                return Err(Stop::Refused(RegionError::Denied));
            }
            let payer = held.open(new)?;
            payer.owns.make_room(1, supply)?;
            held.fits()?;
            let payer = held.region(new)?;
            payer.pay(1, 1)?;
            let in_owner = put(&mut payer.owns, Owned { table, handle });
            let old = held.region(entry.owner)?;
            old.owns.remove(entry.in_owner as usize);
            old.stop_paying(1, 1);
            if let Some(slot) = held.table(table)?.slots.get_mut(handle.slot) {
                slot.entry = Some(Entry {
                    owner: new,
                    in_owner,
                    ..entry
                });
            }
            Ok(())
        })
    }

    /// A step on the region that a handle names.
    fn on_region<R, H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        (table, handle): (TableKey, HandleValue),
        rights: Rights,
        run: impl Fn(&mut Held<'_, H>, RegionKey) -> Result<R, RegionError>,
    ) -> Result<R, RegionError> {
        self.by_handle(
            at,
            Ask::call(table, handle),
            &mut AllocBudget::fail_on(1),
            |entry, object| {
                let region = object.and_then(|object| object.region);
                Needs::change(region.unwrap_or(entry.owner), 0)
            },
            |held, _, entry| {
                held.authorize(who, table, entry, Some(ObjectKind::Region), rights)?;
                let object = held.object(entry.object).ok_or(RegionError::Revoked)?;
                let region = object.region.ok_or(RegionError::WrongKind)?;
                Ok(run(held, region)?)
            },
        )
    }

    /// Cancel the region that a handle names, and tell everybody below it.
    pub fn cancel_by<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        request: CancelRequest,
    ) -> Result<(), RegionError> {
        let region = self.begin_cancel_by(at, who, table, handle, request)?;
        while !self.tell(at, region, usize::MAX) {}
        Ok(())
    }

    /// The same, and [`Self::tell`] has to tell those below it.
    pub fn begin_cancel_by<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        request: CancelRequest,
    ) -> Result<RegionKey, RegionError> {
        self.on_region(at, who, (table, handle), Rights::WRITE, |held, region| {
            held.cancel(region, request)?;
            Ok(region)
        })
    }

    /// What the closed region that a handle names has left behind.
    pub fn result_by<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
    ) -> Result<RegionResult, RegionError> {
        self.on_region(at, who, (table, handle), Rights::READ, |held, region| {
            held.result(region)
        })
    }

    /// Give a handle back. That is allowed for one whose object was revoked too. The answer is
    /// whether the object went with it, because nobody else names or uses it.
    pub fn release<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
    ) -> Result<bool, RegionError> {
        self.drop_entry(at, table, handle, Some(who))
    }

    /// An entry goes. Without a thread it is the cleanup of its owner that takes it.
    pub(super) fn drop_entry<H: Host>(
        &self,
        at: &At<'_, H>,
        table: TableKey,
        handle: HandleValue,
        who: Option<MemberKey>,
    ) -> Result<bool, RegionError> {
        let ask = Ask {
            step: match who {
                Some(_) => Step::Call,
                None => Step::Dropped(table, handle),
            },
            ..Ask::call(table, handle)
        };
        let none = &mut AllocBudget::fail_on(1);
        self.by_handle(
            at,
            ask,
            none,
            |entry, object| {
                let mut needs = Needs::change(entry.owner, -1);
                let last = object.filter(|object| object.entries == 1 && object.uses.len() == 0);
                if let Some(object) = last {
                    needs.changes[1] = Change::By(object.home, -object.units());
                    needs.regions[1] = object.region.unwrap_or(entry.owner);
                }
                needs
            },
            |held, supply, entry| {
                let owner = &held.region(entry.owner)?.books;
                let ends = matches!(owner.phase, RegionPhase::Finalizing | RegionPhase::Closed);
                match who {
                    Some(_) if ends || owner.user_fenced() => {
                        return Err(Stop::Refused(RegionError::Closing));
                    }
                    Some(who) => held.caller(who, table, entry.owner)?,
                    None if !ends => return Err(Stop::Refused(RegionError::WrongPhase)),
                    None => {}
                }
                held.unpublish(table, handle)?;
                held.region(entry.owner)?.stop_paying(1, 1);
                let Some(object) = held.object(entry.object) else {
                    return Ok(false);
                };
                object.entries -= 1;
                object.uses.forget(entry.cell);
                let ends = object.is_unreachable();
                if ends {
                    held.end_object(entry.object, supply)?;
                }
                Ok(ends)
            },
        )
    }

    /// The cleanup of a region takes the first of its home objects. As long as one is not
    /// revoked, that one comes first and is revoked. After that their consumers are claimed
    /// one by one, and an object without any is given back.
    pub(super) fn clean_object<H: Host>(
        &self,
        at: &At<'_, H>,
        region: RegionKey,
        one: Home,
    ) -> Result<Taken, RegionError> {
        let object = one.object;
        let none = &mut AllocBudget::fail_on(1);
        self.step(at, none, |held, supply| {
            held.step = Step::Quiet;
            held.lock_objects(object.place, one.behind.map(|behind| behind.place));
            let gone = held.object(object).filter(|object| object.revoked);
            let user = gone.as_ref().and_then(|gone| gone.uses.first(object, None));
            let gives_back = gone.is_some();
            let last = gone.filter(|_| user.is_none());
            let (units, named) = last.map_or((0, None), |last| (last.units(), last.region));
            let beside = user.map(|user| user.region).or(named).unwrap_or(region);
            held.lock(&[region.place, beside.place], &[Change::By(region, -units)]);
            let home = held.region(region)?;
            if home.books.phase != RegionPhase::Finalizing {
                return Err(Stop::Refused(RegionError::WrongPhase));
            }
            // Another CPU was faster.
            if home.objects.front().is_none_or(|(_, first)| *first != one) {
                return Err(Stop::Refused(RegionError::Stale));
            }
            let stuck = mem::take(&mut home.stuck);
            if !gives_back {
                held.void(object)?;
                held.step = Step::Voided(object);
            } else if let Some(user) = user {
                if let Ok(claim) = held.claim(user) {
                    held.step = Step::Claimed(user);
                    return Ok(Taken::Claim(claim));
                }
                // Its first consumer cannot be claimed, so none of them can.
                let home = held.region(region)?;
                home.stuck = stuck + 1;
                if let Some((slot, _)) = home.objects.front() {
                    home.objects.move_to_back(slot);
                }
                return Ok(Taken::InUse);
            } else {
                held.end_object(object, supply)?;
                held.step = Step::GaveBack(object);
            }
            Ok(Taken::Nothing)
        })
    }
}
