//! Handle tables and objects as several CPUs see them (`docs/spec/nucleus-objects.md`).
//!
//! A handle lies in a table of a region and belongs to that region or to one below it.
//! The simpler objects of [`crate::Op`] know one table, no kinds and no marks.

use super::Member;
use super::consumers::{Part, Stage};
use crate::{Handle, Model, Phase, Refusal, Region, Rights};

/// Six kinds of objects that differ in what their handles allow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The only one of the six that can get another home.
    Memory,
    Value,
    /// It can be given away and works once.
    Reply,
    /// It stays with whoever got it.
    Lease,
    /// It comes with a cell and revokes what was derived through that.
    Revoker,
    /// It comes with a region and stands for it.
    Region,
}

impl Kind {
    pub(super) fn duplicates(self) -> bool {
        !matches!(self, Self::Reply | Self::Lease)
    }

    fn travels(self) -> bool {
        self != Self::Lease
    }
}

/// What limits a single handle beside its rights.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    pub borrowed: bool,
    pub per_activation: bool,
    pub once: bool,
    pub registered: bool,
    pub custody: bool,
    pub nondelegable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Condition {
    Live,
    /// Every handle to it says that it was revoked.
    Void,
    /// Its home does not pay for it any more.
    Gone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thing {
    pub kind: Kind,
    pub home: Region,
    pub label: u64,
    pub value: u64,
    pub pages: u64,
    pub pinned: bool,
    pub custody: bool,
    pub condition: Condition,
    /// The cell that a revoker stands for.
    pub behind: Option<usize>,
    /// The region that a Region object stands for.
    pub region: Option<Region>,
}

impl Thing {
    pub(super) const fn for_region(home: Region) -> Self {
        Self {
            kind: Kind::Region,
            home,
            label: 0,
            value: 0,
            pages: 0,
            pinned: false,
            custody: false,
            condition: Condition::Live,
            behind: None,
            region: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name {
    pub owner: Region,
    pub object: usize,
    pub rights: Rights,
    pub marks: Marks,
    /// The cell through which it was derived.
    pub cell: Option<usize>,
}

/// How many of each a region has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holdings {
    pub tables: usize,
    pub names: usize,
    pub things: usize,
    pub consumers: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Table {
    region: Region,
    max_slots: usize,
    max_generation: u64,
    /// The generation of the latest handle in each slot, and the handle itself.
    slots: Vec<(u64, Option<Name>)>,
}

/// Who asks, the table and the handle.
pub type By = (Member, usize, Handle);

/// The table and owner that a handle goes to, and the rights that it may keep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Goal {
    pub table: usize,
    pub owner: Region,
    pub mask: Rights,
}

impl Rights {
    pub const DERIVE: Self = Self(1 << 6);
    pub const INSPECT: Self = Self(1 << 7);
    pub const WAIT: Self = Self(1 << 8);
    pub const MAP: Self = Self(1 << 9);
    pub const DMA: Self = Self(1 << 10);
    pub const ACCEPT_ENTRY: Self = Self(1 << 11);
    pub(super) const NOT_REHOME: Self = Self(!Self::REHOME.0);

    pub(super) const fn both(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn has(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl Model {
    pub fn things(&self) -> &[Thing] {
        &self.0.several.things
    }

    pub fn holdings(&self, region: Region) -> Holdings {
        let open = self.0.accounts[region].phase != Phase::Closed;
        let several = &self.0.several;
        let tables = several.tables.iter().filter(|t| open && t.region == region);
        let names = several.tables.iter().flat_map(|table| &table.slots);
        let names = names.filter(|(_, name)| name.is_some_and(|name| name.owner == region));
        let things = several.things.iter();
        let things = things.filter(|t| t.home == region && t.condition != Condition::Gone);
        let consumers = self.consumers().iter();
        let consumers = consumers.filter(|c| c.region == region && c.stage != Stage::Ended);
        Holdings {
            tables: tables.count(),
            names: names.count(),
            things: things.count(),
            consumers: consumers.count(),
        }
    }

    fn table(&self, id: usize) -> Result<&Table, Refusal> {
        let table = self.0.several.tables.get(id).ok_or(Refusal::NoTable)?;
        if self.account(table.region)?.phase == Phase::Closed {
            return Err(Refusal::NoTable);
        }
        Ok(table)
    }

    fn name(&self, table: usize, handle: Handle) -> Result<Name, Refusal> {
        let slot = self.table(table)?.slots.get(handle.slot);
        let slot = slot.filter(|(generation, _)| *generation == handle.generation);
        slot.and_then(|(_, name)| *name).ok_or(Refusal::Stale)
    }

    /// Whoever calls works in the region of the table or of the handle.
    fn calls(&self, who: Member, table: usize, owner: Region) -> Result<(), Refusal> {
        let table = self
            .0
            .several
            .tables
            .get(table)
            .ok_or(Refusal::NoTable)?
            .region;
        if who.region != table && who.region != owner {
            return Err(Refusal::Denied);
        }
        self.here(who)
    }

    /// A handle belongs to the region of its table or to one below that.
    pub(super) fn may_own(&self, table: usize, owner: Region, seen: bool) -> Result<(), Refusal> {
        let table = self
            .0
            .several
            .tables
            .get(table)
            .ok_or(Refusal::NoTable)?
            .region;
        let mut here = owner;
        while here != table {
            if !seen {
                self.account(here)?;
            }
            here = self
                .0
                .accounts
                .get(here)
                .ok_or(Refusal::NoRegion)?
                .parent
                .ok_or(Refusal::Denied)?;
        }
        Ok(())
    }

    /// Open regions admit everything. While a region drains, its things can still be read,
    /// written and revoked, until its time is up.
    fn admits(&self, region: Region, rights: Rights) -> Result<(), Refusal> {
        let account = self.account(region)?;
        let cleanup = Rights::READ.with(Rights::WRITE).with(Rights::REVOKE);
        let harmless = rights != Rights::NONE && cleanup.has(rights);
        match account.phase {
            Phase::Open => Ok(()),
            Phase::Draining if harmless && !account.user_fenced() => Ok(()),
            _ => Err(Refusal::Closing),
        }
    }

    pub(super) fn allowed(
        &self,
        (who, table, handle): By,
        kind: Option<Kind>,
        rights: Rights,
    ) -> Result<(Name, Thing), Refusal> {
        let name = self.name(table, handle)?;
        let thing = self.0.several.things[name.object];
        if self.is_void((name.object, name.cell)) {
            return Err(Refusal::Revoked);
        }
        self.admits(name.owner, rights)?;
        self.admits(thing.home, rights)?;
        if kind.is_some_and(|kind| kind != thing.kind) {
            return Err(Refusal::WrongKind);
        }
        if !name.rights.has(rights) {
            return Err(Refusal::Denied);
        }
        self.calls(who, table, name.owner)?;
        Ok((name, thing))
    }

    /// The lowest slot that is empty and has generations left.
    pub(super) fn free_slot(&self, table: usize) -> Result<usize, Refusal> {
        let table = self.table(table)?;
        let empty =
            |(last, name): &(u64, Option<Name>)| name.is_none() && *last < table.max_generation;
        let slot = table.slots.iter().position(empty);
        let slot = slot.unwrap_or(table.slots.len());
        if slot >= table.max_slots {
            return Err(Refusal::NoSlot);
        }
        Ok(slot)
    }

    pub(super) fn free_slots(&self, table: usize) -> Result<usize, Refusal> {
        let table = self.table(table)?;
        let slots = table.slots.iter();
        let taken = slots.filter(|(last, name)| name.is_some() || *last >= table.max_generation);
        Ok(table.max_slots - taken.count())
    }

    pub(super) fn put(&mut self, table: usize, name: Name) -> Result<Handle, Refusal> {
        let slot = self.free_slot(table)?;
        let slots = &mut self.0.several.tables[table].slots;
        if slot == slots.len() {
            slots.push((0, None));
        }
        slots[slot] = (slots[slot].0 + 1, Some(name));
        Ok(Handle {
            slot,
            generation: slots[slot].0,
        })
    }

    fn take(&mut self, table: usize, handle: Handle) {
        self.0.several.tables[table].slots[handle.slot].1 = None;
    }

    /// `region` pays for something and for its end.
    pub(super) fn pay(&mut self, region: Region, units: u64, items: u64) -> Result<(), Refusal> {
        let account = &mut self.0.accounts[region];
        account.admit(0, items)?;
        account.memory_local += units;
        Ok(())
    }

    /// It ends. A region that is ending itself has spent what it kept for that.
    fn unpay(&mut self, region: Region, units: u64) {
        let account = &mut self.0.accounts[region];
        account.memory_local -= units;
        if account.phase == Phase::Finalizing {
            account.charge_teardown(1);
        } else {
            account.refund_teardown();
        }
    }

    pub fn make_table(
        &mut self,
        region: Region,
        max_slots: u32,
        max_generation: u32,
    ) -> Result<usize, Refusal> {
        self.open(region)?;
        if max_slots == 0 || max_generation == 0 {
            return Err(Refusal::Denied);
        }
        let tables = &mut self.0.several.tables;
        tables.push(Table {
            region,
            max_slots: max_slots as usize,
            max_generation: u64::from(max_generation),
            slots: Vec::new(),
        });
        Ok(tables.len() - 1)
    }

    /// Make an object and its first handle. The answer is the number of the object too.
    pub fn make(
        &mut self,
        who: Member,
        table: usize,
        thing: Thing,
        rights: Rights,
        marks: Marks,
    ) -> Result<(usize, Handle), Refusal> {
        self.may_own(table, thing.home, false)?;
        self.may_make(who, table, &thing, rights)?;
        if matches!(thing.kind, Kind::Revoker | Kind::Region) {
            return Err(Refusal::WrongKind);
        }
        if thing.condition != Condition::Live || thing.behind.is_some() || thing.region.is_some() {
            return Err(Refusal::Denied);
        }
        self.make_now(table, thing, rights, marks)
    }

    pub(super) fn may_make(
        &self,
        who: Member,
        table: usize,
        thing: &Thing,
        rights: Rights,
    ) -> Result<(), Refusal> {
        self.open(thing.home)?;
        self.calls(who, table, thing.home)?;
        let kind = thing.kind;
        let fixed = kind != Kind::Memory || thing.pinned || thing.custody;
        if (rights.has(Rights::REHOME) && fixed)
            || (rights.has(Rights::DUPLICATE) && !kind.duplicates())
            || (rights.has(Rights::DERIVE) && !kind.duplicates())
            || (rights.has(Rights::TRANSFER) && !kind.travels())
            || (rights.has(Rights::ACCEPT_ENTRY) && kind != Kind::Region)
        {
            return Err(Refusal::Denied);
        }
        Ok(())
    }

    pub(super) fn make_now(
        &mut self,
        table: usize,
        thing: Thing,
        rights: Rights,
        mut marks: Marks,
    ) -> Result<(usize, Handle), Refusal> {
        self.free_slot(table)?;
        let owner = thing.home;
        let units = thing.pages.checked_add(2).ok_or(Refusal::Exhausted)?;
        self.check_memory(&[(owner, i128::from(units))])?;
        self.pay(owner, units, 2)?;
        marks.once |= thing.kind == Kind::Reply;
        marks.custody |= thing.custody;
        let object = self.0.several.things.len();
        self.0.several.things.push(thing);
        let name = Name {
            owner,
            object,
            rights,
            marks,
            cell: None,
        };
        Ok((object, self.put(table, name)?))
    }

    pub fn find(
        &self,
        by: By,
        kind: Option<Kind>,
        rights: Rights,
    ) -> Result<(Name, Thing), Refusal> {
        self.allowed(by, kind, rights)
    }

    pub fn write_value(&mut self, by: By, value: u64) -> Result<(), Refusal> {
        let (name, _) = self.allowed(by, None, Rights::WRITE)?;
        self.0.several.things[name.object].value = value;
        Ok(())
    }

    pub fn copy(&mut self, by: By, mask: Rights) -> Result<Handle, Refusal> {
        let (mut name, thing) = self.allowed(by, None, Rights::DUPLICATE)?;
        if name.marks.once || name.marks.nondelegable || !thing.kind.duplicates() {
            return Err(Refusal::Denied);
        }
        self.free_slot(by.1)?;
        self.check_memory(&[(name.owner, 1)])?;
        self.pay(name.owner, 1, 1)?;
        name.rights = name.rights.both(mask);
        self.put(by.1, name)
    }

    /// The same handle with fewer rights. It keeps its slot as long as that has generations.
    pub fn narrow(&mut self, by: By, mask: Rights) -> Result<Handle, Refusal> {
        let (mut name, _) = self.allowed(by, None, Rights::NONE)?;
        let (_, id, handle) = by;
        name.rights = name.rights.both(mask);
        let table = &mut self.0.several.tables[id];
        if handle.generation < table.max_generation {
            table.slots[handle.slot] = (handle.generation + 1, Some(name));
            return Ok(Handle {
                generation: handle.generation + 1,
                ..handle
            });
        }
        let new = self.put(id, name)?;
        self.take(id, handle);
        Ok(new)
    }

    /// The handle, or a copy of it, goes to another table or owner. `seen` says that the call has
    /// found the new owner in its place. What lies above it never changes, so the call does not
    /// look there again. If the owner has gone since, that is not the first thing that it finds.
    pub fn pass(&mut self, by: By, to: Goal, copy: bool, seen: bool) -> Result<Handle, Refusal> {
        self.may_own(to.table, to.owner, seen)?;
        let needs = if copy {
            Rights::TRANSFER.with(Rights::DUPLICATE)
        } else {
            Rights::TRANSFER
        };
        let (name, thing) = self.allowed(by, None, needs)?;
        let marks = name.marks;
        if !thing.kind.travels() || marks.nondelegable {
            return Err(Refusal::Denied);
        }
        if copy && (marks.once || !thing.kind.duplicates()) {
            return Err(Refusal::Denied);
        }
        let bound = marks.borrowed || marks.per_activation || marks.custody || thing.custody;
        if bound && (to.table != by.1 || to.owner != name.owner) {
            return Err(Refusal::Denied);
        }
        self.table(to.table)?;
        let changes = copy || to.owner != name.owner;
        if changes {
            self.open(to.owner)?;
        }
        self.free_slot(to.table)?;
        if changes {
            let leaves = if copy { 0 } else { -1 };
            self.check_memory(&[(to.owner, 1), (name.owner, leaves)])?;
            self.pay(to.owner, 1, 1)?;
        }
        let new = Name {
            owner: to.owner,
            rights: name.rights.both(to.mask),
            ..name
        };
        let new = self.put(to.table, new)?;
        if !copy {
            self.take(by.1, by.2);
            if changes {
                self.unpay(name.owner, 1);
            }
        }
        Ok(new)
    }

    /// Another region pays for the object from now on.
    pub fn move_home(&mut self, by: By, to: Region) -> Result<(), Refusal> {
        let (name, thing) = self.allowed(by, None, Rights::REHOME)?;
        let marks = name.marks;
        let bound = marks.borrowed || marks.per_activation || marks.custody || marks.nondelegable;
        if thing.kind != Kind::Memory || thing.pinned || thing.custody || bound {
            return Err(Refusal::Denied);
        }
        self.open(to)?;
        if thing.home == to {
            return Ok(());
        }
        let units = thing.pages.checked_add(1).ok_or(Refusal::Exhausted)?;
        let by = i128::from(units);
        self.check_memory(&[(to, by), (thing.home, -by)])?;
        self.pay(to, units, 1)?;
        self.unpay(thing.home, units);
        self.0.several.things[name.object].home = to;
        Ok(())
    }

    /// The handle belongs from now on to the region that `to` stands for.
    pub fn promote(&mut self, by: By, to: Handle) -> Result<(), Refusal> {
        let (who, table, handle) = by;
        self.name(table, handle)?;
        self.name(table, to)?;
        let (name, thing) = self.allowed(by, None, Rights::TRANSFER)?;
        let marks = name.marks;
        let alone = marks.borrowed || marks.per_activation || marks.once || marks.nondelegable;
        let bound = marks.registered || marks.custody || thing.custody;
        if !thing.kind.travels() || alone || bound {
            return Err(Refusal::Denied);
        }
        let to = (who, table, to);
        let (_, there) = self.allowed(to, Some(Kind::Region), Rights::ACCEPT_ENTRY)?;
        let new = there.region.ok_or(Refusal::WrongKind)?;
        let mut above = Vec::new();
        let mut here = name.owner;
        while here != self.0.several.tables[table].region {
            here = self.account(here)?.parent.ok_or(Refusal::Denied)?;
            above.push(here);
        }
        if !above.contains(&new) {
            return Err(Refusal::Denied);
        }
        self.open(new)?;
        self.check_memory(&[(new, 1), (name.owner, -1)])?;
        self.pay(new, 1, 1)?;
        self.unpay(name.owner, 1);
        let moved = Name { owner: new, ..name };
        self.0.several.tables[table].slots[handle.slot].1 = Some(moved);
        Ok(())
    }

    /// A revoker ends its part, any other handle the whole object.
    pub fn revoke(&mut self, by: By) -> Result<Part, Refusal> {
        let (name, thing) = self.allowed(by, None, Rights::REVOKE)?;
        let several = &mut self.0.several;
        if let Some(cell) = thing.behind {
            several.cells[cell].revoked = true;
        } else {
            several.things[name.object].condition = Condition::Void;
        }
        Ok(self.behind(thing).unwrap_or((name.object, None)))
    }

    /// The answer is whether the object went with the handle.
    pub fn release(&mut self, (who, table, handle): By) -> Result<bool, Refusal> {
        let name = self.name(table, handle)?;
        let owner = self.account(name.owner)?;
        if owner.user_fenced() || matches!(owner.phase, Phase::Finalizing | Phase::Closed) {
            return Err(Refusal::Closing);
        }
        self.calls(who, table, name.owner)?;
        Ok(self.drop_name(table, handle, name))
    }

    /// The cleanup of its owner releases a handle.
    pub fn sweep_name(&mut self, table: usize, handle: Handle) -> Result<(), Refusal> {
        let name = self.name(table, handle)?;
        if self.account(name.owner)?.phase != Phase::Finalizing {
            return Err(Refusal::WrongPhase);
        }
        self.drop_name(table, handle, name);
        Ok(())
    }

    fn drop_name(&mut self, table: usize, handle: Handle, name: Name) -> bool {
        self.take(table, handle);
        self.unpay(name.owner, 1);
        self.drop_thing(name.object)
    }

    /// An object is gone as soon as no handle leads to it and nobody uses it.
    pub(super) fn drop_thing(&mut self, object: usize) -> bool {
        let mut names = self.0.several.tables.iter().flat_map(|table| &table.slots);
        let named = names.any(|(_, name)| name.is_some_and(|name| name.object == object));
        let thing = self.0.several.things[object];
        let used = !self.users((object, None)).is_empty();
        let ends = !named && !used && thing.condition != Condition::Gone;
        if ends {
            self.end_thing(object);
        }
        ends
    }

    fn end_thing(&mut self, object: usize) {
        let thing = &mut self.0.several.things[object];
        thing.condition = Condition::Gone;
        let (home, units, region) = (thing.home, thing.pages.saturating_add(1), thing.region);
        self.unpay(home, units);
        if let Some(region) = region {
            self.forget(region);
        }
    }

    /// The cleanup of its home revokes an object.
    pub fn void(&mut self, object: usize) -> Result<(), Refusal> {
        self.swept(object, Condition::Live)?;
        self.0.several.things[object].condition = Condition::Void;
        Ok(())
    }

    /// The cleanup of its home gives back an object that was revoked and that nobody uses.
    /// Handles to it can still be there.
    pub fn give_back(&mut self, object: usize) -> Result<(), Refusal> {
        self.swept(object, Condition::Void)?;
        if !self.users((object, None)).is_empty() {
            return Err(Refusal::Busy);
        }
        self.end_thing(object);
        Ok(())
    }

    fn swept(&self, object: usize, condition: Condition) -> Result<(), Refusal> {
        let thing = *self.0.several.things.get(object).ok_or(Refusal::Stale)?;
        let finalizing = self.account(thing.home)?.phase == Phase::Finalizing;
        if thing.condition != condition || !finalizing {
            return Err(Refusal::WrongPhase);
        }
        Ok(())
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::{Model, ROOT};

    const fn memory_thing(home: Region, pages: u64) -> Thing {
        Thing {
            kind: Kind::Memory,
            home,
            label: 0,
            value: 0,
            pages,
            pinned: false,
            custody: false,
            condition: Condition::Live,
            behind: None,
            region: None,
        }
    }

    #[test]
    fn overflow_pages_unsanitized_thing_and_oob_ids_fail_closed() {
        let mut model = Model::new(100);
        let root = ROOT;
        let member = Member::first(root);
        let table = model.make_table(root, 4, 4).unwrap();
        let rights = Rights::READ;
        let marks = Marks::default();

        // pages = u64::MAX - 1 must return Exhausted rather than wrapping to 0.
        let mut huge = memory_thing(root, u64::MAX - 1);
        assert_eq!(
            model.make(member, table, huge, rights, marks),
            Err(Refusal::Exhausted)
        );
        huge.pages = u64::MAX;
        assert_eq!(
            model.make(member, table, huge, rights, marks),
            Err(Refusal::Exhausted)
        );

        // Unsanitized Thing metadata must be rejected with Denied.
        let mut gone = memory_thing(root, 1);
        gone.condition = Condition::Gone;
        assert_eq!(
            model.make(member, table, gone, rights, marks),
            Err(Refusal::Denied)
        );
        let mut bad_behind = memory_thing(root, 1);
        bad_behind.behind = Some(999);
        assert_eq!(
            model.make(member, table, bad_behind, rights, marks),
            Err(Refusal::Denied)
        );
        let mut bad_region = memory_thing(root, 1);
        bad_region.region = Some(root);
        assert_eq!(
            model.make(member, table, bad_region, rights, marks),
            Err(Refusal::Denied)
        );

        // Out-of-bounds table and object IDs must return typed Refusal instead of panicking.
        assert_eq!(
            model.make(member, 999, memory_thing(root, 1), rights, marks),
            Err(Refusal::NoTable)
        );
        assert_eq!(model.void(999), Err(Refusal::Stale));
        assert_eq!(model.give_back(999), Err(Refusal::Stale));
    }
}
