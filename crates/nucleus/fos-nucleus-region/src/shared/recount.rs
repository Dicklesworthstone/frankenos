//! Everything counted again from the records (FOS-INV-04, FOS-INV-05, FOS-INV-07).
//!
//! This is for a moment when all is quiet: no other CPU makes a step meanwhile. It holds
//! one lock at a time and copies what it needs into memory that it has taken before. It
//! walks whole lists beneath a lock, so a system at work must not call it.
//!
//! The caller lends that memory ([`CountTables`]) and gets it back, so a recount asks for more
//! only if there is more to count than ever before.
//!
//! Everything that lies in a list knows its place there. Each item of each list is looked
//! up at the other end, and at the end there must be as many of them as there are items.
//! So nothing is in a list twice, and nothing is missing from one.

use core::iter;
use core::sync::atomic::Ordering;

use fos_frame_sync::{AllocBudget, LockClass};
use fos_nucleus_collections::slots::Chain;
use fos_nucleus_collections::{CollectionError, FallibleMap, FallibleVec};

use super::consumers::ConsumerKey;
use super::objects::{Entry, Home, Object, ObjectKey, Owned};
use super::{
    At, Host, MAX_REGION_DEPTH, ObjectKind, PLACE_BITS, Pool, Region, RegionKey, RegionPhase,
    RegionTree,
};
use crate::{Budget, RegionAccount};

/// What does not add up, and the packed name of the region or object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Miscount {
    pub what: &'static str,
    pub name: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecountError {
    OutOfMemory,
    /// A list has grown in the meantime, so somebody else is at work.
    NotQuiet,
    Wrong(Miscount),
}

impl From<CollectionError> for RecountError {
    fn from(_: CollectionError) -> Self {
        Self::OutOfMemory
    }
}

/// What a recount has found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Census {
    /// Regions that are not Closed.
    pub live: usize,
    /// Closed ones that somebody still names.
    pub closed: usize,
    pub members: usize,
    /// Regions with a child that does not know yet what it has to be told. There are none
    /// when every cancel has come to its end.
    pub untold: usize,
    pub visitors: usize,
    pub unsettled: usize,
    pub entries: usize,
    pub objects: usize,
    pub consumers: usize,
}

/// The lists that name something with a place in them.
const LISTS: [&str; 6] = [
    "regions that no parent lists",
    "names that no parent keeps",
    "guests and visitors",
    "handles that no owner lists",
    "objects that no home lists",
    "consumers that no region lists",
];
const CHILDREN: usize = 0;
const KEPT: usize = 1;
const VISITS: usize = 2;
const OWNS: usize = 3;
const OBJECTS: usize = 4;
const CONSUMERS: usize = 5;

/// What a region got is what it has, has spent and has granted to its children.
const SUMS: [&str; 8] = [
    "cost",
    "processor time",
    "guaranteed memory",
    "memory with all that lies below",
    "input and output in bytes",
    "input and output operations",
    "network bytes",
    "audit bytes",
];
const LOAD: usize = 3;

/// All but the load.
fn granted(budget: &Budget) -> [u128; 8] {
    let traffic = budget.traffic;
    [
        budget.cost,
        budget.cpu,
        budget.memory_guarantee,
        0,
        traffic.io_bytes,
        traffic.io_ops,
        traffic.network_bytes,
        traffic.audit_bytes,
    ]
    .map(u128::from)
}

fn add(sums: &mut [u128; 8], more: [u128; 8]) {
    for (sum, more) in sums.iter_mut().zip(more) {
        *sum += more;
    }
}

/// What a region has itself.
fn own(books: &RegionAccount) -> [u128; 8] {
    let (free, spent) = (books.traffic_free, books.traffic_spent);
    let mut sums = [
        books.free,
        books.cpu_free,
        books.memory_unassigned,
        books.memory_local,
        free.io_bytes,
        free.io_ops,
        free.network_bytes,
        free.audit_bytes,
    ]
    .map(u128::from);
    let spent = [
        books.spent,
        books.cpu_spent,
        0,
        0,
        spent.io_bytes,
        spent.io_ops,
        spent.network_bytes,
        spent.audit_bytes,
    ];
    add(&mut sums, spent.map(u128::from));
    let held = books.cpu_grace.unwrap_or(0) + books.cpu_protected.unwrap_or(0);
    add(
        &mut sums,
        [books.escrow, held, 0, 0, 0, 0, 0, 0].map(u128::from),
    );
    sums
}

/// Who names what. The last number is a cell or a visitor.
type Name = (u8, u64, u32);
/// Entries of an object.
const ENTRY: u8 = 0;
/// Entries and revokers of a cell.
const CELL: u8 = 1;
/// Guests on the place of a visitor.
const VISIT: u8 = 2;
/// Objects that stand for a region.
const REGION: u8 = 3;

/// The memory of a recount. It grows as needed and never shrinks. What an earlier recount has
/// left in it does not count.
#[derive(Default)]
pub struct CountTables {
    lists: Lists,
    names: FallibleMap<Name, usize>,
}

/// Copies of the lists of a region, each item with its place.
#[derive(Default)]
struct Lists {
    children: FallibleVec<(u32, RegionKey)>,
    kept: FallibleVec<(u32, RegionKey)>,
    /// Where its members are guests, on which place, and which threads they are.
    visits: FallibleVec<(RegionKey, u32, u64)>,
    owns: FallibleVec<(u32, Owned)>,
    objects: FallibleVec<(u32, Home)>,
    consumers: FallibleVec<(u32, ConsumerKey)>,
}

fn copy<T, U>(
    list: &Chain<T>,
    into: &mut FallibleVec<U>,
    pick: impl Fn(u32, &T) -> U,
) -> Result<(), RecountError> {
    for (slot, one) in list.iter() {
        let none = &mut AllocBudget::fail_on(1);
        into.try_push(pick(slot as u32, one), none)
            .map_err(|_| RecountError::NotQuiet)?;
    }
    Ok(())
}

impl Lists {
    fn sizes(region: &Region) -> [usize; 6] {
        let members = region.members.iter();
        [
            region.children.len(),
            region.kept.len(),
            members.map(|(_, member)| member.guests.len()).sum(),
            region.owns.len(),
            region.objects.len(),
            region.consumers.len(),
        ]
    }

    /// Empty, and with room for lists of these sizes.
    fn prepare(&mut self, sizes: [usize; 6], budget: &mut AllocBudget) -> Result<(), RecountError> {
        fn one<T>(
            list: &mut FallibleVec<T>,
            size: usize,
            budget: &mut AllocBudget,
        ) -> Result<(), CollectionError> {
            list.clear();
            list.try_reserve_exact(size, budget)
        }
        one(&mut self.children, sizes[CHILDREN], budget)?;
        one(&mut self.kept, sizes[KEPT], budget)?;
        one(&mut self.visits, sizes[VISITS], budget)?;
        one(&mut self.owns, sizes[OWNS], budget)?;
        one(&mut self.objects, sizes[OBJECTS], budget)?;
        one(&mut self.consumers, sizes[CONSUMERS], budget)?;
        Ok(())
    }

    /// Nothing is allocated here. The lists have to be as long as they were for
    /// [`Self::prepare`]: there can be room for more from an earlier region.
    fn fill(&mut self, region: &Region, sizes: [usize; 6]) -> Result<(), RecountError> {
        if Self::sizes(region) != sizes {
            return Err(RecountError::NotQuiet);
        }
        copy(&region.children, &mut self.children, |slot, child| {
            (slot, child.region)
        })?;
        copy(&region.kept, &mut self.kept, |slot, child| (slot, *child))?;
        for (_, member) in region.members.iter() {
            copy(&member.guests, &mut self.visits, |_, guest| {
                (guest.region, guest.visitor, member.thread)
            })?;
        }
        copy(&region.owns, &mut self.owns, |slot, owned| (slot, *owned))?;
        copy(&region.objects, &mut self.objects, |slot, one| (slot, *one))?;
        copy(&region.consumers, &mut self.consumers, |slot, key| {
            (slot, *key)
        })
    }
}

/// The numbers of a region.
struct Numbers {
    books: RegionAccount,
    parent: Option<RegionKey>,
    kept: bool,
    load: u64,
    members: usize,
    /// Whether the number of those that exit is right.
    leaving: bool,
    visitors: usize,
    /// In its own tables.
    entries: usize,
    unsettled: usize,
    /// What its permits and turns are, and what they promise.
    promises: usize,
    promised: u128,
    all_told: bool,
}

impl Numbers {
    fn of(region: &Region) -> Self {
        let members = || region.members.iter().map(|(_, member)| member);
        let permits = || members().flat_map(|member| member.permits.iter());
        Self {
            books: region.books.clone(),
            parent: region.parent,
            kept: region.kept_in_parent.is_some(),
            load: region.load,
            members: region.members.len(),
            leaving: members().filter(|member| member.leaving).count() == region.leaving,
            visitors: region.visitors.len(),
            entries: region.tables.iter().map(|(_, table)| table.entries()).sum(),
            unsettled: region.unsettled,
            promises: permits().count() + region.turns.len(),
            promised: permits().map(|(_, permit)| u128::from(permit.amount)).sum(),
            all_told: region
                .children
                .iter()
                .all(|(_, child)| child.told == region.below()),
        }
    }
}

struct Recount<'a, H: Host> {
    tree: &'a RegionTree,
    at: &'a At<'a, H>,
    names: &'a mut FallibleMap<Name, usize>,
    /// The items of all lists, and what has a place in one.
    listed: [usize; 6],
    found: [usize; 6],
    census: Census,
}

fn wrong<T>(what: &'static str, name: u64) -> Result<T, RecountError> {
    Err(RecountError::Wrong(Miscount { what, name }))
}

/// `Err` says what is wrong with this name if the condition does not hold.
fn check(holds: bool, what: &'static str, name: u64) -> Result<(), RecountError> {
    if holds { Ok(()) } else { wrong(what, name) }
}

impl<H: Host> Recount<'_, H> {
    /// Look at one record beneath its lock.
    fn peek<T: Send, R>(
        &self,
        pool: &Pool<T>,
        index: u32,
        lock: LockClass,
        look: impl FnOnce(u32, Option<&T>) -> R,
    ) -> Option<R> {
        let cell = pool.cell(index)?;
        let record = cell.record.lock(self.at.cpu, self.at.mask, self.at.hook);
        self.at.host.locked(self.at.cpu, lock);
        let seen = look(record.generation, record.value.as_ref());
        self.at.host.unlocks(self.at.cpu, lock);
        Some(seen)
    }

    fn at_place<R>(&self, place: u32, look: impl FnOnce(u32, Option<&Region>) -> R) -> Option<R> {
        let pool = self.tree.pools.get((place >> PLACE_BITS) as usize)?;
        let index = place & ((1 << PLACE_BITS) - 1);
        let lock = LockClass::Region(u64::from(place));
        self.peek(pool, index, lock, |generation, region| {
            look(generation, region.map(|region| &**region))
        })
    }

    /// `None` if it is gone.
    fn at_region<R>(&self, key: RegionKey, look: impl FnOnce(&Region) -> R) -> Option<R> {
        self.at_place(key.place, |generation, region| {
            let region = region.filter(|_| generation == key.generation);
            region.map(look)
        })?
    }

    fn at_object<R>(&self, key: ObjectKey, look: impl FnOnce(&Object) -> R) -> Option<R> {
        let lock = LockClass::Object(u64::from(key.place));
        self.peek(&self.tree.objects, key.place, lock, |generation, object| {
            let object = object.filter(|_| ObjectKey::at(key.place, generation) == key);
            object.map(look)
        })?
    }

    /// One more names this.
    fn name(&mut self, name: Name, budget: &mut AllocBudget) -> Result<(), RecountError> {
        match self.names.get_mut(&name) {
            Some(count) => *count += 1,
            None => {
                self.names.try_insert(name, 1, budget)?;
            }
        }
        Ok(())
    }

    fn named(&self, name: Name) -> usize {
        self.names.get(&name).copied().unwrap_or(0)
    }

    /// The places that were ever handed out. Each of them holds something or is free, and
    /// one that has used up its generations is neither.
    fn places<T: Send>(
        &self,
        pool: &Pool<T>,
        lock: impl Fn(u32) -> LockClass,
    ) -> Result<u32, RecountError> {
        let (fresh, free) = pool.with_free(self.at, |free| {
            let mut next = free.first;
            let list = iter::from_fn(|| {
                next = pool.cell(next)?.next.load(Ordering::Relaxed);
                Some(())
            });
            // A list with a circle ends too.
            (free.fresh, list.take(free.fresh as usize + 1).count())
        });
        let (mut empty, mut used_up) = (0, 0);
        for index in 0..fresh {
            let seen = self.peek(pool, index, lock(index), |generation, value| {
                (value.is_none(), generation == u32::MAX)
            });
            if let Some((true, last)) = seen {
                empty += 1;
                used_up += usize::from(last);
            }
        }
        check(
            free <= empty && free + used_up >= empty,
            "free places",
            pool.lock_id,
        )?;
        Ok(fresh)
    }

    fn region(
        &mut self,
        place: u32,
        lists: &mut Lists,
        budget: &mut AllocBudget,
    ) -> Result<(), RecountError> {
        let sizes = self.at_place(place, |generation, region| {
            Some((RegionKey { place, generation }, Lists::sizes(region?)))
        });
        let Some((key, sizes)) = sizes.flatten() else {
            return Ok(());
        };
        lists.prepare(sizes, budget)?;
        let numbers = self.at_region(key, |region| {
            lists.fill(region, sizes)?;
            Ok::<_, RecountError>(Numbers::of(region))
        });
        let numbers = numbers.ok_or(RecountError::NotQuiet)??;
        for (sum, size) in self.listed.iter_mut().zip(sizes) {
            *sum += size;
        }
        self.numbers(key, sizes, &numbers)?;
        let mut sums = own(&numbers.books);
        self.regions_of(key, lists, &mut sums, budget)?;
        self.handles_of(key, lists, budget)?;
        let units = self.objects_of(key, lists, budget)?;
        self.consumers_of(key, lists)?;

        let name = key.pack();
        let books = &numbers.books;
        if books.phase == RegionPhase::Closed {
            let left = granted(&books.grant).map(|_| 0);
            let mut has = own(books);
            // What it has spent stays written down (§7.3).
            let spent = [books.spent, books.cpu_spent].map(u128::from);
            has[0] -= spent[0];
            has[1] -= spent[1];
            let traffic = books.traffic_free;
            check(
                has[..=LOAD] == left[..=LOAD]
                    && traffic == crate::Traffic::ZERO
                    && sizes == [0; 6]
                    && numbers.unsettled == 0
                    && numbers.visitors == 0,
                "a closed region that still has something",
                name,
            )?;
            return Ok(());
        }
        let local = units
            + [KEPT, OWNS, CONSUMERS]
                .map(|list| sizes[list] as u128)
                .iter()
                .sum::<u128>();
        check(
            u128::from(books.memory_local) == local,
            "memory of its own",
            name,
        )?;
        let mut got = granted(&books.grant);
        got[LOAD] = u128::from(numbers.load);
        for ((what, sum), got) in SUMS.iter().zip(sums).zip(got) {
            check(sum == got, what, name)?;
        }
        check(
            numbers.load <= books.grant.memory_limit,
            "memory above the limit",
            name,
        )
    }

    /// What a region can be checked for alone.
    fn numbers(
        &mut self,
        key: RegionKey,
        sizes: [usize; 6],
        numbers: &Numbers,
    ) -> Result<(), RecountError> {
        let name = key.pack();
        let root = key == RegionKey::ROOT;
        let closed = numbers.books.phase == RegionPhase::Closed;
        check(root == numbers.parent.is_none(), "a parent", name)?;
        check(
            numbers.unsettled == numbers.promises
                && u128::from(numbers.books.escrow) == numbers.promised,
            "promises",
            name,
        )?;
        check(numbers.leaving, "threads that exit", name)?;
        self.census.untold += usize::from(!numbers.all_told);
        // Each thing that has to end one day is paid for, and so is the close itself.
        let ends = 1 + sizes[OWNS] + sizes[OBJECTS] + sizes[CONSUMERS];
        let ends = ends + numbers.unsettled + numbers.visitors;
        if let Some(held) = numbers.books.cpu_protected.filter(|_| !closed) {
            check(held == ends as u64, "what is paid for its end", name)?;
        }
        self.found[CHILDREN] += usize::from(!closed && !root);
        self.found[KEPT] += usize::from(numbers.kept);
        self.found[VISITS] += numbers.visitors;
        self.found[OWNS] += numbers.entries;
        if closed {
            self.census.closed += 1;
        } else {
            self.census.live += 1;
            self.census.members += numbers.members;
        }
        self.census.visitors += numbers.visitors;
        self.census.unsettled += numbers.unsettled;
        self.census.entries += numbers.entries;
        Ok(())
    }

    /// Its children, the names that it keeps, and where its members are guests.
    fn regions_of(
        &mut self,
        key: RegionKey,
        lists: &Lists,
        sums: &mut [u128; 8],
        budget: &mut AllocBudget,
    ) -> Result<(), RecountError> {
        for &(slot, child) in lists.children.as_slice() {
            let more = self.at_region(child, |region| {
                let back = region.parent == Some(key) && region.in_parent == slot;
                let grant = &region.books.grant;
                let mut more = granted(grant);
                more[LOAD] = u128::from(region.load.max(grant.memory_guarantee));
                (back && region.books.phase != RegionPhase::Closed).then_some(more)
            });
            let Some(more) = more.flatten() else {
                return wrong("a child", child.pack());
            };
            add(sums, more);
        }
        for &(slot, child) in lists.kept.as_slice() {
            let back = self.at_region(child, |region| {
                region.parent == Some(key) && region.kept_in_parent == Some(slot)
            });
            check(back == Some(true), "a name that is kept", child.pack())?;
        }
        for &(region, visitor, thread) in lists.visits.as_slice() {
            let there = self.at_region(region, |region| {
                let visitor = region.visitors.get(visitor as usize);
                visitor.is_some_and(|visitor| visitor.thread == thread)
            });
            check(there == Some(true), "the place of a guest", key.pack())?;
            let name = (VISIT, region.pack(), visitor);
            check(self.named(name) == 0, "the place of a guest", key.pack())?;
            self.name(name, budget)?;
        }
        Ok(())
    }

    /// The entries that it owns. Each lies in its own table or in that of a region above.
    fn handles_of(
        &mut self,
        key: RegionKey,
        lists: &Lists,
        budget: &mut AllocBudget,
    ) -> Result<(), RecountError> {
        for &(slot, Owned { table, handle }) in lists.owns.as_slice() {
            let entry: Option<Entry> = self
                .at_region(table.region, |region| region.entry(table, handle))
                .flatten()
                .filter(|entry| entry.owner == key && entry.in_owner == slot);
            let Some(entry) = entry else {
                return wrong("a handle", key.pack());
            };
            let mut above = Some(key);
            while let Some(here) = above.filter(|here| *here != table.region) {
                above = self.at_region(here, |region| region.parent).flatten();
            }
            check(above.is_some(), "a handle in a strange table", key.pack())?;
            self.name((ENTRY, entry.object.pack(), 0), budget)?;
            if let Some(cell) = entry.cell {
                self.name((CELL, entry.object.pack(), cell), budget)?;
            }
        }
        Ok(())
    }

    /// Its home objects. The answer is what it pays for them.
    fn objects_of(
        &mut self,
        key: RegionKey,
        lists: &Lists,
        budget: &mut AllocBudget,
    ) -> Result<u128, RecountError> {
        let (mut units, mut late) = (0, false);
        for &(slot, home) in lists.objects.as_slice() {
            let name = home.object.pack();
            let seen = self.at_object(home.object, |object| {
                let back = object.home == key && object.is_listed_as(slot, home);
                let named = (object.behind, object.region);
                let good = (object.kind == ObjectKind::Region) == object.region.is_some();
                (back && good).then(|| (object.units(), object.is_revoked(None), named))
            });
            let Some((more, revoked, (behind, region))) = seen.flatten() else {
                return wrong("an object", name);
            };
            if let Some(region) = region {
                let there = self.at_region(region, |_| ());
                check(there.is_some(), "a region that an object names", name)?;
                self.name((REGION, region.pack(), 0), budget)?;
            }
            check(revoked || !late, "a revoked object before others", name)?;
            late = revoked;
            units += u128::try_from(more).unwrap_or(0);
            if let Some((object, cell)) = behind {
                self.name((CELL, object.pack(), cell), budget)?;
            }
        }
        Ok(units)
    }

    fn consumers_of(&self, key: RegionKey, lists: &Lists) -> Result<(), RecountError> {
        let mut late = false;
        for &(slot, consumer) in lists.consumers.as_slice() {
            let ready = self.at_object(consumer.object, |object| {
                object.uses.is_ready(consumer, key, slot)
            });
            let Some(ready) = ready.flatten() else {
                return wrong("a consumer", key.pack());
            };
            check(
                !ready || !late,
                "a consumer behind those that wait",
                key.pack(),
            )?;
            late = !ready;
        }
        Ok(())
    }

    /// Who names a region. All regions and their objects have been counted.
    fn names_of(&self, place: u32) -> Result<(), RecountError> {
        let seen = self.at_place(place, |generation, region| {
            let region = region?;
            let key = RegionKey { place, generation };
            let own = usize::from(key == RegionKey::ROOT);
            let kept = usize::from(region.kept_in_parent.is_some());
            Some((key.pack(), region.names as usize, own + kept))
        });
        let Some((name, names, held)) = seen.flatten() else {
            return Ok(());
        };
        let objects = self.named((REGION, name, 0));
        check(names == held + objects, "names of a region", name)
    }

    /// All entries, cells and consumers of an object. All regions have been counted.
    fn object(&mut self, place: u32) -> Result<(), RecountError> {
        let lock = LockClass::Object(u64::from(place));
        let seen = self.peek(&self.tree.objects, place, lock, |generation, object| {
            let object = object?;
            let name = ObjectKey::at(place, generation).pack();
            let good = if object.entries != self.named((ENTRY, name, 0)) {
                Err("handles of an object")
            } else if object.is_unreachable() {
                Err("an object that nobody reaches")
            } else {
                let named = |cell| self.named((CELL, name, cell));
                object.uses.recount(named)
            };
            Some((name, object.uses.len(), good))
        });
        let Some((name, consumers, good)) = seen.flatten() else {
            return Ok(());
        };
        if let Err(what) = good {
            return wrong(what, name);
        }
        self.found[OBJECTS] += 1;
        self.found[CONSUMERS] += consumers;
        self.census.objects += 1;
        self.census.consumers += consumers;
        Ok(())
    }
}

impl RegionTree {
    /// Count everything again. Nobody else may use the regions meanwhile.
    pub fn recount<H: Host>(
        &self,
        at: &At<'_, H>,
        tables: &mut CountTables,
        budget: &mut AllocBudget,
    ) -> Result<Census, RecountError> {
        let CountTables { lists, names } = tables;
        names.clear();
        let mut count = Recount {
            tree: self,
            at,
            names,
            listed: [0; 6],
            found: [0; 6],
            census: Census::default(),
        };
        for names in [false, true] {
            for level in 0..MAX_REGION_DEPTH {
                let Some(pool) = self.pools.get(level as usize) else {
                    continue;
                };
                let place = |index| level << PLACE_BITS | index;
                let lock = |index| LockClass::Region(u64::from(place(index)));
                for index in 0..count.places(pool, lock)? {
                    if names {
                        count.names_of(place(index))?;
                    } else {
                        count.region(place(index), lists, budget)?;
                    }
                }
            }
        }
        let lock = |index| LockClass::Object(u64::from(index));
        for index in 0..count.places(&self.objects, lock)? {
            count.object(index)?;
        }
        let both = count.listed.iter().zip(count.found);
        for (what, (&listed, found)) in LISTS.iter().zip(both) {
            check(listed == found, what, RegionKey::ROOT.pack())?;
        }
        Ok(count.census)
    }
}
