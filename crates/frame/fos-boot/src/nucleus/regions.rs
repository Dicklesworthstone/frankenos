//! The regions of the programs that the boot's processor runs. `fos_nucleus_region::shared`
//! keeps the rules of `docs/spec/nucleus-objects.md`. This is what the kernel adds to it: a
//! clock, the root's own handles, the number that names a program's region in records and on
//! the console, and what has to be true before and after a program.

use core::cell::Cell;

use fos_frame_sync::{AllocBudget, AlreadyMaskedIrq, NoopYield};
use fos_nucleus_object::{
    ConsumerKind, CreateOptions, HandleValue, ObjectKind, RegionId, RegionPhase, Rights,
};
use fos_nucleus_region::gateway::{AbiErr, HandleOperation, HandleReply};
use fos_nucleus_region::shared::{
    At, Census, Claim, Cleaned, CountTables, Destination, Evidence, Found, Host, MemberKey,
    Opening, RegionKey, RegionResult, RegionTree, RegionView, TableKey, Taken, Use,
};
use fos_nucleus_region::{
    Budget, CancelKind, CancelRequest, ROOT_REGION, RegionError, RegionOutcome, Traffic,
};
use fos_nucleus_sched::{SchedError, Scheduler};

/// The root holds the mailbox, two handles while it lets a program in, and one for each address space.
const OWN_HANDLES: usize = 64;
/// Steps in one slice of a cleanup. Nobody else waits for this processor meanwhile.
const SLICE: usize = 64;

/// What the tree tells the kernel, and the time.
#[derive(Default)]
pub(super) struct Watch {
    now: Cell<u64>,
    closed: Cell<u64>,
    stray: Cell<bool>,
}

impl Host for Watch {
    /// Frame lets interrupts in only while a program runs or the processor waits, and
    /// neither happens within a call of the tree.
    type Mask = AlreadyMaskedIrq;

    fn now(&self, _cpu: usize) -> u64 {
        self.now.get()
    }

    /// The one thread of a program does not wait in the kernel when its region is cancelled.
    fn wake(&self, _cpu: usize, _thread: u64) {}

    fn record(&self, _cpu: usize, evidence: &Evidence) {
        match evidence {
            Evidence::Closed { .. } => self.closed.set(self.closed.get() + 1),
            // The region of a program gets no cutoff, so nothing in it is ended by force.
            Evidence::Leaked { .. } | Evidence::Forced { .. } => self.stray.set(true),
        }
    }
}

/// A program's region with its handle table, and the first handle in there. Only slot and
/// generation of a handle cross the gateway. The program cannot name a table.
#[derive(Clone, Copy)]
pub(super) struct UserHandles {
    pub table: TableKey,
    pub child: RegionKey,
    /// The name of the region in evidence records, channels and lines. The root has 0.
    pub number: RegionId,
    pub issued: HandleValue,
}

/// What the end of a region takes down outside of the tree. No lock is held in either call.
pub(super) trait TakeDown {
    /// Destroy this address space. No thread is in it any more. The answer is the name in the
    /// proof that `VmCore` gave (`Gone`). There is one claim to a space, so this is called
    /// once: it goes on until the space is gone, and an error keeps the region open for good.
    fn space(&mut self, space: u64) -> Result<u64, RegionError>;

    /// Give back the memory objects of this region. All its spaces are gone. A start that
    /// failed can leave objects without a space, so this is called for each region. An error
    /// keeps the region open too, and the next [`Regions::close`] calls again.
    fn memory(&mut self, region: RegionKey) -> Result<(), RegionError>;
}

/// The end of a region that nobody gave a space or a memory object.
pub(super) struct NoSpaces;

impl TakeDown for NoSpaces {
    fn space(&mut self, _space: u64) -> Result<u64, RegionError> {
        Err(RegionError::Denied)
    }

    fn memory(&mut self, _region: RegionKey) -> Result<(), RegionError> {
        Ok(())
    }
}

pub(super) struct Regions {
    pub tree: RegionTree,
    /// The root's own table.
    pub own: TableKey,
    watch: Watch,
    programs: Cell<RegionId>,
    /// Kept from one count to the next. A program can have asked for the last page, and what
    /// it leaves is counted without one more (plan §7.5).
    tables: Cell<CountTables>,
}

/// Each table here belongs to the first thread of its region. For the root that is the
/// kernel itself.
const fn user(table: TableKey) -> MemberKey {
    MemberKey::first(table.region)
}

fn at(watch: &Watch) -> At<'_, Watch> {
    At {
        cpu: 0,
        host: watch,
        mask: &AlreadyMaskedIrq,
        hook: &NoopYield,
    }
}

impl Regions {
    pub fn try_new(grant: Budget, budget: &mut AllocBudget) -> Result<Self, RegionError> {
        let tree = RegionTree::try_new(0, grant, true, budget)?;
        let watch = Watch::default();
        let own = make_table(&tree, &watch, RegionKey::ROOT, OWN_HANDLES, budget)?;
        Ok(Self {
            tree,
            own,
            watch,
            programs: Cell::new(ROOT_REGION),
            tables: Cell::default(),
        })
    }

    fn at(&self) -> At<'_, Watch> {
        at(&self.watch)
    }

    /// The regions go by the scheduler's clock. It moves when a timer fires, and then the
    /// kernel says so here.
    pub fn follow(&self, sched: &Scheduler<'_>) -> Result<u64, SchedError> {
        let now = sched.cpu(0)?.now_ns;
        self.watch.now.set(now);
        Ok(now)
    }

    /// The clock has not been left behind.
    pub fn is_on_time(&self, sched: &Scheduler<'_>) -> bool {
        sched
            .cpu(0)
            .is_ok_and(|cpu| cpu.now_ns == self.watch.now.get())
    }

    pub fn table(
        &self,
        region: RegionKey,
        entries: usize,
        budget: &mut AllocBudget,
    ) -> Result<TableKey, RegionError> {
        make_table(&self.tree, &self.watch, region, entries, budget)
    }

    /// Make an object. The region of the table is its home.
    pub fn create(
        &self,
        table: TableKey,
        options: &CreateOptions,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, RegionError> {
        let (at, who) = (&self.at(), user(table));
        self.tree
            .create(at, who, table, table.region, options, budget)
    }

    pub fn find(
        &self,
        table: TableKey,
        handle: HandleValue,
        kind: Option<ObjectKind>,
        rights: Rights,
    ) -> Result<Found, RegionError> {
        let who = user(table);
        self.tree.find(&self.at(), who, table, handle, kind, rights)
    }

    /// The value behind a handle that may read it.
    pub fn read(&self, table: TableKey, handle: HandleValue) -> Result<u64, RegionError> {
        Ok(self.find(table, handle, None, Rights::READ)?.value)
    }

    pub fn write(
        &self,
        table: TableKey,
        handle: HandleValue,
        value: u64,
    ) -> Result<(), RegionError> {
        self.tree
            .write(&self.at(), user(table), table, handle, value)
    }

    pub fn duplicate(
        &self,
        table: TableKey,
        handle: HandleValue,
        mask: Rights,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, RegionError> {
        let who = user(table);
        self.tree
            .duplicate(&self.at(), who, table, handle, mask, budget)
    }

    /// Move a handle to another table, for the region of that table.
    pub fn transfer(
        &self,
        table: TableKey,
        handle: HandleValue,
        (to, mask): (TableKey, Rights),
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, RegionError> {
        let to = Destination {
            table: to,
            owner: to.region,
            mask,
        };
        let who = user(table);
        self.tree
            .transfer(&self.at(), who, table, handle, to, budget)
    }

    /// Let go of a handle. The answer is whether its object went with it.
    pub fn release(&self, table: TableKey, handle: HandleValue) -> Result<bool, RegionError> {
        self.tree.release(&self.at(), user(table), table, handle)
    }

    /// End all handles to this object, wherever they are.
    pub fn revoke(&self, table: TableKey, handle: HandleValue) -> Result<(), RegionError> {
        let revoked = self.tree.revoke(&self.at(), user(table), table, handle)?;
        debug_assert!(revoked.retired, "the kernel uses it only through handles");
        Ok(())
    }

    /// One of a program's own handle calls.
    pub fn call(
        &self,
        table: TableKey,
        bits: u64,
        operation: HandleOperation,
        budget: &mut AllocBudget,
    ) -> Result<HandleReply, AbiErr> {
        self.tree
            .handle_call(&self.at(), user(table), table, bits, operation, budget)
    }

    /// Open a region with room for `entries` handles, in which `thread` works, and move the
    /// root's handle there that `lend` gets. Its object stays at home in the root. The region
    /// comes first, because its guarantee is of memory that the root's own handles do not have.
    pub fn admit(
        &self,
        (thread, grant, entries): (u64, Budget, usize),
        rights: Rights,
        budget: &mut AllocBudget,
        lend: impl FnOnce(&mut AllocBudget) -> Result<HandleValue, RegionError>,
    ) -> Result<UserHandles, RegionError> {
        if !rights.contains(Rights::READ) || rights.contains(Rights::WRITE) {
            return Err(RegionError::Denied);
        }
        let (tree, at) = (&self.tree, &self.at());
        let child = tree.open(at, user(self.own), thread, grant, None, budget)?;
        let finish = || -> Result<UserHandles, RegionError> {
            let table = self.table(child, entries, budget)?;
            let source = lend(budget)?;
            let value = self.read(self.own, source)?;
            let issued = self.transfer(self.own, source, (table, rights), budget)?;
            let found = self.find(table, issued, None, Rights::READ)?;
            if (found.owner, found.home) != (child, RegionKey::ROOT)
                || (found.rights, found.value) != (rights, value)
                || self.write(table, issued, 0) != Err(RegionError::Denied)
                || self.read(self.own, source) != Err(RegionError::Stale)
                || self.look(child)?.owns != 1
            {
                return Err(RegionError::Denied);
            }
            let number = self.programs.get() + 1;
            self.programs.set(number);
            Ok(UserHandles {
                table,
                child,
                number,
                issued,
            })
        };
        match finish() {
            Ok(handles) => Ok(handles),
            Err(error) => {
                let _cleaned = self
                    .close(child, &mut NoSpaces)
                    .and_then(|_| tree.give_up(at, child))
                    .is_ok();
                Err(error)
            }
        }
    }

    /// The program has made one more call.
    pub fn charge(&self, program: &UserHandles) -> Result<(), RegionError> {
        let who = MemberKey::first(program.child);
        self.tree.spend(&self.at(), who, 0, 1, Traffic::ZERO)
    }

    /// The kernel has used some of the root's own time.
    pub fn charge_root(&self, cpu: u64) -> Result<(), RegionError> {
        self.tree
            .spend(&self.at(), user(self.own), 0, cpu, Traffic::ZERO)
    }

    /// Open a region below a program's own, and a handle in its table that names it.
    pub fn open_below(
        &self,
        program: &UserHandles,
        grant: Budget,
        rights: Rights,
        budget: &mut AllocBudget,
    ) -> Result<(RegionKey, HandleValue), RegionError> {
        let new = Opening {
            // No thread of the kernel works in it.
            thread: 0,
            grant,
            grace: None,
        };
        let to = Destination {
            table: program.table,
            owner: program.child,
            mask: rights,
        };
        self.tree
            .open_with_handle(&self.at(), user(program.table), new, to, budget)
    }

    /// This region has got the address space with this name (`SpaceKey::pack`). The space is
    /// an object of the region, and that processors use its tables is a consumer of it. So the
    /// region has paid for the end before a thread can enter. The handle lies in the root's
    /// table, where no program reaches it.
    pub fn attach(
        &self,
        region: RegionKey,
        space: u64,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, RegionError> {
        let (tree, at, root) = (&self.tree, &self.at(), user(self.own));
        let options = CreateOptions {
            kind: ObjectKind::AddressSpace,
            initial_rights: Rights::MAP_READ.union(Rights::REVOKE),
            ..CreateOptions::value_cell(space)
        };
        let handle = tree.create(at, root, self.own, region, &options, budget)?;
        let used = Use {
            region,
            kind: ConsumerKind::Mapping,
            device: false,
        };
        let made = tree
            .register(at, root, self.own, handle, used, budget)
            .and_then(|new| tree.installed(at, new));
        match made {
            Ok(None) => Ok(handle),
            // No processor has used it yet.
            Ok(Some(claim)) => tree.end(at, claim).and(Err(RegionError::Revoked)),
            Err(error) => {
                self.release(self.own, handle)?;
                Err(error)
            }
        }
    }

    /// The region gives this space up and stays open, as in `execve`. One that is on its way
    /// to its end refuses that, and [`Self::close`] takes the space along.
    pub fn detach(
        &self,
        handle: HandleValue,
        destroy: impl FnOnce(u64) -> Result<u64, RegionError>,
    ) -> Result<(), RegionError> {
        let (tree, at) = (&self.tree, &self.at());
        let kind = Some(ObjectKind::AddressSpace);
        self.find(self.own, handle, kind, Rights::REVOKE)?;
        let revoked = tree.revoke(at, user(self.own), self.own, handle)?;
        let Taken::Claim(claim) = tree.take(at, revoked)? else {
            return Err(RegionError::Busy);
        };
        self.end_space(claim, destroy)?;
        self.release(self.own, handle).map(drop)
    }

    /// Destroy the space that this claim is for. There is only one claim to it.
    fn end_space(
        &self,
        claim: Claim,
        destroy: impl FnOnce(u64) -> Result<u64, RegionError>,
    ) -> Result<(), RegionError> {
        let space = claim.value();
        if claim.kind() != ConsumerKind::Mapping || destroy(space)? != space {
            return Err(RegionError::Denied);
        }
        self.tree.end(&self.at(), claim)
    }

    /// The books of a region.
    pub fn look(&self, region: RegionKey) -> Result<RegionView, RegionError> {
        self.tree.look(&self.at(), region)
    }

    pub fn cancel(&self, region: RegionKey) -> Result<(), RegionError> {
        let request = CancelRequest::of(CancelKind::User);
        self.tree.cancel(&self.at(), region, request)
    }

    /// Bring a region to its end. It can be cancelled already, and an earlier try can have
    /// stopped on the way: this one goes on from there.
    pub fn close(
        &self,
        region: RegionKey,
        end: &mut impl TakeDown,
    ) -> Result<RegionResult, RegionError> {
        let (tree, at) = (&self.tree, &self.at());
        self.cancel(region)?;
        if self.look(region)?.phase == RegionPhase::Closing {
            tree.drain(at, region, None)?;
        }
        if self.look(region)?.phase == RegionPhase::Draining {
            tree.finalize(at, region)?;
        }
        loop {
            match tree.clean(at, region, SLICE)? {
                Cleaned::All => break,
                Cleaned::More => {}
                Cleaned::Claimed(claim) => self.end_space(claim, |space| end.space(space))?,
                // No device uses an object, so nobody here would ever give one back.
                Cleaned::InUse => return Err(RegionError::Busy),
            }
        }
        end.memory(region)?;
        tree.close(at, region)
    }

    /// The program has stopped after `calls` calls and owns at most `entries` handles. Close
    /// its region and see that nothing of it is left and that the books are right. The answer
    /// is the processor time that it used, its own end included, and what the root gets back.
    #[inline(never)]
    pub fn retire(
        &self,
        program: &UserHandles,
        grant: Budget,
        entries: usize,
        calls: u64,
        end: &mut impl TakeDown,
    ) -> Result<(u64, u64), RegionError> {
        let (tree, at, region) = (&self.tree, &self.at(), program.child);
        let before = self.look(region)?;
        let last = before.cpu_protected.ok_or(RegionError::WrongPhase)?;
        let (spent, refund) = (before.cpu_spent + last, before.cpu_free);
        if before.owns > entries
            || before.cpu_spent < calls
            || before.grant != grant
            || spent + refund != grant.cpu
        {
            return Err(RegionError::Busy);
        }
        let result = self.close(region, end)?;
        // The table is gone with all its handles.
        if result.outcome != RegionOutcome::Cancelled(CancelKind::User)
            || (result.leaked, result.leaked_below) != (0, 0)
            || result.cpu_spent != spent
            || tree.result(at, region) != Ok(result)
            || self.find(program.table, program.issued, None, Rights::NONE)
                != Err(RegionError::NoTable)
            || self.charge(program) != Err(RegionError::Closing)
        {
            return Err(RegionError::Denied);
        }
        tree.give_up(at, region)?;
        if !self.is_gone(program) {
            return Err(RegionError::Denied);
        }
        Ok((spent, refund))
    }

    /// Whether nothing that names the region of this program works any more. Another one can
    /// have its place by now.
    pub fn is_gone(&self, program: &UserHandles) -> bool {
        let (table, issued) = (program.table, program.issued);
        self.look(program.child) == Err(RegionError::NoRegion)
            && self.find(table, issued, None, Rights::NONE) == Err(RegionError::NoRegion)
            && self.charge(program) == Err(RegionError::NoRegion)
    }

    /// The root's own handle has outlived the program that could read the same object. The
    /// root lets go of it, and that ends the object.
    pub fn take_back(&self, held: HandleValue, value: u64) -> Result<(), RegionError> {
        if self.read(self.own, held)? != value
            || !self.release(self.own, held)?
            || self.read(self.own, held) != Err(RegionError::Stale)
        {
            return Err(RegionError::Denied);
        }
        Ok(())
    }

    /// What there is, once all records and all books have been found to agree, and how many
    /// regions have been closed so far. An error also stands for a leak and for a consumer
    /// that nobody made.
    pub fn count(&self, budget: &mut AllocBudget) -> Result<(Census, u64), RegionError> {
        let mut tables = self.tables.take();
        let counted = self.tree.recount(&self.at(), &mut tables, budget);
        self.tables.set(tables);
        let census = counted.map_err(|_| RegionError::Denied)?;
        if self.watch.stray.get() {
            return Err(RegionError::Denied);
        }
        Ok((census, self.watch.closed.get()))
    }
}

/// No handle in there needs more than the 64 bits that a program gets.
fn make_table(
    tree: &RegionTree,
    watch: &Watch,
    region: RegionKey,
    entries: usize,
    budget: &mut AllocBudget,
) -> Result<TableKey, RegionError> {
    let entries = u32::try_from(entries).map_err(|_| RegionError::NoSlot)?;
    tree.make_table(&at(watch), region, entries, u32::MAX, budget)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::*;

    const SPACE: u64 = 7 << 32 | 3;

    fn grant(cpu: u64) -> Budget {
        Budget {
            cpu,
            memory_guarantee: 0,
            memory_limit: 16,
            ..Budget::cost(16)
        }
    }

    fn open(regions: &Regions, above: RegionKey, grant: Budget) -> RegionKey {
        let (who, budget) = (MemberKey::first(above), &mut AllocBudget::unlimited());
        let opened = regions
            .tree
            .open(&regions.at(), who, 1, grant, None, budget);
        opened.unwrap()
    }

    fn nothing(space: u64) -> Result<u64, RegionError> {
        panic!("no space {space:#x} was there")
    }

    /// What the end of a region has asked for.
    struct Asked<'a> {
        regions: &'a Regions,
        /// The answer for a space, if it is not the right one.
        wrong: Option<Result<u64, RegionError>>,
        /// So many times the memory objects are not all gone yet.
        busy: usize,
        spaces: Vec<u64>,
        memory: Vec<RegionKey>,
    }

    impl<'a> Asked<'a> {
        fn new(regions: &'a Regions, busy: usize) -> Self {
            Self {
                regions,
                wrong: None,
                busy,
                spaces: Vec::new(),
                memory: Vec::new(),
            }
        }
    }

    impl TakeDown for Asked<'_> {
        fn space(&mut self, space: u64) -> Result<u64, RegionError> {
            assert!(self.memory.is_empty(), "a space outlived the objects in it");
            self.spaces.push(space);
            self.wrong.unwrap_or(Ok(space))
        }

        fn memory(&mut self, region: RegionKey) -> Result<(), RegionError> {
            let now = self.regions.look(region)?;
            assert_eq!(now.phase, RegionPhase::Finalizing);
            assert_eq!((now.objects, now.consumers), (0, 0));
            self.memory.push(region);
            if self.memory.len() <= self.busy {
                return Err(RegionError::Busy);
            }
            Ok(())
        }
    }

    /// `fos-gmu0o.3.3`: whoever cancels a region, its spaces and then its memory objects are
    /// gone before it is Closed. Each space goes once. Objects that are not gone yet are asked
    /// for again, also where there never was a space.
    #[test]
    fn fos_gmu0o_3_3_every_end_of_a_region_takes_its_address_spaces_along() {
        let budget = &mut AllocBudget::unlimited();
        for kind in [
            CancelKind::User,
            CancelKind::ParentCancelled,
            CancelKind::Deadline,
        ] {
            let regions = Regions::try_new(grant(99), budget).unwrap();
            let parent = open(&regions, RegionKey::ROOT, grant(60));
            let until = Budget {
                deadline: 1_000,
                ..grant(16)
            };
            let region = open(&regions, parent, until);
            let first = regions.attach(region, SPACE, budget).unwrap();
            regions.attach(region, SPACE + 1, budget).unwrap();
            match kind {
                CancelKind::ParentCancelled => regions.cancel(parent).unwrap(),
                CancelKind::Deadline => regions.watch.now.set(1_000),
                _ => regions.cancel(region).unwrap(),
            }
            // Nobody can take a space out of a region that is on its way to its end.
            let detached = regions.detach(first, nothing);
            assert_eq!(detached, Err(RegionError::Closing), "{kind:?}");
            assert_eq!(regions.look(region).unwrap().consumers, 2);

            for (region, kind, spaces) in [
                (region, kind, vec![SPACE, SPACE + 1]),
                (parent, CancelKind::User, Vec::new()),
            ] {
                let mut end = Asked::new(&regions, 2);
                for _ in 0..2 {
                    let refused = regions.close(region, &mut end);
                    assert_eq!(refused, Err(RegionError::Busy), "{kind:?}");
                    let stays = regions.look(region).unwrap();
                    assert_eq!(stays.phase, RegionPhase::Finalizing);
                }
                let closed = regions.close(region, &mut end).unwrap();
                end.spaces.sort_unstable();
                assert_eq!(end.spaces, spaces);
                assert_eq!(end.memory, [region; 3]);
                assert_eq!(closed.outcome, RegionOutcome::Cancelled(kind));
                assert_eq!((closed.leaked, closed.leaked_below), (0, 0));
                regions.tree.give_up(&regions.at(), region).unwrap();
            }
            let (left, _) = regions.count(budget).unwrap();
            assert_eq!((left.live, left.objects, left.consumers), (1, 0, 0));
        }
    }

    /// `fos-gmu0o.3.3`: the proof of another space does not count, a program can change its
    /// space and stay, and a region that cannot pay for the end of one gets none.
    #[test]
    fn fos_gmu0o_3_3_a_region_does_not_close_without_the_proof_for_each_space() {
        let budget = &mut AllocBudget::unlimited();
        let much = Budget {
            cost: 99,
            memory_limit: 99,
            ..grant(99)
        };
        let regions = Regions::try_new(much, budget).unwrap();
        let region = open(&regions, RegionKey::ROOT, grant(16));
        let before = regions.look(region).unwrap();
        let old = regions.attach(region, SPACE, budget).unwrap();
        let with = regions.look(region).unwrap();
        assert_eq!((with.objects, with.consumers), (1, 1));
        // The object, its handle in the root's table and the consumer.
        assert_eq!(with.memory_local, before.memory_local + 3);
        let new = regions.attach(region, SPACE + 1, budget).unwrap();
        regions.detach(old, Ok).unwrap();
        assert!(regions.detach(old, nothing).is_err());
        // The end of the old one has cost what was paid for it, and nothing else.
        let paid = RegionView {
            cpu_free: with.cpu_free - 1,
            cpu_spent: with.cpu_spent + 1,
            ..with
        };
        assert_eq!(regions.look(region), Ok(paid));
        regions.detach(new, Ok).unwrap();
        let after = regions.look(region).unwrap();
        assert_eq!((after.objects, after.consumers), (0, 0));
        assert_eq!(after.memory_local, before.memory_local);
        assert_eq!(after.owns, before.owns);
        let mut end = Asked::new(&regions, 0);
        regions.close(region, &mut end).unwrap();
        assert_eq!((end.spaces, end.memory), (Vec::new(), vec![region]));

        // The root has objects of its own, and none of them is a space.
        let mailbox = CreateOptions::value_cell(SPACE);
        let mailbox = regions.create(regions.own, &mailbox, budget).unwrap();
        let taken = regions.detach(mailbox, nothing);
        assert_eq!(taken, Err(RegionError::WrongKind));
        assert_eq!(regions.read(regions.own, mailbox), Ok(SPACE));

        // Whoever shows the proof of another space, or none, keeps the region open for ever.
        for wrong in [Ok(SPACE + 1), Err(RegionError::Busy)] {
            let region = open(&regions, RegionKey::ROOT, grant(16));
            regions.attach(region, SPACE, budget).unwrap();
            let mut end = Asked::new(&regions, 0);
            end.wrong = Some(wrong);
            assert_eq!(
                regions.close(region, &mut end),
                wrong.and(Err(RegionError::Denied))
            );
            // The claim is used up, so nobody asks for the space again.
            end.wrong = None;
            assert_eq!(regions.close(region, &mut end), Err(RegionError::Busy));
            assert_eq!((end.spaces, end.memory), (vec![SPACE], Vec::new()));
            let stays = regions.look(region).unwrap();
            assert_eq!(stays.phase, RegionPhase::Finalizing);
            assert_eq!(stays.consumers, 1);
        }

        // Nothing is left behind if the region cannot pay or there is no memory.
        let poor = open(&regions, RegionKey::ROOT, grant(3));
        let before = regions.look(poor).unwrap();
        let refused = regions.attach(poor, SPACE, budget);
        assert_eq!(refused, Err(RegionError::Exhausted));
        assert_eq!(regions.look(poor), Ok(before));
        let rich = open(&regions, RegionKey::ROOT, grant(16));
        let before = regions.look(rich).unwrap();
        for failing in 1.. {
            let mut budget = AllocBudget::fail_on(failing);
            match regions.attach(rich, SPACE, &mut budget) {
                Ok(space) => {
                    regions.detach(space, Ok).unwrap();
                    break;
                }
                Err(error) => assert_eq!(error, RegionError::OutOfMemory),
            }
            let now = regions.look(rich).unwrap();
            assert_eq!((now.objects, now.consumers), (0, 0));
            assert_eq!(now.memory_local, before.memory_local);
        }
    }
}
