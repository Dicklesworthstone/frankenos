//! The regions of the programs that the boot's processor runs. `fos_nucleus_region::shared`
//! keeps the rules of `docs/spec/nucleus-objects.md`. This is what the kernel adds to it: a
//! clock, the root's own handles, the number that names a program's region in records and on
//! the console, and what has to be true before and after a program.

use core::cell::Cell;

use fos_frame_sync::{AllocBudget, AlreadyMaskedIrq, NoopYield};
use fos_nucleus_object::{CreateOptions, HandleValue, ObjectKind, RegionId, Rights};
use fos_nucleus_region::gateway::{AbiErr, HandleOperation, HandleReply};
use fos_nucleus_region::shared::{
    At, Census, Cleaned, CountTables, Destination, Evidence, Found, Host, MemberKey, Opening,
    RegionKey, RegionResult, RegionTree, RegionView, TableKey,
};
use fos_nucleus_region::{
    Budget, CancelKind, CancelRequest, ROOT_REGION, RegionError, RegionOutcome, Traffic,
};
use fos_nucleus_sched::{SchedError, Scheduler};

/// The root holds the mailbox, and two handles while it lets a program in.
const OWN_HANDLES: usize = 16;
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
            Evidence::Leaked { .. } => self.stray.set(true),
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
        let (tree, at) = (&self.tree, &self.at());
        let child = tree.open(at, user(self.own), thread, grant, None, budget)?;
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

    /// The books of a region.
    pub fn look(&self, region: RegionKey) -> Result<RegionView, RegionError> {
        self.tree.look(&self.at(), region)
    }

    pub fn cancel(&self, region: RegionKey) -> Result<(), RegionError> {
        let request = CancelRequest::of(CancelKind::User);
        self.tree.cancel(&self.at(), region, request)
    }

    /// Bring a region to its end. It can be cancelled already.
    pub fn close(&self, region: RegionKey) -> Result<RegionResult, RegionError> {
        let (tree, at) = (&self.tree, &self.at());
        self.cancel(region)?;
        tree.drain(at, region, None)?;
        tree.finalize(at, region)?;
        loop {
            match tree.clean(at, region, SLICE)? {
                Cleaned::All => return tree.close(at, region),
                Cleaned::More => {}
                // The kernel uses no object other than through a handle, so nobody here would
                // ever give one back.
                Cleaned::InUse | Cleaned::Claimed(_) => return Err(RegionError::Busy),
            }
        }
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
    ) -> Result<(u64, u64), RegionError> {
        let (tree, at, region) = (&self.tree, &self.at(), program.child);
        let before = self.look(region)?;
        let end = before.cpu_protected.ok_or(RegionError::WrongPhase)?;
        let (spent, refund) = (before.cpu_spent + end, before.cpu_free);
        if before.owns > entries
            || before.cpu_spent < calls
            || before.grant != grant
            || spent + refund != grant.cpu
        {
            return Err(RegionError::Busy);
        }
        let result = self.close(region)?;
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
